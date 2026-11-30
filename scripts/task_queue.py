#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/task_queue.py — 分布式扫描「任务队列协议层」最小可用骨架（纯 stdlib）。

定位：在单机 asyncio 之外，给出任务队列式横向扩展的协议层——文件即队列 +
worker 契约 + O_EXCL 原子领用互斥。不做真实多节点部署，协议本身用测试闭环验证。

队列布局（<queue> 默认 <repo>/_runtime_cache/task_queue）：
    pending/  待处理任务      done/  已成功任务      failed/  终态失败任务（重试耗尽）
任务文件：pending/<task_id>.json，单行 JSON，字段固定：
    task_id / target / profile / created_ts / retries
task_id 以毫秒时间戳为前缀、随机 hex 兜底，天然按创建序排列；
worker 与 status 均按文件名排序取「最早待处理」（即 FIFO）。

worker 契约（单次调用领取一个任务；编排层循环调用即得横向扩展）：
  1) 领用互斥：对 pending/<task>.json 原子创建同名 .claim 文件
     （os.open O_CREAT|O_EXCL，Windows/POSIX 均为原子语义）。两个 worker 并发
     领同一任务时只有一个创建成功，另一个跳过该任务继续找下一个。
  2) 执行 --runner-cmd 模板：{target} 替换为目标 URL，{profile} 替换为 profile，
     整串经 shell 执行（真实扫描即
     venv\\Scripts\\python.exe scan.py scan -t {target} --profile {profile} --no-proxy；
     Windows cmd 会把 "/" 当开关：runner-cmd 里的可执行路径必须用反斜杠或绝对路径）。
  3) 状态迁移：
       退出码 0   -> 任务文件移入 done/（retries 不变）。
       退出码非 0 -> retries+1；若 retries <= --max-retries（默认 1）则重排回
                     pending/（原地更新 retries 字段）；否则终入 failed/。
  4) 处理完删除 .claim 文件（释放互斥）。
worker 崩溃恢复：遗留的 .claim 按陈旧度自动回收（--claim-timeout，默认 900s）——
回收走 .reap 锁（O_EXCL 单回收者 + 持锁双检陈旧度）防并发双抢，旧 claim 归档为
<task>.json.claim.stale 供追溯；回收后任务按普通 O_EXCL 路径重新领取。
JSON 损坏的毒丸任务在领取时直接终入 failed/，避免无限循环。

命令：
    enqueue  --target URL 或 --targets-file FILE 批量入队
             （每行一个 URL，空行与 # 注释行跳过，格式与 scripts/asset_monitor.py
              生成的复扫任务清单 rescan_targets_*.txt 对齐；--profile 默认 fast）
    worker   --runner-cmd 模板 [--max-retries N] [--claim-timeout S]
    status   打印三目录计数 + 最早待处理任务

示例：
    python scripts/task_queue.py enqueue --queue _runtime_cache/task_queue --target http://demo.local
    python scripts/task_queue.py worker --queue _runtime_cache/task_queue --runner-cmd "venv\\Scripts\\python.exe scan.py scan -t {target} --profile {profile} --no-proxy"
    python scripts/task_queue.py status --queue _runtime_cache/task_queue
"""
import os
import sys

# ============================================================
# 1. Block bytecode cache (covers py_compile + child processes too)
#    Note: env vars alone don't cover "python -m py_compile %s"; launcher
#    (see .bat / .ps1 templates) MUST also set them.
# ============================================================
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("PYTHONPYCACHEPREFIX", "")
sys.dont_write_bytecode = True

# ============================================================
# 2. Redirect Nuclei / uncover HOME into _runtime_cache/tools/
#    Prevents project-root .config/ from reappearing.
# ============================================================
_HERE = os.path.dirname(os.path.abspath(__file__))
# Heuristic: if __file__ lives under scripts/ / tests/ / ... go up one level.
if os.path.basename(_HERE) in {"scripts", "tests", "dashboard", "thirdparty", "distributed", "_runtime_cache", "code", "deepsec", "dag", "engines", "ai", "core", "modules", "config"}:
    _PROJECT_ROOT = os.path.dirname(_HERE)
else:
    _PROJECT_ROOT = _HERE
_RT = os.path.join(_PROJECT_ROOT, "_runtime_cache", "tools")
for _sub in ("", "nuclei", "uncover"):
    try:
        os.makedirs(os.path.join(_RT, _sub), exist_ok=True)
    except Exception:
        pass
for _k, _v in (
    ("HOME",               _RT),
    ("USERPROFILE",        _RT),
    ("NUCLEI_CONFIG_DIR",  os.path.join(_RT, "nuclei")),
    ("UNCOVER_CONFIG_DIR", os.path.join(_RT, "uncover")),
):
    os.environ[_k] = _v

# ============================================================
# 3. Windows stdout/stderr UTF-8 + disable tqdm bars
# ============================================================
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("TQDM_DISABLE", "1")
if sys.platform.startswith("win"):
    import io as _io
    for _name in ("stdout", "stderr"):
        _stream = getattr(sys, _name)
        try:
            if hasattr(_stream, "reconfigure"):
                _stream.reconfigure(encoding="utf-8", errors="replace")
                continue
        except Exception:
            pass
        if hasattr(_stream, "buffer"):
            try:
                setattr(sys, _name, _io.TextIOWrapper(_stream.buffer, encoding="utf-8", errors="replace", line_buffering=True))
            except Exception:
                pass

import argparse
import json
import subprocess
import time
from pathlib import Path

# ============================================================
# 队列协议层（业务逻辑）
# ============================================================
TASK_FIELDS = ("task_id", "target", "profile", "created_ts", "retries")
PENDING, DONE, FAILED = "pending", "done", "failed"
DEFAULT_QUEUE = os.path.join(_PROJECT_ROOT, "_runtime_cache", "task_queue")


def ensure_dirs(queue: Path) -> dict:
    dirs = {name: queue / name for name in (PENDING, DONE, FAILED)}
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    return dirs


def new_task(target: str, profile: str) -> dict:
    task_id = f"{int(time.time() * 1000)}-{os.urandom(3).hex()}"
    return {
        "task_id": task_id,
        "target": target,
        "profile": profile,
        "created_ts": time.time(),
        "retries": 0,
    }


def write_task(path: Path, task: dict) -> None:
    payload = {k: task[k] for k in TASK_FIELDS}
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8", newline="\n")


def read_task(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def release_claim(claim_path: Path) -> None:
    try:
        os.remove(claim_path)
    except FileNotFoundError:
        pass


def _claim_age_s(claim_path: Path) -> float:
    """claim 文件年龄（秒）；文件刚被释放/读不到 ⇒ 返回 inf（只影响回收尝试，不误删）。"""
    try:
        return max(0.0, time.time() - os.stat(claim_path).st_mtime)
    except OSError:
        return float("inf")


def _try_reap_stale_claim(claim_path: Path, claim_timeout: float) -> bool:
    """回收陈旧 .claim（worker 崩溃遗留）。返回是否回收成功。

    互斥口径：先 O_EXCL 抢同径 .reap 锁（单回收者），持锁后**双检**陈旧度
    再 os.replace 归档为 *.claim.stale（留痕可追溯，不直接删除）；
    .reap 锁自身残留也按同一超时判死回收（回收者持锁死亡的防呆）。
    """
    reap_lock = Path(str(claim_path) + ".reap")
    fd = None
    try:
        fd = os.open(str(reap_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        try:
            if _claim_age_s(reap_lock) <= claim_timeout:
                return False  # 别的回收者正持锁
        except OSError:
            return False
        # 上一个回收者持锁时死亡 ⇒ 锁也陈旧，挪开后重抢一次
        try:
            os.replace(reap_lock, Path(str(reap_lock) + ".stale"))
        except OSError:
            return False
        try:
            fd = os.open(str(reap_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            return False
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(f"pid={os.getpid()} reaped_ts={time.time()}\n")
    try:
        if _claim_age_s(claim_path) <= claim_timeout:
            return False  # 双检：锁竞争期间 claim 已被释放/刷新
        os.replace(claim_path, Path(str(claim_path) + ".stale"))
        return True
    except OSError:
        return False  # claim 已被别人回收
    finally:
        release_claim(reap_lock)


def _try_take(path: Path, claim_path: Path, dirs: dict):
    """O_EXCL 领取 + 毒丸判定；领到返回 (task, path, claim_path)，否则 None。"""
    try:
        fd = os.open(str(claim_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        return None
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(f"pid={os.getpid()} claimed_ts={time.time()}\n")
    try:
        task = read_task(path)
    except Exception as exc:  # 毒丸任务：终入 failed/ 防无限循环
        os.replace(path, dirs[FAILED] / path.name)
        print(f"worker: poison task -> {FAILED}/{path.name} ({exc})", flush=True)
        release_claim(claim_path)
        return None
    return task, path, claim_path


def claim_task(dirs: dict, claim_timeout: float = 900.0):
    """按创建序扫描 pending/*.json，用 .claim 原子领用；被领走的任务直接跳过。

    陈旧 claim（worker 崩溃遗留，mtime 超过 claim_timeout 秒）先经
    _try_reap_stale_claim 回收（.reap 锁单回收者 + 双检）再按普通 O_EXCL
    路径重新领取——最终执行互斥仍由 O_EXCL .claim 保证，回收不破坏协议。
    返回 (task, task_path, claim_path)；无可领任务返回 None。
    """
    for path in sorted(dirs[PENDING].glob("*.json"), key=lambda p: p.name):
        claim_path = Path(str(path) + ".claim")
        got = _try_take(path, claim_path, dirs)
        if got is not None:
            return got
        if _claim_age_s(claim_path) > claim_timeout and _try_reap_stale_claim(claim_path, claim_timeout):
            print(f"worker: reaped stale claim: {claim_path.name} -> .stale", flush=True)
            got = _try_take(path, claim_path, dirs)
            if got is not None:
                return got
    return None


def run_runner(cmd_template: str, task: dict) -> int:
    cmd = cmd_template.replace("{target}", str(task.get("target", "")))
    cmd = cmd.replace("{profile}", str(task.get("profile", "")))
    print(f"worker: exec: {cmd}", flush=True)
    return subprocess.run(cmd, shell=True).returncode


def cmd_enqueue(args: argparse.Namespace) -> int:
    dirs = ensure_dirs(Path(args.queue))
    targets: list[str] = []
    if args.target and args.target.strip():
        targets.append(args.target.strip())
    if args.targets_file:
        for line in Path(args.targets_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    if not targets:
        print("enqueue: no target given (use --target or --targets-file)", flush=True)
        return 2
    for t in targets:
        task = new_task(t, args.profile)
        write_task(dirs[PENDING] / f"{task['task_id']}.json", task)
        print(f"enqueued {task['task_id']} {t}", flush=True)
    print(f"enqueue: {len(targets)} task(s) -> {dirs[PENDING]}", flush=True)
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    dirs = ensure_dirs(Path(args.queue))
    claimed = claim_task(dirs, claim_timeout=args.claim_timeout)
    if claimed is None:
        print("worker: no claimable pending task", flush=True)
        return 0
    task, path, claim_path = claimed
    print(
        f"worker: claimed {task['task_id']} target={task['target']} retries={task['retries']}",
        flush=True,
    )
    try:
        rc = run_runner(args.runner_cmd, task)
    except Exception as exc:  # runner 自身无法执行也按失败走重试协议
        print(f"worker: runner error ({exc}); treated as failure", flush=True)
        rc = 1
    if rc == 0:
        os.replace(path, dirs[DONE] / path.name)
        print(f"worker: task {task['task_id']} -> {DONE}/", flush=True)
    else:
        task["retries"] = int(task.get("retries", 0)) + 1
        if task["retries"] <= args.max_retries:
            write_task(path, task)  # 文件仍在 pending/，即 retries+1 重排回 pending
            print(
                f"worker: task {task['task_id']} failed rc={rc}; "
                f"retries={task['retries']}/{args.max_retries} requeued -> {PENDING}/",
                flush=True,
            )
        else:
            write_task(path, task)  # 先落盘 retries+1，再迁移（终态文件必须携带最终计数）
            os.replace(path, dirs[FAILED] / path.name)
            print(
                f"worker: task {task['task_id']} failed rc={rc}; retries exhausted "
                f"-> {FAILED}/ (terminal)",
                flush=True,
            )
    release_claim(claim_path)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    queue = Path(args.queue)
    dirs = ensure_dirs(queue)
    counts = {name: len(list(dirs[name].glob("*.json"))) for name in (PENDING, DONE, FAILED)}
    print(f"queue: {queue}", flush=True)
    print(
        f"pending: {counts[PENDING]}  done: {counts[DONE]}  failed: {counts[FAILED]}",
        flush=True,
    )
    pending_files = sorted(dirs[PENDING].glob("*.json"), key=lambda p: p.name)
    if not pending_files:
        print("earliest pending: (none)", flush=True)
        return 0
    try:
        t = read_task(pending_files[0])
        print(
            f"earliest pending: {t['task_id']} target={t['target']} "
            f"created_ts={t['created_ts']} retries={t['retries']}",
            flush=True,
        )
    except Exception as exc:
        print(f"earliest pending: (unreadable) {pending_files[0].name} ({exc})", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--queue",
        default=DEFAULT_QUEUE,
        help="队列根目录（默认 %(default)s，内含 pending/done/failed 三子目录）",
    )
    parser = argparse.ArgumentParser(
        prog="task_queue",
        description="分布式扫描任务队列协议骨架：文件队列 pending/done/failed + O_EXCL 原子领用互斥",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_enq = sub.add_parser("enqueue", parents=[common], help="入队任务（--target 或 --targets-file）")
    p_enq.add_argument("--target", help="单个目标 URL")
    p_enq.add_argument(
        "--targets-file",
        help="批量清单文件：每行一个 URL，空行与 # 注释行跳过（与 scripts/asset_monitor.py 复扫清单 .txt 对齐）",
    )
    p_enq.add_argument("--profile", default="fast", help="扫描 profile（默认 fast，对齐 vulnclaw scan --profile）")
    p_enq.set_defaults(func=cmd_enqueue)

    p_work = sub.add_parser("worker", parents=[common], help="领取一个 pending 任务并执行 runner")
    p_work.add_argument(
        "--runner-cmd",
        required=True,
        help="命令模板：{target} 替换为任务目标，{profile} 替换为 profile；整串经 shell 执行（Windows cmd 下可执行路径用反斜杠，/ 会被当开关）",
    )
    p_work.add_argument(
        "--max-retries",
        type=int,
        default=1,
        help="失败重排上限（默认 1：首次失败重排回 pending/，再次失败终入 failed/）",
    )
    p_work.add_argument(
        "--claim-timeout",
        type=float,
        default=900.0,
        help="陈旧 claim 回收阈值（秒，默认 900）：claim mtime 超过该值视为 worker 崩溃遗留，自动回收（.reap 锁互斥 + .stale 归档）后重新领取",
    )
    p_work.set_defaults(func=cmd_worker)

    p_stat = sub.add_parser("status", parents=[common], help="打印三目录计数与最早待处理任务")
    p_stat.set_defaults(func=cmd_status)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
