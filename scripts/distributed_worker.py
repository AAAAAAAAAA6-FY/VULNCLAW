#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""scripts/distributed_worker.py — 跨主机 worker CLI（对接 core.distributed_coordinator 的多机半环）。

职责单一：向 Coordinator 注册 → 心跳线程 → 循环 [GET /lease → 执行 runner →
POST /result]；优雅退出（SIGINT/SIGTERM/Ctrl+C：完成当前任务后停止，心跳线程收口）。

与单机 task_queue worker 的语义对齐：
  - runner 执行**复用同目录 scripts/task_queue.py 的 run_runner**（{target}/{profile}
    模板替换 + shell 执行 + 退出码语义），动态 import 加载 —— 单机/多机两条链路的
    runner 行为逐字一致，且 scripts/ 的直连执行原语计数零增长（执行原语本体在
    豁免清单内的 task_queue.py 里，本脚本自身零新增）。
  - 领取/结果经由 HTTP（coordinator 持队列目录与 .claim），worker 本机不碰队列文件。
  - worker 崩溃（无心跳）由 coordinator 判 lost 并释放 .claim ⇒ 任务回池重发，
    等价于 task_queue 的 --claim-timeout 陈旧回收，但触发更快。

用法：
    python scripts/distributed_worker.py --coordinator http://127.0.0.1:8765 \
        --id win-host-1 \
        --runner-cmd "python scan.py scan -t {target} --profile {profile} --no-proxy"
    # 有限跑批：--max-tasks 10（0=直到停止信号）；--once 等价 --max-tasks 1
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
import importlib.util
import json
import signal
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


# ============================================================
# 4. runner 执行原语：复用同目录 task_queue.py（{target}/{profile} + shell + 退出码）
# ============================================================
def _load_task_queue_runner():
    """动态加载同目录 scripts/task_queue.py，复用其 run_runner 执行语义。

    三层 guard 已在本文件头部完成 HOME 重定向/字节码开关，与 task_queue 的 import
    期副作用完全同值 ⇒ 此处 import 是幂等的，无需快照还原。
    """
    tq_path = Path(__file__).resolve().parent / "task_queue.py"
    if not tq_path.is_file():
        raise SystemExit(
            f"distributed_worker: task_queue.py not found next to {__file__}; "
            "runner 执行语义复用落空（两脚本必须同目录部署）"
        )
    spec = importlib.util.spec_from_file_location("vulnclaw_task_queue_for_worker", tq_path)
    if spec is None or spec.loader is None:
        raise SystemExit("distributed_worker: cannot build import spec for task_queue.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "run_runner"):
        raise SystemExit("distributed_worker: task_queue.run_runner missing (protocol drift)")
    return module


def _http_json(method: str, url: str, payload=None, timeout: float = 15.0):
    """极简 JSON HTTP 客户端（stdlib）。返回 (status, parsed_dict)。

    HTTPError（4xx/5xx）原样返回状态码与响应体；URLError/超时向上抛，
    由调用方按「coordinator 不可达」处理。
    """
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8") or "{}"
            parsed = json.loads(body)
            return int(resp.status), (parsed if isinstance(parsed, dict) else {"ok": False})
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8")
            parsed = json.loads(raw) if raw else {}
        except Exception:  # noqa: BLE001 - 错误体解析失败不掩盖状态码
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {"ok": False, "raw": str(parsed)[:200]}
        return int(exc.code), parsed


def cmd_worker(args) -> int:
    tq = _load_task_queue_runner()
    coord = args.coordinator.rstrip("/")
    worker_id = args.id.strip() or f"{socket.gethostname().split('.')[0]}-{os.getpid()}"
    capabilities = [c.strip() for c in (args.capabilities or "").split(",") if c.strip()]
    stop = threading.Event()

    def _request_stop(signum, frame):  # noqa: ARG001 - signal 回调签名
        stop.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _request_stop)
            except (ValueError, OSError):
                pass  # 非 main 线程/平台限制：优雅退出退化为 KeyboardInterrupt 兜底

    # -- 注册（带重试；注册被明确拒绝则退出非 0）--
    registered = False
    reg_resp = {}
    for attempt in range(max(1, args.register_retries)):
        if stop.is_set():
            return 0
        try:
            code, resp = _http_json(
                "POST",
                f"{coord}/register",
                {"worker_id": worker_id, "capabilities": capabilities},
            )
            if code == 200 and resp.get("ok"):
                registered = True
                reg_resp = resp
                break
            print(f"distributed-worker: register rejected HTTP {code}: {resp}", flush=True)
            return 2
        except Exception as exc:  # noqa: BLE001 - coordinator 暂不可达 → 退避重试
            print(
                f"distributed-worker: register failed ({exc}); "
                f"retry {attempt + 1}/{args.register_retries}",
                flush=True,
            )
            stop.wait(args.retry_backoff)
    if not registered:
        print("distributed-worker: coordinator unreachable; exit 2", flush=True)
        return 2

    heartbeat_interval = float(reg_resp.get("heartbeat_interval") or args.heartbeat_interval)
    poll_interval = float(reg_resp.get("poll_interval") or args.poll_interval)

    def _heartbeat_loop() -> None:
        while not stop.wait(heartbeat_interval):
            try:
                _http_json("POST", f"{coord}/heartbeat", {"worker_id": worker_id})
            except Exception:  # noqa: BLE001 - 单次心跳失败不致命，持续失联由 coordinator 判 lost
                pass

    hb = threading.Thread(target=_heartbeat_loop, name="distributed-worker-heartbeat", daemon=True)
    hb.start()

    done_n = failed_n = 0
    print(
        f"distributed-worker: id={worker_id} coordinator={coord} "
        f"capabilities={capabilities} hb={heartbeat_interval}s poll={poll_interval}s",
        flush=True,
    )
    try:
        while not stop.is_set():
            if args.max_tasks and (done_n + failed_n) >= args.max_tasks:
                break
            try:
                code, resp = _http_json(
                    "GET",
                    f"{coord}/lease?worker_id={urllib.parse.quote(worker_id)}",
                )
            except Exception as exc:  # noqa: BLE001 - coordinator 抖动 → 退避重试
                print(f"distributed-worker: lease unreachable ({exc}); retry", flush=True)
                stop.wait(poll_interval)
                continue
            if code != 200:
                print(f"distributed-worker: lease rejected HTTP {code}: {resp}", flush=True)
                stop.wait(poll_interval)
                continue
            task = resp.get("task")
            if not task:
                stop.wait(float(resp.get("poll_interval") or poll_interval))
                continue

            started = time.time()
            try:
                rc = int(tq.run_runner(args.runner_cmd, task))
            except Exception as exc:  # noqa: BLE001 - runner 自身无法执行也按失败交付
                print(f"distributed-worker: runner error ({exc}); treated as failure", flush=True)
                rc = 1
            finished = time.time()
            payload = {
                "ok": rc == 0,
                "returncode": rc,
                "started_ts": started,
                "finished_ts": finished,
                "duration_s": round(finished - started, 3),
                "runner_cmd": args.runner_cmd,
            }
            posted = False
            for attempt in range(max(1, args.result_retries)):
                try:
                    code2, resp2 = _http_json(
                        "POST",
                        f"{coord}/result",
                        {"worker_id": worker_id, "task": task, "payload": payload},
                    )
                    posted = code2 == 200 and bool(resp2.get("ok"))
                    break
                except Exception as exc:  # noqa: BLE001
                    print(
                        f"distributed-worker: result post failed ({exc}); "
                        f"retry {attempt + 1}/{args.result_retries}",
                        flush=True,
                    )
                    stop.wait(args.retry_backoff)
            if not posted:
                print(
                    f"distributed-worker: WARNING result for {task.get('task_id')} "
                    "not delivered (coordinator unreachable)",
                    flush=True,
                )
            if rc == 0:
                done_n += 1
            else:
                failed_n += 1
            print(
                f"distributed-worker: task {task.get('task_id')} "
                f"target={task.get('target')} rc={rc} -> "
                f"{'result posted' if posted else 'result LOST'}",
                flush=True,
            )
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        hb.join(timeout=heartbeat_interval + 2.0)
    print(f"distributed-worker: exit id={worker_id} done={done_n} failed={failed_n}", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="distributed_worker",
        description="跨主机分布式扫描 worker：对接 core.distributed_coordinator（lease→执行→result + 心跳）",
    )
    parser.add_argument("--coordinator", required=True, help="Coordinator 基址，如 http://127.0.0.1:8765")
    parser.add_argument("--id", default="", help="worker 标识（默认 hostname-pid）")
    parser.add_argument(
        "--runner-cmd",
        required=True,
        help="命令模板：{target}/{profile} 占位，整串经 shell 执行（语义与 task_queue worker 一致；Windows cmd 下可执行路径用反斜杠）",
    )
    parser.add_argument("--capabilities", default="scan", help="逗号分隔能力列表（默认 scan）")
    parser.add_argument("--max-tasks", type=int, default=0, help="最多处理 N 个任务后退出（0=直到停止信号）")
    parser.add_argument("--once", action="store_true", help="等价 --max-tasks 1")
    parser.add_argument("--heartbeat-interval", type=float, default=5.0, help="心跳间隔秒（默认 5；coordinator 提示值优先）")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="空轮询间隔秒（默认 2；coordinator 提示值优先）")
    parser.add_argument("--register-retries", type=int, default=5, help="注册重试次数（默认 5）")
    parser.add_argument("--result-retries", type=int, default=3, help="结果上报重试次数（默认 3）")
    parser.add_argument("--retry-backoff", type=float, default=1.0, help="重试退避秒（默认 1）")
    parser.set_defaults(func=cmd_worker)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "once", False):
        args.max_tasks = max(1, args.max_tasks)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
