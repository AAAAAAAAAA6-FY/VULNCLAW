# -*- coding: utf-8 -*-
"""tests/test_task_queue.py — scripts/task_queue.py（分布式扫描文件队列协议骨架）验收测试。

覆盖清单（对齐交付验收，共 10 条）：
    1. enqueue 产 JSON 任务文件（字段齐全、retries=0、文件名=task_id）
    2. --targets-file 批量入队（每行一 URL，空行/# 注释跳过，对齐 asset_monitor 复扫清单 .txt）
    3. worker 执行 echo 模板成功 -> 任务移 done/（retries 不变）
    4. runner 失败 -> retries+1 重排回 pending/（未超 --max-retries）
    5. 第二次失败 -> 终入 failed/，不再重排
    6. .claim 并发互斥：两个 worker 领同一任务只有一个领到（子进程真并发，runner 只执行一次）
    7. status 三目录计数正确 + 最早待处理展示
    8. --help 退出 0（真实子进程 CLI）
    9. 陈旧 .claim（崩溃遗留）按 --claim-timeout 自动回收并重新执行（.stale 归档）
    10. 新鲜 .claim 不被回收（陈旧回收不破坏 O_EXCL 互斥）

全部用例走真实子进程 CLI（subprocess.run），与生产用法同一入口；
runner 用 python -c echo / sys.exit 替身，不起真实扫描。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "task_queue.py"

PY = sys.executable
OK_RUNNER = f'"{PY}" -c "import sys; sys.exit(0)"'
FAIL_RUNNER = f'"{PY}" -c "import sys; sys.exit(3)"'
ECHO_RUNNER = f'"{PY}" -c "print(\'scan {{target}}\')"'


def cli(*argv: str, timeout: float = 120.0) -> subprocess.CompletedProcess:
    """真实子进程跑 scripts/task_queue.py（与生产用法同一入口）。"""
    return subprocess.run(
        [sys.executable, str(SCRIPT), *argv],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )


def test_enqueue_creates_json_task_file(tmp_path):
    q = tmp_path / "q"
    proc = cli("enqueue", "--queue", str(q), "--target", "http://demo.local", "--profile", "fast")
    assert proc.returncode == 0, proc.stderr
    files = list((q / "pending").glob("*.json"))
    assert len(files) == 1
    task = json.loads(files[0].read_text(encoding="utf-8"))
    assert set(task) == {"task_id", "target", "profile", "created_ts", "retries"}
    assert task["target"] == "http://demo.local"
    assert task["profile"] == "fast"
    assert task["retries"] == 0
    assert isinstance(task["created_ts"], float)
    assert files[0].stem == task["task_id"]


def test_enqueue_targets_file_batch_aligned_with_txt(tmp_path):
    q = tmp_path / "q"
    listing = tmp_path / "rescan_targets.txt"
    listing.write_text(
        "http://a.local\n"
        "\n"
        "# comment line skipped\n"
        "http://b.local\n"
        "  http://c.local  \n",
        encoding="utf-8",
    )
    proc = cli("enqueue", "--queue", str(q), "--targets-file", str(listing))
    assert proc.returncode == 0, proc.stderr
    files = sorted((q / "pending").glob("*.json"))
    assert len(files) == 3
    targets = {json.loads(f.read_text(encoding="utf-8"))["target"] for f in files}
    assert targets == {"http://a.local", "http://b.local", "http://c.local"}


def test_worker_echo_success_moves_task_to_done(tmp_path):
    q = tmp_path / "q"
    assert cli("enqueue", "--queue", str(q), "--target", "http://done.local").returncode == 0
    proc = cli("worker", "--queue", str(q), "--runner-cmd", ECHO_RUNNER)
    assert proc.returncode == 0, proc.stderr
    assert "scan http://done.local" in proc.stdout  # echo 替身确实拿到了 {target}
    done_files = list((q / "done").glob("*.json"))
    assert len(done_files) == 1
    assert list((q / "pending").glob("*.json")) == []
    task = json.loads(done_files[0].read_text(encoding="utf-8"))
    assert task["target"] == "http://done.local"
    assert task["retries"] == 0  # 成功不消耗重试


def test_runner_failure_requeues_with_retries_increment(tmp_path):
    q = tmp_path / "q"
    assert cli("enqueue", "--queue", str(q), "--target", "http://flaky.local").returncode == 0
    proc = cli("worker", "--queue", str(q), "--runner-cmd", FAIL_RUNNER)  # 第一次失败
    assert proc.returncode == 0, proc.stderr
    pending = list((q / "pending").glob("*.json"))
    assert len(pending) == 1
    task = json.loads(pending[0].read_text(encoding="utf-8"))
    assert task["retries"] == 1
    assert list((q / "failed").glob("*.json")) == []  # 未超上限，不终入
    assert list((q / "done").glob("*.json")) == []


def test_second_failure_terminal_in_failed(tmp_path):
    q = tmp_path / "q"
    assert cli("enqueue", "--queue", str(q), "--target", "http://dead.local").returncode == 0
    assert cli("worker", "--queue", str(q), "--runner-cmd", FAIL_RUNNER).returncode == 0  # 第一次失败 -> 重排
    assert cli("worker", "--queue", str(q), "--runner-cmd", FAIL_RUNNER).returncode == 0  # 第二次失败
    failed = list((q / "failed").glob("*.json"))
    assert len(failed) == 1
    task = json.loads(failed[0].read_text(encoding="utf-8"))
    assert task["retries"] == 2
    assert list((q / "pending").glob("*.json")) == []
    # 终态不再重排：再次 worker 只会空手而归，failed/ 不复制不增长
    assert cli("worker", "--queue", str(q), "--runner-cmd", FAIL_RUNNER).returncode == 0
    assert len(list((q / "failed").glob("*.json"))) == 1
    assert list((q / "done").glob("*.json")) == []


def test_claim_mutex_two_workers_only_one_claims(tmp_path):
    q = tmp_path / "q"
    started_log = tmp_path / "started.log"
    run_log = tmp_path / "run.log"
    release_flag = tmp_path / "release.flag"
    hold_runner = tmp_path / "hold_runner.py"
    hold_runner.write_text(
        "import os, sys, time\n"
        f"started_log = {str(started_log)!r}\n"
        f"run_log = {str(run_log)!r}\n"
        f"release_flag = {str(release_flag)!r}\n"
        "with open(started_log, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(sys.argv[1] + '\\n')\n"
        "deadline = time.time() + 20\n"
        "while not os.path.exists(release_flag) and time.time() < deadline:\n"
        "    time.sleep(0.05)\n"
        "with open(run_log, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(sys.argv[1] + '\\n')\n",
        encoding="utf-8",
    )
    template = f'"{PY}" "{hold_runner}" {{target}}'
    assert cli("enqueue", "--queue", str(q), "--target", "http://hold.local").returncode == 0

    # worker A：子进程；其 runner 先登记 started 再阻塞等 release.flag（= A 持锁占坑）
    worker_a = subprocess.Popen(
        [sys.executable, str(SCRIPT), "worker", "--queue", str(q), "--runner-cmd", template],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    deadline = time.time() + 20
    while time.time() < deadline:
        if started_log.exists() and started_log.read_text(encoding="utf-8").strip():
            break
        if worker_a.poll() is not None:
            pytest.fail("worker A exited before its runner started")
        time.sleep(0.05)
    else:
        pytest.fail("worker A runner never started within 20s")

    # worker B：A 仍持有 .claim，B 必须领不到该任务（互斥成立）
    proc_b = cli("worker", "--queue", str(q), "--runner-cmd", template)
    assert proc_b.returncode == 0
    assert started_log.read_text(encoding="utf-8").splitlines() == ["http://hold.local"]
    assert len(list((q / "pending").glob("*.json"))) == 1  # 任务仍被 A 占用
    assert len(list((q / "pending").glob("*.claim"))) == 1  # 互斥凭证在

    release_flag.write_text("go", encoding="utf-8")
    worker_a.wait(timeout=30)
    assert worker_a.returncode == 0
    done_files = list((q / "done").glob("*.json"))
    assert len(done_files) == 1
    assert list((q / "pending").glob("*.json")) == []
    assert list((q / "pending").glob("*.claim")) == []  # 处理完释放互斥
    assert run_log.read_text(encoding="utf-8").splitlines() == ["http://hold.local"]  # runner 全程只执行一次


def test_status_counts_and_earliest_pending(tmp_path):
    q = tmp_path / "q"
    assert cli("enqueue", "--queue", str(q), "--target", "http://ok.local").returncode == 0
    assert cli("worker", "--queue", str(q), "--runner-cmd", OK_RUNNER).returncode == 0  # done 1
    assert cli("enqueue", "--queue", str(q), "--target", "http://dead.local").returncode == 0
    assert cli("worker", "--queue", str(q), "--runner-cmd", FAIL_RUNNER).returncode == 0  # 第 1 次失败 -> 重排
    assert cli("worker", "--queue", str(q), "--runner-cmd", FAIL_RUNNER).returncode == 0  # 第 2 次失败 -> failed 1
    assert cli("enqueue", "--queue", str(q), "--target", "http://stay.local").returncode == 0  # 留在 pending
    proc = cli("status", "--queue", str(q))
    assert proc.returncode == 0
    out = proc.stdout
    counts_line = next(ln for ln in out.splitlines() if ln.startswith("pending: "))
    assert counts_line == "pending: 1  done: 1  failed: 1"
    earliest_line = next(ln for ln in out.splitlines() if ln.startswith("earliest pending: "))
    assert "http://stay.local" in earliest_line  # 最早待处理展示 target


def test_help_exits_zero():
    proc = cli("--help")
    assert proc.returncode == 0
    for token in ("enqueue", "worker", "status"):
        assert token in proc.stdout

def test_stale_claim_reaped_and_task_runs(tmp_path):
    """陈旧 .claim（worker 崩溃遗留）按 --claim-timeout 自动回收并重新执行。"""
    q = tmp_path / "q"
    assert cli("enqueue", "--queue", str(q), "--target", "http://crashed.local").returncode == 0
    pending = next((q / "pending").glob("*.json"))
    claim = Path(str(pending) + ".claim")
    claim.write_text("pid=999999 claimed_ts=0\n", encoding="utf-8")
    stale_ts = time.time() - 3600
    os.utime(claim, (stale_ts, stale_ts))  # 一小时前领取 ⇒ 超过 60s 阈值
    proc = cli("worker", "--queue", str(q), "--runner-cmd", ECHO_RUNNER, "--claim-timeout", "60")
    assert proc.returncode == 0, proc.stderr
    assert "reaped stale claim" in proc.stdout
    assert "scan http://crashed.local" in proc.stdout  # 回收后任务真被执行
    assert len(list((q / "done").glob("*.json"))) == 1
    assert list((q / "pending").glob("*.claim")) == []
    assert list((q / "pending").glob("*.claim.stale"))  # 旧 claim 归档留痕


def test_fresh_claim_not_stolen(tmp_path):
    """新鲜 .claim（别的 worker 正在处理）不得被回收——互斥不被陈旧回收破坏。"""
    q = tmp_path / "q"
    assert cli("enqueue", "--queue", str(q), "--target", "http://busy.local").returncode == 0
    pending = next((q / "pending").glob("*.json"))
    claim = Path(str(pending) + ".claim")
    claim.write_text("pid=888888 claimed_ts=now\n", encoding="utf-8")  # mtime=now
    proc = cli("worker", "--queue", str(q), "--runner-cmd", OK_RUNNER, "--claim-timeout", "3600")
    assert proc.returncode == 0, proc.stderr
    assert "no claimable pending task" in proc.stdout
    assert len(list((q / "pending").glob("*.json"))) == 1  # 任务仍被占用
    assert claim.exists()
    assert list((q / "pending").glob("*.claim.stale")) == []  # 未被回收
    assert list((q / "done").glob("*.json")) == []  # 也没被执行
