# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""tests/test_distributed_coordinator.py — 多机半环 coordinator/worker 验收测试。

本地线程 Coordinator（ThreadingHTTPServer + 随机端口）+ 模拟 worker（真 HTTP 交互），
覆盖清单（对齐交付验收，共 10 条）：
    1. register 注册 + /status workers 可见
    2. heartbeat 续约 + 超时无心跳标记 lost + 未注册 worker 心跳 404
    3. lost worker 重新 register 复活
    4. /lease 按 FIFO 发放 task_queue 格式任务（含空队列/未注册 worker 分支）
    5. 全局去重：同 target 已有结果或在途 ⇒ 不重复发放；重复 pending 文件收敛进 done/
    6. 令牌桶限速：桶空本轮不发放（rate_limited）+ TokenBucket 单元语义
    7. 结果落盘（results/<task_id>.json）+ 任务文件迁 done/ + .claim 释放
    8. /status 计数：workers/queue_depth/done/inflight
    9. 并发领取不重复（4 线程真并发抢 6 个任务，每个目标恰好发放一次）
   10. scripts/distributed_worker.py 真 CLI 端到端：注册→领 2 任务→执行→回结果→退出

风格对齐 tests/test_task_queue.py：能走真实 HTTP 的都走真实 HTTP，
runner 用 python -c echo/sys.exit 替身，不起真实扫描。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from vulnclaw.core.distributed_coordinator import DistributedCoordinator, TokenBucket

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "distributed_worker.py"
PY = sys.executable
ECHO_RUNNER = f'"{PY}" -c "print(\'scan {{target}}\')"'


# ------------------------------------------------------------
# 夹具与协议助手
# ------------------------------------------------------------
@pytest.fixture()
def coord_factory(tmp_path):
    """按需起 coordinator（端口 0 随机；参数可覆盖），测毕统一收口。"""
    made = []

    def _make(**kwargs) -> DistributedCoordinator:
        idx = len(made)
        coord = DistributedCoordinator(
            queue_dir=tmp_path / f"queue{idx}",
            results_dir=tmp_path / f"results{idx}",
            **kwargs,
        )
        coord.start()
        made.append(coord)
        return coord

    yield _make
    for coord in made:
        coord.stop()


def _url(coord: DistributedCoordinator) -> str:
    return f"http://127.0.0.1:{coord.port}"


def _post(url: str, payload: dict, timeout: float = 10.0):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    return _send(req, timeout)


def _get(url: str, timeout: float = 10.0):
    return _send(urllib.request.Request(url, method="GET"), timeout)


def _send(req, timeout: float):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8") or "{}"
        try:
            return int(exc.code), json.loads(raw)
        except ValueError:
            return int(exc.code), {"raw": raw[:200]}


def _register(coord, worker_id, capabilities=None):
    payload = {"worker_id": worker_id}
    if capabilities is not None:
        payload["capabilities"] = capabilities
    return _post(f"{_url(coord)}/register", payload)


def _lease(coord, worker_id):
    return _get(f"{_url(coord)}/lease?worker_id={urllib.parse.quote(worker_id)}")


def _result(coord, worker_id, task, payload=None):
    return _post(f"{_url(coord)}/result", {"worker_id": worker_id, "task": task, "payload": payload})


def _status(coord):
    return _get(f"{_url(coord)}/status")


def _enqueue(queue: Path, target: str, task_id: str, profile: str = "fast", retries: int = 0) -> dict:
    """按 task_queue 协议手写一个 pending 任务文件（单行 JSON、字段对齐 write_task）。"""
    task = {
        "task_id": task_id,
        "target": target,
        "profile": profile,
        "created_ts": time.time(),
        "retries": retries,
    }
    (queue / "pending" / f"{task_id}.json").write_text(
        json.dumps(task, ensure_ascii=False), encoding="utf-8", newline="\n"
    )
    return task


# ------------------------------------------------------------
# 1-3. 注册 / 心跳 / lost / 复活
# ------------------------------------------------------------
def test_register_heartbeat_lost_and_revive(coord_factory):
    coord = coord_factory(heartbeat_timeout=0.3)
    code, resp = _register(coord, "w1", ["scan"])
    assert code == 200 and resp["ok"] is True and resp["worker_id"] == "w1"

    code, st = _status(coord)
    assert code == 200
    assert len(st["workers"]) == 1
    assert st["workers"][0]["worker_id"] == "w1"
    assert st["workers"][0]["status"] == "online"
    assert st["workers"][0]["capabilities"] == ["scan"]
    first_seen = st["workers"][0]["last_heartbeat"]

    time.sleep(0.15)
    code, hb = _post(f"{_url(coord)}/heartbeat", {"worker_id": "w1"})
    assert code == 200 and hb["ok"] is True
    code, st2 = _status(coord)
    assert st2["workers"][0]["status"] == "online"
    assert st2["workers"][0]["last_heartbeat"] >= first_seen

    time.sleep(0.45)  # > heartbeat_timeout ⇒ 判 lost
    code, st3 = _status(coord)
    assert st3["workers"][0]["status"] == "lost"

    code, ghost = _post(f"{_url(coord)}/heartbeat", {"worker_id": "ghost"})
    assert code == 404 and ghost["error"] == "unknown_worker"

    code, re_reg = _register(coord, "w1")  # 重新注册 = 复活
    assert code == 200 and re_reg["ok"] is True
    code, st4 = _status(coord)
    assert st4["workers"][0]["status"] == "online"


# ------------------------------------------------------------
# 4. /lease 发放 task_queue 格式任务
# ------------------------------------------------------------
def test_lease_hands_out_fifo_task_and_edge_branches(coord_factory):
    coord = coord_factory()
    _enqueue(coord.queue_dir, "http://a.local", "t1")
    _enqueue(coord.queue_dir, "http://b.local", "t2", profile="deep")
    _register(coord, "w1")

    code, resp = _lease(coord, "w1")
    assert code == 200 and resp["reason"] == "ok"
    task = resp["task"]
    assert task["task_id"] == "t1"
    assert task["target"] == "http://a.local"
    assert task["profile"] == "fast"
    assert task["retries"] == 0
    assert task["created_ts"] > 0
    # coordinator 代替远程 worker 持有 .claim（O_EXCL 互斥凭证在磁盘上）
    claims = list((coord.queue_dir / "pending").glob("*.claim"))
    assert len(claims) == 1 and claims[0].name == "t1.json.claim"

    code, resp2 = _lease(coord, "w1")
    assert resp2["reason"] == "ok" and resp2["task"]["task_id"] == "t2"

    code, resp3 = _lease(coord, "w1")
    assert resp3["task"] is None and resp3["reason"] == "busy"  # 全部在途

    code, ghost = _lease(coord, "ghost")
    assert code == 404 and ghost["error"] == "unknown_worker"


# ------------------------------------------------------------
# 5. 全局去重：不重复发放
# ------------------------------------------------------------
def test_global_dedup_never_reissues_same_target(coord_factory):
    coord = coord_factory()
    _enqueue(coord.queue_dir, "http://dup.local", "d1")
    _enqueue(coord.queue_dir, "http://dup.local", "d2")  # 同 target 重复入队
    _enqueue(coord.queue_dir, "http://other.local", "o1")
    _register(coord, "w1")
    _register(coord, "w2")

    code, r1 = _lease(coord, "w1")
    assert r1["task"]["target"] == "http://dup.local"  # w1 领到 dup

    code, r2 = _lease(coord, "w2")
    assert code == 200 and r2["task"] is not None
    assert r2["task"]["target"] != "http://dup.local"  # 在途 ⇒ 不重复发放
    assert r2["task"]["target"] == "http://other.local"

    code, done1 = _result(coord, "w1", r1["task"], {"returncode": 0, "ok": True})
    assert done1["ok"] is True and done1["duplicate"] is False

    code, st = _status(coord)
    assert st["done"] == 1 and st["inflight"] == 1

    # w1 交付后，重复的 d2 不得再发放：下一次 lease 直接把它收敛进 done/
    code, r3 = _lease(coord, "w1")
    assert r3["task"] is None and r3["reason"] == "busy"
    done_names = {p.name for p in (coord.queue_dir / "done").glob("*.json")}
    assert done_names == {"d1.json", "d2.json"}  # 重复任务文件已收敛，未执行未发放
    claim_names = {p.name for p in (coord.queue_dir / "pending").glob("*.claim")}
    assert claim_names == {"o1.json.claim"}  # d2 的试探性领取已释放；o1 仍由 w2 正常持有

    code, done2 = _result(coord, "w2", r2["task"], {"returncode": 0, "ok": True})
    assert done2["ok"] is True
    code, st2 = _status(coord)
    assert st2["done"] == 2  # 全局已处理集合：{http://dup.local, http://other.local}


# ------------------------------------------------------------
# 6. 令牌桶限速
# ------------------------------------------------------------
def test_token_bucket_limits_dispatch(coord_factory):
    coord = coord_factory(rate_limit=1.0)  # 容量 = max(1, 1.0) = 1
    for i in range(3):
        _enqueue(coord.queue_dir, f"http://rate{i}.local", f"r{i}")
    _register(coord, "w1")

    code, r1 = _lease(coord, "w1")
    assert r1["reason"] == "ok" and r1["task"] is not None  # 消耗最后一个 token

    code, r2 = _lease(coord, "w1")  # 立即再领：refill 不足以攒出 1 token
    assert r2["task"] is None and r2["reason"] == "rate_limited"

    code, st = _status(coord)
    assert st["rate_limit"] == 1.0
    assert st["rate_tokens"] < 1.0
    # 限速试探的领取已释放；在途 r0 的 .claim 由 w1 正常持有
    assert {p.name for p in (coord.queue_dir / "pending").glob("*.claim")} == {"r0.json.claim"}


def test_token_bucket_unit_semantics():
    tb = TokenBucket(2.0)
    assert tb.capacity == 2.0
    assert tb.try_acquire() is True
    assert tb.try_acquire() is True
    assert tb.try_acquire() is False  # 立即第三次：桶空
    unlimited = TokenBucket(None)
    assert all(unlimited.try_acquire() for _ in range(50))  # 不限速恒真
    with pytest.raises(ValueError):
        TokenBucket(0)


# ------------------------------------------------------------
# 7. 结果落盘 + 任务迁移 + .claim 释放
# ------------------------------------------------------------
def test_result_persisted_and_task_moved_to_done(coord_factory):
    coord = coord_factory()
    task = _enqueue(coord.queue_dir, "http://res.local", "res1")
    _register(coord, "w1")
    code, leased = _lease(coord, "w1")
    assert leased["task"]["task_id"] == "res1"

    code, resp = _result(coord, "w1", task, {"returncode": 0, "ok": True, "note": "scan finished"})
    assert code == 200 and resp["ok"] is True and resp["duplicate"] is False

    result_file = coord.results_dir / "res1.json"
    assert result_file.is_file()
    record = json.loads(result_file.read_text(encoding="utf-8"))
    assert record["task_id"] == "res1"
    assert record["target"] == "http://res.local"
    assert record["worker_id"] == "w1"
    assert record["payload"]["returncode"] == 0

    assert list((coord.queue_dir / "pending").glob("*.json")) == []  # 任务文件已迁走
    assert list((coord.queue_dir / "pending").glob("*.claim")) == []  # 互斥已释放
    assert (coord.queue_dir / "done" / "res1.json").is_file()

    code, st = _status(coord)
    assert st["queue_depth"] == 0 and st["done"] == 1 and st["inflight"] == 0


# ------------------------------------------------------------
# 8. /status 计数
# ------------------------------------------------------------
def test_status_counts_workers_queue_done(coord_factory):
    coord = coord_factory()
    for i in range(3):
        _enqueue(coord.queue_dir, f"http://s{i}.local", f"s{i}")
    _register(coord, "w1")
    _register(coord, "w2")

    code, st0 = _status(coord)
    assert st0["queue_depth"] == 3 and st0["done"] == 0 and st0["inflight"] == 0
    assert len(st0["workers"]) == 2

    code, leased = _lease(coord, "w1")
    code, st1 = _status(coord)
    assert st1["queue_depth"] == 3 and st1["inflight"] == 1  # 任务文件仍在 pending，被 .claim 占用

    code, resp = _result(coord, "w1", leased["task"], {"returncode": 0})
    code, st2 = _status(coord)
    assert st2["queue_depth"] == 2 and st2["done"] == 1 and st2["inflight"] == 0
    assert st2["failed"] == 0
    assert {w["worker_id"] for w in st2["workers"]} == {"w1", "w2"}


# ------------------------------------------------------------
# 9. 并发领取不重复
# ------------------------------------------------------------
def test_concurrent_leases_no_duplicate_targets(coord_factory):
    coord = coord_factory()
    targets = [f"http://h{i}.local" for i in range(6)]
    for i, target in enumerate(targets):
        _enqueue(coord.queue_dir, target, f"c{i}")
    workers = ["w1", "w2", "w3", "w4"]
    for wid in workers:
        _register(coord, wid)

    leased = []
    leased_lock = threading.Lock()
    errors = []

    def _worker_loop(wid):
        try:
            for _ in range(20):  # 上限防死循环；空手即止
                code, resp = _lease(coord, wid)
                if code != 200:
                    errors.append((wid, code, resp))
                    return
                task = resp.get("task")
                if not task:
                    return
                with leased_lock:
                    leased.append(task["target"])
                _result(coord, wid, task, {"returncode": 0})
        except Exception as exc:  # noqa: BLE001
            errors.append((wid, repr(exc)))

    threads = [threading.Thread(target=_worker_loop, args=(wid,)) for wid in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
        assert not t.is_alive(), "worker thread hung"

    assert errors == []
    assert len(leased) == len(set(leased))  # 无重复发放
    assert sorted(leased) == sorted(targets)  # 每个目标恰好发放一次
    code, st = _status(coord)
    assert st["done"] == 6 and st["inflight"] == 0 and st["queue_depth"] == 0


# ------------------------------------------------------------
# 10. 真 worker CLI 端到端
# ------------------------------------------------------------
def test_worker_cli_end_to_end(coord_factory):
    coord = coord_factory()
    _enqueue(coord.queue_dir, "http://cli-a.local", "cli1")
    _enqueue(coord.queue_dir, "http://cli-b.local", "cli2")

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--coordinator", _url(coord),
            "--id", "cli-worker",
            "--runner-cmd", ECHO_RUNNER,
            "--max-tasks", "2",
            "--heartbeat-interval", "1",
            "--poll-interval", "0.2",
        ],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=120,
        cwd=str(REPO_ROOT),
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    # runner 真的拿到了 {target} 替换（echo 替身回显）
    assert "scan http://cli-a.local" in proc.stdout
    assert "scan http://cli-b.local" in proc.stdout
    assert "done=2" in proc.stdout

    code, st = _status(coord)
    assert st["done"] == 2 and st["queue_depth"] == 0 and st["inflight"] == 0
    assert {w["worker_id"] for w in st["workers"]} == {"cli-worker"}
    for task_id in ("cli1", "cli2"):
        record = json.loads((coord.results_dir / f"{task_id}.json").read_text(encoding="utf-8"))
        assert record["worker_id"] == "cli-worker"
        assert record["payload"]["returncode"] == 0
        assert record["payload"]["ok"] is True
