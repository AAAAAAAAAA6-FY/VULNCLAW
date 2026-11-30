# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""distributed_coordinator.py — 多机半环 Coordinator（跨主机任务分发层，纯 stdlib）。

定位（对齐 scripts/task_queue.py 的「单机文件队列」）：task_queue.py 给出**单机多
worker** 的文件队列协议（pending/done/failed + O_EXCL .claim 领用互斥 + 陈旧回收），
本模块在其上补出**跨主机**的半环：Coordinator 进程持有队列目录，任意主机的 worker
通过 HTTP 与之交互——

    POST /register   {worker_id, capabilities}      注册（重复注册=复活/更新能力）
    POST /heartbeat  {worker_id}                    心跳；超时未续 → 标记 lost
    GET  /lease?worker_id=X                         从 task_queue 兼容目录领一个任务
    POST /result     {worker_id, task, payload}     结果落盘 + 全局已处理集合
    GET  /status                                    workers / queue_depth / done / ...

目录与文件锁语义**复用 scripts/task_queue.py**（动态 import，协议原语单一真源）：
  - 目录布局：pending/ done/ failed/（task_queue.ensure_dirs）
  - 领取互斥：pending/<task>.json 的同名 .claim 文件 O_CREAT|O_EXCL 原子创建
    （task_queue._try_take）；coordinator 代替远程 worker 持有 .claim
  - 陈旧回收：.claim mtime 超 claim_timeout 走 .reap 锁（单回收者 + 双检），
    归档 *.claim.stale（task_queue._try_reap_stale_claim）
  - 任务文件：pending/<task_id>.json 单行 JSON，字段 task_id / target / profile /
    created_ts / retries（与 task_queue enqueue 完全一致）
scripts/task_queue.py 不在位时（如 site-packages 安装态）退回**内置同语义实现**
（_TaskQueueProtocol 的 fallback 分支，逐行对齐其行为）。

coordinator 侧全局策略（进程内单锁串行化；磁盘 .claim 兜底跨进程互斥——本机
task_queue worker 可与 coordinator 共享同一队列目录）：

  1. 全局去重：同 target 已有结果（results/ 落盘 或 队列 done/）或**在途** ⇒ 不重复
     发放。已有结果的重复 pending 任务文件直接迁 done/（账本收敛）；仅在途的重复
     任务留在 pending/，等在途落定后自然收敛。
  2. 全局速率预算：令牌桶（构造参数 rate_limit = tokens/秒，容量 max(1, rate_limit)），
     **发任务前**消耗 1 token；桶空 ⇒ 本轮不发放（reason=rate_limited，worker 退避重试）。
  3. 失联处理：heartbeat 超过 heartbeat_timeout ⇒ 标记 lost 并**释放其 .claim**，
     任务立即可被重新领取（等价 task_queue 的 claim-timeout 回收，但由心跳更快触发）。
  4. 复活与迟到结果：lost worker 重新 register/heartbeat/lease ⇒ online；其迟到的
     result 仍落盘（first-wins 记账），但**不动队列文件**（在途归属已易主）。

结果落盘：results_dir/<task_id>.json，含 task_id / target / worker_id / received_ts /
payload。全局已处理集合 = 内存 set，启动时从 results/ 与队列 done/ 重建、运行中增量
维护 ⇒ coordinator 重启不丢去重账本。

用法：
    from vulnclaw.core.distributed_coordinator import DistributedCoordinator

    coord = DistributedCoordinator(queue_dir, results_dir=None, rate_limit=5.0)
    port = coord.start()      # 后台线程 HTTP 服务（ThreadingHTTPServer，端口 0=随机）
    ...
    coord.stop()

worker 侧见 scripts/distributed_worker.py（lease → 执行 → POST /result + 心跳线程）。
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

__all__ = ["DistributedCoordinator", "TokenBucket"]


# ============================================================
# 1. task_queue 协议原语复用（动态 import；缺位退回内置同语义实现）
# ============================================================
_TASK_QUEUE_ENV_KEYS = (
    # scripts/task_queue.py 在 import 期重定向/置位的全部环境键。动态复用其协议实现
    # 的同时必须把这些副作用原样还原 —— HOME 重定向/字节码开关/stdout 重包装只应
    # 属于 worker 进程自己的三层 guard，不应随库 import 泄漏进宿主进程。
    "HOME",
    "USERPROFILE",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONPYCACHEPREFIX",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
    "TQDM_DISABLE",
    "NUCLEI_CONFIG_DIR",
    "UNCOVER_CONFIG_DIR",
)


def _import_task_queue_module():
    """动态加载 <repo>/scripts/task_queue.py（本文件位于 src/vulnclaw/core/ ⇒ 上溯 3 级）。

    为什么动态 import 而不是常规 import：task_queue.py 是 scripts/ 下的可执行脚本、
    不在包结构内；且其 import 期副作用（HOME 重定向 / 字节码开关 / stdout 重包装）
    只应发生在 worker 进程 —— 这里以环境快照在加载后原样还原，保证「复用其队列
    协议实现」不带走任何副作用。加载失败返回 None（调用方退回内置实现）。
    """
    import importlib.util
    import sys as _sys

    candidate = Path(__file__).resolve().parents[3] / "scripts" / "task_queue.py"
    if not candidate.is_file():
        return None
    spec = importlib.util.spec_from_file_location("vulnclaw_task_queue_protocol", candidate)
    if spec is None or spec.loader is None:
        return None
    env_saved = {key: os.environ.get(key) for key in _TASK_QUEUE_ENV_KEYS}
    streams_saved = (_sys.stdout, _sys.stderr, _sys.dont_write_bytecode)
    try:
        # 导入期间强制关字节码（防 scripts/__pycache__ 复活），导入后还原。
        _sys.dont_write_bytecode = True
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception:  # noqa: BLE001 - T15: 复用失败退回内置实现，不击穿 coordinator
        return None
    finally:
        for key, value in env_saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        _sys.stdout, _sys.stderr, _sys.dont_write_bytecode = streams_saved


def _safe_filename(name: str) -> str:
    """结果文件名只保留 [A-Za-z0-9._-]（task_id 来自任务文件，防御性清洗）。"""
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in name)
    return cleaned or "unnamed"


class _TaskQueueProtocol:
    """task_queue 协议原语的统一门面：优先复用 scripts/task_queue.py，缺位退回内置。

    复用的是「目录 + 文件锁」的原语级实现（ensure_dirs / O_EXCL 领取 / .reap 陈旧
    回收 / 任务读写 / 释放 .claim）；coordinator 的**策略**（全局去重、令牌桶、
    心跳失联）在本模块侧组合这些原语 —— 协议与策略分层，互不越界。
    """

    def __init__(self) -> None:
        tq = _import_task_queue_module()
        self._tq = None
        if tq is not None and all(
            hasattr(tq, name)
            for name in ("ensure_dirs", "_try_take", "_claim_age_s", "_try_reap_stale_claim",
                         "read_task", "write_task", "release_claim", "TASK_FIELDS",
                         "PENDING", "DONE", "FAILED")
        ):
            self._tq = tq
        self.TASK_FIELDS = tuple(tq.TASK_FIELDS) if self._tq else ("task_id", "target", "profile", "created_ts", "retries")
        if self._tq:
            self.PENDING, self.DONE, self.FAILED = tq.PENDING, tq.DONE, tq.FAILED
        else:
            self.PENDING, self.DONE, self.FAILED = "pending", "done", "failed"
        self.source = "scripts/task_queue.py" if self._tq else "builtin-compatible"

    def ensure_dirs(self, queue: Path) -> dict:
        if self._tq is not None:
            return self._tq.ensure_dirs(queue)
        dirs = {name: queue / name for name in (self.PENDING, self.DONE, self.FAILED)}
        for d in dirs.values():
            d.mkdir(parents=True, exist_ok=True)
        return dirs

    def read_task(self, path: Path) -> dict:
        if self._tq is not None:
            return self._tq.read_task(path)
        return json.loads(path.read_text(encoding="utf-8"))

    def write_task(self, path: Path, task: dict) -> None:
        if self._tq is not None:
            self._tq.write_task(path, task)
            return
        payload = {k: task[k] for k in self.TASK_FIELDS if k in task}
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8", newline="\n")

    def release_claim(self, claim_path: Path) -> None:
        if self._tq is not None:
            self._tq.release_claim(claim_path)
            return
        try:
            os.remove(claim_path)
        except FileNotFoundError:
            pass

    def claim_age_s(self, claim_path: Path) -> float:
        """claim 文件年龄（秒）；读不到 ⇒ inf（只影响回收尝试，不误删）。"""
        if self._tq is not None:
            return self._tq._claim_age_s(claim_path)
        try:
            return max(0.0, time.time() - os.stat(claim_path).st_mtime)
        except OSError:
            return float("inf")

    def try_reap_stale_claim(self, claim_path: Path, claim_timeout: float) -> bool:
        """回收陈旧 .claim（与 task_queue._try_reap_stale_claim 同语义）。"""
        if self._tq is not None:
            return self._tq._try_reap_stale_claim(claim_path, claim_timeout)
        # 内置实现：.reap 锁单回收者 + 持锁双检陈旧度 + .stale 归档留痕
        reap_lock = Path(str(claim_path) + ".reap")
        fd = None
        try:
            fd = os.open(str(reap_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                if self.claim_age_s(reap_lock) <= claim_timeout:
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
            if self.claim_age_s(claim_path) <= claim_timeout:
                return False  # 双检：锁竞争期间 claim 已被释放/刷新
            os.replace(claim_path, Path(str(claim_path) + ".stale"))
            return True
        except OSError:
            return False  # claim 已被别人回收
        finally:
            self.release_claim(reap_lock)

    def try_take(self, path: Path, claim_path: Path, dirs: dict):
        """O_EXCL 领取 + 毒丸判定；领到返回 (task, path, claim_path)，否则 None。"""
        if self._tq is not None:
            return self._tq._try_take(path, claim_path, dirs)
        try:
            fd = os.open(str(claim_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            return None
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"pid={os.getpid()} claimed_ts={time.time()}\n")
        try:
            task = self.read_task(path)
        except Exception:  # 毒丸任务：终入 failed/ 防无限循环（与 task_queue 同口径）
            try:
                os.replace(path, dirs[self.FAILED] / path.name)
            except OSError:
                pass
            self.release_claim(claim_path)
            return None
        return task, path, claim_path


# ============================================================
# 2. 全局速率预算：令牌桶
# ============================================================
class TokenBucket:
    """令牌桶（线程安全）：rate_limit = tokens/秒；容量默认 max(1, rate_limit)。

    发任务前 try_acquire() 消耗 1 token；桶空 ⇒ False（本轮不发放，worker 退避重试）。
    rate_limit=None 表示不限速（容量视为无穷）。
    """

    def __init__(self, rate_limit=None, capacity=None) -> None:
        if rate_limit is not None:
            rate_limit = float(rate_limit)
            if rate_limit <= 0:
                raise ValueError("rate_limit must be > 0 (or None for unlimited)")
        self.rate_limit = rate_limit
        if rate_limit is None:
            self.capacity = float("inf")
        elif capacity is not None:
            self.capacity = float(capacity)
        else:
            self.capacity = max(1.0, rate_limit)
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def _refill_locked(self) -> None:
        now = time.monotonic()
        elapsed = max(0.0, now - self._updated)
        self._updated = now
        if self.rate_limit is not None and self._tokens < self.capacity:
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate_limit)

    def try_acquire(self, n: float = 1.0) -> bool:
        with self._lock:
            self._refill_locked()
            if self._tokens >= n:
                self._tokens -= n
                return True
            return False

    def available(self) -> float:
        with self._lock:
            self._refill_locked()
            return self._tokens


# ============================================================
# 3. Coordinator 本体
# ============================================================
class _HttpError(Exception):
    """受控的 HTTP 错误（handler 层转成 JSON 响应）。"""

    def __init__(self, status: int, error: str, detail: str = "") -> None:
        super().__init__(error)
        self.status = int(status)
        self.error = error
        self.detail = detail


class DistributedCoordinator:
    """跨主机 Coordinator：持有 task_queue 兼容目录，HTTP 面向任意主机的 worker。

    线程模型：HTTP 侧 ThreadingHTTPServer（每请求一线程），全部状态变更走
    self._lock（RLock）串行化；磁盘 .claim 提供**跨进程**互斥兜底。核心方法
    （register/heartbeat/lease/submit_result/status）同时也是可直接调用的进程内
    API —— 测试与嵌入方无需绕 HTTP。
    """

    def __init__(
        self,
        queue_dir,
        results_dir=None,
        rate_limit=None,
        heartbeat_timeout: float = 30.0,
        claim_timeout: float = 900.0,
        host: str = "127.0.0.1",
        port: int = 0,
        poll_hint: float = 2.0,
        heartbeat_hint: float = 5.0,
    ) -> None:
        self.protocol = _TaskQueueProtocol()
        self.queue_dir = Path(queue_dir)
        self.dirs = self.protocol.ensure_dirs(self.queue_dir)
        self.results_dir = Path(results_dir) if results_dir is not None else self.queue_dir / "results"
        self.results_dir.mkdir(parents=True, exist_ok=True)
        if heartbeat_timeout <= 0:
            raise ValueError("heartbeat_timeout must be > 0")
        if claim_timeout <= 0:
            raise ValueError("claim_timeout must be > 0")
        self.heartbeat_timeout = float(heartbeat_timeout)
        self.claim_timeout = float(claim_timeout)
        self.host = host
        self.port = int(port)
        self.poll_hint = max(0.05, float(poll_hint))
        self.heartbeat_hint = max(0.05, float(heartbeat_hint))
        self.bucket = TokenBucket(rate_limit)
        self._lock = threading.RLock()
        self._workers = {}    # worker_id -> record dict
        self._inflight = {}   # target -> {"task","path","claim_path","worker_id","leased_ts"}
        self._processed = set()  # 全局已处理 target（结果落盘 + 队列 done/ 重建）
        self._httpd = None
        self._thread = None
        self._rebuild_processed()

    # ---------- 账本 ----------
    def _rebuild_processed(self) -> None:
        """从 results/ 与队列 done/ 重建全局已处理集合（coordinator 重启不丢账）。"""
        processed = set()
        for folder in (self.results_dir, self.dirs[self.protocol.DONE]):
            for f in folder.glob("*.json"):
                try:
                    data = json.loads(f.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001 - 毒丸文件跳过，不阻断账本重建
                    continue
                target = data.get("target")
                if target:
                    processed.add(str(target))
        self._processed = processed

    # ---------- worker 注册表 ----------
    def register(self, worker_id: str, capabilities=None) -> dict:
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise _HttpError(400, "bad_request", "worker_id is required")
        if isinstance(capabilities, (list, tuple)):
            caps = [str(c) for c in capabilities]
        elif capabilities is None:
            caps = []
        else:
            caps = [str(capabilities)]
        now = time.time()
        with self._lock:
            rec = self._workers.get(worker_id)
            if rec is None:
                rec = {
                    "worker_id": worker_id,
                    "capabilities": caps,
                    "registered_ts": now,
                    "last_heartbeat": now,
                    "status": "online",
                    "inflight": None,
                }
                self._workers[worker_id] = rec
            else:
                rec["capabilities"] = caps
                rec["last_heartbeat"] = now
                rec["status"] = "online"  # 重复注册 = 复活/更新能力
            return {
                "ok": True,
                "worker_id": worker_id,
                "status": rec["status"],
                "heartbeat_interval": self.heartbeat_hint,
                "poll_interval": self.poll_hint,
            }

    def heartbeat(self, worker_id: str) -> dict:
        with self._lock:
            self._refresh_lost_locked()
            rec = self._workers.get(worker_id)
            if rec is None:
                raise _HttpError(404, "unknown_worker", f"worker {worker_id!r} not registered")
            rec["last_heartbeat"] = time.time()
            rec["status"] = "online"  # 心跳即复活（短暂网络抖动不应永久判死）
            return {"ok": True, "worker_id": worker_id}

    def _refresh_lost_locked(self) -> list:
        """超时无心跳 ⇒ 标记 lost 并释放其 .claim（任务立即回池）。须持锁调用。"""
        now = time.time()
        lost = []
        for wid, rec in self._workers.items():
            if rec["status"] == "online" and now - rec["last_heartbeat"] > self.heartbeat_timeout:
                rec["status"] = "lost"
                rec["inflight"] = None
                lost.append(wid)
        if lost:
            lost_set = set(lost)
            for target in [t for t, e in self._inflight.items() if e["worker_id"] in lost_set]:
                entry = self._inflight.pop(target)
                self.protocol.release_claim(Path(entry["claim_path"]))
        return lost

    # ---------- 任务发放 ----------
    def lease(self, worker_id: str) -> dict:
        """按 FIFO 扫 pending/，经去重/限速后发放一个任务；无任务返回 task=None。"""
        with self._lock:
            self._refresh_lost_locked()
            rec = self._workers.get(worker_id)
            if rec is None:
                raise _HttpError(404, "unknown_worker", f"worker {worker_id!r} not registered")
            rec["last_heartbeat"] = time.time()
            rec["status"] = "online"
            pending_dir = self.dirs[self.protocol.PENDING]
            saw_pending = False
            for path in sorted(pending_dir.glob("*.json"), key=lambda p: p.name):
                saw_pending = True
                claim_path = Path(str(path) + ".claim")
                got = self.protocol.try_take(path, claim_path, self.dirs)
                if got is None:
                    # 已被占（本机 task_queue worker 或并发 lease）：陈旧则回收后重试一次
                    if (
                        self.protocol.claim_age_s(claim_path) > self.claim_timeout
                        and self.protocol.try_reap_stale_claim(claim_path, self.claim_timeout)
                    ):
                        got = self.protocol.try_take(path, claim_path, self.dirs)
                    if got is None:
                        continue
                task, task_path, taken_claim = got
                target = str(task.get("target", ""))
                if target in self._processed:
                    # 全局去重：该 target 已有结果 ⇒ 重复任务文件收敛进 done/，不发放
                    try:
                        os.replace(task_path, self.dirs[self.protocol.DONE] / task_path.name)
                    except OSError:
                        pass
                    self.protocol.release_claim(taken_claim)
                    continue
                if target in self._inflight:
                    # 在途 ⇒ 不重复发放；释放本次试探性领取，留在 pending/ 等在途落定
                    self.protocol.release_claim(taken_claim)
                    continue
                if not self.bucket.try_acquire():
                    # 全局速率预算耗尽：本轮不发放任何任务，worker 按 poll_interval 退避
                    self.protocol.release_claim(taken_claim)
                    return {"task": None, "reason": "rate_limited", "poll_interval": self.poll_hint}
                self._inflight[target] = {
                    "task": task,
                    "path": str(task_path),
                    "claim_path": str(taken_claim),
                    "worker_id": worker_id,
                    "leased_ts": time.time(),
                }
                rec["inflight"] = task.get("task_id")
                return {"task": task, "reason": "ok", "poll_interval": self.poll_hint}
            return {
                "task": None,
                "reason": "busy" if saw_pending else "queue_empty",
                "poll_interval": self.poll_hint,
            }

    # ---------- 结果回收 ----------
    def submit_result(self, worker_id: str, task, payload=None) -> dict:
        """结果落盘 + 全局已处理集合 +（在途归属者）任务文件迁 done/。"""
        if not isinstance(task, dict):
            raise _HttpError(400, "bad_request", "task must be a JSON object")
        with self._lock:
            self._refresh_lost_locked()
            rec = self._workers.get(worker_id)
            if rec is None:
                raise _HttpError(404, "unknown_worker", f"worker {worker_id!r} not registered")
            rec["last_heartbeat"] = time.time()
            rec["status"] = "online"
            task_id = str(task.get("task_id", "")) or "unnamed"
            target = str(task.get("target", ""))
            was_processed = bool(target) and target in self._processed
            # 1) 结果落盘（迟到/重复结果也留档；文件名=task_id 可追溯到任务文件）
            record = {
                "task_id": task_id,
                "target": target,
                "worker_id": worker_id,
                "received_ts": time.time(),
                "payload": payload if payload is not None else {},
            }
            out_path = self.results_dir / (_safe_filename(task_id) + ".json")
            out_path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8", newline="\n")
            # 2) 全局已处理集合（first-wins：同 target 的结果只记账一次）
            if target:
                self._processed.add(target)
            # 3) 队列迁移：仅当本 worker 仍是在途归属者（迟到结果不动队列）
            entry = self._inflight.get(target) if target else None
            owner = (
                entry is not None
                and entry["worker_id"] == worker_id
                and str(entry["task"].get("task_id", "")) == str(task.get("task_id", ""))
            )
            if owner:
                self._inflight.pop(target, None)
                rec["inflight"] = None
                try:
                    os.replace(Path(entry["path"]), self.dirs[self.protocol.DONE] / Path(entry["path"]).name)
                except OSError:
                    pass  # 任务文件已被挪走（如外部回收路径）：结果已落盘，不阻塞
                self.protocol.release_claim(Path(entry["claim_path"]))
            resp = {"ok": True, "duplicate": was_processed}
            if not owner:
                resp["note"] = "not_inflight_owner; result recorded, queue untouched"
            return resp

    # ---------- 观测 ----------
    def status(self) -> dict:
        with self._lock:
            self._refresh_lost_locked()
            pending_files = list(self.dirs[self.protocol.PENDING].glob("*.json"))
            done_files = list(self.dirs[self.protocol.DONE].glob("*.json"))
            failed_files = list(self.dirs[self.protocol.FAILED].glob("*.json"))
            return {
                "workers": [
                    {
                        "worker_id": r["worker_id"],
                        "capabilities": r["capabilities"],
                        "status": r["status"],
                        "last_heartbeat": r["last_heartbeat"],
                        "inflight": r["inflight"],
                    }
                    for r in self._workers.values()
                ],
                "queue_depth": len(pending_files),
                "done": len(self._processed),
                "done_files": len(done_files),
                "failed": len(failed_files),
                "inflight": len(self._inflight),
                "queue_dir": str(self.queue_dir),
                "results_dir": str(self.results_dir),
                "rate_limit": self.bucket.rate_limit,
                "rate_tokens": round(self.bucket.available(), 4),
                "queue_source": self.protocol.source,
            }

    # ---------- HTTP 服务 ----------
    def start(self) -> int:
        """启动后台 HTTP 服务线程（daemon），返回实际监听端口。幂等。"""
        with self._lock:
            if self._httpd is not None:
                return self.port
            coordinator = self

            class _Handler(_CoordinatorHandler):
                pass

            _Handler.coordinator = coordinator
            httpd = ThreadingHTTPServer((self.host, self.port), _Handler)
            httpd.daemon_threads = True
            self._httpd = httpd
            self.port = int(httpd.server_address[1])
            self._thread = threading.Thread(
                target=httpd.serve_forever,
                name="vulnclaw-distributed-coordinator",
                daemon=True,
            )
            self._thread.start()
            return self.port

    def stop(self) -> None:
        """停止 HTTP 服务线程（幂等；队列/结果是持久账本，不做清理）。"""
        httpd, thread = self._httpd, self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=5.0)

    def serve_forever(self) -> int:
        """阻塞式运行（前台进程用）；Ctrl+C 优雅退出，返回 0。"""
        self.start()
        try:
            while self._thread is not None and self._thread.is_alive():
                time.sleep(0.2)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
        return 0


# ============================================================
# 4. HTTP handler（stdlib http.server；仅 JSON 协议，无第三方依赖）
# ============================================================
class _CoordinatorHandler(BaseHTTPRequestHandler):
    """JSON 协议 handler；coordinator 实例由 start() 注入到子类属性。"""

    coordinator = None
    server_version = "VulnclawDistributedCoordinator/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: N802 - stdlib 钩子
        pass  # 静默：coordinator 作为库运行时不往 stderr 刷请求日志（可子类化重定向）

    def _send_json(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise _HttpError(400, "bad_json", str(exc)) from exc

    def do_POST(self):  # noqa: N802 - stdlib 钩子
        try:
            path = urlparse(self.path).path.rstrip("/") or "/"
            data = self._read_json()
            coord = self.coordinator
            if path == "/register":
                resp, code = coord.register(str(data.get("worker_id", "")), data.get("capabilities")), 200
            elif path == "/heartbeat":
                resp, code = coord.heartbeat(str(data.get("worker_id", ""))), 200
            elif path == "/result":
                resp, code = coord.submit_result(str(data.get("worker_id", "")), data.get("task"), data.get("payload")), 200
            else:
                resp, code = {"ok": False, "error": "not_found", "detail": path}, 404
        except _HttpError as exc:
            resp, code = {"ok": False, "error": exc.error, "detail": exc.detail}, exc.status
        except Exception as exc:  # noqa: BLE001 - 单请求异常不得击穿服务线程
            resp, code = {"ok": False, "error": "internal", "detail": repr(exc)}, 500
        self._send_json(code, resp)

    def do_GET(self):  # noqa: N802 - stdlib 钩子
        try:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            coord = self.coordinator
            if path == "/lease":
                qs = parse_qs(parsed.query)
                worker_id = (qs.get("worker_id") or [""])[0]
                resp, code = coord.lease(worker_id), 200
            elif path == "/status":
                resp, code = coord.status(), 200
            else:
                resp, code = {"ok": False, "error": "not_found", "detail": path}, 404
        except _HttpError as exc:
            resp, code = {"ok": False, "error": exc.error, "detail": exc.detail}, exc.status
        except Exception as exc:  # noqa: BLE001
            resp, code = {"ok": False, "error": "internal", "detail": repr(exc)}, 500
        self._send_json(code, resp)
