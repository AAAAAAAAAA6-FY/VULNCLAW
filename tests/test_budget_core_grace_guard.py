# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""预算链三层接线守卫（2026-11-12，层A/B/C）。

存在理由（AGENTS.md 第四节：新增能力必须自带守卫）：
  43.5s 单点探针能抓到 ReadNews.aspx?id= 的 MSSQL 布尔/时间盲注，完整扫描却
  在 per-host 预算耗尽后把剩余 337 个任务整批判 skipped ⇒ 真洞漏报。根因是
  core/utils.py 的核心引擎保底池（12%）自落地起就被三处「声明≠接线」架空：
  发包层不带 engine / 编排层饥饿判定单参 / httpx-HTTP2 通道不扣保底份额。
  修法三层：A=ContextVar 按任务供电 + 双通道同口径记账；B=worker 两处
  set/reset；C=sweep 不砍核心任务 + 有界宽限轮继续派发。

  既有 tests/test_budget_floor_guard.py / test_budget_exhausted_early_stop.py
  只覆盖「无引擎」与「假引擎名」路径，层C 的救回分支零覆盖 ⇒ 本文件专补：
  ① ctx 供电与复位 ② 双通道保底记账 ③ sweep 救回/不误砍/耗尽后不救
  ④ retry 缺失兜底 ⑤ 宽限轮真跑不僵死 ⑥ 源码锚点防接线被改断。
"""
import asyncio
import sys
from pathlib import Path
from types import MethodType

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core import utils as U  # noqa: E402
from vulnclaw.core import http_client as HC  # noqa: E402
from vulnclaw.core import coverage as _cov  # noqa: E402
from vulnclaw.config.settings import settings as _settings  # noqa: E402
from vulnclaw.ai.orchestration.phases import phases_executor as _pe  # noqa: E402

URL = "http://t.test/login"
TIERS = '[{"max_assets": -1, "budget": 10}]'
PE_SRC = (ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases"
          / "phases_executor.py").read_text(encoding="utf-8")
HC_SRC = (ROOT / "src" / "vulnclaw" / "core" / "http_client.py").read_text(encoding="utf-8")
UT_SRC = (ROOT / "src" / "vulnclaw" / "core" / "utils.py").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolate_budget(monkeypatch):
    """双计数器 + tiers 缓存 + ContextVar + ledger_emit 隔离。"""
    monkeypatch.setattr(U, "_TIERS_CACHE", None)
    monkeypatch.setattr(U, "_TARGET_SCALE", {})
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", True)
    monkeypatch.setattr(_settings, "http_budget_tiers", TIERS)
    monkeypatch.setattr(_pe, "ledger_emit", lambda *a, **kw: None)
    U.reset_http_budget()
    tok = U.set_current_engine("")
    yield
    U.clear_current_engine(tok)
    U.reset_http_budget()


def _fill(budget=10):
    for _ in range(budget):
        U._count_http_request(URL)


# --------------------------------------------------------------- ① 层A ctx

def test_contextvar_roundtrip_and_reset():
    tok = U.set_current_engine("  SqLi  ")
    assert U.current_engine() == "sqli"
    U.clear_current_engine(tok)
    assert U.current_engine() == ""


def test_http_budget_exhausted_uses_contextvar_when_engine_omitted():
    """单参调用必须由 ctx 供电，否则编排层饥饿判定永远看不到核心引擎。"""
    _fill()
    assert U.http_budget_exhausted(URL) is True
    tok = U.set_current_engine("sqli")
    assert U.http_budget_exhausted(URL) is False  # ctx 兜底
    assert U.http_budget_exhausted(URL, engine="recon") is True  # 显式优先
    U.clear_current_engine(tok)
    assert U.http_budget_exhausted(URL) is True


def test_http_client_gate_accounts_floor_for_core_engine_with_ctx():
    """httpx/HTTP-2 通道必须扣保底份额，否则核心引擎会无限放行。"""
    _fill()
    tok = U.set_current_engine("sqli")
    HC.check_request_budget(URL)  # 保底放行，不抛
    assert U._HTTP_FLOOR_COUNT.get("t.test") == 1
    assert U._HTTP_REQ_COUNT.get("t.test") == 11
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget(URL)  # floor=max(1,round(10*0.12))=1 已耗尽
    U.clear_current_engine(tok)


def test_none_sentinel_forces_plain_exhaustion_even_with_ctx():
    """ctx 供电时单参会被兜底；差集判定必须用 None 强制无引擎。"""
    _fill()
    tok = U.set_current_engine("sqli")
    assert U.http_budget_exhausted(URL) is False  # ctx 兜底放行
    assert U.http_budget_exhausted(URL, None) is True  # 强制无引擎：常规耗尽
    assert U.http_budget_exhausted(URL, "sqli") is False
    U.clear_current_engine(tok)


def test_http_client_gate_does_not_grant_floor_to_non_core_engine():
    _fill()
    tok = U.set_current_engine("recon")
    with pytest.raises(HC.BudgetExceededError):
        HC.check_request_budget(URL)
    assert U._HTTP_FLOOR_COUNT.get("t.test", 0) == 0
    U.clear_current_engine(tok)


# -------------------------------------------------- ② 层B worker ctx 真跑

class _CtxQueue:
    _DONE = "__done_sentinel__"

    def __init__(self, tasks):
        self._items = [dict(t) for t in tasks]
        self._idx = 0
        self.completed = []
        self.production_done = False

    def pending_count(self):
        return max(0, len(self._items) - self._idx)

    async def get_next_full(self):
        if self._idx >= len(self._items):
            if self.production_done:
                return (self._DONE, {"__done_sentinel__": True})
            return None
        t = self._items[self._idx]
        self._idx += 1
        return (str(t.get("id") or ""), t)

    async def complete_task(self, task_id, success=True):
        self.completed.append((str(task_id), bool(success)))

    async def is_drained(self):
        return self._idx >= len(self._items)

    async def mark_production_done(self, num_consumers=1):
        self.production_done = True


class _CtxStub:
    def __init__(self, queue):
        self.task_queue = queue
        self.target = URL
        self.targets = [URL]
        self.rate_limiter = None
        self.scan_concurrency = 1
        self.scan_adaptive = False
        self._phase_budgets = {}
        self._dbg_workers = {}
        self._ai_reshuffle_enabled = False
        self._pending_verify = []
        self.findings = []
        self.engine_calls = []
        self.ctx_seen = []
        self._budget_exhausted_global = False
        self._budget_swept = False
        self._budget_skipped_tasks = 0

    async def _run_one_task(self, task, task_id, execute_semaphore):
        self.ctx_seen.append((task_id, U.current_engine()))
        return None

    def _record_engine_metric(self, *a, **kw):
        return None

    def _funnel_bump(self, kind, n=1, reason=""):
        return None


def _patch_dispatch_env(monkeypatch):
    from vulnclaw.core import target_capacity_probe as tcp
    monkeypatch.setattr(_settings, "engine_target_scope_enforce", False, raising=False)
    monkeypatch.setattr(_settings, "backpressure_enabled", False, raising=False)
    monkeypatch.setattr(_settings, "backpressure_poll_interval_s", 0.001, raising=False)
    monkeypatch.setattr(tcp, "get_safe_concurrency", lambda *a, **kw: 1)
    monkeypatch.setattr(tcp, "compute_adaptive_budget", lambda *a, **kw: 300.0)
    monkeypatch.setattr(tcp, "get_capacity", lambda *a, **kw: None)


def test_worker_binds_engine_context_per_task_and_resets(monkeypatch):
    """真跑派发循环：每任务 ctx 正确、finally 复位不串台。"""
    _patch_dispatch_env(monkeypatch)
    q = _CtxQueue([{"id": "t0", "target": URL, "engine": "sqli"},
                   {"id": "t1", "target": URL, "engine": "recon"}])
    orch = _CtxStub(q)
    asyncio.run(_pe._execute_with_limiting(orch))
    assert orch.ctx_seen == [("t0", "sqli"), ("t1", "recon")], orch.ctx_seen
    assert U.current_engine() == ""  # finally 复位，主 context 不被污染


# ---------------------------------------------------------- ③ 层C sweep

class _MemLedger:
    def __init__(self):
        self.rows = []

    def record_skipped(self, target, engine, reason):
        self.rows.append({"target": str(target), "engine": str(engine),
                          "reason": str(reason)})

    def snapshot(self):
        return {"rows": list(self.rows)}


class _SweepQueue:
    def __init__(self, tasks, with_retry=True):
        self._items = [dict(t) for t in tasks]
        self._idx = 0
        self._saved = {}
        self.completed = []
        self.retried = []
        if with_retry:
            self.retry_task = self._retry_task

    async def get_next_full(self):
        if self._idx >= len(self._items):
            return None
        t = self._items[self._idx]
        self._idx += 1
        tid = str(t.get("id") or "")
        self._saved[tid] = t
        return (tid, t)

    async def complete_task(self, task_id, success=True):
        self.completed.append((str(task_id), bool(success)))

    async def _retry_task(self, task_id):
        tid = str(task_id)
        self.retried.append(tid)
        if tid in self._saved:
            self._items.append(self._saved[tid])

    async def is_drained(self):
        return self._idx >= len(self._items)


class _SweepStub:
    def __init__(self, queue):
        self.task_queue = queue
        self.target = URL
        self._budget_swept = False
        self._budget_skipped_tasks = 0

    _sweep_budget_exhausted_tasks = None  # 由 _bind_sweep 用 MethodType 覆盖


def _bind_sweep(orch):
    setattr(orch, "_sweep_budget_exhausted_tasks",
            MethodType(_pe._sweep_budget_exhausted_tasks, orch))
    return orch


def _fake_hbe_floor_open(url, engine=""):
    """无引擎=常规耗尽；核心引擎=保底仍放行；非核心=拦。"""
    if not engine:
        return True
    return not U.is_core_attack_engine(engine)


def _fake_hbe_floor_closed(url, engine=""):
    return True


def _tasks_mixed():
    return [{"id": "t0", "target": URL, "engine": "sqli"},
            {"id": "t1", "target": URL, "engine": "recon"},
            {"id": "t2", "target": URL, "engine": "weak_credential"}]


def _patch_sweep_env(monkeypatch, hbe, led):
    monkeypatch.setattr(U, "http_budget_exhausted", hbe)
    monkeypatch.setattr(_cov, "get_coverage_ledger", lambda target="": led)


def test_sweep_rescues_core_tasks_and_skips_non_core(monkeypatch):
    led = _MemLedger()
    _patch_sweep_env(monkeypatch, _fake_hbe_floor_open, led)
    q = _SweepQueue(_tasks_mixed())
    orch = _bind_sweep(_SweepStub(q))
    n = asyncio.run(orch._sweep_budget_exhausted_tasks())
    assert n == 1, n  # 只砍了 recon
    assert orch._rescued_core_tasks == 2
    assert set(q.retried) == {"t0", "t2"}, q.retried
    assert q.completed == [("t1", False)], q.completed
    assert [r["engine"] for r in led.rows] == ["recon"], led.rows


def test_sweep_without_retry_task_completes_rescued_to_avoid_hang(monkeypatch):
    """替身无 retry_task ⇒ 必须 complete_task 兜底，否则 is_drained 恒 False。"""
    led = _MemLedger()
    _patch_sweep_env(monkeypatch, _fake_hbe_floor_open, led)
    q = _SweepQueue(_tasks_mixed(), with_retry=False)
    orch = _bind_sweep(_SweepStub(q))
    asyncio.run(orch._sweep_budget_exhausted_tasks())
    assert orch._rescued_core_tasks == 2
    assert ("t0", False) in q.completed, q.completed
    assert ("t2", False) in q.completed, q.completed
    assert ("t1", False) in q.completed, q.completed


def test_sweep_no_rescue_after_floor_exhausted(monkeypatch):
    led = _MemLedger()
    _patch_sweep_env(monkeypatch, _fake_hbe_floor_closed, led)
    q = _SweepQueue(_tasks_mixed())
    orch = _bind_sweep(_SweepStub(q))
    n = asyncio.run(orch._sweep_budget_exhausted_tasks())
    assert n == 3, n
    assert orch._rescued_core_tasks == 0
    assert q.retried == [], q.retried
    assert len(q.completed) == 3, q.completed


# --------------------------------------------- ④ 宽限轮真跑（不僵死）

class _GraceQueue:
    _DONE = "__done_sentinel__"

    def __init__(self, tasks):
        self._pending = [dict(t) for t in tasks]
        self._saved = {}
        self.completed = []
        self.retried = []
        self.claimed = []
        self.production_done = False

    def pending_count(self):
        return len(self._pending)

    async def get_next_full(self):
        if not self._pending:
            if self.production_done:
                return (self._DONE, {"__done_sentinel__": True})
            return None
        t = self._pending.pop(0)
        tid = str(t.get("id") or "")
        self._saved[tid] = t
        self.claimed.append(tid)
        return (tid, t)

    async def retry_task(self, task_id):
        tid = str(task_id)
        self.retried.append(tid)
        if tid in self._saved:
            self._pending.append(self._saved[tid])

    async def complete_task(self, task_id, success=True):
        self.completed.append((str(task_id), bool(success)))

    async def is_drained(self):
        return len(self._pending) == 0

    async def mark_production_done(self, num_consumers=1):
        self.production_done = True


def test_grace_round_runs_rescued_core_task_and_terminates(monkeypatch):
    """完整派发循环里：置旗 → sweep 救回核心 → 宽限轮跑完 → 有界退出。"""
    _patch_dispatch_env(monkeypatch)
    led = _MemLedger()
    _patch_sweep_env(monkeypatch, _fake_hbe_floor_open, led)
    q = _GraceQueue([{"id": "t0", "target": URL, "engine": "sqli"},
                     {"id": "t1", "target": URL, "engine": "sqli"},
                     {"id": "t2", "target": URL, "engine": "recon"}])
    orch = _CtxStub(q)
    orch.target = URL
    orch._mark_budget_exhausted = MethodType(_pe._mark_budget_exhausted, orch)
    orch._sweep_budget_exhausted_tasks = MethodType(
        _pe._sweep_budget_exhausted_tasks, orch)

    async def _on_first(task, task_id, execute_semaphore):
        # 挂成实例属性 ⇒ 不走 descriptor，生产调用正好传这 3 个位置参数。
        orch.ctx_seen.append((task_id, U.current_engine()))
        if task_id == "t0":
            orch._mark_budget_exhausted(_pe._STARVE_BUDGET)
        return None

    orch._run_one_task = _on_first
    asyncio.run(asyncio.wait_for(_pe._execute_with_limiting(orch), timeout=15.0))
    assert orch._budget_exhausted_global is True
    assert orch._rescued_core_tasks == 1, orch._rescued_core_tasks
    assert "t1" in q.retried, q.retried
    assert ("t0", "sqli") in orch.ctx_seen, orch.ctx_seen
    assert ("t1", "sqli") in orch.ctx_seen, orch.ctx_seen  # 救回后真跑了
    assert not any(t == "t2" for t, _ in orch.ctx_seen), orch.ctx_seen
    assert ("t2", False) in q.completed, q.completed
    assert U.current_engine() == ""


# ----------------------------------------------------- ⑤ 源码锚点防改断

def test_worker_context_anchors_present():
    assert "set_current_engine, clear_current_engine," in PE_SRC
    assert '_eng_tok = set_current_engine(str(task.get("engine") or ""))' in PE_SRC
    assert "clear_current_engine(_eng_tok)" in PE_SRC
    assert '_g_tok = set_current_engine(' in PE_SRC
    assert "finally:" in PE_SRC


def test_grace_bounds_anchors_present():
    assert "_BUDGET_CORE_GRACE_MAX_TASKS = 64" in PE_SRC
    assert 'elif getattr(self, "_budget_grace_active", False):' in PE_SRC
    assert "_used > _BUDGET_CORE_GRACE_MAX_TASKS or _drained:" in PE_SRC
    assert "if queue_ended.is_set():" in PE_SRC  # b313 死锁修复仍在


def test_sweep_rescue_anchors_present():
    assert "_floor_ok = bool(_hbe(_floor_url) and not _hbe(_floor_url, engine))" in PE_SRC
    assert "self._rescued_core_tasks = len(rescued)" in PE_SRC
    assert '_retry = getattr(q, "retry_task", None)' in PE_SRC
    assert "await q.complete_task(_tid, success=False)" in PE_SRC


def test_single_arg_starve_call_preserved_for_existing_guards():
    """tests/test_budget_exhausted_early_stop.py:341 单参 lambda 契约。"""
    assert "if http_budget_exhausted(str(target)):" in PE_SRC
    assert 'def _evidence_starve_reason(target: str, normal_resp=None) -> str:' in PE_SRC
    assert "engine or current_engine()" in UT_SRC


def test_http_client_dual_channel_floor_anchors_present():
    assert "_HTTP_FLOOR_COUNT," in HC_SRC
    assert "current_engine," in HC_SRC
    assert "is_core_attack_engine(_engine)" in HC_SRC
    assert "_HTTP_FLOOR_COUNT[_floor_host] = (" in HC_SRC
