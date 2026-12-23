# -*- coding: utf-8 -*-
"""R17c 守卫 2：熔断期间任务「挂回队列、不消费」，最多挂起 3 次后才记 skipped。

覆盖：
- `_execute_engine_check` 在 `_evidence_starve_reason` 返回 `evidence_starved:breaker` 时：
  * 调队列 `retry_task(task_id, reason="http_breaker")`；
  * 任务仍在 pending、堆里有它（可以再次被取出）；
  * **不**写 coverage ledger 的 skipped 行、**不**调 `_mark_budget_exhausted`；
  * 任务带 `_breaker_requeued=True` 且 `_breaker_retries` 递增（≤3）。
- 挂起 3 次后（第 4 次撞熔断）不再 retry，落回原 skipped 记账口径。
- `_run_one_task` 成功返回时若 `task["_breaker_requeued"]` 为真 ⇒ **不得**调 `complete_task(success=True)`
  （否则 retry_task 已放回堆的任务会被标完成、下次 get_next 被 dropped already_completed）。
- 新一次派发进入 `_run_one_task` 时清掉上一轮的 `_breaker_requeued` 标记（否则正常跑完也不被消费）。
"""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.phases import phases_executor as pe
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
from vulnclaw.config.settings import settings
from vulnclaw.core import coverage as _cov


TARGET = "https://breaker-retry.example.test/probe"
ENGINE = "sqli"
PARAM = "id"


class _FakeLedger:
    def __init__(self):
        self.skipped = []
        self.runs = []

    def record_skipped(self, *a, **kw):
        self.skipped.append((a, kw))

    def record_run(self, *a, **kw):
        self.runs.append((a, kw))

    def record_failed(self, *a, **kw):
        pass


class _StubEngine:
    name = ENGINE
    max_payloads = 5

    async def check(self, **kwargs):
        return None


def _make_orch(task_queue=None, ledger=None):
    orch = SimpleNamespace(
        target=TARGET,
        session=None,
        _collaborator_domain="",
        _processed_params=set(),
        _confirmed_params=set(),
        _confirmed_categories={},
        _incremental_scanned=set(),
        _resume_skip_done=False,
        _pending_verify=[],
        _normal_responses_lock=asyncio.Lock(),
        _normal_responses={TARGET: (200, "ok body", {})},
        _normal_responses_ts={TARGET: time.time()},
        _normal_responses_unusable={},
        _normal_resp_inflight={},
        _model_to_provider={},
        _total_engine_calls=0,
        _starved_logged=set(),
        _starved_engine_skips=0,
        _mark_be_called=[],
        task_queue=task_queue,
        _attack_deadline_ts=None,
        _ai_engine_blacklist=set(),
        _task_pick_ts={},
        _ledger=ledger,
    )
    orch._mark_budget_exhausted = orch._mark_be_called.append
    return orch


def _patch_env(monkeypatch, ledger=None):
    monkeypatch.setattr(settings, "sticky_fail_threshold", 0, raising=False)
    monkeypatch.setattr(settings, "engine_early_stop_on_confirmed", False, raising=False)
    monkeypatch.setattr(settings, "incremental_scan", False, raising=False)
    if ledger is not None:
        monkeypatch.setattr(_cov, "get_coverage_ledger", lambda *a, **kw: ledger)
    monkeypatch.setattr(pe, "get_engine_by_name", lambda _n: _StubEngine())


def test_breaker_requeues_task_without_consuming(monkeypatch):
    led = _FakeLedger()
    _patch_env(monkeypatch, led)
    monkeypatch.setattr(pe, "_evidence_starve_reason", lambda *a, **kw: pe._STARVE_BREAKER)
    # 冷却剩余取 0 避免真实 sleep 10s
    monkeypatch.setattr("vulnclaw.core.utils.http_breaker_remaining", lambda *a, **kw: 0.0)

    async def _run():
        q = SmartTaskQueue(max_size=100)
        tid = await q.add_task({"engine": ENGINE, "target": TARGET, "param": PARAM}, priority=5)
        got = await q.get_next_full()
        assert got is not None and got[0] == tid
        _tid, task = got
        orch = _make_orch(task_queue=q, ledger=led)
        await pe._execute_engine_check(orch, task)
        return q, tid, task, orch

    q, tid, task, orch = asyncio.run(_run())
    assert task.get("_breaker_requeued") is True, "熔断应把任务标记为挂回队列"
    assert task.get("_breaker_retries") == 1, task.get("_breaker_retries")
    assert tid in q._pending_tasks, "任务不得被消费（仍要在 pending）"
    assert q.get_stats()["total_retried"] == 1, q.get_stats()
    assert len(q._queue) == 1, f"任务应已放回堆里等待再派发，堆={q._queue}"
    assert led.skipped == [], f"挂起成功不得记 coverage skipped，实收 {led.skipped}"
    assert orch._mark_be_called == [], "挂起不得触发全局收尾"


def test_breaker_retry_three_times_then_skipped(monkeypatch):
    led = _FakeLedger()
    _patch_env(monkeypatch, led)
    monkeypatch.setattr(pe, "_evidence_starve_reason", lambda *a, **kw: pe._STARVE_BREAKER)
    monkeypatch.setattr("vulnclaw.core.utils.http_breaker_remaining", lambda *a, **kw: 0.0)

    async def _run():
        q = SmartTaskQueue(max_size=100)
        tid = await q.add_task({"engine": ENGINE, "target": TARGET, "param": PARAM}, priority=5)
        orch = _make_orch(task_queue=q, ledger=led)
        for _ in range(4):
            got = await q.get_next_full()
            if got is None:
                break
            _tid, task = got
            # 模拟 _run_one_task 成功路径：挂起时跳过 complete_task
            await pe._execute_engine_check(orch, task)
            if not task.get("_breaker_requeued"):
                await q.complete_task(tid, success=True)
        return q, tid

    q, tid = asyncio.run(_run())
    assert q.get_stats()["total_retried"] == 3, q.get_stats()
    assert len(led.skipped) == 1, led.skipped
    assert led.skipped[0][0][2] == pe._STARVE_BREAKER, led.skipped


def test_run_one_task_does_not_complete_requeued_task(monkeypatch):
    monkeypatch.setattr(settings, "engine_target_scope_enforce", False, raising=False)

    class _Q:
        def __init__(self):
            self.completed = []

        async def complete_task(self, task_id, success=True, transient=False):
            self.completed.append((task_id, success))

        def pending_count(self):
            return 1

    q = _Q()

    class _RL:
        async def acquire(self, *a, **kw):
            return None

    async def _get_next_model():
        return "glm-x"

    async def _fake_safe(task):
        # 模拟 _execute_engine_check 的 breaker 挂起结果
        task["_breaker_requeued"] = True
        task["_breaker_retries"] = 1
        return None

    orch = SimpleNamespace(
        task_queue=q,
        rate_limiter=_RL(),
        _get_next_model=_get_next_model,
        _safe_execute_task=_fake_safe,
        _task_pick_ts={},
    )

    async def _run():
        task = {"engine": ENGINE, "target": TARGET, "param": PARAM}
        await pe._run_one_task(orch, task, "t1", asyncio.Semaphore(1))
        return task

    task = asyncio.run(_run())
    assert q.completed == [], f"挂回队列的任务不得被 complete_task 消费，实收 {q.completed}"
    assert task.get("_breaker_requeued") is True


def test_run_one_task_clears_stale_requeued_marker(monkeypatch):
    monkeypatch.setattr(settings, "engine_target_scope_enforce", False, raising=False)

    class _Q:
        def __init__(self):
            self.completed = []

        async def complete_task(self, task_id, success=True, transient=False):
            self.completed.append((task_id, success))

        def pending_count(self):
            return 1

    q = _Q()

    class _RL:
        async def acquire(self, *a, **kw):
            return None

    async def _get_next_model():
        return "glm-x"

    async def _fake_safe(task):
        return None

    orch = SimpleNamespace(
        task_queue=q,
        rate_limiter=_RL(),
        _get_next_model=_get_next_model,
        _safe_execute_task=_fake_safe,
        _task_pick_ts={},
    )

    async def _run():
        task = {"engine": ENGINE, "target": TARGET, "param": PARAM, "_breaker_requeued": True}
        await pe._run_one_task(orch, task, "t2", asyncio.Semaphore(1))
        return task

    task = asyncio.run(_run())
    assert task.get("_breaker_requeued") is None, "新一轮派发必须先清掉旧挂起标记"
    assert q.completed == [("t2", True)], f"正常完成的任务必须被 complete_task 消费，实收 {q.completed}"
