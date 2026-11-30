# -*- coding: utf-8 -*-
"""tests/test_retry_classification.py —— 重试分因（瞬态可重试 / 引擎 bug 不重试）。

缺陷：`retry_task` 以前无条件重试。TypeError/AttributeError 这类**引擎自身缺陷**
重试三次等于把同一行代码再炸三遍：白烧配额，还把「引擎写错了」伪装成「目标不稳」，
真正该修的东西被 3 次重试掩埋。瞬态失败（超时/限流/供应商 5xx）才值得重试。
"""

import asyncio
import logging

from vulnclaw.ai.orchestration import smart_queue as sq
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

logging.disable(logging.INFO)


def _mkq():
    return SmartTaskQueue(max_size=100)


def _task(param="p1"):
    return {"engine": "xss", "target": "http://t/", "param": param}


def test_transient_retry_requeues_and_is_ledgered(monkeypatch):
    cap = []
    monkeypatch.setattr(sq, "ledger_emit", lambda ev, task_id=None, **f: cap.append((ev, task_id, f)))

    async def _run():
        q = _mkq()
        tid = await q.add_task(_task(), priority=5)
        got = await q.get_next_full()
        assert got is not None and got[0] == tid
        ok = await q.retry_task(tid, reason="transient")
        return q, ok

    q, ok = asyncio.run(_run())
    assert ok is True
    assert q.get_stats()["total_retried"] == 1
    enq = [c for c in cap if c[0] == "enqueued"]
    assert enq, cap
    detail = enq[-1][2].get("detail") or {}
    assert detail.get("retry") is True and detail.get("retry_reason") == "transient", detail


def test_engine_bug_retry_is_refused_and_ledgered(monkeypatch):
    cap = []
    monkeypatch.setattr(sq, "ledger_emit", lambda ev, task_id=None, **f: cap.append((ev, task_id, f)))

    async def _run():
        q = _mkq()
        tid = await q.add_task(_task("p2"), priority=5)
        await q.get_next_full()
        ok = await q.retry_task(tid, reason="engine_bug")
        return q, ok

    q, ok = asyncio.run(_run())
    assert ok is False, "引擎自身 bug 不得重试"
    assert q.get_stats().get("retry_refused", 0) == 1
    drops = [c for c in cap if c[0] == "dropped"]
    assert drops, cap
    detail = drops[-1][2].get("detail") or {}
    assert detail.get("reason") == "retry_refused_engine_bug", detail


def test_safe_execute_task_classifies_exception():
    """分类必须真的接在异常路径上（不是只在库里躺着）。"""
    import inspect

    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    src = inspect.getsource(V100Orchestrator._safe_execute_task)
    assert "_looks_like_provider_error" in src, "必须用执行侧既有白名单做归因"
    assert "engine_bug" in src and "transient" in src, "两个分类都要显式传下去"


def test_retry_still_capped_by_max_retries():
    async def _run():
        q = _mkq()
        tid = await q.add_task(_task("p3"), priority=5)
        await q.get_next_full()
        oks = [await q.retry_task(tid, reason="transient") for _ in range(5)]
        return oks

    oks = asyncio.run(_run())
    assert oks.count(True) <= 3, oks
    assert oks[-1] is False, "超过 max_retries 之后必须停"

def test_complete_task_transient_reenqueues():
    """瞬态失败必须重新入队（可恢复），而不是当永久丢弃。"""

    async def _run():
        q = _mkq()
        tid = await q.add_task(_task("p4"), priority=5)
        await q.get_next_full()
        await q.complete_task(tid, success=False, transient=True)
        still_pending = tid in q._pending_tasks
        depth = q.pending_count()
        return q, still_pending, depth

    q, still_pending, depth = asyncio.run(_run())
    assert still_pending is True, "瞬态重试期间任务必须仍在 pending（否则 drain 会提前判定结束）"
    assert depth >= 1, depth
    assert q.get_stats()["total_retried"] >= 1


def test_complete_task_non_transient_is_terminal():
    """引擎自身 bug：即使 success=False 也不得重新入队。"""

    async def _run():
        q = _mkq()
        tid = await q.add_task(_task("p5"), priority=5)
        await q.get_next_full()
        await q.complete_task(tid, success=False, transient=False)
        return q, tid

    q, tid = asyncio.run(_run())
    assert tid not in q._pending_tasks, "终态失败必须从 pending 移除（否则永远 drain 不完）"
    assert q.get_stats()["total_failed"] == 1


def test_transient_retry_is_bounded():
    """瞬态重试必须受 max_retries 约束，不能无限续命。"""

    async def _run():
        q = _mkq()
        tid = await q.add_task(_task("p6"), priority=5)
        for _ in range(6):
            got = await q.get_next_full()
            if got is None:
                break
            await q.complete_task(tid, success=False, transient=True)
        return q, tid

    q, tid = asyncio.run(_run())
    assert q.get_stats()["total_retried"] <= 3, q.get_stats()
    assert tid not in q._pending_tasks, "超过上限后必须终态"

def test_transient_retry_stops_after_hard_close():
    """收尾硬关之后再来的瞬态失败不得重试 —— 闸门语义是「停止接新活」，重试也算新活。"""

    async def _run():
        q = _mkq()
        tid = await q.add_task(_task("p7"), priority=5)
        await q.get_next_full()
        q.close_admission("wall_tail_hard", min_priority=99)
        await q.complete_task(tid, success=False, transient=True)
        return q, tid

    q, tid = asyncio.run(_run())
    assert q.get_stats()["total_retried"] == 0, "硬关后不得再续命"
    assert tid not in q._pending_tasks, "硬关后必须终态，保证 drain 能收口"
    assert q.get_stats()["total_failed"] == 1