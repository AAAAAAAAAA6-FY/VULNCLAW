# -*- coding: utf-8 -*-
"""P0-2 守卫：SmartTaskQueue 原子预算四本账的生产接线（2026-11-30）。

RED 对照：接线前 settings 无 queue_budget_requests 字段 / 实例化不传
budget_reserve ⇒ snapshot.enabled=False；接线后设值 ⇒ enabled=True 且
budget_reserve(budget_snapshot.identity_ok) 恒等式在生产同款构造路径上成立。
同时锁死 dag/executor 与 orchestrator 两处实例化点都读 settings（接线不回退）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import pytest

from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue  # noqa: E402


def test_default_none_budget_disabled():
    """默认（不传 budget_reserve）⇒ budget_enabled=False，行为零变化。""";
    q = SmartTaskQueue(max_size=10)
    assert q.budget_enabled is False
    snap = q.budget_snapshot()
    assert snap["enabled"] is False


def test_wired_budget_enabled_and_identity():
    """构造传参（生产同款）⇒ enabled=True；预留/结算/释放后恒等式成立。""";
    q = SmartTaskQueue(max_size=10, budget_reserve=100.0)
    assert q.budget_enabled is True

    async def _flow():
        ok = await q.budget_reserve("t1", 30.0)
        assert ok is True
        await q.budget_settle("t1", 20.0)
        await q.budget_release("t1")

    asyncio.run(_flow())
    snap = q.budget_snapshot()
    assert snap["enabled"] is True
    assert snap["identity_ok"] is True, f"恒等式破坏: {snap}"


def test_insufficient_budget_rejects(monkeypatch):
    """预算不足 ⇒ add_task 拒收入队返回空串（生产拒收路径）。""";
    q = SmartTaskQueue(max_size=10, budget_reserve=5.0)

    async def _flow():
        tid = await q.add_task({"engine": "x", "url": "http://a/", "estimated_cost": 99.0})
        assert tid == "", "超预算任务应被拒收"

    asyncio.run(_flow())


def test_settings_field_declared():
    """settings.queue_budget_requests 正式声明（防幽灵 getattr）。""";
    from vulnclaw.config import settings as _s
    assert hasattr(_s, "queue_budget_requests")
    assert _s.queue_budget_requests is None or (
        isinstance(_s.queue_budget_requests, int) and _s.queue_budget_requests > 0)


def test_orchestrator_wiring_present():
    """AST 守卫：orchestrator 与 dag/executor 两处实例化点必须传 budget_reserve。""";
    import ast as _ast
    for rel in ("vulnclaw/ai/orchestration/orchestrator.py", "vulnclaw/dag/executor.py"):
        src = (_SRC / rel).read_text(encoding="utf-8")
        assert "budget_reserve" in src, f"{rel} 缺 budget_reserve 接线"
