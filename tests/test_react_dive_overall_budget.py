# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""ReAct 深挖「整体预算」守卫（2026-11-19 实测 r7 卡死）。

现象：1200s 档扫描在 13:57:46 打完 `[S1] 深度挖掘 阶段启动` 之后 10+ 分钟无任何输出，
只能靠进程级硬墙钟收口。根因：`_run_react_deep_dive` 的循环里**每参数**都有
`per_budget` 超时，但**整体**没有截止 —— N 个候选 × per_budget 远超阶段预算，
而外层 `wait_for` 只会在阶段边界取消，中间每一步都在"合法等待下一个参数"。

修法：进循环前算一个整体 deadline（阶段预算 - 10s），剩余不足 5s 就停手并记
`react_overall_budget` 缺口；每参数超时取 `min(per_budget, 剩余)`。
"""
from __future__ import annotations

import asyncio
import types

import pytest


def _stub(monkeypatch, params, per_budget=120.0, phase_budget=60.0):
    import vulnclaw.ai.orchestration.phases.phases_executor as pe

    state = {"jump": False}

    class _Agent:
        calls = 0

        def __init__(self, *a, **k):  # noqa: ARG002
            pass

        async def run(self):
            _Agent.calls += 1
            state["jump"] = True  # 第一个参数跑完后时钟跳到很远的将来
            return {"findings": []}

    monkeypatch.setattr("vulnclaw.ai.dispatcher.ReActAgent", _Agent)
    monkeypatch.setattr(pe.settings, "enable_agent_roles", False, raising=False)
    monkeypatch.setattr(pe.settings, "enable_react_dive", True, raising=False)
    monkeypatch.setattr(pe.settings, "enable_clue_engine", False, raising=False)
    monkeypatch.setattr(pe.settings, "react_dive_max_params", len(params), raising=False)
    monkeypatch.setattr(pe.settings, "react_dive_max_iterations", 4, raising=False)
    monkeypatch.setattr(pe.settings, "react_dive_budget", per_budget, raising=False)

    stub = types.SimpleNamespace(
        _ai_enabled=True,
        _phase_budgets={"react_deep_dive": phase_budget},
        _collect_react_candidates=lambda: list(params),
        _merge_react_findings=lambda report, param: 0,  # noqa: ARG005
        _react_funnel={},
        _react_funnel_bump=lambda *a, **k: None,
        target="http://t/",
        session=None,
    )
    return pe, stub, _Agent, state


def test_overall_budget_stops_the_loop_early(monkeypatch):
    """10 个候选、每参数 120s、整体 60s ⇒ 只应跑 1 个就停（不是 10×120s）。"""
    pe, stub, agent, state = _stub(monkeypatch, [f"p{i}" for i in range(10)],
                                   per_budget=120.0, phase_budget=60.0)

    # 单调时钟：每次调用 +100s，模拟"每个参数都慢慢拖"
    # 用假 agent 的副作用驱动时钟：跑完第一个参数后跳到 1000s ⇒ 第二个参数被整体预算挡住
    monkeypatch.setattr(pe.time, "monotonic", lambda: 1000.0 if state["jump"] else 0.0)

    asyncio.run(pe._run_react_deep_dive(stub))
    assert agent.calls == 1, (
        f"整体预算没有生效：跑了 {agent.calls} 个参数（应只跑 1 个就因整体预算停手）")


def test_without_candidates_it_returns_immediately(monkeypatch):
    pe, stub, agent, _state = _stub(monkeypatch, [])
    asyncio.run(pe._run_react_deep_dive(stub))
    assert agent.calls == 0
