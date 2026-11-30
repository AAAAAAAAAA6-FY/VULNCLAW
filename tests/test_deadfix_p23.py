# -*- coding: utf-8 -*-
"""P2-3 三件套处置守卫（2026-12-01）。

钉死三件事：
1. phases_executor._ai_reshuffle_engines 的 WAF 计数不再读恒 0 的 _waf_blocks 实例属性，
   改为消费 context.review_clues 中 type=="waf_block" 的真实线索计数；
2. vulnclaw.engines 包级可访问 SchemaFuzzEngine（模块 __all__ 声明与包级再导出一致）；
3. phase-2 三任务类型（stateful_flow / multi_identity_compare / openapi_spec_check）
   的 skip 分支保留为防御性登记（显式 warning，不删除）。
"""
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
EXECUTOR = REPO / "src/vulnclaw/ai/orchestration/phases/phases_executor.py"


def test_waf_blocks_dead_attr_is_gone():
    """① 现状断言：getattr(self, "_waf_blocks", ...) 死分支必须移除，且已接真实线索桶。"""
    src = EXECUTOR.read_text(encoding="utf-8")
    assert 'getattr(self, "_waf_blocks"' not in src, (
        "_waf_blocks 死分支回来了：全仓从未赋值，读它恒为 0"
    )
    assert "review_clues" in src, "应消费 context.review_clues 真实信号源"


def test_engines_pkg_exports_schema_fuzz():
    """② 现状断言 + 包级可访问：api_security_engines.__all__ 声明与包级再导出一致。"""
    import vulnclaw.engines as pkg
    from vulnclaw.engines import api_security_engines as m

    assert "SchemaFuzzEngine" in m.__all__
    assert hasattr(m, "SchemaFuzzEngine")
    assert "SchemaFuzzEngine" in pkg.__all__
    assert pkg.SchemaFuzzEngine is m.SchemaFuzzEngine


def test_phase2_skip_branch_registered_with_warning():
    """③ 现状断言：phase-2 三任务类型 skip 分支保留且显式登记（warning，不删除）。"""
    src = EXECUTOR.read_text(encoding="utf-8")
    assert 'task_type in {"stateful_flow", "multi_identity_compare", "openapi_spec_check"}' in src
    assert "phase-2 任务类型无生产者（设计预留）" in src, (
        "phase-2 skip 分支必须保留显式 warning 登记（设计预留），不许静默走 unknown 分支"
    )


def test_handoff_doc_synced_with_deadfix():
    """状态注释同步：handoff.py 记录了 ①接真 与 ③设计预留。"""
    src = (REPO / "src/vulnclaw/ai/orchestration/handoff.py").read_text(encoding="utf-8")
    assert "P2-3①" in src and "review_clues" in src
    assert "P2-3③" in src and "设计预留" in src


@pytest.mark.asyncio
async def test_reshuffle_counts_real_waf_clues(monkeypatch):
    """① 行为闭环：waf_block 线索数真实注入 reshuffle prompt。"""
    import vulnclaw.ai.core as ai_core
    import vulnclaw.ai.orchestration.phases.phases_executor as pe
    from vulnclaw.core.settings import settings

    class _Ctx:
        review_clues = [
            {"type": "waf_block", "url": "u1"},
            {"type": "waf_block", "url": "u2"},
            {"type": "idor_candidate", "url": "u3"},
        ]

    captured = {}

    class _Client:
        async def ask(self, prompt, **kw):
            captured["prompt"] = prompt
            return "{}"

    monkeypatch.setattr(ai_core, "get_llm_client", lambda: _Client())
    monkeypatch.setattr(settings, "ai_reshuffle_enabled", True)

    orch = type("_O", (), {})()
    orch.findings = []
    orch.context = _Ctx()

    await pe._ai_reshuffle_engines(orch, 20)
    assert "WAF拦截次数: 2" in captured["prompt"], (
        "waf_block 线索计数未注入 reshuffle prompt"
    )


@pytest.mark.asyncio
async def test_reshuffle_without_context_stays_zero(monkeypatch):
    """① 防御路径：无 context 时 waf_blocks=0，不阻断 reshuffle 主线。"""
    import vulnclaw.ai.core as ai_core
    import vulnclaw.ai.orchestration.phases.phases_executor as pe
    from vulnclaw.core.settings import settings

    captured = {}

    class _Client:
        async def ask(self, prompt, **kw):
            captured["prompt"] = prompt
            return "{}"

    monkeypatch.setattr(ai_core, "get_llm_client", lambda: _Client())
    monkeypatch.setattr(settings, "ai_reshuffle_enabled", True)

    orch = type("_O", (), {})()
    orch.findings = []
    orch.context = None

    await pe._ai_reshuffle_engines(orch, 20)
    assert "WAF拦截次数: 0" in captured["prompt"]
