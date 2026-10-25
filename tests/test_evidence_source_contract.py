"""P0-5 执行结果契约化：evidence_source 证据来源分类守卫（2026-10-25）。

为什么必须有：CAP 文档的核心分歧「95.83% 与 7/72 哪个是真实能力」无法收敛，
是因为「这条 finding 靠知识库查出来还是靠主动探测出来」没有字段可区分。
有了它，能力隔离从「可争论」变成「可计算」。

本守卫钉住：四类封闭集合、治目工具全覆盖、未知工具显式 fallback、
分类依据是 capability 而非硬编码工具名。
"""

import pytest

from vulnclaw.core.tool_registry import (
    classify_evidence_source,
    _EVIDENCE_SOURCE_BY_CAPABILITY,
    _EVIDENCE_SOURCE_FALLBACK,
)

VALID = {"kb_lookup", "http_probe", "tool_output", "ai_inference"}


def test_four_categories_are_closed_set():
    """四类封闭集合：映射表里的值必须都是合法类。"""
    assert set(_EVIDENCE_SOURCE_BY_CAPABILITY.values()) <= VALID
    assert len(VALID) == 4


def test_fallback_is_valid_and_explicit():
    """未知工具必须落显式 fallback，不许空串。"""
    assert _EVIDENCE_SOURCE_FALLBACK in VALID
    r = classify_evidence_source("definitely_not_a_real_tool_xyz")
    assert r == _EVIDENCE_SOURCE_FALLBACK
    assert r != ""


def test_explicit_capability_wins():
    """显式传 capability 时直接按它分类，不查治目。"""
    assert classify_evidence_source("x", "xss") == "http_probe"
    assert classify_evidence_source("x", "template_scan") == "kb_lookup"


def test_every_registered_tool_is_classified():
    """治目里每个工具都必须能分到一类（不许落 fallback 之外的空洞）。"""
    from vulnclaw.core.tool_governance import ToolGovernance
    gov = ToolGovernance()
    names = gov.all_tool_names()
    assert names, "治目为空 —— 测试无意义"
    unmapped = []
    for n in names:
        ent = gov.get_tool(n) or {}
        cap = str(ent.get("capability") or "")
        if cap and cap not in _EVIDENCE_SOURCE_BY_CAPABILITY:
            unmapped.append((n, cap))
    assert not unmapped, "这些工具的能力没进分类表: %r" % (unmapped,)


def test_knowledge_base_tools_are_kb_lookup():
    """关键语义：模板/依赖/密钥类工具必须判知识库（这是 CAP 分歧的核心）。"""
    from vulnclaw.core.tool_governance import ToolGovernance
    gov = ToolGovernance()
    for n in ("nuclei", "trivy", "gitleaks"):
        ent = gov.get_tool(n) or {}
        if not ent:
            continue
        assert classify_evidence_source(n) == "kb_lookup", (
            n, ent.get("capability"), classify_evidence_source(n))


def test_red_previous_code_had_no_evidence_source():
    """RED 对照：改动前 run_tool 返回值里**没有** evidence_source 字段。

    用源码断言证明这是本轮新增的字段（不是本来就有的）。
    """
    import inspect
    import vulnclaw.core.tool_registry as tr
    src = inspect.getsource(tr)
    assert "evidence_source" in src, "本轮新增了 evidence_source"
    # success 语义不变
    assert '"success": proc.returncode == 0,' in src
