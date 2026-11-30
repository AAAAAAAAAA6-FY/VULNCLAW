# -*- coding: utf-8 -*-
"""AI 跨引擎关联（correlate）测试（2026-09-16）。

背景
----
查证实证：本项目原有的"关联"只有确定性规则（`chain_router` 按 type 字符串匹配、
`chain_planner` 确定性后向搜索），**AI 语义关联为零**。本轮新增
`ai/orchestration/correlate.py` 补上该层。

本测试钉死四条安全不变量
------------------------
1. **只串已确认**（`verdict=="confirm"`）：误报串成链会把危害放大到不可信，
   比漏掉潜在链更坏 → 未确认的发现一律不得进链。
2. **至少 2 个发现才成链**：单点发现不是链（否则等于把普通 finding 换名重报）。
3. **严格校验防幻觉**：AI 引用的索引必须真实存在且不重复，否则整条链丢弃。
4. **fail-open**：开关关闭 / 不足 2 条 / LLM 异常 / 解析失败 → 返回空，绝不抛。
"""
import pytest

from vulnclaw.ai.orchestration.correlate import (
    build_chain_finding,
    correlate_findings,
    parse_chains,
)

_GOOD_JSON = (
    '{"chains": [{"title": "T", "severity": "Critical", "indexes": [0, 1],'
    ' "kill_chain": "k", "impact": "i", "precondition": "无", "confidence": "high"}]}'
)


def _f(type_="XSS-反射型", sev="Medium", url="http://t/a", param="q",
       engine="xss", verdict="confirm"):
    return {
        "type": type_, "severity": sev, "url": url, "parameter": param,
        "engine": engine, "verdict": verdict, "evidence": "e",
    }


class _Orch:
    """最小 orchestrator 桩：只需 findings / target / _ask_ai。"""

    def __init__(self, findings, target="http://t/", raw=_GOOD_JSON, boom=False):
        self.findings = findings
        self.target = target
        self._raw = raw
        self._boom = boom
        self.calls = 0

    async def _ask_ai(self, prompt, **kwargs):
        self.calls += 1
        if self._boom:
            raise RuntimeError("llm down")
        return self._raw


class TestParseChains:
    def test_accepts_valid(self):
        out = parse_chains(_GOOD_JSON, 2)
        assert len(out) == 1
        assert out[0]["indexes"] == [0, 1]

    def test_rejects_out_of_range_index(self):
        raw = '{"chains": [{"title": "T", "indexes": [0, 9]}]}'
        assert parse_chains(raw, 2) == []

    def test_rejects_negative_index(self):
        raw = '{"chains": [{"title": "T", "indexes": [-1, 1]}]}'
        assert parse_chains(raw, 2) == []

    def test_rejects_single_index(self):
        """至少 2 个发现才成链 —— 单点不是链。"""
        raw = '{"chains": [{"title": "T", "indexes": [0]}]}'
        assert parse_chains(raw, 2) == []

    def test_rejects_duplicate_index(self):
        raw = '{"chains": [{"title": "T", "indexes": [0, 0]}]}'
        assert parse_chains(raw, 2) == []

    def test_rejects_empty_title(self):
        raw = '{"chains": [{"title": "  ", "indexes": [0, 1]}]}'
        assert parse_chains(raw, 2) == []

    def test_rejects_non_int_index(self):
        raw = '{"chains": [{"title": "T", "indexes": ["0", 1]}]}'
        assert parse_chains(raw, 2) == []

    def test_tolerates_prose_around_json(self):
        raw = '好的，分析如下：\n{"chains": [{"title": "T", "indexes": [1, 0]}]}\n以上。'
        out = parse_chains(raw, 2)
        assert len(out) == 1 and out[0]["indexes"] == [1, 0]

    def test_non_json_returns_empty(self):
        assert parse_chains("完全不是 JSON", 3) == []
        assert parse_chains("", 3) == []
        assert parse_chains(None, 3) == []

    def test_chains_not_list(self):
        assert parse_chains('{"chains": "x"}', 3) == []


class TestBuildChainFinding:
    def test_sets_likely_and_no_engine_attribution(self):
        """链是推理产物：verdict 必须 likely（不得自称 confirm），且不伪造引擎归属。"""
        items = [_f(), _f(type_="越权")]
        cf = build_chain_finding({"title": "T", "severity": "High", "indexes": [0, 1]}, items)
        assert cf["verdict"] == "likely"
        assert "engine" not in cf and "bundle_engine" not in cf
        assert cf["source"] == "ai_correlate"
        assert cf["type"] == "攻击链-T"
        assert len(cf["chain_of"]) == 2

    def test_invalid_severity_falls_back_to_max_member(self):
        """AI 给非法严重度 → 取链内最高（不虚高）。"""
        items = [_f(sev="Medium"), _f(sev="Low")]
        cf = build_chain_finding({"title": "T", "severity": "SuperBad", "indexes": [0, 1]}, items)
        assert cf["severity"] == "Medium"

    def test_evidence_lists_steps(self):
        items = [_f(type_="A", url="http://t/1"), _f(type_="B", url="http://t/2")]
        cf = build_chain_finding({"title": "T", "indexes": [0, 1], "impact": "能读全库"}, items)
        assert "A" in cf["evidence"] and "B" in cf["evidence"]
        assert cf["impact"] == "能读全库"
        assert "likely" in cf["evidence"]

    def test_returns_none_when_members_insufficient(self):
        assert build_chain_finding({"title": "T", "indexes": [0]}, [_f()]) is None


class TestCorrelateFindings:
    @pytest.mark.asyncio
    async def test_needs_at_least_two_confirmed(self):
        """不足 2 条已确认 → 不调 LLM、返回空。"""
        o = _Orch([_f()])
        assert await correlate_findings(o) == []
        assert o.calls == 0

    @pytest.mark.asyncio
    async def test_ignores_unconfirmed_findings(self):
        """核心不变量：likely/suspicious 不得进链（否则误报被相乘放大）。"""
        o = _Orch([
            _f(verdict="likely"),
            _f(verdict="suspicious"),
            _f(verdict="confirm"),
        ])
        assert await correlate_findings(o) == []
        assert o.calls == 0, "只应看到 1 条 confirm，不该调 LLM"

    @pytest.mark.asyncio
    async def test_happy_path_produces_chain(self):
        o = _Orch([_f(), _f(type_="越权", engine="idor")])
        out = await correlate_findings(o)
        assert len(out) == 1
        assert out[0]["verdict"] == "likely"
        assert o.calls == 1

    @pytest.mark.asyncio
    async def test_llm_exception_is_fail_open(self):
        o = _Orch([_f(), _f()], boom=True)
        assert await correlate_findings(o) == []

    @pytest.mark.asyncio
    async def test_bad_json_is_fail_open(self):
        o = _Orch([_f(), _f()], raw="模型胡言乱语")
        assert await correlate_findings(o) == []

    @pytest.mark.asyncio
    async def test_disabled_switch_skips_llm(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.correlate.settings.ai_correlate_enabled", False, raising=False
        )
        o = _Orch([_f(), _f()])
        assert await correlate_findings(o) == []
        assert o.calls == 0

    @pytest.mark.asyncio
    async def test_does_not_mutate_input_findings(self):
        """纯读：关联不得改写原始 finding（它们已落库/已进报告）。"""
        f1, f2 = _f(), _f(type_="越权")
        snapshot = (dict(f1), dict(f2))
        await correlate_findings(_Orch([f1, f2]))
        assert (f1, f2) == snapshot

    @pytest.mark.asyncio
    async def test_no_findings_attribute_is_safe(self):
        class _Bare:
            async def _ask_ai(self, *a, **k):
                raise AssertionError("不该被调用")

        assert await correlate_findings(_Bare()) == []
