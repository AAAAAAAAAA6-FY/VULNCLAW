# -*- coding: utf-8 -*-
"""AI 报告叙述（narrate）测试（2026-09-17）。

背景
----
查证实证：报告里的"修复建议"来自**静态映射表**（`phases_report._match_cwe` →
`v.setdefault("remediation", list(suggestions))`），且**完全没有 `impact` 字段**；
危害描述散落在各引擎硬编码的中文串里、跨引擎口径不一、不含业务语义。

本轮新增 `ai/orchestration/narrate.py` 为**高价值发现**生成 `impact` / `remediation_ai` / `narrative`。

本测试钉死的安全不变量
----------------------
1. **绝不覆盖 `remediation`**：引擎作者写的修复建议比通用 AI 输出更准、更贴合触发点；
   AI 结果只能写进独立的 `remediation_ai`，由人决定是否采纳；
2. **只补不覆盖**：`impact`/`narrative` 仅在缺失时写入；
3. **只作用高价值发现**（默认 Critical/High）—— 实测报告 76% 是 Info，
   给它们写叙述是纯烧钱，且会淹没真正需要读的部分；
4. **严格校验防幻觉**：AI 返回的 `type` 必须**精确命中**真实 type，否则丢弃
   （防止把别的漏洞的建议安到本漏洞头上）；
5. **fail-open**：开关关闭 / 无高价值发现 / LLM 异常 / 解析失败 → 返回 0，绝不抛。
"""
import pytest

from vulnclaw.ai.orchestration.narrate import (
    HIGH_VALUE_SEVERITIES,
    apply_narratives,
    narrate_findings,
    parse_narratives,
)

_GOOD_JSON = (
    '{"items": [{"type": "XSS-反射型", "narrative": "一句话",'
    ' "impact": "可窃取管理员会话，进而操作后台",'
    ' "remediation": ["输出编码", "CSP"]}]}'
)


def _f(type_="XSS-反射型", sev="High", **extra):
    d = {"type": type_, "severity": sev, "url": "http://t/a", "parameter": "q",
         "evidence": "e"}
    d.update(extra)
    return d


class _Orch:
    def __init__(self, findings, raw=_GOOD_JSON, boom=False, target="http://t/"):
        self.findings = findings
        self._raw = raw
        self._boom = boom
        self.target = target
        self.calls = 0

    async def _ask_ai(self, prompt, **kwargs):
        self.calls += 1
        if self._boom:
            raise RuntimeError("llm down")
        return self._raw


class TestParseNarratives:
    def test_accepts_valid(self):
        out = parse_narratives(_GOOD_JSON, ["XSS-反射型"])
        assert set(out) == {"XSS-反射型"}
        assert out["XSS-反射型"]["impact"].startswith("可窃取")
        assert out["XSS-反射型"]["remediation"] == ["输出编码", "CSP"]

    def test_drops_type_not_in_valid_set(self):
        """核心防幻觉：type 对不上 → 丢弃（不能把建议安到别的漏洞上）。"""
        assert parse_narratives(_GOOD_JSON, ["别的类型"]) == {}

    def test_remediation_string_coerced_to_list(self):
        raw = '{"items": [{"type": "A", "remediation": "只编码输出"}]}'
        assert parse_narratives(raw, ["A"])["A"]["remediation"] == ["只编码输出"]

    def test_remediation_capped_at_four(self):
        raw = ('{"items": [{"type": "A", "remediation": '
               '["1", "2", "3", "4", "5", "6"]}]}')
        assert len(parse_narratives(raw, ["A"])["A"]["remediation"]) == 4

    def test_tolerates_prose_and_bad_input(self):
        assert parse_narratives("前言 " + _GOOD_JSON + " 后语", ["XSS-反射型"])
        assert parse_narratives("不是 JSON", ["A"]) == {}
        assert parse_narratives("", ["A"]) == {}
        assert parse_narratives(None, ["A"]) == {}
        assert parse_narratives('{"items": "x"}', ["A"]) == {}

    def test_duplicate_type_keeps_first(self):
        raw = ('{"items": [{"type": "A", "impact": "first"},'
               ' {"type": "A", "impact": "second"}]}')
        assert parse_narratives(raw, ["A"])["A"]["impact"] == "first"


class TestApplyNarratives:
    def test_fills_missing_fields_only(self):
        f = _f()
        n = apply_narratives([f], {"XSS-反射型": {
            "narrative": "N", "impact": "I", "remediation": ["R"]}})
        assert n == 1
        assert f["impact"] == "I" and f["narrative"] == "N"
        assert f["remediation_ai"] == ["R"]

    def test_never_touches_engine_remediation(self):
        """**核心不变量**：引擎自带的 remediation 绝不能被 AI 覆盖。"""
        f = _f(remediation=["引擎作者写的更准的建议"], impact="已有危害描述")
        apply_narratives([f], {"XSS-反射型": {
            "narrative": "N", "impact": "AI的", "remediation": ["AI的"]}})
        assert f["remediation"] == ["引擎作者写的更准的建议"], "remediation 被覆盖了（严重）"
        assert f["impact"] == "已有危害描述", "impact 应只在缺失时写入"

    def test_skips_non_high_value(self):
        """Info/Low 不做叙述（成本控制；实测报告 76% 是 Info）。"""
        f = _f(sev="Info")
        n = apply_narratives([f], {"XSS-反射型": {"impact": "I"}})
        assert n == 0 and "impact" not in f

    def test_unmatched_type_untouched(self):
        f = _f(type_="无关类型")
        assert apply_narratives([f], {"XSS-反射型": {"impact": "I"}}) == 0
        assert "impact" not in f

    def test_all_three_severities_accept_critical_and_high(self):
        assert HIGH_VALUE_SEVERITIES == ("Critical", "High")
        f = _f(sev="critical")   # 大小写不敏感
        assert apply_narratives([f], {"XSS-反射型": {"impact": "I"}}) == 1


class TestNarrateFindings:
    @pytest.mark.asyncio
    async def test_no_high_value_skips_llm(self):
        o = _Orch([_f(sev="Info"), _f(sev="Low", type_="别的")])
        assert await narrate_findings(o) == 0
        assert o.calls == 0

    @pytest.mark.asyncio
    async def test_happy_path(self):
        o = _Orch([_f(), _f(type_="XSS-反射型")])
        n = await narrate_findings(o)
        assert n == 2, "同一 type 的两条发现都应被增强"
        assert o.calls == 1, "同 type 应聚簇为一次调用（省 token）"

    @pytest.mark.asyncio
    async def test_llm_exception_is_fail_open(self):
        o = _Orch([_f()], boom=True)
        assert await narrate_findings(o) == 0

    @pytest.mark.asyncio
    async def test_bad_json_is_fail_open(self):
        o = _Orch([_f()], raw="模型胡言乱语")
        assert await narrate_findings(o) == 0

    @pytest.mark.asyncio
    async def test_disabled_switch_skips_llm(self, monkeypatch):
        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.narrate.settings.ai_narrate_enabled", False, raising=False
        )
        o = _Orch([_f()])
        assert await narrate_findings(o) == 0
        assert o.calls == 0

    @pytest.mark.asyncio
    async def test_clusters_capped(self, monkeypatch):
        """类型簇有上限，防止 prompt 过长与被滥用。"""
        import vulnclaw.ai.orchestration.narrate as nr

        monkeypatch.setattr(nr, "MAX_TYPE_CLUSTERS", 2, raising=False)
        o = _Orch([_f(type_=f"T{i}") for i in range(6)], raw='{"items": []}')
        await narrate_findings(o)
        assert o.calls == 1

    @pytest.mark.asyncio
    async def test_no_findings_attr_is_safe(self):
        class _Bare:
            async def _ask_ai(self, *a, **k):
                raise AssertionError("不该被调用")

        assert await narrate_findings(_Bare()) == 0
