# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SP2.5 dedupe_adjudicator 规则裁决单测（纯函数、零网络、零 LLM）。

覆盖：merge / keep / drop 规则分支、severity 冲突保守 keep、空组、
可插拔 adjudicator_fn（fake fn 注入 + 非法返回 fail-open）、
与 core/dedupe 真实产物的对接形态。
"""
from vulnclaw.core.dedupe import deterministic_dedupe
from vulnclaw.core.dedupe_adjudicator import (
    ACTIONS,
    adjudicate_groups,
    rule_adjudicate_group,
)


def _cand(url="http://t.example.com/a.php", ftype="SQL Injection", param="id",
          method="GET", severity="High", evidence="syntax error near 'id'", **extra):
    d = {"id": url, "url": url, "type": ftype, "parameter": param,
         "method": method, "severity": severity, "evidence": evidence}
    d.update(extra)
    return d


def _actions(result):
    return [v["suggested_action"] for v in result]


class TestRuleAdjudicateGroup:
    def test_empty_group_returns_empty(self):
        assert rule_adjudicate_group({}) == []
        assert adjudicate_groups([{}, {"candidates": []}, None]) == []

    def test_same_url_type_param_merges(self):
        """同 url 同 type 同 param 高相似 → 强者 keep、弱者 merge。"""
        group = {"location": "http://t.example.com/a.php", "type": "SQL Injection",
                 "candidates": [
                     _cand(severity="High", evidence="err A"),
                     _cand(severity="Medium", evidence="err B"),
                 ]}
        result = rule_adjudicate_group(group)
        assert sorted(_actions(result)) == ["keep", "merge"]
        strong = next(v for v in result if v["suggested_action"] == "keep")
        assert "强度最高" in strong["reason"]
        merged = next(v for v in result if v["suggested_action"] == "merge")
        assert "同 url" in merged["reason"]

    def test_severity_conflict_keeps_both(self):
        """severity 冲突（Critical vs Low）→ 全组 keep，理由点名冲突待人工。"""
        group = {"candidates": [
            _cand(severity="Critical", evidence="err A"),
            _cand(severity="Low", evidence="err B"),
        ]}
        result = rule_adjudicate_group(group)
        assert _actions(result) == ["keep", "keep"]
        assert all("severity 冲突" in v["reason"] for v in result)

    def test_identical_evidence_drops_weaker(self):
        """url/type/param/method/证据全同（近似完全重复）→ 弱者 drop。"""
        group = {"candidates": [
            _cand(severity="High", evidence="same evidence"),
            _cand(severity="High", evidence="same evidence"),
        ]}
        result = rule_adjudicate_group(group)
        assert sorted(_actions(result)) == ["drop", "keep"]

    def test_different_params_kept(self):
        """参数不同 = 可能真是不同注入点 → 默认 keep。"""
        group = {"candidates": [_cand(param="id"), _cand(param="name")]}
        result = rule_adjudicate_group(group)
        assert _actions(result) == ["keep", "keep"]


class TestAdjudicateGroups:
    def test_multiple_groups_flatten(self):
        groups = [
            {"candidates": [_cand(param="id"), _cand(param="name")]},
            {"candidates": [_cand(url="http://t/b.php", param="q"),
                            _cand(url="http://t/b.php", param="q", severity="Medium",
                                  evidence="other")]},
        ]
        verdicts = adjudicate_groups(groups)
        assert len(verdicts) == 4
        assert all(set(v) == {"finding_ref", "suggested_action", "reason"}
                   for v in verdicts)
        assert all(v["suggested_action"] in ACTIONS for v in verdicts)

    def test_fake_adjudicator_fn_overrides(self):
        """pluggable 接口：注入 fake fn 后输出完全由它决定（未来 LLM 接入点）。"""
        def fake(group, rule_result):
            return [{"finding_ref": c.get("id") or c.get("url"),
                     "suggested_action": "drop", "reason": "fake-llm-verdict"}
                    for c in group["candidates"]]

        groups = [{"candidates": [_cand(param="id"), _cand(param="name")]}]
        verdicts = adjudicate_groups(groups, adjudicator_fn=fake)
        assert [v["suggested_action"] for v in verdicts] == ["drop", "drop"]
        assert all(v["reason"] == "fake-llm-verdict" for v in verdicts)

    def test_invalid_fake_fn_falls_back_to_rules(self):
        """fake fn 抛异常/返回非法 → fail-open 回规则结果（不炸主流程）。"""
        def bad_fn(group, rule_result):
            raise RuntimeError("llm down")

        def junk_fn(group, rule_result):
            return "not-a-list"

        groups = [{"candidates": [_cand(severity="Critical"),
                                  _cand(severity="Low", evidence="x")]}]
        assert _actions(adjudicate_groups(groups, adjudicator_fn=bad_fn)) == ["keep", "keep"]
        assert _actions(adjudicate_groups(groups, adjudicator_fn=junk_fn)) == ["keep", "keep"]

    def test_shape_from_real_dedupe_output(self):
        """与 core/dedupe 真实产物对接：ambiguous 组喂进来形状不炸、逐条有 verdict。"""
        findings = [
            {"url": "http://t.example.com/a.php?id=1", "type": "SQL Injection",
             "parameter": "id", "method": "GET", "severity": "High",
             "verdict": "likely", "confidence": "high", "evidence": "e1"},
            {"url": "http://t.example.com/a.php?name=x", "type": "SQL Injection",
             "parameter": "name", "method": "GET", "severity": "Medium",
             "verdict": "suspicious", "confidence": "low", "evidence": "e2"},
        ]
        _kept, ambiguous = deterministic_dedupe(findings)
        assert ambiguous, "两个不同参数应产生歧义组"
        verdicts = adjudicate_groups(ambiguous)
        assert len(verdicts) == len(ambiguous[0]["candidates"]) == 2
        assert _actions(verdicts) == ["keep", "keep"]
