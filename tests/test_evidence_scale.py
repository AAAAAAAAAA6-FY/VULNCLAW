# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""两套证据口径的映射与一致性守卫（`core/evidence_scale.py`）。

为什么需要这层：仓库有**两套**描述可信度的口径
（`finding_schema` 的 10 态 / `chain_proof` 的三档+三态），此前各写各的。
真实风险是同一份报告里一条 finding 标 `verified`，而它的判据结论是
`disproven` —— 读者不知道信哪个。

守卫要点：
  R1 映射表必须覆盖两套口径的**全部**取值（新增取值不登记 ⇒ 红）
  R2 强度→上限必须**单调**（更强的证据不得给更低的上限）
  R3 `disproven` 必须标"需治理"（finding_schema 无自动否证态）
  R4 治理态**不参与**高低比较（不误报）
  R5 信息不足**不误报**（缺 chain_proof 就跳过，不把"没数据"当"违规"）
"""
import pytest

from vulnclaw.core.evidence_scale import (
    GOVERNANCE_STATUSES,
    STRENGTH_TO_MAX_STATUS,
    VERDICT_TO_STATUS_CEILING,
    check_consistency,
    describe,
    strength_to_status_ceiling,
    verdict_requires_governance,
)


class TestMappingCoversBothScales:
    """R1：映射表必须覆盖两套口径的全部取值。"""

    def test_covers_all_chain_proof_strengths(self):
        from vulnclaw.core.chain_proof import STRENGTHS

        missing = [s for s in STRENGTHS if s not in STRENGTH_TO_MAX_STATUS]
        assert not missing, (
            "新增证据强度未登记映射 ⇒ 报告层无法判断它能撑到哪级: %s" % missing)

    def test_covers_all_chain_proof_verdicts(self):
        from vulnclaw.core.chain_proof import VERDICTS

        missing = [v for v in VERDICTS if v not in VERDICT_TO_STATUS_CEILING]
        assert not missing, "新增裁决未登记映射: %s" % missing

    def test_every_ceiling_is_a_real_detection_level(self):
        from vulnclaw.core.finding_schema import STATUS_ORDER

        for s, ceil in STRENGTH_TO_MAX_STATUS.items():
            assert ceil in STATUS_ORDER, (
                "%s 的上限 %r 不是 finding_schema 的合法状态" % (s, ceil))

    def test_verdict_ceilings_are_real_or_none(self):
        from vulnclaw.core.finding_schema import STATUS_ORDER

        for v, (ceil, _gov) in VERDICT_TO_STATUS_CEILING.items():
            assert ceil is None or ceil in STATUS_ORDER, (
                "%s 的天花板 %r 非法" % (v, ceil))


class TestMonotonicity:
    """R2：更强的证据不得给更低的上限。"""

    def test_stronger_strength_gives_higher_or_equal_ceiling(self):
        from vulnclaw.core.finding_schema import STATUS_ORDER

        rank = {s: i for i, s in enumerate(STATUS_ORDER)}
        # STRENGTHS 是按强弱排好的（executed_reproducible 最强）
        from vulnclaw.core.chain_proof import STRENGTHS

        ceilings = [STRENGTH_TO_MAX_STATUS.get(s) for s in STRENGTHS]
        ranks = [rank.get(c, -1) for c in ceilings]
        assert ranks == sorted(ranks, reverse=True), (
            "强度从强到弱，上限却非单调递减: %s -> %s"
            % (list(STRENGTHS), ceilings))

    def test_unknown_strength_is_most_conservative(self):
        assert strength_to_status_ceiling("bogus") == "candidate"
        assert strength_to_status_ceiling("") == "candidate"
        assert strength_to_status_ceiling(None) == "candidate"


class TestDisprovenNeedsGovernance:
    """R3：`disproven` 在 finding_schema 里没有自动否证态 ⇒ 必须人工治理。"""

    def test_disproven_requires_governance(self):
        assert verdict_requires_governance("disproven") is True

    def test_other_verdicts_do_not(self):
        assert verdict_requires_governance("proven") is False
        assert verdict_requires_governance("inconclusive") is False

    def test_disproven_with_any_status_is_flagged(self):
        for status in ("verified", "reproduced", "suspected"):
            v = check_consistency({"status": status,
                                   "chain_proof": {"verdict": "disproven"}})
            codes = [x["code"] for x in v]
            assert "DISPROVEN_NEEDS_GOVERNANCE" in codes, (
                "status=%s + disproven 未被标记" % status)


class TestGovernanceStatesAreNotCompared:
    """R4：治理态是人工权威，不参与高低比较（否则会误报）。"""

    @pytest.mark.parametrize("status", sorted(GOVERNANCE_STATUSES))
    def test_governance_status_never_flagged(self, status):
        v = check_consistency({
            "status": status,
            "chain_proof": {"strength": "static_only", "verdict": "inconclusive"},
        })
        assert v == [], "%s 是治理态，不应与判据强度比较" % status


class TestNoFalsePositiveOnMissingData:
    """R5：信息不足不误报。"""

    def test_missing_chain_proof_is_not_a_violation(self):
        assert check_consistency({"status": "verified"}) == []

    def test_non_dict_is_not_a_violation(self):
        assert check_consistency(None) == []
        assert check_consistency("x") == []
        assert check_consistency([]) == []

    def test_empty_chain_proof_is_not_a_violation(self):
        assert check_consistency({"status": "verified", "chain_proof": {}}) == []


class TestExceedingIsFlagged:
    """越级必须被标记（这是这层的核心价值）。"""

    @pytest.mark.parametrize("status,strength", [
        ("reproduced", "executed_once"),
        ("verified", "static_only"),
        ("oob_confirmed", "executed_reproducible"),
    ])
    def test_status_above_ceiling_is_flagged(self, status, strength):
        v = check_consistency({"status": status,
                               "chain_proof": {"strength": strength}})
        assert [x["code"] for x in v] == ["STATUS_EXCEEDS_STRENGTH"]

    @pytest.mark.parametrize("status,strength", [
        ("verified", "executed_once"),
        ("reproduced", "executed_reproducible"),
        ("suspected", "static_only"),
    ])
    def test_within_ceiling_is_clean(self, status, strength):
        v = check_consistency({"status": status,
                               "chain_proof": {"strength": strength}})
        assert v == []

    def test_inconclusive_caps_at_suspected(self):
        v = check_consistency({"status": "verified",
                               "chain_proof": {"verdict": "inconclusive"}})
        assert [x["code"] for x in v] == ["STATUS_EXCEEDS_VERDICT"]


class TestDescribeIsHonest:
    def test_describe_states_the_complementary_relation(self):
        d = describe()
        assert d["note"]
        assert "互补" in d["note"] or "proved" in d["note"]

    def test_describe_lists_governance_requirement(self):
        d = describe()
        assert "disproven" in d["verdict_needs_governance"]

    def test_describe_does_not_claim_merged_enum(self):
        """不得声称已合并成一个大枚举 —— 那是假的确定性。"""
        d = describe()
        assert "note" in d
        assert "合" not in d["note"] or "不" in d["note"]


# ============================================================
# 接线守卫（防本仓头号缺陷族「声明 ≠ 接线」）
# ============================================================
class TestLedgerIsWired:
    def test_enrich_report_writes_ledger(self):
        """`enrich_report` **必须真的写进** report_data（不是只定义函数）。"""
        import inspect

        from vulnclaw.core import report_generator as rg

        src = inspect.getsource(rg.enrich_report)
        assert "evidence_scale_ledger" in src, (
            "enrich_report 没写 evidence_scale_ledger ⇒ 声明≠接线")
        assert "build_evidence_scale_ledger" in src, (
            "enrich_report 调用了不存在的构建函数名")

    def test_ledger_shape(self):
        from vulnclaw.core.report_generator import build_evidence_scale_ledger

        led = build_evidence_scale_ledger({"vulnerabilities": []})
        for k in ("checked", "violations", "violations_count", "by_code", "note"):
            assert k in led

    def test_ledger_counts_violations(self):
        from vulnclaw.core.report_generator import build_evidence_scale_ledger

        r = {"vulnerabilities": [
            {"status": "reproduced",
             "chain_proof": {"strength": "executed_once"}},   # 越级
            {"status": "verified",
             "chain_proof": {"strength": "executed_once"}},   # 合规
        ]}
        led = build_evidence_scale_ledger(r)
        assert led["checked"] == 2
        assert led["violations_count"] == 1
        assert led["by_code"].get("STATUS_EXCEEDS_STRENGTH") == 1

    def test_ledger_does_not_mutate_findings(self):
        """账本只读 —— **不得**自动改写 status（disproven 需人工治理）。"""
        from vulnclaw.core.report_generator import build_evidence_scale_ledger

        f = {"status": "verified", "chain_proof": {"verdict": "disproven"}}
        r = {"vulnerabilities": [f]}
        before = dict(f)
        build_evidence_scale_ledger(r)
        assert f == before, "账本改写了 finding ⇒ 越权改判"

    def test_ledger_survives_bad_entries(self):
        from vulnclaw.core.report_generator import build_evidence_scale_ledger

        r = {"vulnerabilities": [None, "x", 42, {"status": "verified"}]}
        led = build_evidence_scale_ledger(r)
        assert led["checked"] == 4
        assert led["violations_count"] == 0   # 都无判据信息 ⇒ 不误报

    def test_ledger_never_raises(self):
        from vulnclaw.core.report_generator import build_evidence_scale_ledger

        for bad in ({}, {"vulnerabilities": None}, {"vulnerabilities": "not-list"},
                    None):
            led = build_evidence_scale_ledger(bad if bad is not None else {})
            assert "violations" in led

    def test_ledger_carries_schema_description(self):
        """报告里要能自解释两套口径的关系（读者不必翻源码）。"""
        from vulnclaw.core.report_generator import build_evidence_scale_ledger

        led = build_evidence_scale_ledger({"vulnerabilities": []})
        assert led.get("schema"), "缺 schema 描述 ⇒ 读者无法理解两套口径"
        assert "detection_levels" in led["schema"]
