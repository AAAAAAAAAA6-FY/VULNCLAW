# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""Task A：差分证据门禁专项测试（2026-11-29）。

背景：docs/reports/HOLDOUT_EVAL.md 实测 false_positive（reason=no_differential_evidence）
—— 主报告此前没有全局出口门禁，"声称有洞但拿不出差分证据"的低确信发现
直接混进 vulnerabilities 冒充结论。

本测试钉住四类行为：
  ① 无差分证据 + 低确信 ⇒ 移出主 findings、转入 _pending_review（reason/计数可见）；
  ② 有差分证据（结构化字段 / 差分文本）⇒ 保留主报告（防误降级回归保护）；
  ③ 边界阈值：confidence=high/高/0.8 保留，medium/低/0.79/缺失降级；
     Low/Info 不在作用域；verdict 已定（confirm/pending_review 等）不重复处理；
  ④ 降级条目走 pending_review.build_entry 同一构造（REASONS 登记 + hint 非空）。

零外网依赖：全部本地字典 + 直接调生产函数 apply_diff_evidence_gate。
"""

from __future__ import annotations

import inspect

import pytest

from vulnclaw.ai.orchestration.phases.phases_report import (
    _gate_low_confidence,
    _has_differential_evidence,
    apply_diff_evidence_gate,
)
from vulnclaw.core.pending_review import REASONS, reason_cn


class _Orch:
    """最小编排器桩：只带门禁触达的两个属性。"""

    def __init__(self, findings):
        self.findings = list(findings)
        self._pending_review = []


def _mk(**kw):
    base = {"type": "sqli", "url": "http://t/a?id=1", "parameter": "id",
            "severity": "High", "confidence": "low"}
    base.update(kw)
    return base


@pytest.fixture(autouse=True)
def _gate_on(monkeypatch):
    from vulnclaw.core.settings import settings

    monkeypatch.setattr(settings, "hallucination_suppression", True, raising=False)


# ------------------------------------------------------------------
# ① 无差分证据 + 低确信 ⇒ 降级进台账（可见，不静默）
# ------------------------------------------------------------------
def test_no_evidence_low_confidence_is_demoted():
    f = _mk(evidence="该参数值得关注，建议人工分析")
    orch = _Orch([f])
    stats = apply_diff_evidence_gate(orch)
    assert stats["checked"] == 1 and stats["demoted"] == 1 and stats["kept"] == 0
    assert orch.findings == [], "无差分证据的低确信发现不得留在主报告"
    assert len(orch._pending_review) == 1, "降级条目必须进台账（不许静默消失）"
    e = orch._pending_review[0]
    assert e["reason"] == "no_differential_evidence"
    assert f["verdict"] == "pending_review"
    assert f.get("gate_demoted") is True


def test_missing_confidence_and_evidence_is_demoted():
    f = {"type": "sqli", "url": "http://t/a", "parameter": "id", "severity": "Critical"}
    orch = _Orch([f])
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == 1 and len(orch._pending_review) == 1


def test_placeholder_evidence_is_not_evidence():
    orch = _Orch([_mk(evidence="无")])
    assert apply_diff_evidence_gate(orch)["demoted"] == 1
    orch2 = _Orch([_mk(evidence="N/A")])
    assert apply_diff_evidence_gate(orch2)["demoted"] == 1


def test_orch_without_ledger_still_demotes_visibly():
    class _NoLedger:
        findings = [_mk()]

    orch = _NoLedger()
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == 1 and stats["ledger_skipped"] == 1
    assert orch.findings == []


# ------------------------------------------------------------------
# ② 有差分证据 ⇒ 保留主报告（回归保护：不得误降级）
# ------------------------------------------------------------------
@pytest.mark.parametrize("field,value", [
    ("oob_verified", True),
    ("oob", True),
    ("oob_evidence", "interactsh 回调命中"),
    ("nuclei_result", "[cve-2021-44228] matched"),
    ("sqlmap_confirmed", True),
    ("sqlmap_extracted", "current database: webapp"),
    ("cross_confirmed", True),
    ("cross_tool_confirmed", True),
    ("cross_tool_evidence", "nuclei 与手工重放一致"),
    ("verified", True),
    ("technical_confirmed", True),
    ("exploited", True),
    ("exploit_verified", True),
    ("rce_confirmed", True),
    ("reflect", True),
    ("response_evidence", "HTTP 200 vs 500"),
])
def test_structured_evidence_keeps_finding(field, value):
    f = _mk(**{field: value})
    orch = _Orch([f])
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == 0, f"字段 {field} 是差分证据，不得降级"
    assert len(orch.findings) == 1 and orch._pending_review == []
    assert f.get("gate_demoted") is None


@pytest.mark.parametrize("ev", [
    "注入后状态码由 200 变为 500",
    "响应长度差分明显（baseline 对比）",
    "命中 DNSLog 回调",
    "payload 反射在响应中（echo）",
    "与正常值 diff 明显",
])
def test_differential_text_evidence_keeps_finding(ev):
    orch = _Orch([_mk(evidence=ev)])
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == 0 and len(orch.findings) == 1


def test_narrative_evidence_without_marker_is_demoted():
    orch = _Orch([_mk(evidence="看起来很危险")])
    assert apply_diff_evidence_gate(orch)["demoted"] == 1


# ------------------------------------------------------------------
# ③ 边界阈值：confidence 分级 / 严重度作用域 / verdict 不重复处理
# ------------------------------------------------------------------
@pytest.mark.parametrize("conf,expect_demote", [
    ("high", False), ("高", False), (0.85, False), (0.8, False),
    (0.79, True), ("medium", True), ("中", True), ("low", True),
    ("低", True), ("待验证", True), ("", True), (None, True),
])
def test_confidence_threshold_boundary(conf, expect_demote):
    orch = _Orch([_mk(confidence=conf)])
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == (1 if expect_demote else 0), (conf, stats)


def test_engine_confidence_fallback():
    # confidence 缺失时才回落 engine_confidence；_mk 桩默认 confidence="low"，须显式置空。
    orch = _Orch([_mk(confidence=None, engine_confidence="高")])
    assert apply_diff_evidence_gate(orch)["demoted"] == 0
    orch2 = _Orch([_mk(confidence=None, engine_confidence="待验证")])
    assert apply_diff_evidence_gate(orch2)["demoted"] == 1


def test_manual_review_is_low_confidence():
    orch = _Orch([_mk(manual_review=True)])
    assert apply_diff_evidence_gate(orch)["demoted"] == 1


@pytest.mark.parametrize("sev", ["Low", "low", "Info", "info", "Unknown", ""])
def test_out_of_scope_severity_never_demoted(sev):
    orch = _Orch([_mk(severity=sev)])
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == 0 and len(orch.findings) == 1


@pytest.mark.parametrize("vd", ["confirm", "confirmed", "pending_review",
                                "likely", "suspicious", "manual_review"])
def test_explicit_verdicts_not_reprocessed(vd):
    f = _mk(verdict=vd)
    orch = _Orch([f])
    stats = apply_diff_evidence_gate(orch)
    assert stats["demoted"] == 0 and len(orch.findings) == 1
    assert f.get("gate_demoted") is None


# ------------------------------------------------------------------
# ④ 降级条目走 build_entry 同一构造：reason 登记 + hint + 复现上下文
# ------------------------------------------------------------------
def test_demoted_entry_uses_build_entry_contract():
    f = _mk(payload="' or 1=1--", curl_command="curl 'http://t/a?id=1'",
            confidence="low", evidence="建议人工分析")
    orch = _Orch([f])
    apply_diff_evidence_gate(orch)
    e = orch._pending_review[0]
    assert e["kind"] == "finding"
    assert e["reason"] == "no_differential_evidence"
    assert e["reason"] in REASONS, "reason 必须在 pending_review.REASONS 正式登记"
    assert reason_cn(e["reason"]) != "no_differential_evidence", "reason_cn 不能是占位回显"
    assert e["hint"], "REASONS 登记的 reason 必须自带复核建议（hint）"
    assert e["review_id"].startswith("RV-")
    assert e["severity_claimed"] == "High"
    assert e["url"] == "http://t/a?id=1"
    assert e["payload"] == "' or 1=1--"
    assert e["reproduce_cmd"] == "curl 'http://t/a?id=1'"
    assert e["extra"]["gate"] == "diff_evidence_gate"
    assert e["status"] == "open"


# ------------------------------------------------------------------
# 开关与纯函数
# ------------------------------------------------------------------
def test_gate_disabled_keeps_everything(monkeypatch):
    from vulnclaw.core.settings import settings

    monkeypatch.setattr(settings, "hallucination_suppression", False, raising=False)
    f = _mk()
    orch = _Orch([f])
    stats = apply_diff_evidence_gate(orch)
    assert stats.get("disabled") is True and stats["demoted"] == 0
    assert len(orch.findings) == 1 and orch._pending_review == []


def test_has_differential_evidence_pure():
    assert _has_differential_evidence({"oob": True}) is True
    assert _has_differential_evidence({"evidence": "长度差分"}) is True
    assert _has_differential_evidence({"evidence": "建议人工分析"}) is False
    assert _has_differential_evidence({}) is False
    assert _has_differential_evidence({"evidence": None}) is False
    assert _has_differential_evidence(None) is False


def test_gate_low_confidence_pure():
    assert _gate_low_confidence({"confidence": "high"}) is False
    assert _gate_low_confidence({"confidence": 0.9}) is False
    assert _gate_low_confidence({"confidence": "low"}) is True
    assert _gate_low_confidence({"confidence": "待验证"}) is True
    assert _gate_low_confidence({}) is True
    assert _gate_low_confidence(None) is True


# ------------------------------------------------------------------
# 接线守卫：门禁必须在 _generate_report 可达路径上，且快照键落报告
# ------------------------------------------------------------------
def test_gate_wired_into_generate_report():
    from vulnclaw.ai.orchestration.phases import phases_report

    src = inspect.getsource(phases_report._generate_report)
    assert "apply_diff_evidence_gate(self)" in src, "门禁未接线进 _generate_report ⇒ 永远走不到"
    assert '"diff_evidence_gate"' in src, "报告缺 diff_evidence_gate 快照键 ⇒ 降级不可见"
