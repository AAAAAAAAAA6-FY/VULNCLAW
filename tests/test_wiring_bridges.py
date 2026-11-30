# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""两条桥接的接线守卫（8 用例，2026-10-17）—— T4。

**桥 1（差分证据进 finding）**：`phases_verify._verify_all_findings` 里对
`exploit_result["baseline_comparison"]` 的拷贝必须覆盖**两条** `_add_finding` 路径 ——
差分**降级**分支与实锤分支。WHY（T1 原文）：差分降级的 finding 才是最需要「为何降级」
证据的那些；少了它，`core.adjudication.build_evidence_package` 的 missing 永远列这一项，
复核者只能看到一个降级结论、无法独立否证。

**桥 2（应用模型预测进契约）**：`exploit_verify.verify_cross_identity` 兼容消费
`context["model_prediction"]`（T3 供给的前提判定）。不变式：
缺失/非 dict/prediction != denied ⇒ 与接线前**逐字一致**；模型**只提供前提**，
绝不产出 confirmed；身份 <2 的 blocked 不可被预测顶替；显式参数优先。

**全部离线**：网络层（SafeExploit.auto_exploit / safe_verify_vulnerability /
_verify_candidate_families / 两身份观测）全部换成本地替身，绝不触网、绝不落盘。
"""
import asyncio
import types

from vulnclaw.ai.orchestration.phases import phases_verify as pv
from vulnclaw.core import exploit_verify as ev
from vulnclaw.core.adjudication import build_evidence_package

URL = "http://fixture.local/api/orders/1"
MARK = "OWNER_SECRET_T4"
GENUINE_EXPLOIT = {
    "exploitable": True,
    "method": "three_variant_signal",
    "evidence": "id=1' -> HTTP 500 :: SQL syntax error near ''1''",
    "confidence": 100,
    "signals_hit": ["sql syntax"],
}
DIFFERENTIAL_DEMOTE = {
    "exploitable": True,
    "method": "reflection",
    "evidence": "marker echoed in both variants",
    "differential": {"confirmed": False, "method": "reflection"},
}
MODEL_PREDICTION = {
    "identity": "analyst",
    "resource": "host/path#id",
    "operation": "read",
    "prediction": "denied",
    "basis": [{"step": "observe", "provenance": "observed", "detail": "role=analyst 无 owner 视图"},
              {"step": "policy", "provenance": "operator_asserted", "detail": "PM-114 归属规则"}],
}


# --------------------------------------------------------------------------- 桥1 夹具
def _baseline_comparison():
    """真跑 T1 的构造器（不是手搓 dict）：桥 1 只为「把已经算出来的东西落库」。"""
    return ev.build_baseline_comparison(
        (200, "order 1 :: owner view :: total 42"),
        (500, "order 1 :: SQL syntax error near '1''"),
        (200, "order 1 :: owner view :: total 42"),
        signals=("sql syntax",),
        note="payload 变体触发 500 且命中报错短语",
    )


def _vuln():
    return {"type": "SQL注入", "url": URL, "parameter": "id", "severity": "High",
            "payload": "1'", "evidence": "id=1' -> HTTP 500",
            "curl_command": "curl -s 'http://fixture.local/api/orders/1?id=1%27'"}


class _FakePhase:
    """最小编排器替身：属性/方法与真实 orchestrator 同名同义，零 IO。"""

    def __init__(self, vuln, ai_result=None, exploit_result=None):
        self._pending_verify = [vuln]
        self.findings = []
        self.recorded = []            # 每次 _add_finding 的调用现场快照
        self._finding_keys = set()
        self._max_pending_verify = 8
        self.session = object()
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._collaborator_domain = None
        self._stream_touched_keys = set()
        self.rate_limiter = types.SimpleNamespace(current_qps=9.9)
        self.ai_result = dict(ai_result or {"confirmed": True, "severity": "High",
                                            "votes": ["m1", "m2", "m3"]})
        self.exploit_result = dict(exploit_result or GENUINE_EXPLOIT)

    async def _verify_cross(self, vuln, model_count=3, preferred_model=None):  # noqa: ARG002
        return dict(self.ai_result)

    def _llm_degraded(self):
        return False

    def _should_upgrade_low_info(self, vuln):
        return pv._should_upgrade_low_info(vuln)

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    def _local_rule_verify(self, vuln):  # noqa: ARG002
        return None

    def _funnel_bump(self, *args, **kwargs):  # noqa: ARG002
        return None

    def _add_finding(self, finding, source=""):
        self.recorded.append(dict(finding))
        key = (str(finding.get("url", "")), str(finding.get("type", "")))
        if key not in self._finding_keys:
            self._finding_keys.add(key)
            self.findings.append(finding)


def _wire_phase(monkeypatch, exploit_result):
    """把两条出站/重型依赖换成替身：SafeExploit 与候选族收口点。"""

    async def _fake_exploit(vuln, session):  # noqa: ARG001 - 与 SafeExploit.auto_exploit 同形
        return dict(exploit_result)

    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": False, "method": "fixture_tech"}

    monkeypatch.setattr(pv, "SafeExploit",
                        types.SimpleNamespace(auto_exploit=_fake_exploit))
    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech)


def _run_verify(monkeypatch, exploit_result, vuln=None):
    """真跑 phases_verify._verify_all_findings（全部外部依赖已替身化）。"""
    for flag, val in (("filter_first_verify", False), ("cross_check_enabled", False),
                      ("verify_batch_ai", False), ("verify_evidence_pack", False),
                      ("verify_probe_before_ai", False),
                      ("candidate_family_verification", False)):
        monkeypatch.setattr(pv.settings, flag, val, raising=False)
    _wire_phase(monkeypatch, exploit_result)
    phase = _FakePhase(vuln or _vuln(), exploit_result=exploit_result)
    asyncio.run(pv._verify_all_findings(phase))
    return phase


# --------------------------------------------------------------- 桥1 用例 1
def test_bridge1_genuine_branch_finding_carries_baseline_comparison(monkeypatch):
    """实锤分支（_add_finding 落库）⇒ finding 带三变体差分证据，且与 exploit_result 同源。"""
    bc = _baseline_comparison()
    res = dict(GENUINE_EXPLOIT, baseline_comparison=bc)
    phase = _run_verify(monkeypatch, res)

    finding = phase.findings[0]
    assert finding["baseline_comparison"] == bc
    assert finding["baseline_comparison"]["payload"]["status"] == 500
    assert finding["baseline_comparison"]["signals"] == ["sql syntax"]
    assert set(ev.BASELINE_COMPARISON_FIELDS) == set(finding["baseline_comparison"])
    # 证据包视角：这一项不再是 missing（桥 1 的直接收益）
    pkg = build_evidence_package(finding)
    assert "baseline_comparison" not in pkg["missing"]
    assert "baseline_comparison" in pkg["evidence"]


# --------------------------------------------------------------- 桥1 用例 2（最关键）
def test_bridge1_demoted_branch_finding_carries_baseline_comparison(monkeypatch):
    """差分降级分支同样带证据 —— 降级的 finding 才是最需要「为何降级」证据的那些。"""
    bc = _baseline_comparison()
    res = dict(DIFFERENTIAL_DEMOTE, baseline_comparison=bc)
    phase = _run_verify(monkeypatch, res)

    assert len(phase.recorded) >= 1
    first = phase.recorded[0]                     # 降级分支那次 _add_finding（先于通用落库）
    assert first["baseline_comparison"] == bc
    assert first["ai_verdict"].startswith("待人工复核（三变体差分级为疑似")
    assert first["differential_method"] == "reflection"
    # 通用落库那次（同一条 finding 的第二次 _add_finding）也带
    assert phase.recorded[-1]["baseline_comparison"] == bc
    assert phase.findings[0]["baseline_comparison"] == bc
    assert "baseline_comparison" not in build_evidence_package(phase.findings[0])["missing"]


# --------------------------------------------------------------- 桥1 用例 3
def test_bridge1_absent_key_leaves_field_unset(monkeypatch):
    """exploit_result 没有该键 ⇒ finding **不含**该键（不是空 dict）：诚实语义不可破坏。"""
    for res in (dict(GENUINE_EXPLOIT), dict(DIFFERENTIAL_DEMOTE)):
        phase = _run_verify(monkeypatch, res)
        assert phase.findings, res
        for snap in phase.recorded:
            assert "baseline_comparison" not in snap, res
        assert "baseline_comparison" not in phase.findings[0]
        # 缺证据 ⇒ 证据包如实把它列进 missing（不是"假装有"）
        assert "baseline_comparison" in build_evidence_package(phase.findings[0])["missing"]


# --------------------------------------------------------------- 桥1 用例 4
def test_bridge1_existing_per_key_copies_unchanged(monkeypatch):
    """既有逐键拷贝语义未变（exploited/exploit_*/repro_*/verify_elapsed_ms/verdict 口径）。"""
    res = dict(GENUINE_EXPLOIT, baseline_comparison=_baseline_comparison())
    phase = _run_verify(monkeypatch, res)
    f = phase.findings[0]

    assert f["exploited"] is True
    assert f["exploit_method"] == "three_variant_signal"
    assert f["exploit_evidence"] == res["evidence"]
    assert f["reproduced"] is True
    assert f["repro_evidence"] == res["evidence"]
    assert f["repro_command"] == "curl -s 'http://fixture.local/api/orders/1?id=1%27'"
    assert f["repro_result"] == "three_variant_signal"
    assert isinstance(f["verify_elapsed_ms"], int) and f["verify_elapsed_ms"] >= 0
    assert f["votes"] == ["m1", "m2", "m3"]
    assert (f["severity"], f["confidence"]) == ("High", "高")   # 通用落库口径未变
    # 新增键不影响既有键：去掉它（与计时字段），其余字段完全一致
    _volatile = ("baseline_comparison", "verify_elapsed_ms")
    without_bc = {k: v for k, v in f.items() if k not in _volatile}
    phase2 = _run_verify(monkeypatch, dict(GENUINE_EXPLOIT))
    assert without_bc == {k: v for k, v in phase2.findings[0].items()
                          if k not in _volatile}


# --------------------------------------------------------------------------- 桥2 夹具
def _identity(label):
    return {"session": object(), "role": label}


def _cross_ctx(**over):
    ctx = {"role_sessions": [_identity("owner"), _identity("analyst")],
           "protected_markers": [MARK],
           "observations": [(200, "order 1 :: owner view :: total 42"),
                            (200, "order 1 :: " + MARK + " :: alice@corp.local")]}
    ctx.update(over)
    return ctx


def _cross(ctx):
    """真跑 verify_cross_identity（观测预置 ⇒ 零网络）。"""
    return asyncio.run(ev.verify_cross_identity(URL, "id", None, context=ctx))


# --------------------------------------------------------------- 桥2 用例 5
def test_bridge2_absent_or_irrelevant_prediction_is_verbatim_noop():
    """无 / 非 dict / prediction != denied ⇒ 行为与接线前**逐字一致**（含证据键集合）。"""
    ctx = _cross_ctx(observations=[(200, "A" * 400), (200, "B" * 1200)])  # 仅响应差异
    base = _cross(ctx)
    assert base["verdict"] == "inconclusive" and base["execution_state"] == "attempted"
    assert base["reason"].startswith("仅响应差异")
    assert set(base["evidence"]) == {"identities", "url", "status_a", "status_b", "len_a",
                                     "len_b", "divergence", "leaked_markers", "state_changed",
                                     "state_detail"}

    for probe in (None, {}, "denied", {"prediction": "allowed"}, {"prediction": "denied"}):
        probe_ctx = _cross_ctx(observations=[(200, "A" * 400), (200, "B" * 1200)])
        probe_ctx["model_prediction"] = probe
        assert _cross(probe_ctx) == base, probe


# --------------------------------------------------------------- 桥2 用例 6
def test_bridge2_denied_prediction_advances_to_confirmed_with_basis():
    """2 身份 + 受保护标记暴露 + 模型 denied 前提 ⇒ confirmed，且 basis 原样进 evidence。"""
    ctx = _cross_ctx(model_prediction=dict(MODEL_PREDICTION))
    out = _cross(ctx)

    assert out["verdict"] == "confirmed"
    assert out["execution_state"] == "attempted"
    assert out["evidence"]["leaked_markers"] == [MARK]
    assert "受保护数据确实暴露" in out["reason"]      # 结论来自「暴露」这一条，不是模型
    assert out["evidence"]["model_prediction"]["identity"] == "analyst"
    assert out["evidence"]["model_prediction"]["prediction"] == "denied"
    assert out["evidence"]["model_prediction"]["resource"] == "host/path#id"
    assert out["evidence"]["model_prediction"]["basis"] == MODEL_PREDICTION["basis"]
    assert "model_prediction_ignored" not in out["evidence"]
    # 前提被消费 ≠ 结论被模型产出：把暴露条件抽掉，denied 前提仍在 ⇒ 仍不是 confirmed
    ctx_no_leak = _cross_ctx(model_prediction=dict(MODEL_PREDICTION))
    ctx_no_leak["protected_markers"] = ["NOT_PRESENT_ANYWHERE"]
    out2 = _cross(ctx_no_leak)
    assert out2["verdict"] == "inconclusive"
    assert out2["evidence"]["model_prediction"]["basis"] == MODEL_PREDICTION["basis"]


# --------------------------------------------------------------- 桥2 用例 7
def test_bridge2_prediction_cannot_replace_missing_second_identity():
    """只有 1 个身份 + 模型 denied ⇒ **仍 blocked**，且返回与无预测时逐字一致。"""
    one = {"role_sessions": [_identity("owner")]}
    with_mp = dict(one, model_prediction=dict(MODEL_PREDICTION))
    out = _cross(with_mp)

    assert out == _cross(one)                       # 前提顶替不了「多身份不可得」
    assert out["execution_state"] == "blocked"
    assert out["verdict"] == "inconclusive"
    assert "多身份不可得（1 个）" in out["reason"]
    assert out["evidence"] == {"identities": 1, "url": URL}
    assert out["attempts"] == 0


# --------------------------------------------------------------- 桥2 用例 8
def test_bridge2_explicit_contract_params_win_over_model_prediction():
    """显式 requester_role/intended_policy 在场 ⇒ 优先于模型供词（显式允许 ⇒ 不构成越权）。"""
    explicit = {"requester_role": "owner",
                "intended_policy": {"owner": "allow", "analyst": "deny"}}
    ctx = _cross_ctx(**explicit)
    ctx_mp = _cross_ctx(**explicit)
    ctx_mp["model_prediction"] = dict(MODEL_PREDICTION)   # 模型说 analyst 被拒

    out_mp, out_no = _cross(ctx_mp), _cross(ctx)
    assert out_mp["verdict"] == "inconclusive"
    assert "显式允许身份 owner" in out_mp["reason"]        # 判据仍来自显式参数
    assert out_mp["evidence"]["model_prediction_ignored"]
    assert "model_prediction" not in out_mp["evidence"]    # 模型供词没被当成前提消费
    assert out_mp["reason"] == out_no["reason"]            # 判据逐字一致：显式参数完全决定结果
    assert out_mp["execution_state"] == out_no["execution_state"] == "attempted"
    assert out_mp["attempts"] == out_no["attempts"] == 0
    assert {k: v for k, v in out_mp["evidence"].items() if k != "model_prediction_ignored"} \
        == out_no["evidence"]
    # 显式允许在取数之前就 return ⇒ 证据里根本没有观测（更没有模型结论）
    assert set(out_mp["evidence"]) == {"identities", "url", "model_prediction_ignored"}
