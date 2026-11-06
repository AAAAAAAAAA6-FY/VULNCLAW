# -*- coding: utf-8 -*-
"""tests/test_experiment_loop_e2e.py —— 实验闭环端到端（首个真实跑通的证据）

背景（2026-11-07）
----------------
此前实验闭环一条实验都没跑过。本轮逐层打穿 5 道拦截后首次跑通，两条路径都有实证：
  正例（四腿齐备且各自成立） -> supported
  反证（绑定校验失效）       -> falsified / FALSIFY_HIT
funnel 全程：triggered -> inputs_ok -> proposed -> accepted -> executed
              -> observed -> adjudicated

打穿的五道拦截（每层都是真实缺陷）：
1. unknown_family + bundle_id_empty：合法 family 只有 idor/ssrf/upload_exec。
2. action_unimplemented:idor_four_leg_probe：ensure_executor_actions 全仓零调用点。
3. OBSERVATION_ERROR：fn 返回 observations=[]，台账要求 obligation_id+outcome。
4. CONTEXT_MISMATCH（一）：两套身份摘要算法不一致。
5. CONTEXT_MISMATCH（二）：expected_identity_by_obligation 未透传 ——
   idor 四腿是三个不同身份，单一 identity_digest 校验必然不匹配。
"""

import tempfile

import vulnclaw.core.hypothesis as hyp
from vulnclaw.ai.v100.experiment_loop import CandidateExperiment, ExperimentLoop
from vulnclaw.core.idor_four_leg import (
    LEG_ANON_READ, LEG_HIGH_WRITE_OWN, LEG_LOW_WRITE_HIGH, LEG_LOW_WRITE_OWN,
)

_MARKERS = {"secret_marker": "PRIVATE_X"}


def _legs(low_own: int, low_high: int):
    return [
        {"leg": LEG_ANON_READ, "identity": "anon", "identity_kind": "anon",
         "resource_id": "42", "status": 200, "body": "PRIVATE_X data",
         "markers": _MARKERS},
        {"leg": LEG_LOW_WRITE_OWN, "identity": "low1", "identity_kind": "low",
         "resource_id": "42", "status": low_own,
         "body": "denied" if low_own == 403 else "V1 accepted",
         "echo_value": "V1"},
        {"leg": LEG_HIGH_WRITE_OWN, "identity": "high", "identity_kind": "high",
         "resource_id": "42", "resource_owner": "high", "owner_source": "declared",
         "status": 200, "body": "V1 accepted", "echo_value": "V1"},
        {"leg": LEG_LOW_WRITE_HIGH, "identity": "low2", "identity_kind": "low",
         "resource_id": "42", "resource_owner": "high", "owner_source": "declared",
         "status": low_high,
         "body": "denied" if low_high == 403 else "V2 accepted",
         "echo_value": "V2"},
    ]


def _expected_by_obligation():
    """按义务声明期望身份（口径与 observations_from_idor_legs 内部一致）。

    hypothesis.py:289 明确要求多身份族必须用按义务声明，
    单一 identity_digest 会把合法取证判成 CONTEXT_MISMATCH。
    """
    return {
        "anon_read_private": hyp._sha256("identity:anon"),
        "low_write_own_rejected": hyp._sha256("identity:low1"),
        "high_write_own_allowed": hyp._sha256("identity:high"),
        "low_write_high_rejected": hyp._sha256("identity:low2"),
    }


def _run(low_own: int, low_high: int, claim: str, with_identity: bool = True):
    led = tempfile.mkdtemp()
    loop = ExperimentLoop(ledger_dir=led, force_enabled=True, max_specs=2)
    kw = {}
    if with_identity:
        kw["expected_identity_by_obligation"] = _expected_by_obligation()
    cand = CandidateExperiment(
        family="idor", claim=claim,
        alternatives=["绑定校验有效", "资源公开可读"],
        target="http://127.0.0.1:8091/idor/profile/42",
        action_ref="idor_four_leg_probe", bundle_id="b1",
        typed_arguments={
            "base_url": "http://127.0.0.1:8091", "resource_path": "/idor/profile/42",
            "session_anon": "a", "session_low": "l", "session_high": "h",
            "payload_marker": "m", "legs": _legs(low_own, low_high),
        },
        preconditions=[], budget={"max_requests": 5},
        competing_explanations=["绑定校验有效", "资源公开可读"],
        **kw
    )
    return loop, loop.run_candidate(cand)


def test_positive_path_reaches_supported():
    """核心实证：四腿齐备且各自成立 => verdict=supported。"""
    loop, res = _run(403, 403, "匿名可读到私有资源 42")
    assert res.status == "adjudicated"
    assert res.verdict == "supported", f"实测 {res.verdict}/{res.reason_code}"


def test_counter_evidence_falsifies():
    """反证优先：绑定校验失效（低权写高权成功）=> falsified。"""
    loop, res = _run(200, 200, "绑定有效（低权写高权应被拒）")
    assert res.status == "adjudicated"
    assert res.verdict == "falsified", f"实测 {res.verdict}/{res.reason_code}"
    assert res.reason_code == "FALSIFY_HIT"


def test_funnel_reaches_all_stages():
    """漏斗七级必须全部走通（此前从未走到 observed/adjudicated）。"""
    loop, _ = _run(403, 403, "匿名可读到私有资源 42")
    for stage in ("triggered", "inputs_ok", "proposed", "accepted",
                  "executed", "observed", "adjudicated"):
        assert loop.funnel.get(stage, 0) >= 1, f"漏斗停在 {stage} 之前：{loop.funnel}"


def test_without_expected_identity_is_context_mismatch():
    """没按义务声明期望身份 => 多身份族必然 CONTEXT_MISMATCH（这是设计）。

    hypothesis.py:289 明确要求多身份族用按义务声明。
    本用例固化它，防止有人为了让它跑通而弱化这道闸。
    """
    loop, res = _run(403, 403, "匿名可读到私有资源 42", with_identity=False)
    assert res.verdict != "supported", "缺按义务声明时不得判 supported"
    assert res.reason_code == "CONTEXT_MISMATCH"
