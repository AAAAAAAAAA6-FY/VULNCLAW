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
from vulnclaw.ai.orchestration.experiment_loop import CandidateExperiment, ExperimentLoop
from vulnclaw.core.idor_four_leg import (
    LEG_ANON_READ, LEG_HIGH_WRITE_OWN, LEG_LOW_WRITE_HIGH, LEG_LOW_WRITE_OWN,
)

_MARKERS = {"secret_marker": "PRIVATE_X"}


import pytest


@pytest.fixture(autouse=True)
def _isolate_globals():
    """隔离全局注册表 —— 实测与 test_experiment_loop_guards 同批跑时会假红。

    `ACTION_REGISTRY` 是全局可变状态：前序用例可能把动作 fn 替换掉，
    导致本文件的实验在别人的实现上跑（以前一种形态表现为假红）。
    处理：每个用例前后都重置到"登记 + 补实现"的干净态。
    """
    from vulnclaw.ai.orchestration.experiment_loop import (
        ensure_default_actions,
        ensure_executor_actions,
    )
    from vulnclaw.core.experiment_spec import ACTION_REGISTRY

    ACTION_REGISTRY.clear()
    ensure_default_actions()
    ensure_executor_actions(None)
    yield
    ACTION_REGISTRY.clear()
    ensure_default_actions()
    ensure_executor_actions(None)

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


# ---------------------------------------------------------------------------
# 生产路径接线 + 四腿判据的**真实约束**（2026-11-07 补）
# ---------------------------------------------------------------------------
# 打穿闭环时踩到的三条判据约束，都不是缺陷而是**正确设计**：
#   ① `resource_owner == identity` ⇒ 判"拒绝原因不是归属越界"（②/④ 都会中招）
#   ② ②/④ 必须**同一个低权身份**（不同身份 = 缺同族一致对照）
#   ③ ②③ 必须同一资源 id；④ 必须是**另一个** id（否则 ④ 是 ② 的重放）
# 为让它跑通而放宽这三条 = 伪造证据。故本文件把它们**正面固化**。


def _legs_strict(*, low_own_status: int = 403, low_high_status: int = 403,
                 low_owner: str = "low_owner", low_id: str = "42",
                 high_id_own: str = "42", high_id_high: str = "99"):
    """符合全部判据约束的四腿（生产路径应产出的形态）。"""
    from vulnclaw.core.idor_four_leg import LegObservation

    return [
        LegObservation(LEG_ANON_READ, identity="anon", identity_kind="anon",
                       resource_id="42", status=200, body="PRIVATE_X data",
                       markers=_MARKERS),
        # ② 写低权**可见**资源（owner 与 requester 必须不同）
        LegObservation(LEG_LOW_WRITE_OWN, identity="low1", identity_kind="low",
                       resource_id=low_id, resource_owner=low_owner,
                       owner_source="declared", status=low_own_status,
                       body="denied" if low_own_status == 403 else "V1 accepted",
                       echo_value="V1"),
        # ③ 高权写**同一** id
        LegObservation(LEG_HIGH_WRITE_OWN, identity="high", identity_kind="high",
                       resource_id=high_id_own, resource_owner="high",
                       owner_source="declared", status=200, body="V1 accepted",
                       echo_value="V1"),
        # ④ 同一个低权身份，写**另一个**高权拥有的 id
        LegObservation(LEG_LOW_WRITE_HIGH, identity="low1", identity_kind="low",
                       resource_id=high_id_high, resource_owner="high",
                       owner_source="declared", status=low_high_status,
                       body="denied" if low_high_status == 403 else "V2 accepted",
                       echo_value="V2"),
    ]


def test_four_legs_strict_form_is_reportable():
    """符合全部约束的形态 => reportable=True（生产路径应产出这样）。"""
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    ev = evaluate_four_legs(_legs_strict())
    assert ev.reportable is True, f"missing={ev.missing_legs}"
    assert not ev.missing_legs


def test_owner_equal_requester_is_rejected_by_design():
    """**判据正确性**：② 被拒的资源若归属请求者自己 ⇒ 不算归属越界。

    这条钉住"不能为了让四腿齐备而伪造 owner"。
    """
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    bad = _legs_strict()
    # 把 ② 的 owner 改成与 requester 相同
    bad[1] = bad[1].__class__(
        bad[1].leg, identity=bad[1].identity, identity_kind=bad[1].identity_kind,
        resource_id=bad[1].resource_id, resource_owner=bad[1].identity,
        owner_source="declared", status=bad[1].status, body=bad[1].body,
        echo_value=bad[1].echo_value)
    ev = evaluate_four_legs(bad)
    assert ev.reportable is False
    assert "low_write_own" in ev.missing_legs


def test_same_identity_kind_is_valid_family_control():
    """**判据口径核实**：同族对照看的是 `identity_kind`，不是身份字符串本身。

    两个**不同的低权用户**（identity_kind 都是 "low"）构成合法同族对照 ——
    因为判别的是"资源归属"而不是"身份等级"（见 idor_four_leg.py:531-534 注释）。

    ⚠️ 这条是我写测试时**先假设错了**：原以为 ②/④ 必须是同一个用户，
    实测判据（`kind_own != kind_high` 才违规）证明不同低权用户也合法。
    保留此用例，防止以后有人把口径改成"必须同一用户"（那会误杀真实取证）。
    """
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    ok = _legs_strict()
    ok[3] = ok[3].__class__(
        ok[3].leg, identity="low2", identity_kind="low",
        resource_id=ok[3].resource_id, resource_owner="high",
        owner_source="declared", status=ok[3].status, body=ok[3].body,
        echo_value=ok[3].echo_value)
    ev = evaluate_four_legs(ok)
    assert ev.reportable is True, "两个不同低权用户应构成合法同族对照"


def test_anon_or_high_kind_for_leg_four_is_rejected():
    """**真正会被拒的形态**：④ 用 anon 或 high 身份类别（必须是低权）。"""
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    for bad_kind in ("anon", "high"):
        bad = _legs_strict()
        bad[3] = bad[3].__class__(
            bad[3].leg, identity=f"{bad_kind}_user", identity_kind=bad_kind,
            resource_id=bad[3].resource_id, resource_owner="high",
            owner_source="declared", status=bad[3].status, body=bad[3].body,
            echo_value=bad[3].echo_value)
        ev = evaluate_four_legs(bad)
        assert ev.reportable is False, f"④ 用 {bad_kind} 类别必须被拒"
        assert "low_write_high" in ev.missing_legs
