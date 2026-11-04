# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""IDOR 最小闭环**端到端**（Astra 第一步建议）。

链路：真实四腿观测 → `idor_four_leg.evaluate_four_legs`（权威判定，已接线）
      → `hypothesis.observations_from_idor_legs`（只搬运结论，**不重建判据**）
      → `hypothesis.evaluate`（可重放评估）

为什么这条测试重要：
  · 它证明了"福尔摩斯那块"**能真跑**，而不只是有个模块；
  · 桥接函数刻意不重新判定 —— 若在此另写一套"被拒/成功"逻辑，
    就会形成两套判据，正是 astra 反复警告的自欺来源。

RED 场景（必须被打回）：
  ① 缺第 ④ 条阴性对照 ⇒ 不得 supported（idor_four_leg 本身就判 candidate_only）
  ② 第 ④ 条"没拿到响应"（status=0）⇒ indeterminate，**不是** falsified
  ③ 状态污染（观测初态与 attempt 声明不一致）⇒ CONTEXT_MISMATCH
"""
import pytest

from vulnclaw.core.hypothesis import (
    IDOR_OBLIGATIONS,
    Controlability,
    HypothesisStatus,
    Outcome,
    PredicateSpec,
    begin_test,
    declare,
    evaluate,
    observations_from_idor_legs,
    propose,
)

import tests.test_idor_four_leg as F  # 复用既有 fixture（不重造腿数据）

BUNDLE = "bundle-idor-1"
ENV = "env-idor"
STATE = "state-clean"

_SUPPORT = PredicateSpec(predicate_id="idor_v1", version="1",
                         required_obligations=IDOR_OBLIGATIONS,
                         input_schema_digest="sch-1", code_digest="code-1")
_FALSIFY = PredicateSpec(predicate_id="idor_falsify_v1", version="1",
                         required_obligations=(), input_schema_digest="sch-1",
                         code_digest="code-1")


def make_hypothesis() -> "object":
    h = propose(
        scope={"target": "http://t", "endpoint": "/api/order/{id}",
               "identity": "anon", "object": "order-42"},
        claim="匿名身份可读取私有对象；且权限分层在归属边界上不成立",
        alternatives=("对象原本就是共享的", "缓存返回了公共内容",
                      "登录页伪装成成功响应"),
        support_predicate=_SUPPORT, falsify_predicate=_FALSIFY,
        required_obligations=IDOR_OBLIGATIONS,
        controlability=Controlability.CONTROLLED.value,
    )
    return declare(h)


def bridge(legs, *, attempt_id, env=ENV, state=STATE):
    """四腿 → 权威判定 → 投影成 Observation。"""
    verdict = F.evaluate_four_legs(legs)
    summary = dict(getattr(verdict, "legs", {}) or {})
    obs = observations_from_idor_legs(
        legs, summary, attempt_id=attempt_id, execution_bundle_id=BUNDLE,
        run_id="run-1", environment_digest=env, target_state_before=state)
    return verdict, obs


# ============================================================
# 正对照：四条腿齐备 ⇒ supported
# ============================================================
def test_full_four_legs_reaches_supported():
    h = make_hypothesis()
    h, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                            environment_digest=ENV, target_state_before=STATE)
    legs = [F._anon_read(), F._low_write_own(), F._high_write_own(),
            F._low_write_high()]
    idor_verdict, obs = bridge(legs, attempt_id=attempt.attempt_id)

    # ① 权威判定本身必须可报（否则说明 fixture 不再有效，守卫失去意义）
    assert bool(getattr(idor_verdict, "reportable", False)), (
        "四条腿齐备时 idor_four_leg 必须判可报；否则本测试的前提不成立")

    # ② 投影出四条观测，且全部 pass
    assert len(obs) == 4
    assert {o.outcome for o in obs} == {Outcome.PASS.value}

    # ③ 假设台账评估 ⇒ supported
    v = evaluate(h, attempt, obs)
    assert v.verdict == HypothesisStatus.SUPPORTED.value, v.reason
    assert v.missing_obligations == ()
    assert v.support_count == 4


# ============================================================
# RED ①：缺第 ④ 条阴性对照 ⇒ 不得 supported
# ============================================================
def test_missing_negative_leg_cannot_support():
    h = make_hypothesis()
    h, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                            environment_digest=ENV, target_state_before=STATE)
    legs = [F._anon_read(), F._low_write_own(), F._high_write_own()]
    idor_verdict, obs = bridge(legs, attempt_id=attempt.attempt_id)

    assert not bool(getattr(idor_verdict, "reportable", False)), (
        "缺第 ④ 条时 idor_four_leg 必须只记候选")
    assert len(obs) == 3, "缺失的腿不得凭空造出观测"

    v = evaluate(h, attempt, obs)
    assert v.verdict == HypothesisStatus.INDETERMINATE.value
    assert "low_write_high_rejected" in v.missing_obligations


# ============================================================
# RED ②：阴性对照"没拿到响应" ⇒ indeterminate，**不是** falsified
# ============================================================
def test_negative_leg_without_response_is_indeterminate():
    h = make_hypothesis()
    h, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                            environment_digest=ENV, target_state_before=STATE)

    from vulnclaw.core.idor_four_leg import LegObservation, LEG_LOW_WRITE_HIGH

    dead = LegObservation(leg=LEG_LOW_WRITE_HIGH, identity="low_user",
                          identity_kind="low", resource_id="r2",
                          resource_owner="high_user", owner_source="declared",
                          status=0, body="")
    legs = [F._anon_read(), F._low_write_own(), F._high_write_own(), dead]
    _idor_verdict, obs = bridge(legs, attempt_id=attempt.attempt_id)

    errored = [o for o in obs if o.outcome == Outcome.ERROR.value]
    assert errored, "status=0 的腿必须投影成 error（不是 pass 也不是 fail）"

    v = evaluate(h, attempt, obs)
    assert v.verdict == HypothesisStatus.INDETERMINATE.value
    assert v.reason_code == "OBSERVATION_ERROR"
    assert v.verdict != HypothesisStatus.FALSIFIED.value, (
        "对照没执行成功 ≠ 命题被推翻")


# ============================================================
# RED ③：状态污染 ⇒ CONTEXT_MISMATCH
# ============================================================
def test_polluted_state_is_rejected_end_to_end():
    h = make_hypothesis()
    h, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                            environment_digest=ENV, target_state_before=STATE)
    legs = [F._anon_read(), F._low_write_own(), F._high_write_own(),
            F._low_write_high()]
    # 假装这批观测来自**已被污染**的初态（与 attempt 声明的 state-clean 不一致）
    _idor_verdict, obs = bridge(legs, attempt_id=attempt.attempt_id,
                                state="state-POLLUTED")
    v = evaluate(h, attempt, obs)
    assert v.verdict == HypothesisStatus.INDETERMINATE.value
    assert v.reason_code == "CONTEXT_MISMATCH"


# ============================================================
# 桥接自检：不得制造第二套判据
# ============================================================
class TestBridgeDoesNotRecreateJudgement:
    def test_bridge_mirrors_authoritative_verdict(self):
        """投影的 outcome 必须与 idor_four_leg 的 satisfied 一致（不得另判）。"""
        legs = [F._anon_read(), F._low_write_own(), F._high_write_own(),
                F._low_write_high()]
        idor_verdict, obs = bridge(legs, attempt_id="a-x")
        summary = dict(getattr(idor_verdict, "legs", {}) or {})
        from vulnclaw.core.hypothesis import LEG_TO_OBLIGATION

        for leg_name, obligation in LEG_TO_OBLIGATION.items():
            info = dict(summary.get(leg_name) or {})
            matched = [o for o in obs if o.obligation_id == obligation]
            assert len(matched) <= 1
            if not matched:
                continue
            assert matched[0].outcome == (
                Outcome.PASS.value if info.get("satisfied")
                else Outcome.FAIL.value)

    def test_bridge_produces_raw_only(self):
        """四腿是真实执行观测 ⇒ 投影必须是 RAW（不得降级为 derived）。"""
        legs = [F._anon_read(), F._low_write_own(), F._high_write_own(),
                F._low_write_high()]
        _v, obs = bridge(legs, attempt_id="a-x")
        assert all(o.provenance_kind == "raw" for o in obs)

    def test_bridge_missing_leg_creates_no_observation(self):
        """缺腿不得凭空补一条观测（否则 missing 会被掩盖）。"""
        legs = [F._anon_read()]
        _v, obs = bridge(legs, attempt_id="a-x")
        assert len(obs) == 1
        assert {o.obligation_id for o in obs} == {"anon_read_private"}
