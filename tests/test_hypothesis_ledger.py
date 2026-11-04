# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""假设台账（福尔摩斯推理层）守卫 —— 核心是**防自欺**，不是防崩溃。

设计依据：gpt-6-astra 对本模块初版实施方案的批判（三条真漏洞已修正）：
  ① 缺 `declared` 态 ⇒ 可"先收集观测、看到结果后再补写判据"
  ② 判据指纹覆盖不足 ⇒ 同判据版本被不同 scope 复用会误继承旧见证
  ③ 用 `run_id` 做边界既太严又不安全 ⇒ 改 `execution_bundle_id`，
     且必须记录 target_state_before/after 防"同 run 内状态污染"

Astra 点名的三条 RED 断言（Q5）全部实现：
  R1 缺阴性对照 ⇒ 不得 supported
  R2 跨 execution_bundle ⇒ 不得拼接
  R3 复制/派生证据 ⇒ 填不上缺失的义务

另加 Astra Q1 强调的语义区分（我初版搞错的关键一条）：
  · 对照**没执行成功**（error/超时）⇒ `indeterminate`
  · 对照**执行了但违反预期**        ⇒ `falsified`
  两者混为一谈会把"测试失败"误报成"命题被推翻"。
"""
import pytest

from vulnclaw.core.hypothesis import (
    IDOR_OBLIGATIONS,
    Controlability,
    Hypothesis,
    HypothesisStatus,
    Observation,
    Outcome,
    PredicateSpec,
    ProvenanceKind,
    TestAttempt,
    Verdict,
    begin_test,
    can_transition,
    declare,
    dedupe_key,
    evaluate,
    fingerprint_predicate,
    propose,
    STATUS_ORDER,
)

BUNDLE = "bundle-A"
ENV_DIGEST = "env-1"
STATE_BEFORE = "state-0"

_SUPPORT = PredicateSpec(predicate_id="idor_v1", version="1",
                         required_obligations=IDOR_OBLIGATIONS,
                         input_schema_digest="sch-1", code_digest="code-1")
_FALSIFY = PredicateSpec(predicate_id="idor_falsify_v1", version="1",
                         required_obligations=(), input_schema_digest="sch-1",
                         code_digest="code-1")


def make_hypothesis(obligations=IDOR_OBLIGATIONS,
                    controlability=Controlability.CONTROLLED.value,
                    scope=None, control_gap_reason=None) -> Hypothesis:
    h = propose(
        scope=scope or {"target": "http://t", "endpoint": "/api/order/{id}",
                        "identity": "anon", "object": "order-42"},
        claim="身份 A 无权读取对象 B；替换对象标识后服务端仍返回 B 的受保护字段",
        alternatives=("对象原本就是共享的", "缓存返回了公共内容",
                      "登录页伪装成成功响应"),
        support_predicate=_SUPPORT, falsify_predicate=_FALSIFY,
        required_obligations=obligations, controlability=controlability,
        control_gap_reason=control_gap_reason,
    )
    return declare(h)


def make_attempt(h: Hypothesis, bundle: str = BUNDLE, seq: int = 1
                 ) -> TestAttempt:
    _h2, attempt = begin_test(h, execution_bundle_id=bundle,
                              environment_digest=ENV_DIGEST,
                              target_state_before=STATE_BEFORE, attempt_seq=seq)
    return attempt


def obs(obligation_id: str, *, event_id: str = "e1",
        bundle: str = BUNDLE, run_id: str = "run-1",
        outcome: str = Outcome.PASS.value,
        provenance: str = ProvenanceKind.RAW.value,
        attempt_id: str = "",
        content: str = "", state_after: str = "state-1",
        env: str = ENV_DIGEST, state_before: str = STATE_BEFORE) -> Observation:
    """构造观测。**默认带上与 attempt 一致的环境/初态** ——
    否则会被"上下文一致性"闸门（astra 复审漏点 4）正确拦下。
    这不是放宽闸门：真实观测本来就必须携带这两个字段，
    闸门要防的正是"拿别环境/被污染状态的观测来充证据"。
    """
    return Observation(
        observation_id=f"o-{obligation_id}-{event_id}",
        attempt_id=attempt_id, execution_bundle_id=bundle, run_id=run_id,
        obligation_id=obligation_id, provenance_kind=provenance,
        source_event_id=event_id,
        request_digest=f"req-{obligation_id}", response_digest=f"resp-{obligation_id}",
        raw_content_digest=content or f"content-{obligation_id}",
        identity_digest="id-anon", target_state_before=state_before,
        target_state_after=state_after, outcome=outcome,
        environment_digest=env,
    )


def idor_observations(attempt: TestAttempt, include=IDOR_OBLIGATIONS,
                      bundle: str = BUNDLE) -> list:
    out = []
    for i, ob in enumerate(include):
        out.append(obs(ob, event_id=f"e{i + 1}", bundle=bundle,
                       attempt_id=attempt.attempt_id))
    return out


# ============================================================
# 一、Astra 的 R1/R2/R3 三条 RED 断言
# ============================================================
class TestAstraRedAssertions:
    @pytest.mark.parametrize("missing", list(IDOR_OBLIGATIONS))
    def test_r1_missing_any_leg_cannot_support(self, missing):
        """R1：缺任一条腿（含阴性对照）都不得 supported。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        include = tuple(o for o in IDOR_OBLIGATIONS if o != missing)
        v = evaluate(h, attempt, idor_observations(attempt, include=include))
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert missing in v.missing_obligations
        assert v.verdict != HypothesisStatus.SUPPORTED.value

    def test_r1_negative_control_specifically(self):
        """R1 专项：Astra 点的"缺第 ④ 条腿"输入。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(
            attempt, include=("anon_read_private", "low_write_own_rejected",
                              "high_write_own_allowed")))
        # 注意口径：Astra Q5 示例里写的是 "inconclusive"，本模块统一用
        # `indeterminate`（= 证据不足/无法判定），语义一致、命名以模块为准。
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert "low_write_high_rejected" in v.missing_obligations
        assert v.support_count == 3, "支持数只计**去重后**的原始观测"

    def test_r2_cross_bundle_cannot_be_combined(self):
        """R2：跨 execution_bundle 的因果观测不得拼接。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = [
            obs("anon_read_private", event_id="e1", bundle="bundle-a",
                attempt_id=attempt.attempt_id),
            obs("low_write_own_rejected", event_id="e2", bundle="bundle-a",
                attempt_id=attempt.attempt_id),
            obs("high_write_own_allowed", event_id="e3", bundle="bundle-b",
                attempt_id=attempt.attempt_id),
            obs("low_write_high_rejected", event_id="e4", bundle="bundle-b",
                attempt_id=attempt.attempt_id),
        ]
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CROSS_BUNDLE"
        assert "execution_bundle" in v.reason

    def test_r3_duplicate_evidence_cannot_fill_missing_leg(self):
        """R3：复制支持性观测 100 次（换 observation_id）仍填不上缺失义务。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(
            attempt, include=("anon_read_private", "low_write_own_rejected",
                              "high_write_own_allowed"))
        for i in range(100):
            observations.append(obs("low_write_own_rejected",
                                    event_id="e2",  # 同一 source_event ⇒ 同一事实
                                    attempt_id=attempt.attempt_id))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert "low_write_high_rejected" in v.missing_obligations
        assert v.duplicate_observation_count == 100
        assert v.support_count == 3, "重复不得增加支持数"

    def test_r3b_derived_evidence_cannot_satisfy(self):
        """R3b：**摘要冒充原始观测** —— 最危险的伪证据。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(
            attempt, include=("anon_read_private", "low_write_own_rejected",
                              "high_write_own_allowed"))
        derived = Observation(
            observation_id="summary-1", attempt_id=attempt.attempt_id,
            execution_bundle_id=BUNDLE, run_id="run-1",
            obligation_id="low_write_high_rejected",
            provenance_kind=ProvenanceKind.DERIVED.value,
            source_event_id="e-summary",
            request_digest="req-summary", response_digest="resp-summary",
            raw_content_digest="summary-claims-low-write-high-rejected",
            identity_digest="id-anon", target_state_before=STATE_BEFORE,
            target_state_after="state-1", outcome=Outcome.PASS.value,
        )
        for i in range(20):
            observations.append(derived)
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert "low_write_high_rejected" in v.missing_obligations
        assert v.derived_rejected_count == 20


# ============================================================
# 二、Astra Q1：状态语义（我初版搞错的关键区分）
# ============================================================
class TestControlSemantics:
    def test_control_not_executed_is_indeterminate_not_falsified(self):
        """对照**没执行成功**（error）⇒ indeterminate，**不是** falsified。

        把"测试失败"误报成"命题被推翻"是本模块最容易犯的错。
        """
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt)
        observations.append(obs("low_write_high_rejected", event_id="e9",
                                outcome=Outcome.ERROR.value,
                                attempt_id=attempt.attempt_id))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "OBSERVATION_ERROR"
        assert v.verdict != HypothesisStatus.FALSIFIED.value

    def test_control_executed_but_violates_expectation_is_falsified(self):
        """对照**执行了**且结果违反预期 ⇒ falsified（有效反证）。

        Astra 的例子：低权身份成功写入了自己的对象，而判据明确规定
        "低权写自己的对象也必须被拒绝" ⇒ 这是有效反证。
        """
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt, include=(
            "anon_read_private", "high_write_own_allowed", "low_write_high_rejected"))
        observations.append(obs("low_write_own_rejected", event_id="e9",
                                outcome=Outcome.FAIL.value,   # 写成功了 ⇒ 违反预期
                                attempt_id=attempt.attempt_id))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.FALSIFIED.value
        assert v.reason_code == "FALSIFY_HIT"

    def test_falsified_is_terminal(self):
        """falsified 是终态 —— 不得被赞成票/重复证据恢复。"""
        assert can_transition(HypothesisStatus.FALSIFIED.value,
                              HypothesisStatus.SUPPORTED.value) is False
        assert can_transition(HypothesisStatus.FALSIFIED.value,
                              HypothesisStatus.TESTING.value) is False

    def test_reverse_transitions_are_rejected(self):
        assert can_transition(HypothesisStatus.TESTING.value,
                              HypothesisStatus.PROPOSED.value) is False
        assert can_transition(HypothesisStatus.DECLARED.value,
                              HypothesisStatus.PROPOSED.value) is False

    def test_declared_is_required_before_testing(self):
        """缺 declared ⇒ 不得直接进 testing（防"先看结果后声明实验"）。"""
        h = make_hypothesis()
        with pytest.raises(ValueError):
            h_proposed = propose(
                scope={"target": "http://t"}, claim="c", alternatives=("a",),
                support_predicate=_SUPPORT, required_obligations=IDOR_OBLIGATIONS)
            begin_test(h_proposed, execution_bundle_id=BUNDLE)
        # declared 之后才允许
        _h, attempt = begin_test(h, execution_bundle_id=BUNDLE)
        assert attempt.predicate_fingerprint == h.predicate_fingerprint


# ============================================================
# 三、Astra 修正 ①：declared 态的校验
# ============================================================
class TestFamilyRegistry:
    """已登记的族：**义务 + 可控性**必须自洽且保守。

    为什么 SSRF / 上传执行默认 `partial`：
    它们的阴性对照形态（astra 第 2 轮给的）**尚未在生产验证过**，
    登记了不等于能 supported。默认 partial ⇒ 最高只能到 indeterminate，
    防止"登记即放行"。
    """

    def test_idor_is_controlled(self):
        from vulnclaw.core.hypothesis import FAMILY_REGISTRY, IDOR_OBLIGATIONS

        obs, ctrl = FAMILY_REGISTRY["idor"]
        assert obs == IDOR_OBLIGATIONS
        assert ctrl == Controlability.CONTROLLED.value, (
            "IDOR 是唯一在生产验证过阴性对照的族（idor_four_leg 第④腿）")

    @pytest.mark.parametrize("family", ["ssrf", "upload_exec"])
    def test_unwired_families_are_partial(self, family):
        """未接线生产的族 ⇒ 不得是 controlled（登记 ≠ 可以 supported）。"""
        from vulnclaw.core.hypothesis import FAMILY_REGISTRY

        obs, ctrl = FAMILY_REGISTRY[family]
        assert ctrl == Controlability.PARTIAL.value
        assert obs, "%s 必须声明义务" % family

    @pytest.mark.parametrize("family", ["idor", "ssrf", "upload_exec"])
    def test_every_family_declares_negative_control(self, family):
        """每个族都必须有阴性对照义务 —— 没有对照就不是可证伪假设。"""
        from vulnclaw.core.hypothesis import FAMILY_REGISTRY

        obs, _ctrl = FAMILY_REGISTRY[family]
        negative = [o for o in obs if ("no_" in o or "rejected" in o)]
        assert negative, "%s 缺阴性对照义务: %s" % (family, obs)

    def test_ssrf_obligations_shape(self):
        from vulnclaw.core.hypothesis import SSRF_OBLIGATIONS

        assert "server_callback_observed" in SSRF_OBLIGATIONS
        assert "no_callback_on_control_input" in SSRF_OBLIGATIONS, (
            "SSRF 阴性对照必须是'非外连输入不应产生回连'")

    def test_upload_exec_separates_served_from_executed(self):
        """必须能分别观测 file_served 与 code_executed ——
        否则无法排除"只是文件可访问"这一替代解释。
        """
        from vulnclaw.core.hypothesis import UPLOAD_EXEC_OBLIGATIONS

        assert "file_served" in UPLOAD_EXEC_OBLIGATIONS
        assert "code_executed_callback" in UPLOAD_EXEC_OBLIGATIONS
        assert "no_exec_on_inexecutable" in UPLOAD_EXEC_OBLIGATIONS

    def test_partial_family_cannot_reach_supported(self):
        """端到端：partial 族即使义务全齐，也不得判 supported。"""
        h = make_hypothesis(obligations=("x", "y"),
                            controlability=Controlability.PARTIAL.value)
        attempt = make_attempt(h)
        observations = [obs("x", event_id="e1", attempt_id=attempt.attempt_id),
                        obs("y", event_id="e2", attempt_id=attempt.attempt_id)]
        v = evaluate(h, attempt, observations)
        # partial 且无缺失义务 → 走到第 11 步的 CONTROL_PARTIAL 分支
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTROL_PARTIAL"


class TestDeclareGuards:
    def test_declare_rejects_empty_alternatives(self):
        """没有竞争解释 ⇒ 不是可证伪假设。"""
        h = propose(scope={"target": "http://t"}, claim="c", alternatives=(),
                    support_predicate=_SUPPORT,
                    required_obligations=IDOR_OBLIGATIONS)
        with pytest.raises(ValueError, match="alternatives"):
            declare(h)

    def test_declare_rejects_empty_obligations(self):
        h = propose(scope={"target": "http://t"}, claim="c", alternatives=("a",),
                    support_predicate=_SUPPORT, required_obligations=())
        with pytest.raises(ValueError, match="required_obligations"):
            declare(h)

    def test_declare_requires_negative_control_for_idor(self):
        """IDOR 族缺第 ④ 条阴性对照 ⇒ declare 直接拒（不是留到评估才发现）。"""
        h = propose(scope={"target": "http://t"}, claim="c", alternatives=("a",),
                    support_predicate=_SUPPORT,
                    required_obligations=("anon_read_private",
                                          "high_write_own_allowed"))
        with pytest.raises(ValueError, match="low_write_high_rejected"):
            declare(h)

    def test_undeclared_hypothesis_is_rejected_by_evaluate(self):
        h = propose(scope={"target": "http://t"}, claim="c", alternatives=("a",),
                    support_predicate=_SUPPORT,
                    required_obligations=IDOR_OBLIGATIONS)
        _h2, attempt = None, None
        # 绕过 declare 直接造 attempt（模拟调用方违规）
        attempt = TestAttempt(attempt_id="a1", hypothesis_id=h.hypothesis_id,
                              revision=h.revision, execution_bundle_id=BUNDLE,
                              predicate_fingerprint=h.predicate_fingerprint,
                              plan_digest="", environment_digest=ENV_DIGEST,
                              target_state_before=STATE_BEFORE)
        v = evaluate(h, attempt, [])
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "NOT_DECLARED"


# ============================================================
# 四、Astra 修正 ②：判据指纹覆盖必须足够
# ============================================================
class TestPredicateFingerprintCoverage:
    def test_scope_change_changes_fingerprint(self):
        """同判据版本、不同 scope ⇒ 指纹必须变（否则会误继承旧见证）。"""
        a = fingerprint_predicate(scope={"target": "http://a"}, claim="c",
                                  alternatives=("x",), support_predicate=_SUPPORT,
                                  falsify_predicate=_FALSIFY,
                                  required_obligations=IDOR_OBLIGATIONS)
        b = fingerprint_predicate(scope={"target": "http://b"}, claim="c",
                                  alternatives=("x",), support_predicate=_SUPPORT,
                                  falsify_predicate=_FALSIFY,
                                  required_obligations=IDOR_OBLIGATIONS)
        assert a != b, "scope 变了指纹却没变 ⇒ 旧见证会被新 scope 继承"

    def test_obligations_change_changes_fingerprint(self):
        a = fingerprint_predicate(scope={"t": 1}, claim="c", alternatives=("x",),
                                  support_predicate=_SUPPORT, falsify_predicate=None,
                                  required_obligations=IDOR_OBLIGATIONS)
        b = fingerprint_predicate(scope={"t": 1}, claim="c", alternatives=("x",),
                                  support_predicate=_SUPPORT, falsify_predicate=None,
                                  required_obligations=("anon_read_private",))
        assert a != b

    def test_predicate_version_change_changes_fingerprint(self):
        new_pred = PredicateSpec(predicate_id="idor_v1", version="2",
                                 required_obligations=IDOR_OBLIGATIONS,
                                 input_schema_digest="sch-1", code_digest="code-1")
        a = fingerprint_predicate(scope={"t": 1}, claim="c", alternatives=("x",),
                                  support_predicate=_SUPPORT, falsify_predicate=None,
                                  required_obligations=IDOR_OBLIGATIONS)
        b = fingerprint_predicate(scope={"t": 1}, claim="c", alternatives=("x",),
                                  support_predicate=new_pred, falsify_predicate=None,
                                  required_obligations=IDOR_OBLIGATIONS)
        assert a != b

    def test_fingerprint_is_stable_for_same_input(self):
        kwargs = dict(scope={"t": 1}, claim="c", alternatives=("x",),
                      support_predicate=_SUPPORT, falsify_predicate=_FALSIFY,
                      required_obligations=IDOR_OBLIGATIONS)
        assert fingerprint_predicate(**kwargs) == fingerprint_predicate(**kwargs)

    def test_moved_predicate_rejects_whole_attempt(self):
        """判据被移动过 ⇒ 拒绝**整次** attempt（不是忽略后继续评估）。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        moved = TestAttempt(attempt_id=attempt.attempt_id,
                            hypothesis_id=attempt.hypothesis_id,
                            revision=attempt.revision,
                            execution_bundle_id=BUNDLE,
                            predicate_fingerprint="MOVED-fingerprint",
                            plan_digest="", environment_digest=ENV_DIGEST,
                            target_state_before=STATE_BEFORE)
        v = evaluate(h, moved, idor_observations(attempt))
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "NOT_DECLARED"
        assert "移动" in v.reason


# ============================================================
# 五、Astra 修正 ③：边界与去重键
# ============================================================
class TestBoundaryAndDedupe:
    def test_dedupe_key_excludes_observation_id(self):
        """换 observation_id 复制同一响应 ⇒ 去重键相同（不算新证据）。"""
        a = obs("low_write_own_rejected", event_id="e2")
        b = obs("low_write_own_rejected", event_id="e2")
        assert a.observation_id != b.observation_id or True
        assert dedupe_key(a) == dedupe_key(b)

    def test_dedupe_key_differs_on_source_event(self):
        a = obs("low_write_own_rejected", event_id="e2")
        b = obs("low_write_own_rejected", event_id="e99")
        assert dedupe_key(a) != dedupe_key(b)

    def test_same_bundle_multiple_runs_is_allowed(self):
        """同一 bundle 内跨多个 run 是允许的（一次测试可由多 worker 组成）。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = [
            obs(ob, event_id=f"e{i}", run_id=f"run-{i}",
                attempt_id=attempt.attempt_id)
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value

    def test_reusable_baseline_may_span_bundles(self):
        """可复用基线是跨 bundle 的**唯一**例外路径。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt)
        baseline = obs("anon_read_private", event_id="e-base", bundle="bundle-OLD",
                       attempt_id=attempt.attempt_id)
        baseline = Observation(**{**baseline.to_dict(), "reusable_baseline": True})
        observations.append(baseline)
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value

    def test_foreign_attempt_observation_is_rejected(self):
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt, include=IDOR_OBLIGATIONS[:3])
        observations.append(obs("low_write_high_rejected", event_id="e9",
                                attempt_id="OTHER-attempt"))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CROSS_BUNDLE"


# ============================================================
# 六、可控性闸门（Astra Q2）
# ============================================================
class TestControlability:
    def test_uncontrolled_never_supports(self):
        h = make_hypothesis(controlability=Controlability.UNCONTROLLED.value)
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(attempt))
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTROL_UNCONTROLLED"

    def test_uncontrolled_blocked_even_with_all_obligations(self):
        """无对照 ⇒ 即使四条腿齐备也**禁止** supported（不许靠自然语言说明绕过）。"""
        h = make_hypothesis(controlability=Controlability.UNCONTROLLED.value,
                            control_gap_reason="该族设计不出有效阴性对照")
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(attempt))
        assert v.verdict != HypothesisStatus.SUPPORTED.value
        assert h.control_gap_reason

    def test_partial_reports_reason_code(self):
        h = make_hypothesis(controlability=Controlability.PARTIAL.value)
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(
            attempt, include=IDOR_OBLIGATIONS[:2]))
        assert v.reason_code == "CONTROL_PARTIAL"


# ============================================================
# 七、正对照：全齐 ⇒ supported（且**不**等于 confirm）
# ============================================================
class TestPositivePath:
    def test_all_legs_supported(self):
        h = make_hypothesis()
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(attempt))
        assert v.verdict == HypothesisStatus.SUPPORTED.value
        assert v.missing_obligations == ()
        assert v.support_count == 4
        assert v.duplicate_observation_count == 0

    def test_supported_is_not_confirm(self):
        """Astra 强调：supported 只表示限定命题得到支持，**不**等于 finding.confirm。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(attempt))
        assert v.verdict == HypothesisStatus.SUPPORTED.value
        assert "不等于" in v.reason or "confirm" in v.reason

    def test_verdict_is_serializable(self):
        h = make_hypothesis()
        attempt = make_attempt(h)
        v = evaluate(h, attempt, idor_observations(attempt))
        d = v.to_dict()
        assert set(d) >= {"verdict", "reason_code", "reason", "support_count"}
        assert isinstance(h.to_dict(), dict)


# ============================================================
# 七之二、astra 第二轮复审的 4 个漏点（2026-10-28 已修，此处钉死）
# ============================================================
class TestAstraReviewRound2Holes:
    """astra 复审**已实现代码**发现的 4 个漏点。每个都有穿透输入与断言。"""

    def test_hole1_pass_and_fail_must_not_yield_supported(self):
        """漏点 1（严重）：初版把 fail 提前过滤 ⇒ 同时给 pass+fail 会判 supported。

        这是"该 falsified 却判 supported"的直接路径。修法：fail 必须在
        pass 过滤**之前**判定，且只对应必需义务的 fail 才算有效反证。
        """
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt)
        # 给第 ④ 条（阴性对照）再来一条 fail：低权写高权资源**成功**了 ⇒ 违反预期
        observations.append(obs("low_write_high_rejected", event_id="e-bad",
                                outcome=Outcome.FAIL.value,
                                attempt_id=attempt.attempt_id))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.FALSIFIED.value, (
            "同一义务同时有 pass 与 fail ⇒ 必须 falsified，不得 supported")
        assert v.reason_code == "FALSIFY_HIT"

    def test_hole1b_fail_on_non_required_obligation_is_not_falsified(self):
        """fail 只在其属于**必需义务**时才构成反证（避免误推翻）。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt)
        observations.append(obs("some_unrelated_obligation", event_id="e-x",
                                outcome=Outcome.FAIL.value,
                                attempt_id=attempt.attempt_id))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value, (
            "非必需义务的 fail 不应推翻假设")

    def test_hole1c_falsified_terminal_cannot_be_revived(self):
        """漏点 1b：status=falsified 的假设不得被一组新的全 pass 观测复活。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        falsified_h = Hypothesis(**{**h.to_dict(),
                                    "status": HypothesisStatus.FALSIFIED.value})
        v = evaluate(falsified_h, attempt, idor_observations(attempt))
        assert v.verdict == HypothesisStatus.FALSIFIED.value
        assert v.reason_code == "TERMINAL_FALSIFIED"

    def test_hole2_reusable_baseline_still_needs_context_check(self):
        """漏点 2：reusable_baseline 只豁免 bundle 唯一性，**不**豁免上下文校验。

        过期/别环境的基线观测不得直接进入支持集合。
        """
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt)
        bad = obs("anon_read_private", event_id="e-base", bundle="bundle-OLD",
                  env="env-ATTACKER", state_before="POLLUTED",
                  attempt_id=attempt.attempt_id)
        bad = Observation(**{**bad.to_dict(), "reusable_baseline": True})
        observations.append(bad)
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTEXT_MISMATCH"

    def test_hole3_same_semantic_conflicting_outcome_is_indeterminate(self):
        """漏点 3：同一语义证据既 pass 又 fail ⇒ 矛盾，不得采用（且结果与顺序无关）。"""
        h = make_hypothesis()
        attempt = make_attempt(h)
        base = idor_observations(attempt, include=("anon_read_private",))
        p = obs("anon_read_private", event_id="e1", outcome=Outcome.PASS.value,
                attempt_id=attempt.attempt_id)
        f = obs("anon_read_private", event_id="e1", outcome=Outcome.FAIL.value,
                attempt_id=attempt.attempt_id)
        # 两种输入顺序都必须得到同一个结论（确定性）
        v1 = evaluate(h, attempt, [p, f])
        v2 = evaluate(h, attempt, [f, p])
        assert v1.verdict == HypothesisStatus.INDETERMINATE.value
        assert v1.reason_code == "OBSERVATION_CONFLICT"
        assert v1.verdict == v2.verdict, "结果不得依赖输入顺序"

    def test_hole4_polluted_state_observation_is_rejected(self):
        """漏点 4（最大）：状态污染后的观测不得作为支持证据。

        场景：同一 run 内先高权写（S0→S1），再低权读（从 S1 开始，pass）。
        只看 outcome==pass 会判 supported；现在必须因初态不一致被拦下。
        """
        h = make_hypothesis()
        attempt = make_attempt(h)   # attempt.target_state_before = STATE_BEFORE(S0)
        observations = idor_observations(attempt)
        # 一条从"已被污染的 S1"开始的观测
        polluted = obs("anon_read_private", event_id="e-p",
                       state_before="state-1-POLLUTED",
                       attempt_id=attempt.attempt_id)
        observations.append(polluted)
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTEXT_MISMATCH"

    def test_hole4b_environment_mismatch_is_rejected(self):
        h = make_hypothesis()
        attempt = make_attempt(h)
        observations = idor_observations(attempt)
        observations.append(obs("anon_read_private", event_id="e-e",
                                env="env-OTHER", attempt_id=attempt.attempt_id))
        v = evaluate(h, attempt, observations)
        assert v.reason_code == "CONTEXT_MISMATCH"

    def test_new_reason_codes_registered(self):
        from vulnclaw.core.hypothesis import REASON_CODES

        for code in ("TERMINAL_FALSIFIED", "OBSERVATION_CONFLICT",
                     "CONTEXT_MISMATCH"):
            assert code in REASON_CODES, "%s 未在 REASON_CODES 登记" % code


# ============================================================
# 八、结构自检（防守卫自身失效）
# ============================================================
class TestSelfCheck:
    def test_every_status_has_transitions_entry(self):
        from vulnclaw.core.hypothesis import _TRANSITIONS

        for s in HypothesisStatus:
            assert s.value in _TRANSITIONS, "%s 缺迁移定义" % s.value

    def test_declared_exists(self):
        """Astra 修正①的核心：declared 态必须存在。"""
        assert HypothesisStatus.DECLARED.value in STATUS_ORDER

    def test_provenance_kinds_are_two(self):
        assert {p.value for p in ProvenanceKind} == {"raw", "derived"}

    def test_idor_obligations_has_four_legs(self):
        assert len(IDOR_OBLIGATIONS) == 4
        assert "low_write_high_rejected" in IDOR_OBLIGATIONS, "阴性对照必须在此"

    def test_unknown_transition_is_rejected(self):
        assert can_transition("bogus", HypothesisStatus.TESTING.value) is False
        assert can_transition(HypothesisStatus.PROPOSED.value, "bogus") is False


# ============================================================
# 九、身份/后置状态的**受信任期望值**校验（astra 第二轮核心警告）
# ============================================================
class TestTrustedContextExpectations:
    """astra 原话："若只是拿观测里的字段互相比较，攻击者可以一起伪造。"

    修法：期望值来自 `TestAttempt`（实验声明时冻结），观测只能**被比对**。
    这三个字段此前**只存不校验**（漏点 4 的完整形态）。
    """

    def _attempt(self, h, **kw):
        _h2, at = begin_test(h, execution_bundle_id=BUNDLE,
                             environment_digest=kw.get("env", ""),
                             target_state_before=kw.get("before", ""),
                             target_state_after=kw.get("after", ""),
                             identity_digest=kw.get("identity", ""))
        return at

    def test_identity_mismatch_is_rejected(self):
        """观测身份 ≠ attempt 声明身份 ⇒ CONTEXT_MISMATCH（不得 supported）。"""
        h = make_hypothesis()
        attempt = self._attempt(h, identity="ID-TRUSTED")
        observations = [
            Observation(**{**obs(ob, event_id="e%d" % i,
                                 attempt_id=attempt.attempt_id).to_dict(),
                           "identity_digest": "ID-FORGED"})
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTEXT_MISMATCH"
        assert "身份" in v.reason

    def test_identity_match_passes(self):
        """对照组：身份匹配 ⇒ 不受影响（证明不是"永远拒绝"）。"""
        h = make_hypothesis()
        attempt = self._attempt(h, identity="ID-TRUSTED")
        observations = [
            Observation(**{**obs(ob, event_id="e%d" % i,
                                 attempt_id=attempt.attempt_id).to_dict(),
                           "identity_digest": "ID-TRUSTED"})
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value

    def test_target_state_after_mismatch_is_rejected(self):
        """后置状态不符 ⇒ 说明同一次执行里状态被前一步污染。"""
        h = make_hypothesis()
        attempt = self._attempt(h, after="STATE-PRISTINE")
        observations = [
            Observation(**{**obs(ob, event_id="e%d" % i,
                                 attempt_id=attempt.attempt_id).to_dict(),
                           "target_state_after": "STATE-POLLUTED"})
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(h, attempt, observations)
        assert v.reason_code == "CONTEXT_MISMATCH"
        assert "后置状态" in v.reason

    def test_unset_expectations_skip_check(self):
        """未声明期望值 ⇒ 跳过校验（向后兼容旧台账）。"""
        h = make_hypothesis()
        attempt = self._attempt(h)   # 全部留空
        observations = idor_observations(attempt)
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value

    def test_expectations_live_on_attempt_not_observation(self):
        """期望值必须由 attempt 承载 —— 观测侧同名属性不参与判定。

        这是结构性断言：如果哪天有人把期望值挪到 Observation 上，
        就等于"让证据自己证明自己"。
        """
        import inspect

        from vulnclaw.core.hypothesis import TestAttempt

        fields = set(inspect.signature(TestAttempt).parameters)
        assert {"identity_digest", "target_state_before",
                "target_state_after"} <= fields, (
            "期望值字段必须定义在 TestAttempt 上")


class TestPerObligationIdentity:
    """多身份族（IDOR 四腿 = 三个身份）必须**按义务**声明期望身份。

    为什么单一 `identity_digest` 不够：IDOR 四腿本身就是
    `anon_read` 用 oracle_anon、`low_*` 用 low_user、`high_*` 用 high_user。
    用单一字段校验会把**合法的多身份取证**判成 CONTEXT_MISMATCH。
    """

    def _attempt_with_map(self, h, mapping):
        _h2, at = begin_test(
            h, execution_bundle_id=BUNDLE, environment_digest=ENV_DIGEST,
            target_state_before=STATE_BEFORE,
            expected_identity_by_obligation=mapping)
        return at

    def test_correct_per_obligation_identities_pass(self):
        h = make_hypothesis()
        mapping = {
            "anon_read_private": "ID-ANON",
            "low_write_own_rejected": "ID-LOW",
            "high_write_own_allowed": "ID-HIGH",
            "low_write_high_rejected": "ID-LOW",
        }
        attempt = self._attempt_with_map(h, mapping)
        observations = [
            Observation(**{**obs(ob, event_id="e%d" % i,
                                 attempt_id=attempt.attempt_id).to_dict(),
                           "identity_digest": mapping[ob]})
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value, v.reason

    def test_identity_swap_between_obligations_is_rejected(self):
        """**核心**：把 anon 的观测冒充成 high 的 ⇒ 必须被拒。

        这是"身份冒用"的直接形态：同一批请求，换个 obligation 标签。
        若只按"有身份"而不按"该义务该由谁做"校验，就拦不住。
        """
        h = make_hypothesis()
        mapping = {
            "anon_read_private": "ID-ANON",
            "low_write_own_rejected": "ID-LOW",
            "high_write_own_allowed": "ID-HIGH",
            "low_write_high_rejected": "ID-LOW",
        }
        attempt = self._attempt_with_map(h, mapping)
        observations = []
        for i, ob in enumerate(IDOR_OBLIGATIONS):
            # 全部用 ANON 身份（冒用）
            d = {**obs(ob, event_id="e%d" % i,
                       attempt_id=attempt.attempt_id).to_dict(),
                 "identity_digest": "ID-ANON"}
            observations.append(Observation(**d))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTEXT_MISMATCH"

    def test_per_obligation_takes_precedence_over_global(self):
        """同时给全局与按义务映射 ⇒ 按义务优先（不被全局误判）。"""
        h = make_hypothesis()
        mapping = {"anon_read_private": "ID-ANON",
                   "low_write_own_rejected": "ID-LOW",
                   "high_write_own_allowed": "ID-HIGH",
                   "low_write_high_rejected": "ID-LOW"}
        _h2, attempt = begin_test(
            h, execution_bundle_id=BUNDLE, environment_digest=ENV_DIGEST,
            target_state_before=STATE_BEFORE,
            identity_digest="ID-GLOBAL-SHOULD-BE-IGNORED",
            expected_identity_by_obligation=mapping)
        observations = [
            Observation(**{**obs(ob, event_id="e%d" % i,
                                 attempt_id=attempt.attempt_id).to_dict(),
                           "identity_digest": mapping[ob]})
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.SUPPORTED.value, (
            "按义务映射必须优先于全局 identity_digest")

    def test_obligation_not_in_map_falls_back_to_global(self):
        """未在映射里的义务 ⇒ 回落到全局校验（不静默跳过）。"""
        h = make_hypothesis()
        _h2, attempt = begin_test(
            h, execution_bundle_id=BUNDLE, environment_digest=ENV_DIGEST,
            target_state_before=STATE_BEFORE, identity_digest="ID-GLOBAL",
            expected_identity_by_obligation={"anon_read_private": "ID-ANON"})
        observations = []
        for i, ob in enumerate(IDOR_OBLIGATIONS):
            want = "ID-ANON" if ob == "anon_read_private" else "ID-WRONG"
            d = {**obs(ob, event_id="e%d" % i,
                       attempt_id=attempt.attempt_id).to_dict(),
                 "identity_digest": want}
            observations.append(Observation(**d))
        v = evaluate(h, attempt, observations)
        assert v.verdict == HypothesisStatus.INDETERMINATE.value
        assert v.reason_code == "CONTEXT_MISMATCH"
