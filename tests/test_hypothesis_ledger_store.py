# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""假设台账的**跨轮次累积**守卫（append-only 事件流 + 投影器）。

这是 gpt-6-astra 明确要求的最后一块：
> "append-only 事件流 + 投影出当前状态"

三条防自欺约束（对应 astra 反模式②"看到结果后移动判据"）：
  R1 **没有删除/修改事件的 API** —— 一旦写入只能追加
  R2 判据指纹不一致的 attempt ⇒ 整条假设状态**封顶在 declared**（不得 supported）
  R3 `evaluated` 事件**不参与状态恢复** —— 状态永远由 evaluate() 从观测重算
     （否则等于相信历史结论）
"""
import io
import json
import os

import pytest

from vulnclaw.core.hypothesis import (
    Controlability,
    EVENT_DECLARED,
    EVENT_EVALUATED,
    EVENT_OBSERVATION,
    EVENT_PROPOSED,
    EVENT_TEST_BEGUN,
    IDOR_OBLIGATIONS,
    Observation,
    Outcome,
    PredicateSpec,
    ProvenanceKind,
    append_event,
    begin_test,
    declare,
    evaluate,
    hypothesis_event,
    ledger_path,
    load_events,
    project_hypothesis,
    propose,
)

BUNDLE = "bundle-ev-1"
ENV = "env-ev"
STATE = "state-clean"

_SUPPORT = PredicateSpec(predicate_id="idor_v1", version="1",
                         required_obligations=IDOR_OBLIGATIONS,
                         input_schema_digest="s", code_digest="c")


@pytest.fixture()
def ledger(tmp_path, monkeypatch):
    """隔离台账目录 —— 绝不污染真实 _runtime_cache。"""
    d = tmp_path / "hyp"
    d.mkdir()
    monkeypatch.setenv("VULNCLAW_HYPOTHESIS_LEDGER_DIR", str(d))
    return d


def make_h():
    h = propose(scope={"target": "http://t", "object": "o-1"},
                claim="匿名可越界读取私有对象",
                alternatives=("对象原本共享", "缓存返回公共内容"),
                support_predicate=_SUPPORT,
                required_obligations=IDOR_OBLIGATIONS)
    return declare(h)


def obs(obligation, attempt_id, *, event="e1", outcome=Outcome.PASS.value,
        bundle=BUNDLE, env=ENV, state=STATE):
    return Observation(
        observation_id="o-%s-%s" % (obligation, event),
        attempt_id=attempt_id, execution_bundle_id=bundle, run_id="run-1",
        obligation_id=obligation, provenance_kind=ProvenanceKind.RAW.value,
        source_event_id=event, request_digest="req-%s" % obligation,
        response_digest="resp-%s" % obligation,
        raw_content_digest="c-%s" % obligation,
        identity_digest="id", target_state_before=state,
        target_state_after="state-1", outcome=outcome, environment_digest=env)


# ============================================================
# 一、基本往返：写入 → 读回 → 投影
# ============================================================
class TestEventRoundTrip:
    def test_append_and_load(self, ledger):
        h = make_h()
        assert append_event(hypothesis_event(h, target="http://t"))
        events = load_events(ledger_path("http://t"))
        assert len(events) == 1
        assert events[0]["event"] == EVENT_PROPOSED
        assert events[0]["hypothesis_id"] == h.hypothesis_id

    def test_project_restores_hypothesis(self, ledger):
        h = make_h()
        append_event(hypothesis_event(h, target="http://t"), path=ledger_path("http://t"))
        append_event({"event": EVENT_DECLARED, "target": "http://t"},
                     path=ledger_path("http://t"))
        got, attempts, observations, diag = project_hypothesis(
            load_events(ledger_path("http://t")))
        assert got is not None
        assert got.hypothesis_id == h.hypothesis_id
        assert got.claim == h.claim
        assert got.predicate_fingerprint == h.predicate_fingerprint
        assert got.status == "declared"
        assert diag["events"] >= 2

    def test_full_cycle_project_then_evaluate(self, ledger):
        """端到端：落盘 → 投影 → 用投影出的对象重新评估 ⇒ supported。"""
        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)

        _h2, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                                  environment_digest=ENV,
                                  target_state_before=STATE)
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": attempt.attempt_id,
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": h.predicate_fingerprint,
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)
        for i, ob in enumerate(IDOR_OBLIGATIONS):
            o = obs(ob, attempt.attempt_id, event="e%d" % i)
            append_event({"event": EVENT_OBSERVATION, "target": "http://t",
                          **o.to_dict()}, path=p)

        got, attempts, observations, _diag = project_hypothesis(load_events(p))
        assert got is not None and len(attempts) == 1
        assert len(observations) == 4
        v = evaluate(got, attempts[0], observations)
        assert v.verdict == "supported"
        assert v.support_count == 4


# ============================================================
# 二、R1：append-only —— 没有删除/修改 API
# ============================================================
class TestAppendOnly:
    def test_no_delete_or_update_api(self):
        """模块**不得**暴露删除/修改事件的入口 —— 这是结构性约束。"""
        import vulnclaw.core.hypothesis as H

        banned = ("delete_event", "remove_event", "update_event",
                  "rewrite_events", "truncate_events", "pop_event",
                  "clear_events", "edit_event")
        for name in banned:
            assert not hasattr(H, name), (
                "%s 存在 ⇒ 事件流可被删改，'看到结果后删反证' 就有机可乘" % name)
        for name in dir(H):
            if name.startswith("_"):
                continue
            assert name.lower() not in banned

    def test_appending_is_monotonic(self, ledger):
        """重复 append ⇒ 只增不减（文件行数单调上升）。"""
        h = make_h()
        p = ledger_path("http://t")
        sizes = []
        for _ in range(3):
            append_event(hypothesis_event(h, target="http://t"), path=p)
            sizes.append(len(load_events(p)))
        assert sizes == sorted(sizes)
        assert sizes[-1] == 3

    def test_bad_event_type_is_rejected(self, ledger):
        p = ledger_path("http://t")
        assert append_event({"event": "bogus_type"}, path=p) is False
        assert load_events(p) == []

    def test_non_mapping_event_is_rejected(self, ledger):
        assert append_event(None) is False
        assert append_event("not-a-dict") is False


# ============================================================
# 三、R2：判据被移动 ⇒ 状态封顶在 declared
# ============================================================
class TestMovedPredicateCapsState:
    def test_fingerprint_mismatch_caps_status(self, ledger):
        """declared 之后出现指纹不一致的 attempt ⇒ 不得 supported。"""
        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        # 伪造一个"判据被改过"的 attempt 事件
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": "a-moved",
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": "MOVED-FINGERPRINT",
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)

        got, _attempts, _obs, diag = project_hypothesis(load_events(p))
        assert diag["rejected"], "必须记录被拒的 attempt"
        assert diag["rejected"][0]["reason"] == "predicate_fingerprint_mismatch"
        assert got is not None
        assert got.status == "declared", (
            "判据被移动过 ⇒ 状态必须封顶在 declared（不得 testing/supported）")

    def test_matching_fingerprint_does_not_cap(self, ledger):
        """对照组：指纹一致 ⇒ 正常进入 testing（证明上一条不是"永远封顶"）。"""
        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": "a-ok",
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": h.predicate_fingerprint,
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)
        got, _a, _o, diag = project_hypothesis(load_events(p))
        assert not diag["rejected"]
        assert got.status == "testing"


# ============================================================
# 四、R3：evaluated 事件不参与状态恢复
# ============================================================
class TestEvaluatedEventsAreHistoryOnly:
    def test_past_verdict_does_not_restore_status(self, ledger):
        """历史结论（evaluated）不得把状态顶成 supported。

        状态永远由 evaluate() 从观测重算 —— 否则等于"相信历史结论"，
        而历史结论可能基于已被删除/矛盾的观测。
        """
        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        # 写入一条"过去判过 supported"的事件
        append_event({"event": EVENT_EVALUATED, "target": "http://t",
                      "verdict": "supported"}, path=p)

        got, _a, _o, diag = project_hypothesis(load_events(p))
        assert got.status == "declared", (
            "evaluated 事件不得恢复状态（否则历史结论会冒充当前证据）")
        assert diag.get("past_verdicts") == ["supported"], (
            "历史结论只作轨迹留痕")

    def test_projection_is_decidable_from_observations(self, ledger):
        """投影出的观测足以重算出结论（不依赖任何 evaluated 事件）。"""
        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        _h2, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                                  environment_digest=ENV,
                                  target_state_before=STATE)
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": attempt.attempt_id,
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": h.predicate_fingerprint,
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)
        # 只给 3 条腿（缺阴性对照）
        for i, ob in enumerate(IDOR_OBLIGATIONS[:3]):
            o = obs(ob, attempt.attempt_id, event="e%d" % i)
            append_event({"event": EVENT_OBSERVATION, "target": "http://t",
                          **o.to_dict()}, path=p)

        got, attempts, observations, _d = project_hypothesis(load_events(p))
        v = evaluate(got, attempts[0], observations)
        assert v.verdict == "indeterminate"
        assert "low_write_high_rejected" in v.missing_obligations


# ============================================================
# 五、健壮性
# ============================================================
class TestRobustness:
    def test_missing_file_returns_empty(self, tmp_path, monkeypatch):
        monkeypatch.setenv("VULNCLAW_HYPOTHESIS_LEDGER_DIR", str(tmp_path / "none"))
        assert load_events(str(tmp_path / "nope.jsonl")) == []

    def test_corrupted_lines_are_skipped(self, ledger):
        p = ledger_path("http://t")
        h = make_h()
        append_event(hypothesis_event(h, target="http://t"), path=p)
        with io.open(p, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("{not json}\n")
            fh.write(json.dumps({"event": "unknown_type"}) + "\n")
        events = load_events(p)
        assert len(events) == 1, "坏行与未知类型都必须被跳过"

    def test_ledger_dir_env_override(self, tmp_path, monkeypatch):
        d = tmp_path / "custom"
        monkeypatch.setenv("VULNCLAW_HYPOTHESIS_LEDGER_DIR", str(d))
        p = ledger_path("http://x")
        assert str(d) in p
        assert os.path.basename(p).startswith("hypothesis_")

    def test_no_target_uses_default_name(self, ledger):
        p = ledger_path()
        assert os.path.basename(p) == "hypothesis_events.jsonl"


# ============================================================
# 六、跨轮次复用（prior_supported）—— "资产复利"最小版本
# ============================================================
class TestPriorSupportedReuse:
    """只复用**判据与义务完全未变**的历史 supported，且必须**从观测重算**。"""

    def _write_supported(self, ledger, h):
        """写入一条完整 supported 的链路。"""
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        _h2, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                                  environment_digest=ENV,
                                  target_state_before=STATE)
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": attempt.attempt_id,
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": h.predicate_fingerprint,
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)
        for i, ob in enumerate(IDOR_OBLIGATIONS):
            o = obs(ob, attempt.attempt_id, event="e%d" % i)
            append_event({"event": EVENT_OBSERVATION, "target": "http://t",
                          **o.to_dict()}, path=p)
        return p

    def test_reuses_when_scope_and_obligations_match(self, ledger):
        from vulnclaw.core.hypothesis import prior_supported

        h = make_h()
        p = self._write_supported(ledger, h)
        got = prior_supported(p, scope_digest=h.scope_digest,
                              family_obligations=IDOR_OBLIGATIONS)
        assert got["reused"] is True, got["reason"]

    def test_scope_change_invalidates(self, ledger):
        from vulnclaw.core.hypothesis import prior_supported

        h = make_h()
        p = self._write_supported(ledger, h)
        got = prior_supported(p, scope_digest="DIFFERENT-SCOPE",
                              family_obligations=IDOR_OBLIGATIONS)
        assert got["reused"] is False
        assert "scope" in got["reason"]

    def test_obligation_change_invalidates(self, ledger):
        from vulnclaw.core.hypothesis import prior_supported

        h = make_h()
        p = self._write_supported(ledger, h)
        got = prior_supported(p, scope_digest=h.scope_digest,
                              family_obligations=("only_one_obligation",))
        assert got["reused"] is False
        assert "义务集" in got["reason"]

    def test_missing_ledger_is_not_reused(self, tmp_path):
        from vulnclaw.core.hypothesis import prior_supported

        got = prior_supported(str(tmp_path / "nope.jsonl"))
        assert got["reused"] is False

    def test_history_verdict_alone_cannot_enable_reuse(self, ledger):
        """**关键**：只写一条 `evaluated: supported` 事件（无观测）⇒ 不得复用。

        否则等于"凭历史结论免检"—— 历史结论可能基于已被删改/矛盾的观测。
        """
        from vulnclaw.core.hypothesis import prior_supported

        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        append_event({"event": EVENT_EVALUATED, "target": "http://t",
                      "verdict": "supported"}, path=p)
        got = prior_supported(p, scope_digest=h.scope_digest,
                              family_obligations=IDOR_OBLIGATIONS)
        assert got["reused"] is False, (
            "无观测却凭 evaluated 事件复用 ⇒ 历史结论被当成证据")

    def test_moved_predicate_history_blocks_reuse(self, ledger):
        """历史里有过指纹不一致 attempt ⇒ 不得复用（判据曾被移动）。"""
        from vulnclaw.core.hypothesis import prior_supported

        h = make_h()
        p = self._write_supported(ledger, h)
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": "a-moved",
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": "MOVED",
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)
        got = prior_supported(p, scope_digest=h.scope_digest,
                              family_obligations=IDOR_OBLIGATIONS)
        assert got["reused"] is False
        assert "被拒" in got["reason"]

    def test_insufficient_observations_block_reuse_even_with_history_verdict(self, ledger):
        """**精准 RED 靶子**：有 attempt、有历史 verdict=supported，但观测不足 ⇒ 不得复用。

        与上一条的区别：上一条连 attempt 都没有（提前返回"无 attempt"，）。
        本条构造"attempt 在、观测只 3 条（缺阴性对照）、历史 verdict=supported"，
        只有真正**从观测重算**才能得出 indeterminate ⇒ 不得复用。
        """
        from vulnclaw.core.hypothesis import prior_supported

        h = make_h()
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        _h2, attempt = begin_test(h, execution_bundle_id=BUNDLE,
                                  environment_digest=ENV,
                                  target_state_before=STATE)
        append_event({"event": EVENT_TEST_BEGUN, "target": "http://t",
                      "attempt_id": attempt.attempt_id,
                      "hypothesis_id": h.hypothesis_id,
                      "revision": h.revision,
                      "execution_bundle_id": BUNDLE,
                      "predicate_fingerprint": h.predicate_fingerprint,
                      "environment_digest": ENV,
                      "target_state_before": STATE}, path=p)
        # 只给 3 条腿（缺阴性对照 low_write_high_rejected）
        for i, ob in enumerate(IDOR_OBLIGATIONS[:3]):
            o = obs(ob, attempt.attempt_id, event="e%d" % i)
            append_event({"event": EVENT_OBSERVATION, "target": "http://t",
                          **o.to_dict()}, path=p)
        # 伪造一条"历史判过 supported"
        append_event({"event": EVENT_EVALUATED, "target": "http://t",
                      "verdict": "supported"}, path=p)

        got = prior_supported(p, scope_digest=h.scope_digest,
                              family_obligations=IDOR_OBLIGATIONS)
        assert got["reused"] is False, (
            "观测只 3 条（缺阴性对照），凭历史 verdict 复用 ⇒ 自欺")
        assert "重算" in got["reason"]


# ============================================================
# 七、期望值的**往返完整性**（实测踩过的坑）
# ============================================================
class TestExpectationRoundTrip:
    """期望值必须能落盘→投影完整往返。

    实测踩过：`TestAttempt` 加了 `identity_digest` / `target_state_after` /
    `expected_identity_by_obligation` 后，**投影器与事件写入都没带上它们**
    ⇒ 从台账读回的 attempt 期望值为空 ⇒ 上下文校验形同虚设
    （探针显示"期望身份义务数: 0"，而内存里明明是 4）。
    """

    def test_all_expectations_survive_round_trip(self, ledger):
        h = make_h()
        mapping = {"anon_read_private": "ID-ANON",
                   "low_write_own_rejected": "ID-LOW"}
        _h2, attempt = begin_test(
            h, execution_bundle_id=BUNDLE, environment_digest=ENV,
            target_state_before=STATE, target_state_after="STATE-AFTER",
            identity_digest="ID-GLOBAL",
            expected_identity_by_obligation=mapping)

        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        append_event({
            "event": EVENT_TEST_BEGUN, "target": "http://t",
            "attempt_id": attempt.attempt_id,
            "hypothesis_id": h.hypothesis_id, "revision": h.revision,
            "execution_bundle_id": BUNDLE,
            "predicate_fingerprint": h.predicate_fingerprint,
            "environment_digest": ENV, "target_state_before": STATE,
            "identity_digest": "ID-GLOBAL",
            "target_state_after": "STATE-AFTER",
            "expected_identity_by_obligation": mapping,
        }, path=p)

        _hyp, attempts, _obs, _diag = project_hypothesis(load_events(p))
        assert len(attempts) == 1
        at = attempts[0]
        assert at.identity_digest == "ID-GLOBAL", "identity_digest 往返丢失"
        assert at.target_state_after == "STATE-AFTER", "target_state_after 往返丢失"
        assert dict(at.expected_identity_by_obligation) == mapping, (
            "expected_identity_by_obligation 往返丢失 ⇒ 上下文校验形同虚设")

    def test_restored_attempt_enforces_identity(self, ledger):
        """往返之后，身份校验必须**仍然生效**（不是只有内存对象有效）。"""
        h = make_h()
        mapping = {ob: "ID-%d" % i for i, ob in enumerate(IDOR_OBLIGATIONS)}
        _h2, attempt = begin_test(
            h, execution_bundle_id=BUNDLE, environment_digest=ENV,
            target_state_before=STATE,
            expected_identity_by_obligation=mapping)
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        append_event({
            "event": EVENT_TEST_BEGUN, "target": "http://t",
            "attempt_id": attempt.attempt_id,
            "hypothesis_id": h.hypothesis_id, "revision": h.revision,
            "execution_bundle_id": BUNDLE,
            "predicate_fingerprint": h.predicate_fingerprint,
            "environment_digest": ENV, "target_state_before": STATE,
            "expected_identity_by_obligation": mapping,
        }, path=p)

        hyp, attempts, _o, _d = project_hypothesis(load_events(p))
        # 用错误身份构造观测
        observations = [
            Observation(**{**obs(ob, attempt.attempt_id, event="e%d" % i).to_dict(),
                           "identity_digest": "ID-WRONG"})
            for i, ob in enumerate(IDOR_OBLIGATIONS)
        ]
        v = evaluate(hyp, attempts[0], observations)
        assert v.reason_code == "CONTEXT_MISMATCH", (
            "从台账投影出的 attempt 必须仍然执行身份校验")
