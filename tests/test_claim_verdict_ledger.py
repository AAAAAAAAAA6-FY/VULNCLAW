# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""判据结论留痕守卫（`record_claim_verdict` / `replay_claim_verdicts`）。

问题（2026-10-28）：`chain_proof` 是**纯函数判据层**（设计上不落盘），
而假设侧有 append-only 事件流。缺的是"判据结论"这一环 ——
观测落了、假设状态落了，但**"这次判据判了什么"没留痕** ⇒
无法"从证据重放结论"，违反 astra Q2 的"唯一事实源"。

修法：把判据结论作为 `claim_assessed` 事件追加到**同一份**台账。
不为 `chain_proof` 另建存储（那会形成两套），也不让它自己写文件
（判据与存储耦合后就不能纯函数单测）。

守卫要点：
  R1 判据结论可落盘、可读回、**保序**
  R2 **未成立的结论也要留痕**（"没测出来"本身是证据）
  R3 `claim_assessed` **不参与状态恢复**（与 R3 同一纪律：不信历史结论）
  R4 落盘失败如实返回 False（不得谎报已记录）
  R5 生产接线真的调用了它（防"声明≠接线"）
"""
import json

import pytest

from vulnclaw.core.hypothesis import (
    EVENT_CLAIM_ASSESSED,
    EVENT_DECLARED,
    EVENT_PROPOSED,
    IDOR_OBLIGATIONS,
    PredicateSpec,
    append_event,
    declare,
    hypothesis_event,
    ledger_path,
    load_events,
    project_hypothesis,
    propose,
    record_claim_verdict,
    replay_claim_verdicts,
)


@pytest.fixture()
def ledger(tmp_path, monkeypatch):
    d = tmp_path / "hyp"
    d.mkdir()
    monkeypatch.setenv("VULNCLAW_HYPOTHESIS_LEDGER_DIR", str(d))
    return d


def _verdict(**kw):
    base = {"claim_id": "uploaded_artifact_retrievable",
            "verdict": "proven", "strength": "executed_once",
            "reason": "取回哈希一致", "missing": [],
            "observations": [{"kind": "url_response", "status": 200}]}
    base.update(kw)
    return base


class TestRoundTrip:
    """R1：可落盘、可读回、保序。"""

    def test_record_and_replay(self, ledger):
        assert record_claim_verdict(_verdict(), target="http://t") is True
        got = replay_claim_verdicts(ledger_path("http://t"))
        assert len(got) == 1
        ev = got[0]
        assert ev["event"] == EVENT_CLAIM_ASSESSED
        assert ev["claim_id"] == "uploaded_artifact_retrievable"
        assert ev["verdict"] == "proven"
        assert ev["strength"] == "executed_once"

    def test_order_preserved(self, ledger):
        for i in range(3):
            record_claim_verdict(_verdict(claim_id="c%d" % i), target="http://t")
        got = replay_claim_verdicts(ledger_path("http://t"))
        assert [e["claim_id"] for e in got] == ["c0", "c1", "c2"]

    def test_extra_fields_merged(self, ledger):
        record_claim_verdict(_verdict(), target="http://t",
                             extra={"probe": "chain_ssrf",
                                    "destination": "127.0.0.1:6379"})
        ev = replay_claim_verdicts(ledger_path("http://t"))[0]
        assert ev["probe"] == "chain_ssrf"
        assert ev["destination"] == "127.0.0.1:6379"

    def test_extra_cannot_override_core_fields(self, ledger):
        """`extra` 不得覆盖核心字段（否则可伪造结论）。"""
        record_claim_verdict(_verdict(verdict="proven"), target="http://t",
                             extra={"verdict": "disproven", "event": "bogus"})
        ev = replay_claim_verdicts(ledger_path("http://t"))[0]
        assert ev["verdict"] == "proven", "extra 覆盖了 verdict ⇒ 可伪造结论"
        assert ev["event"] == EVENT_CLAIM_ASSESSED


class TestUnprovenIsAlsoRecorded:
    """R2：「没测出来」也要留痕 —— 否则复核者无法区分"没测"与"测了没事"。"""

    @pytest.mark.parametrize("verdict", ["inconclusive", "disproven"])
    def test_non_proven_verdicts_are_recorded(self, ledger, verdict):
        record_claim_verdict(_verdict(verdict=verdict, missing=["x"]),
                            target="http://t")
        got = replay_claim_verdicts(ledger_path("http://t"))
        assert len(got) == 1
        assert got[0]["verdict"] == verdict
        assert "x" in got[0]["missing"]

    def test_missing_obligations_field_accepted(self, ledger):
        record_claim_verdict(_verdict(missing_obligations=["a", "b"]),
                             target="http://t")
        ev = replay_claim_verdicts(ledger_path("http://t"))[0]
        assert ev["missing"] == ["a", "b"]


class TestDoesNotAffectState:
    """R3：`claim_assessed` 不参与状态恢复。"""

    def test_projection_ignores_claim_assessed(self, ledger):
        h = propose(scope={"target": "http://t"}, claim="c",
                    alternatives=("a",),
                    support_predicate=PredicateSpec(
                        predicate_id="p", version="1",
                        required_obligations=IDOR_OBLIGATIONS),
                    required_obligations=IDOR_OBLIGATIONS)
        h = declare(h)
        p = ledger_path("http://t")
        append_event(hypothesis_event(h, target="http://t"), path=p)
        append_event({"event": EVENT_DECLARED, "target": "http://t"}, path=p)
        # 写入一条"判过 proven"的判据结论
        record_claim_verdict(_verdict(verdict="proven"), target="http://t")

        proj, attempts, observations, diag = project_hypothesis(load_events(p))
        assert proj is not None
        assert proj.status == "declared", (
            "claim_assessed 把状态顶成 supported ⇒ 等于用历史结论代替观测")
        assert attempts == [] and observations == []

    def test_claim_assessed_not_counted_as_observation(self, ledger):
        record_claim_verdict(_verdict(), target="http://t")
        _p, attempts, observations, _d = project_hypothesis(
            load_events(ledger_path("http://t")))
        assert observations == [], "判据结论不得被当成一条观测"


class TestFailsHonestly:
    """R4：落盘失败如实返回 False。"""

    def test_non_mapping_returns_false(self):
        assert record_claim_verdict(None) is False
        assert record_claim_verdict("x") is False

    def test_unwritable_path_returns_false(self, tmp_path):
        bad = str(tmp_path / "no" / "such" / "dir" / "f.jsonl")
        # 目录不存在且父目录也不存在 ⇒ 写入失败（append_event 应返回 False）
        r = record_claim_verdict(_verdict(), path=bad)
        assert r is False

    def test_empty_replay_is_empty_list(self, tmp_path):
        assert replay_claim_verdicts(str(tmp_path / "nope.jsonl")) == []


class TestProductionWiring:
    """R5：生产真的调用了它（防本仓头号缺陷族「声明≠接线」）。"""

    def test_chain_ssrf_records_verdict(self):
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        src = inspect.getsource(pe._chain_ssrf)
        assert "record_claim_verdict" in src, (
            "_chain_ssrf 没有把判据结论留痕 ⇒ 声明≠接线")

    def test_chain_upload_records_verdict(self):
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        src = inspect.getsource(pe._chain_upload)
        assert "record_claim_verdict" in src, (
            "_chain_upload 没有把判据结论留痕 ⇒ 声明≠接线")

    def test_recording_never_breaks_judgement(self):
        """留痕失败不得影响判定（源码里必须有 try/except 包裹）。"""
        import inspect

        from vulnclaw.ai.orchestration.phases import phases_executor as pe

        for fn in (pe._chain_ssrf, pe._chain_upload):
            src = inspect.getsource(fn)
            idx = src.find("record_claim_verdict")
            assert idx > 0
            # 调用点之前应出现过 "try:"
            head = src[:idx]
            assert "try:" in head, (
                "%s 的留痕调用没有 try 包裹 ⇒ 留痕失败会炸掉判定" % fn.__name__)


class TestEventTypeRegistered:
    def test_claim_assessed_in_event_types(self):
        from vulnclaw.core.hypothesis import EVENT_TYPES

        assert EVENT_CLAIM_ASSESSED in EVENT_TYPES

    def test_append_event_accepts_it(self, ledger):
        assert append_event({"event": EVENT_CLAIM_ASSESSED,
                             "target": "http://t"}) is True

    def test_replay_filters_only_claim_assessed(self, ledger):
        """轨迹读回只挑该类型，不把别的语义事件混进来。"""
        p = ledger_path("http://t")
        append_event({"event": EVENT_PROPOSED, "target": "http://t"}, path=p)
        record_claim_verdict(_verdict(), target="http://t")
        got = replay_claim_verdicts(p)
        assert len(got) == 1
        assert got[0]["event"] == EVENT_CLAIM_ASSESSED
