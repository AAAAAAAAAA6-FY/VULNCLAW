# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""T16 三候选族证据契约守卫（8 个用例）—— 2026-10-16。

被测：`src/vulnclaw/core/exploit_verify.py` 末尾的 verify_oob_blind /
verify_cross_identity / verify_timing / verify_candidate_family。

断言口径直接对译外部评审判据（两顶级模型一致意见）：
  · 盲打无回调 ⇒ inconclusive，**绝不是 refuted**（"没回调"证伪不成立）；
  · 回调必须与本次 token+case 唯一关联；中继/串扰产物不算确认；
  · 越权：**仅响应差异不足以确认**，必须有受保护数据/状态真的暴露；
  · 拿不到第二个身份 ⇒ execution_state == blocked；
  · 时序：单次耗时差异不算；多次可复现 + 应用状态确实改变才算 confirmed；
  · 未知族 ⇒ inconclusive 且不抛异常；三族返回结构必须含全部契约字段。

全部用例**不发任何网络请求**：session 用鸭子类型替身，其 get 只记录调用。
"""
import types

import pytest

from vulnclaw.core import exploit_verify as ev


class _FakeSession:
    """最小 session 替身：按调用序返回预置响应，绝不触网。"""

    def __init__(self, bodies=(), status=200):
        self._bodies = list(bodies)
        self._status = status
        self.calls = []

    async def get(self, url, headers=None):  # noqa: ARG002 - 与 aiohttp 同形
        self.calls.append(url)
        idx = len(self.calls) - 1
        body = self._bodies[idx] if idx < len(self._bodies) else ""
        return (self._status, body)


def _oob_ctx(case_id="case-t16-fixture-0001", token="tok-t16-0001", **over):
    ctx = {"token": token, "case_id": case_id, "callbacks": [],
           "window_s": 5.0, "observed_s": 5.0, "channel_healthy": True}
    ctx.update(over)
    return ctx


# 1. 最重要：盲打无回调 ⇒ inconclusive（不是 refuted）
@pytest.mark.asyncio
async def test_oob_absent_callback_is_inconclusive_never_refuted():
    out = await ev.verify_candidate_family(
        "oob_blind", url="http://fixture.local/redirect", param="url",
        session=_FakeSession(), context=_oob_ctx())
    assert out["verdict"] == "inconclusive"
    assert out["verdict"] != "refuted"
    assert out["verdict"] in ev.CONTRACT_VERDICTS
    assert out["execution_state"] != "unavailable"
    assert out["evidence"]["matched"] == 0
    assert "回调" in out["reason"]


# 2. token/case 对不上的回调（串扰、中继自身产物）不算确认
@pytest.mark.asyncio
async def test_oob_token_case_mismatch_and_relay_artifact_not_confirmed():
    case = "case-t16-fixture-0002"
    token = "tok-t16-0002"
    ctx = _oob_ctx(case_id=case, token=token, case_outcome="confirmed", callbacks=[
        {"token": "tok-OTHER", "case_id": case, "from_addr": "203.0.113.9"},
        {"token": token, "case_id": "case-OTHER", "from_addr": "203.0.113.10"},
        {"token": token, "case_id": case, "from_addr": "203.0.113.77", "relay": True},
    ])
    out = await ev.verify_candidate_family(
        "oob_blind", url="http://fixture.local/redirect", param="url",
        session=_FakeSession(), context=ctx)
    assert out["verdict"] != "confirmed"
    assert out["verdict"] == "inconclusive"
    assert out["evidence"]["matched"] == 0
    assert out["evidence"]["foreign_token_or_case"] == 2
    assert out["evidence"]["artifact"] == 1


# 3. 越权：仅响应长度差异 ⇒ 不是 confirmed
@pytest.mark.asyncio
async def test_cross_identity_response_difference_alone_is_not_confirmed():
    a = _FakeSession(["OWNER VIEW " + ("A" * 300)])
    b = _FakeSession(["OTHER VIEW " + ("B" * 3000)])
    out = await ev.verify_candidate_family(
        "cross_identity", url="http://fixture.local/api/orders/1", param="id",
        session=a,
        context={"role_sessions": [{"session": a, "role": "owner"},
                                   {"session": b, "role": "other"}],
                 "protected_markers": ["OWNER_SECRET_T16"],
                 "intended_policy": {"owner": "allow", "other": "deny"}})
    assert out["verdict"] == "inconclusive"
    assert out["execution_state"] == "attempted"
    assert out["attempts"] == 2
    assert out["evidence"]["divergence"]
    assert out["evidence"]["leaked_markers"] == []
    assert len(a.calls) == 1 and len(b.calls) == 1


# 4. 拿不到第二个身份 ⇒ blocked
@pytest.mark.asyncio
async def test_cross_identity_without_second_identity_is_blocked():
    s = _FakeSession(["x"])
    out = await ev.verify_candidate_family(
        "cross_identity", url="http://fixture.local/api/orders/1", param="id",
        session=s, context={"role_sessions": [{"session": s, "role": "owner"}]})
    assert out["execution_state"] == "blocked"
    assert out["verdict"] == "inconclusive"
    assert out["attempts"] == 0
    assert s.calls == []


# 5. 时序：单次差异 / 不可复现差异 ⇒ 不是 confirmed
@pytest.mark.asyncio
async def test_timing_single_or_unrepeatable_difference_is_not_confirmed():
    one = await ev.verify_candidate_family(
        "timing", url="http://fixture.local/search", param="q",
        session=_FakeSession(),
        context={"trials": [{"control_ms": 100.0, "probe_ms": 2000.0}]})
    assert one["verdict"] == "inconclusive"
    assert one["evidence"]["trials"] == 1
    assert "不足" in one["reason"]

    three = await ev.verify_candidate_family(
        "timing", url="http://fixture.local/search", param="q",
        session=_FakeSession(),
        context={"trials": [{"control_ms": 100.0, "probe_ms": 2000.0},
                            {"control_ms": 100.0, "probe_ms": 100.0},
                            {"control_ms": 100.0, "probe_ms": 105.0}]})
    assert three["verdict"] == "inconclusive"
    assert three["evidence"]["repro_ratio"] < 0.8


# 6. 时序：多次可复现 + 应用状态确实改变 ⇒ confirmed（缺状态核验则不是）
@pytest.mark.asyncio
async def test_timing_repeatable_plus_state_change_is_confirmed():
    base = {"trials": [{"control_ms": 100.0, "probe_ms": 900.0},
                       {"control_ms": 110.0, "probe_ms": 950.0},
                       {"control_ms": 90.0, "probe_ms": 1020.0},
                       {"control_ms": 120.0, "probe_ms": 880.0}]}
    ok = dict(base)
    ok["state_change"] = {"changed": True, "detail": "fixture 计数器 1 -> 2"}
    out = await ev.verify_candidate_family("timing", url="http://fixture.local/redeem",
                                          param="code", session=_FakeSession(),
                                          context=ok)
    assert out["verdict"] == "confirmed"
    assert out["evidence"]["anomalous_trials"] == 4
    assert out["evidence"]["state_changed"] is True

    no_state = dict(base)
    no_state["state_change"] = {"changed": False}
    out2 = await ev.verify_candidate_family("timing", url="http://fixture.local/redeem",
                                            param="code", session=_FakeSession(),
                                            context=no_state)
    assert out2["verdict"] == "inconclusive"
    assert "状态" in out2["reason"]


# 7. 未知族 ⇒ inconclusive 且绝不抛异常
@pytest.mark.asyncio
async def test_unknown_family_is_inconclusive_without_raising():
    for fam in ("nope", "", None, "OOB_BLIND"):
        out = await ev.verify_candidate_family(
            fam, url="http://fixture.local/", param="p",
            session=_FakeSession(), context={})
        assert out["verdict"] == "inconclusive"
        assert out["execution_state"] == "attempted"
        assert set(out) == set(ev.EVIDENCE_CONTRACT_FIELDS)


# 8. 三族返回结构必须含全部契约字段（防字段漂移）
@pytest.mark.asyncio
async def test_all_families_return_full_contract_fields(monkeypatch):
    assert ev.EVIDENCE_CONTRACT_FIELDS == ("family", "verdict", "execution_state",
                                           "evidence", "reason", "attempts")
    assert ev.CANDIDATE_FAMILIES == ("oob_blind", "cross_identity", "timing")
    s = _FakeSession(["b", "c"])
    cases = {
        "oob_blind": _oob_ctx(case_id="case-t16-fixture-0008", token="tok-t16-0008"),
        "cross_identity": {"role_sessions": [{"session": s, "role": "owner"},
                                             {"session": s, "role": "other"}]},
        "timing": {"trials": [{"control_ms": 100.0, "probe_ms": 100.0}]},
    }
    for fam in ev.CANDIDATE_FAMILIES:
        out = await ev.verify_candidate_family(fam, url="http://fixture.local/x",
                                               param="p", session=s,
                                               context=cases[fam])
        assert set(out) == set(ev.EVIDENCE_CONTRACT_FIELDS), fam
        assert out["family"] == fam
        assert out["verdict"] in ev.CONTRACT_VERDICTS
        assert out["execution_state"] in ev.CONTRACT_EXEC_STATES
        assert isinstance(out["evidence"], dict)
        assert isinstance(out["reason"], str) and out["reason"]
        assert isinstance(out["attempts"], int)

    # 接线守卫：总开关（settings.candidate_family_verification）为假时，
    # 入口必须显式 blocked —— 绝不静默放行、也不静默伪造 inconclusive 之外的结论。
    monkeypatch.setattr(ev, "settings",
                        types.SimpleNamespace(candidate_family_verification=False))
    off = await ev.verify_candidate_family("timing", url="http://fixture.local/x",
                                           param="p", session=s,
                                           context=cases["timing"])
    assert off["verdict"] == "inconclusive"
    assert off["execution_state"] == "blocked"
    assert "关闭" in off["reason"]
