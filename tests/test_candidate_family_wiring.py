# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""三候选族接线守卫（6 用例，2026-10-17）——`phases_verify._verify_candidate_families`。

为什么存在：三个引擎只产"候选"就停（SSRF-OOB / IDOR / 竞争条件三族积压），
`core.exploit_verify.verify_candidate_family` 已实现却**无调用点** ⇒ "候选 → 确认"
的管线不闭合。本文件把收口点的回归红线钉死：

  1. 三族 type 字符串 → family 映射正确，且 oob_blind 调用前登记 case；
  2. 总开关为假 ⇒ 零调用、零副作用；
  3. 同一 (url, param, family) **跨轮**只验一次；
  4. verdict / execution_state / evidence / reason 如实写回 finding；
  5. 验证器抛异常 ⇒ 不冒泡，该条记 execution_state=unavailable 且**不伪造 verdict**；
  6. 只有 1 个身份时**仍然调用**（blocked 由契约给出，不由本函数提前 return）。

**全部离线**：`verify_candidate_family` / `register_case` /
`record_confirmation_transition` / `get_session_manager` 全部 monkeypatch 成记录器，
绝不发任何网络请求、绝不落盘。
"""
import asyncio
import types

from vulnclaw.ai.orchestration.phases import phases_verify as pv
from vulnclaw.core import coverage as cov
from vulnclaw.core import exploit_verify as ev
from vulnclaw.core import oob_channel as oc
from vulnclaw.core.auth import session_manager as sm_mod

OOB_TYPE = "SSRF-OOB盲打待确认(DNS/HTTP外带)"
IDOR_TYPE = "IDOR候选参数"
TIMING_TYPE = "竞争条件候选端点"


def _orch(pending=(), findings=(), session=None):
    """最小编排器替身（三个属性的来源与真实 orchestrator 同名同义）。"""
    return types.SimpleNamespace(
        _pending_verify=list(pending),
        findings=list(findings),
        session=session,
    )


def _oob_candidate(url="http://fixture.local/ssrf", param="u"):
    return {"type": OOB_TYPE, "url": url, "parameter": param,
            "oob_pending": True, "oob_scan_id": "scan-fixture-0001",
            "oob_domain": "fixture.oob.local", "method": "oob_ssrf",
            "payload": "http://tok-fixture-0001.fixture.oob.local/"}


def _idor_candidate(url="http://fixture.local/api/user/2", param="id"):
    return {"type": IDOR_TYPE, "url": url, "parameter": param,
            "value": "2", "method": "idor_candidate", "is_candidate": True}


def _timing_candidate(url="http://fixture.local/pay", param="amount"):
    return {"type": TIMING_TYPE, "url": url, "parameter": param,
            "diff_ratio": 0.0, "is_candidate": True}


class _Spy:
    """verifier / 漏斗台账 / OOB 登记 的统一记录器（零 IO）。"""

    def __init__(self, verdict="inconclusive", state="attempted", raises=False):
        self.calls = []
        self.transitions = []
        self.registered = []
        self.verdict = verdict
        self.state = state
        self.raises = raises

    async def verify(self, family, *, url, param, session, context=None):
        self.calls.append({"family": family, "url": url, "param": param,
                           "session": session, "context": context})
        if self.raises:
            raise RuntimeError("fixture-verifier-boom")
        return {"family": family, "verdict": self.verdict,
                "execution_state": self.state, "evidence": {"fixture": True},
                "reason": "fixture-reason", "attempts": 1}

    def register(self, token, case_id="", finding_id="", **kw):
        self.registered.append({"token": token, "case_id": case_id,
                                "finding_id": finding_id, "kw": kw})
        return None

    def record(self, case_id, from_state, to_state, **kw):
        self.transitions.append({"case_id": case_id, "from": from_state,
                                 "to": to_state, **kw})
        return True


def _resolved(roles=()):
    """resolve_dual_identities 的返回形状（字段口径取自 core/exploit_verify.py:1244-1305）。"""
    return {"identities": [{"label": r, "role": r, "session": object()} for r in roles],
            "why": "", "source": "identity_matrix", "identity_b_kind": "anonymous",
            "identities_available": len(roles)}


def _wire(monkeypatch, spy, roles=(), resolved=None):
    """把外部依赖换成记录器/假会话管理器（角色数、身份解析结果可指定）。

    2026-10-20：新增 resolved —— 收口点在可用身份 <2 时会调
    exploit_verify.resolve_dual_identities 做真正的身份解析；这里缺省 patch 成
    "解析不到"，否则单测会真跑 IdentityMatrix 的 L1-L5 阶梯探针（会出站）。
    """
    fake_sm = types.SimpleNamespace(get_roles=lambda: list(roles),
                                    sessions={r: object() for r in roles})
    _r = resolved if resolved is not None else {
        "identities": [], "why": "fixture-no-identity", "source": "identity_matrix",
        "identity_b_kind": "", "identities_available": 0}

    async def _resolve(url, *, session=None):
        return {k: (list(v) if k == "identities" else v) for k, v in _r.items()}

    monkeypatch.setattr(ev, "verify_candidate_family", spy.verify)
    monkeypatch.setattr(ev, "resolve_dual_identities", _resolve)
    monkeypatch.setattr(oc, "register_case", spy.register)
    monkeypatch.setattr(cov, "record_confirmation_transition", spy.record)
    monkeypatch.setattr(sm_mod, "get_session_manager", lambda: fake_sm)
    return spy


def _run(orch):
    return asyncio.run(pv._verify_candidate_families(orch))


def test_three_families_are_routed(monkeypatch):
    """三条候选（三族各一）⇒ 三次调用，family 映射正确；非候选条目被忽略。"""
    spy = _wire(monkeypatch, _Spy())
    oob, idor, timing = _oob_candidate(), _idor_candidate(), _timing_candidate()
    orch = _orch(pending=[oob, idor, timing,
                          {"type": "SQL注入", "url": "http://fixture.local/q?id=1"}])
    stats = _run(orch)

    assert [c["family"] for c in spy.calls] == ["oob_blind", "cross_identity", "timing"]
    assert (stats["candidates"], stats["attempted"]) == (3, 3)
    assert [oob["candidate_family"], idor["candidate_family"],
            timing["candidate_family"]] == ["oob_blind", "cross_identity", "timing"]
    # OOB 候选：调用前必须登记 case（token ↔ scan_id），否则回调无处归属
    assert spy.registered[0]["case_id"] == "scan-fixture-0001"
    assert spy.registered[0]["token"] == "http://tok-fixture-0001.fixture.oob.local/"
    # 漏斗：每条候选**调用前后各一次**迁移（candidate→attempted，attempted→结果）
    assert [(t["from"], t["to"]) for t in spy.transitions][0] == ("candidate", "attempted")
    assert [t["to"] for t in spy.transitions if t["from"] == "candidate"] == ["attempted"] * 3
    assert [t["from"] for t in spy.transitions if t["from"] != "candidate"] == ["attempted"] * 3


def test_gate_off_is_zero_side_effect(monkeypatch):
    """`settings.candidate_family_verification=False` ⇒ 零调用、零副作用。"""
    spy = _wire(monkeypatch, _Spy())
    monkeypatch.setattr(pv.settings, "candidate_family_verification", False, raising=False)
    orch = _orch(pending=[_oob_candidate(), _idor_candidate(), _timing_candidate()])
    stats = _run(orch)

    assert stats["candidates"] == 0 and stats["disabled"] is True
    assert (spy.calls, spy.transitions, spy.registered) == ([], [], [])
    assert not hasattr(orch, "_cf_verified_keys")  # 连去重集合都不建 ⇒ 真零副作用


def test_dedupe_same_url_param_family(monkeypatch):
    """同一 (url, param, family) 出现两次（跨 _pending_verify/findings）⇒ 只验一次且跨轮不重验。"""
    spy = _wire(monkeypatch, _Spy())
    orch = _orch(pending=[_oob_candidate()], findings=[_oob_candidate()])
    stats = _run(orch)

    assert len(spy.calls) == 1
    assert (stats["candidates"], stats["attempted"], stats["deduped"]) == (2, 1, 1)

    # 跨轮：同一实例再跑一遍 ⇒ 依然不重复验证
    stats2 = _run(orch)
    assert len(spy.calls) == 1
    assert (stats2["attempted"], stats2["deduped"]) == (0, 2)


def test_verdict_and_execution_state_written_back(monkeypatch):
    """契约结果如实写回 finding（verdict / execution_state / evidence / reason）。"""
    _wire(monkeypatch, _Spy(verdict="inconclusive", state="attempted"))
    f = _timing_candidate()
    stats = _run(_orch(pending=[f]))

    # 2026-10-17 主代理裁决：候选族结论只写 candidate_verdict；
    # finding["verdict"] 属 orchestrator 的 {confirm,likely,suspicious} 域，**不得被污染**
    # （_classify_finding_verdict 粘性 + dedupe._VERDICT_RANK 认不出 "confirmed"）。
    assert f["candidate_verdict"] == "inconclusive"
    assert "verdict" not in f, "主 verdict 域被候选族结论污染了"
    assert f["execution_state"] == "attempted"
    assert f["candidate_family"] == "timing"
    assert f["candidate_evidence"] == {"fixture": True}
    assert f["candidate_reason"] == "fixture-reason"
    assert (stats["inconclusive"], stats["confirmed"]) == (1, 0)


def test_verifier_exception_does_not_bubble(monkeypatch):
    """验证器抛异常 ⇒ 不冒泡；该条记 unavailable 且**绝不伪造 verdict**。"""
    _wire(monkeypatch, _Spy(raises=True))
    f = _idor_candidate()
    stats = _run(_orch(pending=[f]))  # 不抛异常 = 主验证流程不受影响

    assert (stats["errors"], stats["attempted"]) == (1, 0)
    assert f["candidate_family"] == "cross_identity"
    assert f["execution_state"] == "unavailable"
    assert "verdict" not in f, "异常路径也不得写主 verdict 域"
    assert "未被验证" in f["candidate_reason"]


def test_single_role_still_calls_verifier(monkeypatch):
    """身份 <2 ⇒ **仍然调用**（blocked 由契约给出，不由本函数提前 return）。"""
    spy = _wire(monkeypatch, _Spy(verdict="inconclusive", state="blocked"), roles=("user",))
    f = _idor_candidate()
    stats = _run(_orch(pending=[f]))

    assert len(spy.calls) == 1
    assert spy.calls[0]["context"]["role_sessions"] == []  # 身份不足 ⇒ 如实传空
    assert f["execution_state"] == "blocked"               # 执行事实，与 verdict 分开记
    assert stats["blocked"] == 1

    # 同上收口点的正向分支：两个身份 ⇒ role_sessions 装配为 [{role, session}, ...]
    spy2 = _wire(monkeypatch, _Spy(verdict="inconclusive", state="attempted"),
                 roles=("user", "admin"))
    f2 = _idor_candidate()
    _run(_orch(pending=[f2]))
    assert [r["role"] for r in spy2.calls[0]["context"]["role_sessions"]] == ["user", "admin"]
    assert all(r["session"] is not None for r in spy2.calls[0]["context"]["role_sessions"])


def test_funnel_reason_mapper_prefers_state_over_keywords():
    """state 是硬事实，优先于 reason 文本里的关键词（2026-10-17 主代理回归钉）。"""
    from vulnclaw.ai.orchestration.phases.phases_verify import _cf_funnel_reason

    # ① unavailable 必须先判：理由文本里即便含"重复"也必须是 no_verifier
    #    （实测踩过：timing 的"未做任何重复试验"被裸"重复"误判成 duplicate）
    assert _cf_funnel_reason("unavailable", "inconclusive",
                             {"reason": "无可用 session 且未提供时序样本：未做任何重复试验"}) == "no_verifier"
    # ② blocked 分支内才用关键词细分
    assert _cf_funnel_reason("blocked", "inconclusive",
                             {"reason": "多身份不可得（0 个）"}) == "missing_prerequisite"
    assert _cf_funnel_reason("blocked", "inconclusive",
                             {"reason": "预算耗尽"}) == "budget_exhausted"
    assert _cf_funnel_reason("blocked", "inconclusive",
                             {"reason": "通道熔断中"}) == "channel_unavailable"
    # ③ 真正跑完但没结论 ⇒ inconclusive_evidence
    assert _cf_funnel_reason("attempted", "inconclusive",
                             {"reason": "只有一次耗时差异，不可复现"}) == "inconclusive_evidence"
    # ④ confirmed / refuted 不是失败，不该被记成失败原因
    assert _cf_funnel_reason("attempted", "confirmed", {"reason": ""}) == ""


# ============================================================
# 2026-10-20：确认漏斗 95% 卡 missing_prerequisite 的两处接线缺口（红→绿）
# ============================================================
def test_idor_param_without_identity_evidence_is_not_a_candidate():
    """准入必须带证据：ID 参数名本身 ≠ 跨身份族候选。

    契约判据（core/exploit_verify.py:2353-2354）要求 B 侧读到"仅属主可见的受保护标记"，
    响应里零标记的端点在该族**原理上不可确认**；把它记成候选只会污染确认漏斗分母。
    实测 8090：25/25 幻影候选匿名读零标记，175/182 attempt 全 blocked。
    """
    from vulnclaw.engines.auth_idor_engines import IDOREngine

    eng = IDOREngine()
    # ① 纯参数名命中 + 响应零私有标记 ⇒ **连线索都不产出**（返回 None）。
    #
    # 2026-10-25 定点同步（本用例原锁定 2026-10-20 口径：返回 is_candidate=False 的
    # "idor_param_observed 线索"）。该口径已被 **2026-10-21** 的收紧取代，两个口径
    # 对同一输入互斥，只能留一个：
    #   · 引擎侧依据（engines/auth_idor_engines.py:149-166，日期 2026-10-21）：
    #     零标记时即使 is_candidate=False，报告里照样出现一条
    #     type=IDOR候选参数 / severity=Info 的 finding，而 detect_regression
    #     **只看 url 是否命中负样本路径、不看 severity** ⇒ GT 负样本 /safe 被计误报
    #     （实测 12 条，占 R10 严格口径 FP 的 12/22 = 55%，最大单一 FP 来源）。
    #   · 同日守卫（tests/test_safe_negatives_no_fp.py 用例 3 + 用例 5）直接断言
    #     `engine.check(...) is None`，与本用例①对同一分支的要求相反。
    #   ⇒ 本用例的真实契约是「**无证据不得声明候选**」，2026-10-21 口径比旧口径
    #     **更严格**（旧：产一条非候选 finding；新：零 finding）。故这里改锁新口径，
    #     ②（有 email 标记 ⇒ 必须是候选）保持不动，作为"功能没被废掉"的反向钉。
    plain = '{"status":"ok","items":[]}'
    r1 = asyncio.run(eng.check("http://fixture.local/sqli?id=1", "id",
                               (200, plain, {}), "id=1", None))
    assert r1 is None, f"零标记不得产出任何 IDOR finding（含非候选线索）: {r1}"
    # ② 响应含身份/隐私标记 ⇒ 该族判据可达，仍必须声明候选（回归钉：8090 /idor?id=1）
    owner = '{"email":"alice@fixture.local","id":1}'
    r2 = asyncio.run(eng.check("http://fixture.local/idor?id=1", "id",
                               (200, owner, {}), "id=1", None))
    assert r2 and r2.get("is_candidate") is True
    assert r2.get("method") == "idor_candidate"
    assert r2.get("identity_markers") == ["email"]


def test_explicit_non_candidate_is_not_counted_in_funnel(monkeypatch):
    """显式 is_candidate=False 的线索不占确认漏斗的 candidates/attempted 分母。"""
    spy = _wire(monkeypatch, _Spy())
    phantom = dict(_idor_candidate(url="http://fixture.local/.env", param="file"),
                   is_candidate=False, method="idor_param_observed")
    real = _idor_candidate()
    stats = _run(_orch(pending=[phantom, real]))

    assert stats["candidates"] == 1
    assert len(spy.calls) == 1 and spy.calls[0]["url"] == real["url"]


def test_resolved_dual_identities_feed_role_sessions(monkeypatch):
    """get_roles()<2 但身份解析器已给出 A/匿名 双身份 ⇒ 必须把 2 个身份交给契约。

    理由：blocked 必须是事实而非快照产物。实测（_runtime_cache/tmp 复现脚本）：
    同一时刻 get_roles()=['user'] + settings.idor_anon_pair=True ⇒
    resolve_dual_identities 给出 2 个身份（user / oracle_anon），而本函数传 0 个、
    零出站，契约回"多身份不可得（0 个）"。
    """
    spy = _wire(monkeypatch, _Spy(), roles=("user",),
                resolved=_resolved(("user", "oracle_anon")))
    f = _idor_candidate()
    _run(_orch(pending=[f]))

    rs = spy.calls[0]["context"]["role_sessions"]
    assert [r["role"] for r in rs] == ["user", "oracle_anon"]
    assert all(r["session"] is not None for r in rs)


def test_resolver_without_identity_keeps_honest_blocked(monkeypatch):
    """解析器也拿不到第二身份 ⇒ 如实传空、如实 blocked（fail-closed 不变）。"""
    spy = _wire(monkeypatch, _Spy(verdict="inconclusive", state="blocked"),
                roles=(), resolved=_resolved(()))
    f = _idor_candidate()
    stats = _run(_orch(pending=[f]))

    assert spy.calls[0]["context"]["role_sessions"] == []
    assert stats["blocked"] == 1
