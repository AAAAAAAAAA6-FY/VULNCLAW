# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""候选族 × 自适应动作选择接线守卫（7 用例，2026-10-17）——T1 自适应接线。

astra 第 ⑤ 步原文："Let the reasoning agent propose the next action and its expected
discriminating result. The orchestrator checks scope, prerequisites, side effects, and
cost; executes; then records the result against that prediction."

本文件把这条接线钉死：phases_verify._verify_candidate_families 不再盲目遍历候选，而是
  提动作（core.adaptive_actions.suggest_actions，按增益/成本降序）
  → 过四道闸（validate_proposal：scope / prerequisites / side-effects / cost）
  → 执行（既有契约 verify_candidate_family，调用与写回**一字未改**）
  → 对照预测记账（record_outcome：hit / miss / inconclusive / not_executed）
**全部离线**：契约 / OOB 登记 / 漏斗台账 / 会话管理器 / 自适应三函数全部 monkeypatch 成
记录器；记账落地到 tmp_path，绝不写生产台账、绝不发任何网络请求。

与 tests/test_candidate_family_wiring.py 并存的红线（本文件不动既有文件）：
  1. 执行顺序 = **提案顺序**（增益/成本降序），不是桶序；
  2. 被**硬闸**（cost / side_effects）拦下的候选**不执行**；
  3. prerequisites 闸的输入如实来自前提判定（cross_identity 需 >=2 身份）；
  4. actual_result 的字段逐一对得上契约结果（hit / miss / inconclusive 由
     adaptive_actions 自己判，本文件不重实现判定表）；
  5. 既有行为（去重 / model_prediction / 写回 / 漏斗 / OOB 登记）全保留；
  6. suggest_actions 抛异常 ⇒ 回落既有逐条遍历（零回归）；
  7. 统计计数逐键正确。
"""
import asyncio
import types

from vulnclaw.ai.orchestration.phases import phases_verify as pv
from vulnclaw.core import adaptive_actions as aa
from vulnclaw.core import coverage as cov
from vulnclaw.core import exploit_verify as ev
from vulnclaw.core import oob_channel as oc
from vulnclaw.core.auth import session_manager as sm_mod

OOB_TYPE = "SSRF-OOB盲打待确认(DNS/HTTP外带)"
IDOR_TYPE = "IDOR候选参数"
TIMING_TYPE = "竞争条件候选端点"

#: 夹具 URL → 族名（三族各一个默认 URL；同族第二条候选另给 URL）。
FAM_BY_URL = {
    "http://fixture.local/ssrf": "oob_blind",
    "http://fixture.local/api/user/2": "cross_identity",
    "http://fixture.local/api/user/3": "cross_identity",
    "http://fixture.local/pay": "timing",
}

#: 真函数引用（wrapper 要在 patch 之后仍能调到原实现，避免自递归）。
_REAL_SUGGEST = aa.suggest_actions
_REAL_VALIDATE = aa.validate_proposal
_REAL_RECORD = aa.record_outcome


def _orch(pending=(), findings=(), session=None, **extra):
    """最小编排器替身（属性名与真实 orchestrator 同义）。"""
    ns = types.SimpleNamespace(_pending_verify=list(pending), findings=list(findings),
                               session=session)
    for _k, _v in extra.items():
        setattr(ns, _k, _v)
    return ns


def _oob_candidate(url="http://fixture.local/ssrf", param="u"):
    return {"type": OOB_TYPE, "url": url, "parameter": param, "oob_pending": True,
            "oob_scan_id": "scan-fixture-0001", "oob_domain": "fixture.oob.local",
            "method": "oob_ssrf",
            "payload": "http://tok-fixture-0001.fixture.oob.local/"}


def _idor_candidate(url="http://fixture.local/api/user/2", param="id"):
    return {"type": IDOR_TYPE, "url": url, "parameter": param, "value": "2",
            "method": "idor_candidate", "is_candidate": True}


def _timing_candidate(url="http://fixture.local/pay", param="amount"):
    return {"type": TIMING_TYPE, "url": url, "parameter": param, "diff_ratio": 0.0,
            "is_candidate": True}


class _Spy:
    """契约 / 台账 / OOB 登记 / 自适应三函数的统一记录器（零 IO）。"""

    def __init__(self, verdict="inconclusive", state="attempted", raises=False,
                 by_family=None, by_url=None):
        self.calls = []
        self.transitions = []
        self.registered = []
        self.proposals = []
        self.suggested_cases = []
        self.gates = []
        self.outcomes = []
        self.verdict = verdict
        self.state = state
        self.raises = raises
        self.by_family = dict(by_family or {})
        self.by_url = dict(by_url or {})

    async def verify(self, family, *, url, param, session, context=None):
        self.calls.append({"family": family, "url": url, "param": param,
                           "session": session, "context": context})
        if self.raises:
            raise RuntimeError("fixture-verifier-boom")
        _v, _s = self.by_url.get(url, self.by_family.get(
            family, (self.verdict, self.state)))
        return {"family": family, "verdict": _v, "execution_state": _s,
                "evidence": {"fixture": True}, "reason": "fixture-reason",
                "attempts": 1}

    def register(self, token, case_id="", finding_id="", **kw):
        self.registered.append({"token": token, "case_id": case_id,
                                "finding_id": finding_id, "kw": kw})
        return None

    def record(self, case_id, from_state, to_state, **kw):
        self.transitions.append({"case_id": case_id, "from": from_state,
                                 "to": to_state, **kw})
        return True


def _wire(monkeypatch, spy, roles=(), outcomes_path=None, suggest=None,
          validate=None, model_prediction=None, in_scope=True, resolved=None):
    """把外部依赖与自适应模块换成记录器（角色数可指定；记账强制落 tmp_path）。

    2026-10-20：`resolved` 与 tests/test_candidate_family_wiring.py::_wire 同义 ——
    收口点在可用身份 <2 时会调 exploit_verify.resolve_dual_identities 做真正的身份解析
    （内含 IdentityMatrix 的 L1-L5 阶梯 + 匿名兜底）。缺省 patch 成"解析不到"，否则本文件
    这类**离线**单元测试会真跑阶梯探针（对 fixture.local 出站），且 prereq 闸输入会被
    匿名兜底悄悄改成 True。需要验证"解析到 2 个身份"的分支请显式传 resolved。
    """
    fake_sm = types.SimpleNamespace(get_roles=lambda: list(roles),
                                    sessions={r: object() for r in roles})
    _r = resolved if resolved is not None else {
        "identities": [], "why": "fixture-no-identity", "source": "identity_matrix",
        "identity_b_kind": "", "identities_available": 0}

    async def _resolve(url, *, session=None):
        return {k: (list(v) if k == "identities" else v) for k, v in _r.items()}

    monkeypatch.setattr(ev, "resolve_dual_identities", _resolve)
    monkeypatch.setattr(ev, "verify_candidate_family", spy.verify)
    monkeypatch.setattr(oc, "register_case", spy.register)
    monkeypatch.setattr(cov, "record_confirmation_transition", spy.record)
    monkeypatch.setattr(sm_mod, "get_session_manager", lambda: fake_sm)
    monkeypatch.setattr(pv, "_adaptive_target_in_scope", lambda url: bool(in_scope))
    if model_prediction is not None:
        monkeypatch.setattr(pv, "_assemble_model_prediction",
                            lambda model, finding: dict(model_prediction))

    def _suggest(cases, max_proposals=5, **kw):
        spy.suggested_cases = list(cases)
        _props = list((suggest or _REAL_SUGGEST)(cases, max_proposals=max_proposals)
                      or [])
        spy.proposals = list(_props)
        return _props

    def _validate(proposal, **kw):
        spy.gates.append({"action_id": getattr(proposal, "action_id", ""),
                          "kind": getattr(proposal, "kind", ""), **kw})
        return (validate or _REAL_VALIDATE)(proposal, **kw)

    def _record(proposal, actual, **kw):
        spy.outcomes.append({
            "action_id": getattr(proposal, "action_id", ""),
            "kind": getattr(proposal, "kind", ""),
            "expected": getattr(proposal, "expected_discriminating_result", ""),
            "actual": dict(actual or {}),
            "cost": getattr(proposal, "cost_estimate", 0.0)})
        if outcomes_path is not None:
            kw.setdefault("path", str(outcomes_path))
        return _REAL_RECORD(proposal, actual, **kw)

    monkeypatch.setattr(aa, "suggest_actions", _suggest)
    monkeypatch.setattr(aa, "validate_proposal", _validate)
    monkeypatch.setattr(aa, "record_outcome", _record)
    return spy


def _run(orch):
    return asyncio.run(pv._verify_candidate_families(orch))


def _fams(calls):
    return [FAM_BY_URL[c["url"]] for c in calls]


# ---------------------------------------------------------------- 1
def test_proposals_run_in_ranked_order_not_bucket_order(monkeypatch, tmp_path):
    """执行顺序 = **提案顺序**（增益/成本降序）：桶序被推翻 ⇒ 证明不是盲目遍历。"""
    spy = _wire(monkeypatch, _Spy(), roles=("user", "admin"),
                outcomes_path=tmp_path / "o.jsonl")
    oob, idor, timing = _oob_candidate(), _idor_candidate(), _timing_candidate()
    # 桶序**刻意反着放**（最贵的 timing 在最前，最便宜的 oob 在最后）
    stats = _run(_orch(pending=[timing, idor, oob]))

    assert len(spy.proposals) == 3                       # 每条候选一条提案
    _prio = [round(p.priority, 4) for p in spy.proposals]
    assert _prio == sorted(_prio, reverse=True)          # 增益/成本降序
    assert [FAM_BY_URL[p.target] for p in spy.proposals] == [
        "oob_blind", "cross_identity", "timing"]
    # ① 顺序红线：执行顺序 == 提案顺序，且 **不等于** 桶序
    assert _fams(spy.calls) == ["oob_blind", "cross_identity", "timing"]
    assert _fams(spy.calls) != ["timing", "cross_identity", "oob_blind"]
    # ② 三条都过闸 ⇒ 三条都执行；四道闸逐条核过
    assert [g["kind"] for g in spy.gates] == [
        "distinguish_explanation"] * 3
    assert all(g["scope_ok"] is True and g["prerequisites_met"] is True
               and g["side_effect_level"] == "read" for g in spy.gates)
    assert stats["attempted"] == 3
    assert stats["adaptive"]["proposed"] == 3
    assert stats["adaptive"]["executed"] == 3
    assert stats["adaptive"]["gated"] == 0
    assert stats["adaptive"]["executed_by_adaptive"] == 3


# ---------------------------------------------------------------- 2
def test_cost_gate_blocks_execution(monkeypatch, tmp_path):
    """预算不足 ⇒ cost 闸硬拦 ⇒ **该候选不执行**（契约零调用、零伪造结论）。"""
    spy = _wire(monkeypatch, _Spy(), roles=("user", "admin"),
                outcomes_path=tmp_path / "o.jsonl")
    f = _timing_candidate()                       # timing 成本 2.0
    stats = _run(_orch(pending=[f], _cf_adaptive_budget_remaining=0.5))

    assert spy.calls == []                        # 契约**一次都没被调用**
    assert stats["attempted"] == 0
    assert stats["adaptive"]["gated"] == 1
    assert stats["adaptive"]["gated_by"] == {"cost": 1}
    assert stats["adaptive"]["executed"] == 0
    assert stats["adaptive"]["not_executed"] == 1
    assert "candidate_verdict" not in f           # 没验过 ⇒ 绝不写结论
    assert "execution_state" not in f
    # 被拦的是**提案**：记 not_executed（不是 miss —— 没有观测就没有预测对错）
    assert [o["actual"] for o in spy.outcomes] == [{"executed": False}]


# ---------------------------------------------------------------- 3
def test_prerequisite_gate_inputs_and_soft_fallback(monkeypatch, tmp_path):
    """1 个身份 ⇒ prerequisites_met=False ⇒ 提案被 prerequisites 闸拦（前提是硬输入）。

    本层对 scope / prerequisites 采取**软拦**：丢弃提案、**就地**回落既有保守验证，让契约
    如实记 blocked —— 硬拦会打掉既有红线
    tests/test_candidate_family_wiring.py::test_single_role_still_calls_verifier
    （「身份<2 仍然调用，blocked 由契约给出，不由本函数提前 return」）。两者一起钉死。
    """
    spy = _wire(monkeypatch, _Spy(verdict="inconclusive", state="blocked"),
                roles=("user",), outcomes_path=tmp_path / "o.jsonl")
    f = _idor_candidate()
    stats = _run(_orch(pending=[f]))

    # 前提没解开 ⇒ 提的是「解锁」类动作（resolve_prerequisite），不是「判别」类
    assert [g["kind"] for g in spy.gates] == ["resolve_prerequisite"]
    assert spy.gates[0]["prerequisites_met"] is False
    assert stats["adaptive"]["gated"] == 1
    assert stats["adaptive"]["gated_by"] == {"prerequisites": 1}
    assert stats["adaptive"]["soft_blocked_fallback"] == 1
    # 软拦：契约仍是权威判定者（既有架构裁决），blocked 如实写回 + 漏斗记账
    assert len(spy.calls) == 1
    assert spy.calls[0]["context"]["role_sessions"] == []
    assert f["execution_state"] == "blocked"
    assert stats["blocked"] == 1
    assert stats["adaptive"]["executed"] == 1
    assert [o["actual"] for o in spy.outcomes] == [{"executed": False}]


# ---------------------------------------------------------------- 4
def test_record_outcome_maps_contract_result(monkeypatch, tmp_path):
    """actual_result 逐字段映射自契约结果（hit / miss / inconclusive 由模块自己判）。"""
    path = tmp_path / "o.jsonl"

    # ① confirmed ⇒ 领先分支 = 提案的预测 ⇒ hit
    spy = _wire(monkeypatch, _Spy(by_family={"timing": ("confirmed", "attempted")}),
                roles=("user", "admin"), outcomes_path=path)
    stats = _run(_orch(pending=[_timing_candidate()]))
    assert spy.outcomes[-1]["expected"] == "timing:reproducible_delta"
    assert spy.outcomes[-1]["actual"] == {
        "discriminating_result": "timing:reproducible_delta",
        "case_closed": True, "requests_used": 1}
    assert stats["adaptive"]["hit"] == 1

    # ② refuted ⇒ 另一分支 ⇒ miss（预测被否证，这正是要记的校准事实）
    spy2 = _wire(monkeypatch, _Spy(by_family={"timing": ("refuted", "attempted")}),
                 roles=("user", "admin"), outcomes_path=path)
    stats2 = _run(_orch(pending=[_timing_candidate()]))
    assert spy2.outcomes[-1]["actual"]["discriminating_result"] == "timing:noise_only"
    assert stats2["adaptive"]["miss"] == 1

    # ③ inconclusive + blocked ⇒ **拿不到的字段一律不填**（判别结果缺席）⇒ inconclusive
    spy3 = _wire(monkeypatch, _Spy(by_family={"timing": ("inconclusive", "blocked")}),
                 roles=("user", "admin"), outcomes_path=path)
    stats3 = _run(_orch(pending=[_timing_candidate()]))
    assert spy3.outcomes[-1]["actual"] == {"prerequisite_resolved": False,
                                           "requests_used": 1}
    assert "discriminating_result" not in spy3.outcomes[-1]["actual"]
    assert stats3["adaptive"]["inconclusive"] == 1
    # 真实台账落盘（append-only），三条记录都在 tmp_path 里
    assert path.read_text(encoding="utf-8").count(chr(10)) == 3


# ---------------------------------------------------------------- 5
def test_existing_behaviour_preserved(monkeypatch, tmp_path):
    """零回归：去重集 / model_prediction / OOB 登记 / 写回 / 漏斗 全部照旧。"""
    spy = _wire(monkeypatch, _Spy(verdict="inconclusive", state="attempted"),
                roles=("user", "admin"), outcomes_path=tmp_path / "o.jsonl",
                model_prediction={"predicted": "deny"})
    oob, idor = _oob_candidate(), _idor_candidate()
    # 同一 (url, param, family) 在两处来源各出现一次 ⇒ 必须去重
    orch = _orch(pending=[oob], findings=[idor, _oob_candidate()])
    stats = _run(orch)

    assert (stats["candidates"], stats["deduped"]) == (3, 1)
    assert len(spy.calls) == 2
    # OOB：调用前登记 case（token ↔ scan_id），否则延迟回调无法归属
    assert spy.registered[0]["case_id"] == "scan-fixture-0001"
    assert spy.registered[0]["token"] == "http://tok-fixture-0001.fixture.oob.local/"
    # 越权族：model_prediction 仍进契约 context，并写回 finding
    _idor_call = [c for c in spy.calls if c["family"] == "cross_identity"][0]
    assert _idor_call["context"]["model_prediction"] == {"predicted": "deny"}
    assert idor["app_model_prediction"] == {"predicted": "deny"}
    # 写回：结论只进 candidate_verdict，**绝不污染**主 verdict 域
    assert oob["candidate_verdict"] == "inconclusive"
    assert oob["execution_state"] == "attempted"
    assert oob["candidate_evidence"] == {"fixture": True}
    assert oob["candidate_reason"] == "fixture-reason"
    assert "verdict" not in oob
    # 漏斗：每条候选调用前后各一次迁移
    assert [t["to"] for t in spy.transitions if t["from"] == "candidate"] == [
        "attempted"] * 2
    assert [t["from"] for t in spy.transitions if t["from"] != "candidate"] == [
        "attempted"] * 2
    # 跨轮：同一实例再跑 ⇒ 不重验、全进去重桶
    stats2 = _run(orch)
    assert len(spy.calls) == 2
    assert (stats2["attempted"], stats2["deduped"]) == (0, 3)


# ---------------------------------------------------------------- 6
def test_suggest_actions_exception_falls_back(monkeypatch, tmp_path):
    """suggest_actions 抛异常 ⇒ **回落既有逐条遍历**：候选仍被验证（零回归证明）。"""
    def _boom(cases, max_proposals=5, **kw):
        raise RuntimeError("fixture-suggest-boom")

    spy = _wire(monkeypatch, _Spy(), roles=("user", "admin"),
                outcomes_path=tmp_path / "o.jsonl", suggest=_boom)
    stats = _run(_orch(pending=[_oob_candidate(), _idor_candidate(),
                                _timing_candidate()]))

    # 既有桶序、既有计数、既有写回：全部照旧
    assert _fams(spy.calls) == ["oob_blind", "cross_identity", "timing"]
    assert stats["attempted"] == 3
    assert spy.proposals == []
    assert spy.outcomes == []                    # 没有提案 ⇒ 无预测可对照 ⇒ 不记账
    assert stats["adaptive"] == {"fallback": True}


# ---------------------------------------------------------------- 7
def test_adaptive_stats_counts(monkeypatch, tmp_path):
    """统计各计数正确：proposed / gated / executed / hit / miss / inconclusive /
    not_executed（预算按排名消耗 ⇒ 最贵且排在最后的那条被 cost 闸拦下）。"""
    spy = _wire(monkeypatch,
                _Spy(by_family={"oob_blind": ("confirmed", "attempted"),
                                "cross_identity": ("refuted", "attempted"),
                                "timing": ("inconclusive", "attempted")},
                     by_url={"http://fixture.local/api/user/3":
                             ("inconclusive", "attempted")}),
                roles=("user", "admin"), outcomes_path=tmp_path / "o.jsonl")
    timing = _timing_candidate()
    orch = _orch(pending=[_oob_candidate(), _idor_candidate(),
                          _idor_candidate(url="http://fixture.local/api/user/3",
                                          param="uid"),
                          timing],
                 _cf_adaptive_budget_remaining=5.0)
    stats = _run(orch)
    _ad = stats["adaptive"]

    assert _ad["proposed"] == 4
    assert _ad["budget_remaining"] == 5.0
    # 执行顺序 = 提案顺序（oob 1.0 → idor 1.5 → idor 1.5 → timing 2.0）
    assert _fams(spy.calls) == ["oob_blind", "cross_identity", "cross_identity"]
    assert _ad["executed"] == 3
    assert _ad["executed_by_adaptive"] == 3
    assert _ad["gated"] == 1
    assert _ad["gated_by"] == {"cost": 1}          # 只剩 1.0 < timing 成本 2.0
    assert _ad["hit"] == 1                         # oob: confirmed
    assert _ad["miss"] == 1                        # idor#1: refuted
    assert _ad["inconclusive"] == 1                # idor#2: inconclusive
    assert _ad["not_executed"] == 1                # timing: 被 cost 闸拦下
    # 既有计数器不受影响
    assert stats["attempted"] == 3
    assert "candidate_verdict" not in timing
