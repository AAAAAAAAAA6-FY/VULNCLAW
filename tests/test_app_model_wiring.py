# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""持久应用模型接线守卫（6 用例，2026-10-17）—— 越权（IDOR）族的前提判定。

为什么存在：core/app_model.py 已实现、且自带 falsifier（test_8：喂 3 条观测后**预测未观测**
组合，只复述观测的实现会失败），但**全仓零调用点** ⇒ 35 条 IDOR 候选仍走老路；同时
cross_identity 族因拿不到第二个身份 session，真实扫描里**稳定 blocked**。本文件把
_verify_candidate_families 与模型的接线钉死：

  1. IDOR 候选 + 会话角色 ⇒ 模型里真有 >=2 条 identity 事实（provenance=observed）；
  2. **provenance 诚实**：引擎输出/响应直读的判定标 observed，由参数名/URL 结构推断的
     标 inferred —— 两者必须不同（不许把推断冒充观测）；
  3. 模型给出 denied 前提 ⇒ 契约 context["model_prediction"] 带上身份/资源/操作/依据链，
     而**结论仍由契约给**（模型绝不写 confirmed）；
  4. 无越权候选 / 建模抛异常 ⇒ fail-open：不建模型、role_sessions 逻辑与改动前一致、不崩；
  5. 统计里 app_model_facts / app_model_unresolved 与模型自陈一致（供报告消费）。

**全部离线**：verify_candidate_family / register_case / record_confirmation_transition /
get_session_manager 全被换成本地记录器，不发任何网络请求、不落盘。
"""
import asyncio
import types

from vulnclaw.ai.orchestration.phases import phases_verify as pv
from vulnclaw.core import app_model as app_model_mod
from vulnclaw.core import coverage as cov
from vulnclaw.core import exploit_verify as ev
from vulnclaw.core import oob_channel as oc
from vulnclaw.core.auth import session_manager as sm_mod

IDOR_TYPE = "IDOR候选参数"
TIMING_TYPE = "竞争条件候选端点"
IDOR_URL = "http://fixture.local/api/users/2"
IDOR_PARAM = "user_id"


def _idor(url=IDOR_URL, param=IDOR_PARAM, **extra):
    """IDOR 候选（字段口径取自 engines/auth_idor_engines.py 的真实产出）。"""
    f = {"type": IDOR_TYPE, "url": url, "parameter": param, "value": "2",
         "method": "idor_candidate", "is_candidate": True}
    f.update(extra)
    return f


def _orch(pending=(), findings=(), session=None, **extra):
    """最小编排器替身（属性名与真实 orchestrator 同名同义）。"""
    return types.SimpleNamespace(_pending_verify=list(pending), findings=list(findings),
                                 session=session, **extra)


class _Spy:
    """验证器 / 漏斗台账的统一记录器（零 IO）。"""

    def __init__(self, verdict="inconclusive", state="attempted"):
        self.calls = []
        self.transitions = []
        self.verdict = verdict
        self.state = state

    async def verify(self, family, *, url, param, session, context=None):
        self.calls.append({"family": family, "url": url, "param": param,
                           "session": session, "context": context})
        return {"family": family, "verdict": self.verdict, "execution_state": self.state,
                "evidence": {"fixture": True}, "reason": "fixture-reason", "attempts": 1}

    def record(self, case_id, from_state, to_state, **kw):
        self.transitions.append({"case_id": case_id, "from": from_state, "to": to_state})
        return True


def _wire(monkeypatch, roles=(), verdict="inconclusive", state="attempted"):
    """四处外部依赖 → 记录器/假会话管理器。"""
    spy = _Spy(verdict=verdict, state=state)
    fake_sm = types.SimpleNamespace(get_roles=lambda: list(roles),
                                    sessions={r: object() for r in roles})
    monkeypatch.setattr(ev, "verify_candidate_family", spy.verify)
    monkeypatch.setattr(oc, "register_case", lambda *a, **k: None)
    monkeypatch.setattr(cov, "record_confirmation_transition", spy.record)
    monkeypatch.setattr(sm_mod, "get_session_manager", lambda: fake_sm)
    return spy


def _run(orch):
    return asyncio.run(pv._verify_candidate_families(orch))


def _observed_identities(model):
    return [f for f in model.facts()
            if f.get("kind") == "identity" and f.get("provenance") == "observed"]


def test_idor_candidates_plus_roles_seed_observed_identities(monkeypatch):
    """用例 1：有 IDOR 候选 + 2 个角色 ⇒ 模型里 >=2 条 identity 事实（observed）。"""
    _wire(monkeypatch, roles=("user", "admin"))
    orch = _orch(pending=[_idor(),
                         _idor(url="http://fixture.local/api/orders/9", param="order_id")])
    model = pv._build_app_model_from_findings(orch)

    idents = _observed_identities(model)
    assert len(idents) >= 2
    assert {f["subject"] for f in idents} == {"user", "admin"}
    assert all(f["provenance"] == "observed" for f in idents)
    assert len(model) > 0


def test_provenance_observed_and_inferred_are_distinct(monkeypatch):
    """用例 2：引擎输出直读 ⇒ observed；参数名/URL 结构推断 ⇒ inferred（两者必须不同）。"""
    _wire(monkeypatch, roles=("user", "admin"))
    f = _idor(observed_access={"identity": "user", "effect": "denied"})
    model = pv._build_app_model_from_findings(_orch(pending=[f]))

    observed = [x for x in model.facts() if x["provenance"] == "observed"
                and (x.get("attrs") or {}).get("effect") == "denied"]
    inferred = [x for x in model.facts() if x["provenance"] == "inferred"]
    assert observed and inferred
    assert observed[0]["attrs"]["identity"] == "user"
    assert observed[0]["attrs"]["resource"] == pv._app_model_resource_key(IDOR_URL, IDOR_PARAM)
    # 诚实性红线：直读事实 != 推断事实，且推断出来的东西必须自陈"未直读响应"
    assert observed[0]["provenance"] == "observed"
    assert inferred[0]["provenance"] == "inferred"
    assert observed[0]["provenance"] != inferred[0]["provenance"]
    assert any("未直读" in (x.get("note") or "") for x in inferred)
    assert not any("未直读" in (x.get("note") or "") for x in observed)


def test_denied_prediction_reaches_contract_context(monkeypatch):
    """用例 3：模型能给出 denied ⇒ 契约 context 带 model_prediction；结论仍由契约给。"""
    spy = _wire(monkeypatch, roles=("user", "admin"))
    f = _idor()
    orch = _orch(pending=[f],
                 app_policy=[{"identity": "admin", "resource": "*", "operation": "*",
                              "effect": "denied", "source": "PM-114 归属规则"}])
    stats = _run(orch)

    assert len(spy.calls) == 1 and spy.calls[0]["family"] == "cross_identity"
    mp = spy.calls[0]["context"]["model_prediction"]
    assert mp["identity"] == "admin"
    assert mp["resource"] == pv._app_model_resource_key(IDOR_URL, IDOR_PARAM)
    assert mp["operation"] == "read"
    assert mp["prediction"] == "denied"
    assert mp["basis"] and mp["basis"][0]["provenance"] == "operator_asserted"
    assert f["app_model_prediction"] == mp  # 同一份前提判定写回 finding，供复核回溯
    # 模型**只**提供前提：verdict 域不得被模型污染，结论仍由契约给
    assert f["candidate_verdict"] == "inconclusive"
    assert "verdict" not in f
    assert (stats["attempted"], stats["confirmed"]) == (1, 0)


def test_no_idor_candidate_keeps_legacy_path(monkeypatch):
    """用例 4：无 IDOR 候选 ⇒ 不建模型、不崩，role_sessions 逻辑与改动前一致。"""
    spy = _wire(monkeypatch, roles=("user", "admin"))
    seen = {"calls": 0}
    real = pv._build_app_model_from_findings

    def _counting(orch):
        seen["calls"] += 1
        return real(orch)

    monkeypatch.setattr(pv, "_build_app_model_from_findings", _counting)
    orch = _orch(pending=[{"type": TIMING_TYPE, "url": "http://fixture.local/pay",
                           "parameter": "amount"}])
    stats = _run(orch)

    assert seen["calls"] == 0  # 只有越权族在场才建模
    assert len(spy.calls) == 1 and spy.calls[0]["family"] == "timing"
    # 改动前口径：role_sessions 只服务 cross_identity ⇒ 无越权候选时恒为空
    assert spy.calls[0]["context"]["role_sessions"] == []
    assert "model_prediction" not in spy.calls[0]["context"]
    assert (stats["app_model_facts"], stats["app_model_unresolved"]) == (0, 0)


def test_app_model_construction_failure_is_fail_open(monkeypatch):
    """用例 5：ApplicationModel 构造抛异常 ⇒ 主流程不受影响（fail-open，不伪造前提）。"""

    class _Boom:
        def __init__(self):
            raise RuntimeError("fixture-model-boom")

    monkeypatch.setattr(app_model_mod, "ApplicationModel", _Boom)
    spy = _wire(monkeypatch, roles=("user", "admin"))
    f = _idor()
    orch = _orch(pending=[f],
                 app_policy=[{"identity": "admin", "resource": "*", "operation": "*",
                              "effect": "denied"}])
    stats = _run(orch)  # 不抛异常 = 主验证流程不受影响

    assert stats["attempted"] == 1
    ctx = spy.calls[0]["context"]
    assert [r["role"] for r in ctx["role_sessions"]] == ["user", "admin"]  # 既有逻辑不变
    assert "model_prediction" not in ctx
    assert "app_model_prediction" not in f
    assert (stats["app_model_facts"], stats["app_model_unresolved"]) == (0, 0)
    assert f["candidate_family"] == "cross_identity"


def test_stats_report_model_facts_and_unresolved(monkeypatch):
    """用例 6：app_model_facts / app_model_unresolved 与模型自陈一致（供报告消费）。"""
    _wire(monkeypatch, roles=("user", "admin"))
    # 两条候选、既无观测也无操作员策略 ⇒ 每条留一条 unresolved **问题**（不冒充事实）
    orch = _orch(pending=[_idor(),
                         _idor(url="http://fixture.local/api/orders/9", param="order_id")])
    model = pv._build_app_model_from_findings(orch)
    stats = _run(orch)

    assert stats["app_model_facts"] == len(model.facts())
    assert stats["app_model_unresolved"] == len(model.unresolved())
    assert stats["app_model_unresolved"] == 2
    assert all(q["provenance"] == "unresolved" for q in model.unresolved())
    # 未决问题是**问题**，不得参与预测（模型只认观测/推断/操作员断言）
    assert model.predict_access("user", pv._app_model_resource_key(IDOR_URL, IDOR_PARAM),
                               "read") == "unknown"
