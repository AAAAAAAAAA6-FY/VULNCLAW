# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""实验协议机械守卫（astra 路线图第②节验收 + 第⑧节机械守卫回归测试）。

docs/design/ASTRA_NEXT_PHASE_ROADMAP.md 第②节验收判据（原文）：
  · 引用不存在的证据、缺失前置条件、动作未注册、裁决规则未注册，均在执行前拒绝。
第⑧节机械守卫（原文，需要回归测试钉住）：
  · 幻觉扩散为事实（derived 永不满足义务 / 观测必须真实登记）；
  · 重复试探消耗预算（spec_fingerprint 去重 + 单实例 max_specs 硬边界）；
  · 失败后改写假设保住结论（spec frozen + 台账事件重放可复核）。

被测契约（只读，禁改 src/）：
  · src/vulnclaw/core/experiment_spec.py —— validate_experiment_spec / spec_fingerprint /
    ACTION、DECISION_RULE、PREDICATE 三注册表 / ObservationStore
  · src/vulnclaw/ai/orchestration/experiment_loop.py —— ExperimentLoop.run_candidate 六路径

纪律：**拒绝路径是正确行为** —— 每条用例钉的是"必须拒绝 + 原因可归因"，
任何为了让断言变绿而放宽被测判据的改动都会在这里红。全部离线：
动作 fn 一律测试桩（不碰真目标），台账经 VULNCLAW_HYPOTHESIS_LEDGER_DIR 落 tmp_path。
"""
import os
from dataclasses import replace

import pytest

from vulnclaw.ai.orchestration.experiment_loop import (
    CandidateExperiment,
    ExperimentLoop,
    register_default_action,
)
from vulnclaw.config.settings import settings
from vulnclaw.core import hypothesis as hyp
from vulnclaw.core.experiment_spec import (
    ActionSpec,
    Budget,
    DecisionRule,
    ExpectedObservation,
    ExperimentSpec,
    FalsifyPredicate,
    ObservationStore,
    Precondition,
    digest_payload,
    get_action,
    get_decision_rule,
    get_falsify_predicate,
    register_action,
    register_decision_rule,
    register_falsify_predicate,
    spec_fingerprint,
    validate_experiment_spec,
)

# ---------------------------------------------------------------------------
# 守卫专用注册表条目（autouse 夹具保证用例间互不污染、不泄漏给其它测试文件）
# ---------------------------------------------------------------------------
_ACT = "guard_probe_action"          # 已注册且已实现（正对照动作）
_ACT_GAP = "guard_gap_action"        # 已注册但未实现（能力缺口）
_RULE = "guard_rule"
_PRED = "guard_pred"


def _noop_action(**kw):
    return {"observations": []}


def _ensure_guard_registry():
    """登记守卫测试专用的动作/规则/判据（幂等；清理由 _isolated_registries 负责）。"""
    if get_action(_ACT) is None:
        register_action(ActionSpec(
            name=_ACT, schema={"url": "str", "marker": "str"},
            fn=_noop_action, description="守卫测试正对照动作"))
    if get_action(_ACT_GAP) is None:
        register_action(ActionSpec(
            name=_ACT_GAP, schema={"url": "str"}, fn=None,
            description="守卫测试能力缺口（fn=None）"))
    if get_decision_rule(_RULE) is None:
        register_decision_rule(DecisionRule(
            name=_RULE, obligations=(), judge=None, description="守卫测试裁决规则"))
    if get_falsify_predicate(_PRED) is None:
        register_falsify_predicate(FalsifyPredicate(
            name=_PRED, fn=None, description="守卫测试反证判据"))


@pytest.fixture(autouse=True)
def _isolated_registries(monkeypatch):
    """每用例前后快照/还原三注册表 —— 本文件的注入（fn 注入、临时动作）绝不外泄。

    协议总开关随夹具开启：本文件全部用例测的是**协议开启下**的行为矩阵
    （settings.experiment_protocol_enabled 默认 False ⇒ 不开则所有候选在
    L0.5 被 protocol_disabled 拒绝，行为矩阵无从验证）。总开关自身的
    拒绝路径由 test_protocol_switch_disabled_rejects_attributably 单测覆盖。
    """
    monkeypatch.setattr(settings, "experiment_protocol_enabled", True)
    from vulnclaw.core import experiment_spec as ES

    snap = (dict(ES.ACTION_REGISTRY), dict(ES.DECISION_RULE_REGISTRY),
            dict(ES.PREDICATE_REGISTRY))
    _ensure_guard_registry()
    try:
        yield
    finally:
        ES.ACTION_REGISTRY.clear()
        ES.ACTION_REGISTRY.update(snap[0])
        ES.DECISION_RULE_REGISTRY.clear()
        ES.DECISION_RULE_REGISTRY.update(snap[1])
        ES.PREDICATE_REGISTRY.clear()
        ES.PREDICATE_REGISTRY.update(snap[2])


@pytest.fixture()
def ledger_dir(tmp_path, monkeypatch):
    """台账隔离：ExperimentLoop 走 hyp.ledger_path ⇒ 读本环境变量。"""
    d = tmp_path / "hyp_ledger"
    monkeypatch.setenv("VULNCLAW_HYPOTHESIS_LEDGER_DIR", str(d))
    return d


# ---------------------------------------------------------------------------
# A 组基座：一个"零拒绝"的正对照规格 + 登记过 RAW 观测的仓
# ---------------------------------------------------------------------------
def _make_store(*, with_derived: bool = False) -> ObservationStore:
    store = ObservationStore()
    store.register_raw("obs-raw-1", bundle_id="b-guard",
                       payload_digest=digest_payload(b"raw-bytes"),
                       source="collector")
    if with_derived:
        store.register_derived("obs-derived-1", bundle_id="b-guard",
                               payload_digest=digest_payload(b"derived"),
                               source="summarizer")
    return store


def _make_spec(**over) -> ExperimentSpec:
    spec = ExperimentSpec(
        hypothesis_id="H-guard",
        hypothesis_version=1,
        observation_refs=("obs-raw-1",),
        competing_explanations=("对象原本共享", "缓存返回公共内容"),
        target="http://guard.local",
        action_ref=_ACT,
        typed_arguments={"url": "http://guard.local/doc", "marker": "MARK"},
        expected_observations=(ExpectedObservation(desc="anon_read_private"),),
        falsify_predicate=_PRED,
        decision_rule_ref=_RULE,
        budget=Budget(max_requests=4, max_seconds=30),
    )
    return replace(spec, **over) if over else spec


# ============================================================
# A. 拒绝矩阵 —— 第②节验收：四类硬拒绝 + 完整性检查，执行前拦截
# ============================================================
def test_reject_unknown_observation_ref():
    """引用未登记观测 ⇒ 拒绝；且 refs 全灭时必须同时报 no_raw（无 RAW 可满足义务）。"""
    store = _make_store()
    base = _make_spec()
    assert validate_experiment_spec(base, store) == [], "正对照必须零拒绝"
    rejects = validate_experiment_spec(
        replace(base, observation_refs=("obs-never-registered",)), store)
    assert "unknown_observation_ref:obs-never-registered" in rejects
    assert "no_raw_observation" in rejects


def test_reject_no_raw_observation_derived_only():
    """纯 derived 引用：登记过 ≠ 可消费 —— 派生材料永不满足执行义务。"""
    store = _make_store(with_derived=True)
    base = _make_spec()
    rejects = validate_experiment_spec(
        replace(base, observation_refs=("obs-derived-1",)), store)
    assert "no_raw_observation" in rejects
    assert not any(r.startswith("unknown_observation_ref") for r in rejects), (
        "derived 观测已真实登记 ⇒ 拒绝原因必须是'无 RAW'而不是'不存在'")


def test_reject_unregistered_action():
    """未注册动作 = 能力缺口 ⇒ 执行前拒绝（先登记缺口，不是现场编动作）。"""
    store = _make_store()
    base = _make_spec()
    rejects = validate_experiment_spec(
        replace(base, action_ref="ghost_action_none"), store)
    assert "unregistered_action:ghost_action_none" in rejects
    # 未注册动作不做参数校验（schema 未知）——拒绝原因不得张冠李戴
    assert not any(r.startswith(("missing_argument", "unexpected_argument",
                                 "type_mismatch")) for r in rejects)


def test_reject_action_unimplemented():
    """已注册但 fn=None ⇒ action_unimplemented（登记 ≠ 已实现，缺口如实暴露）。"""
    store = _make_store()
    base = _make_spec()
    rejects = validate_experiment_spec(replace(base, action_ref=_ACT_GAP), store)
    assert f"action_unimplemented:{_ACT_GAP}" in rejects
    assert not any(r.startswith("unregistered_action") for r in rejects), (
        "动作已在注册表 ⇒ 不能误报 unregistered（两类缺口必须分开归因）")


def test_reject_typed_arguments_schema_violations():
    """typed_arguments 三态：类型不匹配 / 多余参数 / 缺参，逐一拒绝且点名参数。"""
    store = _make_store()
    base = _make_spec()
    assert validate_experiment_spec(base, store) == []
    # bool 不是 str：schema "str" 只认 str（isinstance 闸）
    assert "type_mismatch:url:str" in validate_experiment_spec(
        replace(base, typed_arguments={"url": 123, "marker": "m"}), store)
    assert "unexpected_argument:ghost" in validate_experiment_spec(
        replace(base, typed_arguments={"url": "u", "marker": "m",
                                       "ghost": "x"}), store)
    assert "missing_argument:url" in validate_experiment_spec(
        replace(base, typed_arguments={"marker": "m"}), store)


def test_reject_unregistered_decision_rule():
    """裁决规则未注册 ⇒ 拒绝（模型不能在看到结果后临时发明"什么算成功"）。"""
    store = _make_store()
    rejects = validate_experiment_spec(
        replace(_make_spec(), decision_rule_ref="ghost_rule"), store)
    assert "unregistered_decision_rule:ghost_rule" in rejects


def test_reject_unregistered_falsify_predicate():
    """反证判据未注册 ⇒ 拒绝；expected_observations.predicate_ref 同闸（验证 f）。"""
    store = _make_store()
    base = _make_spec()
    rejects = validate_experiment_spec(
        replace(base, falsify_predicate="ghost_pred"), store)
    assert "unregistered_falsify_predicate:ghost_pred" in rejects
    rejects2 = validate_experiment_spec(replace(
        base,
        expected_observations=(ExpectedObservation(desc="d",
                                                   predicate_ref="ghost_pred2"),),
    ), store)
    assert "unregistered_falsify_predicate:ghost_pred2" in rejects2


def test_reject_unknown_precondition_fact():
    """前置条件只能引用已知事实（事实源=采集器/验证器/台账，不是模型）。"""
    store = _make_store()
    spec = replace(_make_spec(),
                   preconditions=(Precondition(fact="role:admin", expected=True),))
    rejects = validate_experiment_spec(spec, store, known_facts={"role:user"})
    assert "unknown_precondition_fact:role:admin" in rejects
    # 正对照：事实在 known_facts 里 ⇒ 零拒绝
    assert validate_experiment_spec(spec, store,
                                    known_facts={"role:admin"}) == []
    # known_facts=None ⇒ 不做前置校验（执行侧自行决定事实源，口径不收紧也不放松）
    assert validate_experiment_spec(spec, store) == []


def test_reject_budget_empty():
    """预算三维全零 ⇒ budget_empty（调度层硬边界：模型不能声明零预算实验）。"""
    store = _make_store()
    base = _make_spec()
    rejects = validate_experiment_spec(replace(base, budget=Budget()), store)
    assert "budget_empty" in rejects
    # 任一维为正即过（与实现口径一致：max_requests OR max_seconds OR max_model_calls）
    assert "budget_empty" not in validate_experiment_spec(
        replace(base, budget=Budget(max_model_calls=1)), store)


def test_reject_competing_explanations_missing():
    """无竞争解释 ⇒ 不是可证伪假设 ⇒ 拒绝（与 declare 的 alternatives 闸同源）。"""
    store = _make_store()
    rejects = validate_experiment_spec(
        replace(_make_spec(), competing_explanations=()), store)
    assert "competing_explanations_missing" in rejects


# ============================================================
# B. spec_fingerprint —— 重复试探守卫的键
# ============================================================
def test_spec_fingerprint_stable_and_sensitive():
    """同参同指纹（跨实例确定）；改 typed_arguments / identity_ref / resource_ref
    任一 ⇒ 指纹必变（改参数换皮重试必须被去重闸看见）。"""
    s1 = _make_spec()
    s2 = _make_spec()
    fp1 = spec_fingerprint(s1)
    assert fp1 == spec_fingerprint(s2), "同参同指纹（确定性，可重放）"
    assert fp1 == spec_fingerprint(s1), "幂等"
    assert spec_fingerprint(replace(
        s1, typed_arguments={"url": "http://guard.local/doc", "marker": "M2"})) != fp1
    assert spec_fingerprint(replace(s1, identity_ref="role-low")) != fp1
    assert spec_fingerprint(replace(s1, resource_ref="res-42")) != fp1


# ============================================================
# C. ExperimentLoop 六路径 —— 闭环驱动器全路径可归因
# ============================================================
_TARGS = {"base_url": "http://edor.local", "resource_path": "/api/doc/42",
          "session_anon": "anon-tok", "session_low": "low-tok",
          "session_high": "high-tok", "payload_marker": "MARK-1"}


def _fn_four_pass(**kw):
    """动作桩：四腿全 pass（IDOR 四义务逐一满足）。"""
    return {"observations": [
        {"obligation_id": ob, "outcome": "pass", "payload": f"raw-{ob}"}
        for ob in hyp.IDOR_OBLIGATIONS
    ]}


def _fn_negative_leg_fails(**kw):
    """动作桩：前三腿 pass、阴性对照腿 fail ⇒ 有效反证。"""
    obs = [{"obligation_id": ob, "outcome": "pass", "payload": f"raw-{ob}"}
           for ob in hyp.IDOR_OBLIGATIONS[:3]]
    obs.append({"obligation_id": "low_write_high_rejected", "outcome": "fail",
                "payload": "raw-negative-leg"})
    return {"observations": obs}


def _fn_no_observations(**kw):
    """动作桩：执行完成但零观测 ⇒ error 兜底（没有观测 ≠ 静默）。"""
    return {}


def _cand(**over) -> CandidateExperiment:
    kw = dict(
        family="idor",
        claim="低权会话可越权读写高权私有资源",
        alternatives=["对象原本共享", "缓存返回公共内容", "错误页伪装成功"],
        target="http://edor.local",
        action_ref="idor_four_leg_probe",
        typed_arguments=dict(_TARGS),
        bundle_id="b-guard",
        budget={"max_requests": 8},
        observations=[],
        action_fn=None,
    )
    kw.update(over)
    return CandidateExperiment(**kw)


def test_loop_supported_path(ledger_dir):
    """supported：fn 注入 + 四腿全 pass ⇒ adjudicated/supported，漏斗全链走通。"""
    loop = ExperimentLoop()
    r = loop.run_candidate(_cand(action_fn=_fn_four_pass,
                                 target="http://edor-supported.local",
                                 bundle_id="b-supported"))
    assert r.status == "adjudicated"
    assert r.verdict == "supported"
    assert r.reason_code == ""
    assert r.fingerprint, "闭环结果必须携带实验指纹"
    assert r.hypothesis_id.startswith("H-")
    assert loop.funnel["accepted"] == 1 and loop.funnel["adjudicated"] == 1
    assert loop.funnel["deduped"] == 0 and loop.funnel["rejected_pre"] == 0


def test_loop_falsified_path_falsify_hit(ledger_dir):
    """falsified：阴性对照腿 fail ⇒ 反证优先 ⇒ FALSIFY_HIT，不可被赞成票恢复。"""
    loop = ExperimentLoop()
    r = loop.run_candidate(_cand(action_fn=_fn_negative_leg_fails,
                                 target="http://edor-falsified.local",
                                 bundle_id="b-falsified"))
    assert r.status == "adjudicated"
    assert r.verdict == "falsified"
    assert r.reason_code == "FALSIFY_HIT"


def test_loop_dedupe_same_fingerprint(ledger_dir):
    """deduped：同一候选重跑 ⇒ 命中指纹去重，不重复执行、不重复裁决。"""
    loop = ExperimentLoop(dedupe=True)
    r1 = loop.run_candidate(_cand(action_fn=_fn_four_pass,
                                  target="http://edor-dedupe.local",
                                  bundle_id="b-dedupe-1"))
    assert r1.status == "adjudicated"
    r2 = loop.run_candidate(_cand(action_fn=_fn_four_pass,
                                  target="http://edor-dedupe.local",
                                  bundle_id="b-dedupe-1"))
    assert r2.status == "deduped"
    assert r2.reject_reasons and r2.reject_reasons[0].startswith(
        "duplicate_fingerprint")
    assert r2.fingerprint == r1.fingerprint
    assert r2.verdict == "", "去重命中不得产生第二次裁决结论"
    assert loop.funnel["deduped"] == 1


def test_loop_budget_exceeded_hard_gate(ledger_dir):
    """budget_exceeded：max_specs=1（显式 int，非布尔开关）⇒ 第二条**合法**候选仍被拒。"""
    loop = ExperimentLoop(max_specs=1, dedupe=True)
    r1 = loop.run_candidate(_cand(action_fn=_fn_four_pass,
                                  target="http://edor-b1.local",
                                  bundle_id="b-budget-1"))
    assert r1.status == "adjudicated"
    r2 = loop.run_candidate(_cand(action_fn=_fn_four_pass,
                                  target="http://edor-b2.local",
                                  bundle_id="b-budget-2"))
    assert r2.status == "rejected_pre"
    assert r2.reject_reasons == ["budget_exceeded:max_specs=1"], (
        "预算闸是调度层硬边界 —— 在一切校验之前生效，合法候选也拦")


def test_loop_no_observations_indeterminate(ledger_dir):
    """无观测执行 ⇒ indeterminate + OBSERVATION_ERROR（error 兜底，绝不静默）。"""
    loop = ExperimentLoop()
    r = loop.run_candidate(_cand(action_fn=_fn_no_observations,
                                 target="http://edor-indet.local",
                                 bundle_id="b-indet"))
    assert r.status == "adjudicated"
    assert r.verdict == "indeterminate"
    assert r.reason_code == "OBSERVATION_ERROR"


def test_loop_reject_reasons_attributable(ledger_dir):
    """unknown_family / unregistered_action ⇒ rejected_pre，原因逐字可归因（漏斗+明细）。"""
    loop = ExperimentLoop()
    r_fam = loop.run_candidate(_cand(family="ghost_family",
                                     target="http://edor-fam.local"))
    assert r_fam.status == "rejected_pre"
    assert r_fam.reject_reasons == ["unknown_family:ghost_family"]
    assert loop.reject_breakdown.get("unknown_family") == 1
    assert loop.funnel["inputs_ok"] == 0, "输入不满足 ⇒ 不得进漏斗第 2 级"

    r_act = loop.run_candidate(_cand(action_ref="ghost_action_none",
                                     target="http://edor-act.local"))
    assert r_act.status == "rejected_pre"
    assert r_act.reject_reasons == ["unregistered_action:ghost_action_none"]
    assert loop.reject_breakdown.get("unregistered_action") == 1


# ============================================================
# D. 台账一致性 —— 五类事件齐备 + 重放可复算结论（第⑧节"失败后改判据"守卫）
# ============================================================
def test_ledger_events_complete_and_replay_consistent(ledger_dir):
    """supported 后台账至少含五类事件；投影重放后 evaluate 结论与闭环 verdict 一致。"""
    target = "http://edor-ledger.local"
    loop = ExperimentLoop()
    r = loop.run_candidate(_cand(action_fn=_fn_four_pass, target=target,
                                 bundle_id="b-ledger"))
    assert r.status == "adjudicated" and r.verdict == "supported"

    path = hyp.ledger_path(target)
    events = hyp.load_events(path)
    etypes = {e["event"] for e in events}
    for et in (hyp.EVENT_PROPOSED, hyp.EVENT_DECLARED, hyp.EVENT_TEST_BEGUN,
               hyp.EVENT_OBSERVATION, hyp.EVENT_EVALUATED):
        assert et in etypes, f"台账缺事件类型 {et}（闭环留痕不完整）"

    h3, attempts3, obs3, diag3 = hyp.project_hypothesis(events)
    assert diag3["corrupted"] == 0
    assert diag3["rejected"] == [], "判据指纹不得在事件流中被移动过"
    assert attempts3 and obs3
    v3 = hyp.evaluate(h3, attempts3[-1], obs3)
    assert v3.verdict == r.verdict, "重放结论必须与闭环 verdict 一致（可复核）"
    assert v3.reason_code == r.reason_code
    evaluated = [e for e in events if e["event"] == hyp.EVENT_EVALUATED]
    assert evaluated and evaluated[-1]["verdict"] == r.verdict


# ============================================================
# E. register_default_action —— fn 注入不得擦已注册 schema
# ============================================================
def test_register_default_action_injection_preserves_schema():
    """执行侧只补 fn（schema={}）⇒ 原 schema 必须保留；否则 unexpected_argument
    会把本可执行的实验全部拒掉（契约被注入擦掉的回归守卫）。"""
    name = "guard_schema_keep_action"
    register_action(ActionSpec(
        name=name, schema={"url": "str", "marker": "str"}, fn=None,
        description="原始缺口（待实现）"), overwrite=True)

    register_default_action(name, schema={}, fn=_noop_action,
                            description="executor-injected", overwrite=True)
    act = get_action(name)
    assert act is not None and act.fn is not None
    assert dict(act.schema) == {"url": "str", "marker": "str"}, (
        "fn 注入后 schema 被擦 ⇒ 契约丢失")

    store = _make_store()
    base = _make_spec()
    ok = replace(base, action_ref=name,
                 typed_arguments={"url": "http://x", "marker": "m"})
    assert validate_experiment_spec(ok, store) == [], (
        "按原 schema 传参的实验不得因 fn 注入出现 unexpected/missing_argument")
    bad = replace(base, action_ref=name,
                  typed_arguments={"url": "http://x", "marker": "m",
                                   "ghost": "1"})
    assert "unexpected_argument:ghost" in validate_experiment_spec(bad, store), (
        "schema 未被擦 ⇒ 多余参数仍被拒（证明契约真的还在）")


# ============================================================
# F. 协议总开关 —— 默认 False 时闭环拒绝且可归因（调度层权威）
# ============================================================
def test_protocol_switch_disabled_rejects_attributably(ledger_dir, monkeypatch):
    """settings.experiment_protocol_enabled=False（生产默认）⇒ 所有候选在
    L0.5 被拒绝，原因可归因；force_enabled=True 的显式构造方可绕过
    （测试/离线授权，模型侧无此入口）。"""
    from vulnclaw.ai.orchestration.experiment_loop import ExperimentLoop as _EL

    monkeypatch.setattr(settings, "experiment_protocol_enabled", False)
    loop = _EL()  # 不传 force_enabled ⇒ 开关权威生效
    r = loop.run_candidate(_cand(action_fn=_fn_four_pass))
    assert r.status == "rejected_pre"
    assert any("protocol_disabled" in x for x in r.reject_reasons), (
        f"开关关闭时拒绝原因必须可归因: {r.reject_reasons}")

    # force_enabled=True：显式授权方（测试/离线）可绕过开关继续闭环
    loop2 = _EL(force_enabled=True)
    r2 = loop2.run_candidate(_cand(action_fn=_fn_four_pass))
    assert r2.status == "adjudicated" and r2.verdict == "supported"
