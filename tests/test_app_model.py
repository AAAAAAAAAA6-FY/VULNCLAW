# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""持久应用模型（src/vulnclaw/core/app_model.py）离线单测 —— 8 个用例。

覆盖：observed 预测 / operator_asserted 策略优先 / inferred 传递推理不冒充 observed /
信息不足返回 unknown（不是 denied）/ explain 依据链 / unresolved 与事实分离 /
序列化往返逐字不变 / **预测能力 falsifier**（喂 3 条观测，预测一个从未观测过的组合）。
"""

import json

import pytest

from vulnclaw.core.app_model import (
    PREDICTIONS,
    PROVENANCE_KINDS,
    SUBJECT_KINDS,
    ApplicationModel,
)


def _observed_access(model, actor, resource, operation, effect, note=""):
    return model.observe(
        "transition",
        actor,
        attrs={"resource": resource, "operation": operation, "effect": effect},
        provenance="observed",
        note=note,
    )


def _grant(model, resource, grantee, operation, effect, provenance="observed"):
    return model.observe(
        "resource",
        resource,
        attrs={"grantee": grantee, "operation": operation, "effect": effect},
        provenance=provenance,
    )


# --------------------------------------------------------------------------- 1
def test_1_observed_fact_answers_prediction():
    """一条 observed 事实 => predict_access 给出对应结论（allowed 与 denied 两个方向）。"""
    model = ApplicationModel()
    _observed_access(model, "role_A", "resource_B", "read", "allowed")
    _observed_access(model, "role_C", "resource_B", "read", "denied")

    assert model.predict_access("role_A", "resource_B", "read") == "allowed"
    assert model.predict_access("role_C", "resource_B", "read") == "denied"
    # 只断言被观测的那一格，别的格子不许被"顺带"填上
    assert model.predict_access("role_C", "resource_B", "write") == "unknown"
    assert model.predict_access("role_A", "resource_B", "read") in PREDICTIONS


# --------------------------------------------------------------------------- 2
def test_2_operator_policy_beats_observed():
    """operator_asserted 策略优先于 observed 观测 —— 策略是权威，观测只是当下事实。"""
    model = ApplicationModel()
    _observed_access(model, "role_A", "resource_B", "read", "allowed")
    assert model.predict_access("role_A", "resource_B", "read") == "allowed"

    model.declare_policy("role_A", "resource_B", "read", "denied", source="PM-114 归属规则")

    assert model.predict_access("role_A", "resource_B", "read") == "denied"
    explained = model.explain("role_A", "resource_B", "read")
    assert explained["basis"] == "operator_asserted"
    assert {step["provenance"] for step in explained["chain"]} == {"operator_asserted"}
    assert all(step["step"] == "policy" for step in explained["chain"])
    # 反向也要成立：策略放行压过观测拒绝
    model2 = ApplicationModel()
    _observed_access(model2, "role_Z", "resource_Y", "read", "denied")
    model2.declare_policy("role_Z", "resource_Y", "read", "allowed", source="契约条款 3.2")
    assert model2.predict_access("role_Z", "resource_Y", "read") == "allowed"


# --------------------------------------------------------------------------- 3
def test_3_inferred_closure_is_labelled_inferred():
    """传递推理：成员关系 + 组权限 => 允许，且 explain() 的结论 provenance=inferred。"""
    model = ApplicationModel()
    model.observe("identity", "role_A", attrs={"member_of": "group_admin"})
    _grant(model, "resource_X", "group_admin", "read", "allowed")

    assert model.predict_access("role_A", "resource_X", "read") == "allowed"

    explained = model.explain("role_A", "resource_X", "read")
    assert explained["basis"] == "inferred"
    steps = {step["step"]: step for step in explained["chain"]}
    assert steps["membership"]["provenance"] == "observed"
    assert steps["grant"]["provenance"] == "observed"
    # 关键纪律：推出的关系必须标 inferred，不能冒充 observed
    assert steps["conclusion"]["provenance"] == "inferred"
    assert not any(step["provenance"] == "observed" and step["step"] == "conclusion" for step in explained["chain"])
    assert all(step["provenance"] in PROVENANCE_KINDS for step in explained["chain"])

    # 非成员不得因这条组权限被"顺带"放行
    assert model.predict_access("role_outsider", "resource_X", "read") == "unknown"
    # 成员 + 组权限但操作不同 => 仍然 unknown（不做无依据泛化）
    assert model.predict_access("role_A", "resource_X", "write") == "unknown"

    # 传递成员关系：group_admin 属于 group_all，group_all 有权限
    model.observe("identity", "group_admin", attrs={"member_of": "group_all"})
    _grant(model, "resource_Z", "group_all", "read", "allowed")
    assert model.predict_access("role_A", "resource_Z", "read") == "allowed"
    assert model.explain("role_A", "resource_Z", "read")["basis"] == "inferred"


# --------------------------------------------------------------------------- 4
def test_4_insufficient_information_is_unknown_not_denied():
    """信息不足 => unknown（**不是 denied**）：模型绝不把"没观测到"当成"被拒绝"。"""
    model = ApplicationModel()
    _observed_access(model, "role_A", "resource_B", "read", "allowed")

    for query in (
        ("role_A", "resource_B", "write"),
        ("role_A", "resource_C", "read"),
        ("role_unknown", "resource_B", "read"),
    ):
        assert model.predict_access(*query) == "unknown", query
    explained = model.explain("role_A", "resource_C", "read")
    assert explained["prediction"] == "unknown"
    assert explained["basis"] == "none"
    assert explained["prediction"] != "denied"

    # 反向确认：真正的 denied 只有在被观测/被声明时才出现
    _observed_access(model, "role_A", "resource_C", "read", "denied")
    assert model.predict_access("role_A", "resource_C", "read") == "denied"
    assert model.predict_access("role_A", "resource_D", "read") == "unknown"


# --------------------------------------------------------------------------- 5
def test_5_explain_returns_evidence_chain_with_provenance():
    """explain() 返回依据链：列出用到的事实与各自 provenance + 时间戳（审计要求）。"""
    model = ApplicationModel()
    _observed_access(model, "role_A", "resource_B", "read", "allowed", note="GET /orders/4711 -> 200")
    model.declare_policy("role_B", "resource_B", "read", "denied", source="PM-114")

    explained = model.explain("role_A", "resource_B", "read")
    assert explained["prediction"] == "allowed"
    assert explained["chain"], "explain() 必须给出依据链"
    for step in explained["chain"]:
        assert step["provenance"] in PROVENANCE_KINDS
        assert step["ts"], "每一步都要带时间戳（新鲜度）"
        assert step["detail"]
    assert explained["chain"][0]["step"] == "observation"
    assert explained["chain"][0]["note"] == "GET /orders/4711 -> 200"
    assert explained["chain"][0]["attrs"]["resource"] == "resource_B"

    denied = model.explain("role_B", "resource_B", "read")
    assert denied["prediction"] == "denied"
    assert denied["chain"][0]["step"] == "policy"
    assert denied["chain"][0]["provenance"] == "operator_asserted"
    assert denied["chain"][0]["attrs"]["source"] == "PM-114"

    unknown = model.explain("role_C", "resource_B", "read")
    assert unknown["prediction"] == "unknown"
    assert unknown["chain"][-1]["step"] == "conclusion"
    assert unknown["chain"][-1]["provenance"] == "unresolved"


# --------------------------------------------------------------------------- 6
def test_6_unresolved_only_returns_unresolved():
    """unresolved() 只返回 unresolved 类，不混入 observed/inferred/operator_asserted。"""
    model = ApplicationModel()
    _observed_access(model, "role_A", "resource_B", "read", "allowed")
    model.declare_policy("role_A", "resource_C", "read", "denied", source="PM-114")
    model.observe("identity", "role_A", attrs={"member_of": "group_admin"}, provenance="inferred")
    model.observe(
        "workflow_state",
        "role_A",
        attrs={"question": "role_A 是否真的拥有 resource_D？"},
        provenance="unresolved",
    )

    open_questions = model.unresolved()
    assert len(open_questions) == 1
    assert open_questions[0]["provenance"] == "unresolved"
    assert all(fact["provenance"] == "unresolved" for fact in open_questions)
    assert open_questions[0]["kind"] in SUBJECT_KINDS
    # 事实总数不被 unresolved 过滤掉，但两类必须能分开数
    assert len(model) == 4
    assert len([f for f in model.facts() if f["provenance"] != "unresolved"]) == 3

    with pytest.raises(ValueError):
        model.observe("not_a_kind", "role_A")
    with pytest.raises(ValueError):
        model.observe("identity", "role_A", provenance="guess")
    with pytest.raises(ValueError):
        model.declare_policy("role_A", "resource_B", "read", "maybe")


# --------------------------------------------------------------------------- 7
def test_7_json_round_trip_preserves_predictions_verbatim():
    """序列化往返：to_json -> from_json => 预测结果**逐字不变**（含 unknown）。"""
    model = ApplicationModel()
    _observed_access(model, "role_A", "resource_B", "read", "allowed")
    _observed_access(model, "role_C", "resource_B", "read", "denied")
    model.declare_policy("role_A", "resource_B", "write", "denied", source="PM-114")
    model.observe("identity", "role_D", attrs={"member_of": "group_admin"})
    _grant(model, "resource_E", "group_admin", "read", "allowed")
    model.observe(
        "workflow_state",
        "role_D",
        attrs={"question": "role_D 的所有权归属未确认"},
        provenance="unresolved",
    )

    queries = [
        ("role_A", "resource_B", "read"),
        ("role_A", "resource_B", "write"),
        ("role_C", "resource_B", "read"),
        ("role_D", "resource_E", "read"),
        ("role_X", "resource_Y", "read"),
    ]
    before = [model.predict_access(*q) for q in queries]
    before_steps = [model.explain(*q)["chain"][0]["step"] for q in queries]
    assert before == ["allowed", "denied", "denied", "allowed", "unknown"]

    text = model.to_json()
    assert json.loads(text)["schema"] == "vulnclaw.application_model/1"
    reloaded = ApplicationModel.from_json(text)

    after = [reloaded.predict_access(*q) for q in queries]
    assert after == before, (before, after)
    assert [reloaded.explain(*q)["chain"][0]["step"] for q in queries] == before_steps
    assert len(reloaded) == len(model)
    assert reloaded.unresolved()[0]["attrs"]["question"] == "role_D 的所有权归属未确认"
    # 反序列化后继续喂事实，行为与原件一致
    reloaded.observe("identity", "role_C", attrs={"member_of": "group_admin"})
    assert reloaded.predict_access("role_C", "resource_E", "read") == "allowed"


# --------------------------------------------------------------------------- 8
def test_8_predicts_unobserved_combination_falsifier():
    """falsifier：只喂 3 条观测，预测**一个从未观测过的组合**，必须是正确的非 unknown。

    只会复述观测响应的模型（"观测表"）在这里必然返回 unknown => 本用例失败。
    """
    model = ApplicationModel()
    # 观测 1：A 读 order 放行（直接观测）
    _observed_access(model, "role_A", "resource_order_4711", "read", "allowed")
    # 观测 2：B 读同一 order 被拒（直接观测）
    _observed_access(model, "role_B", "resource_order_4711", "read", "denied")
    # 观测 3：group_billing 对 invoice_88 有 read 权限（组级授权事实）
    _grant(model, "resource_invoice_88", "group_billing", "read", "allowed")
    # 推断：A 属于 group_billing（由 SSO 组成员表推断，未直接枚举 => 显式标 inferred）
    model.observe(
        "identity",
        "role_A",
        attrs={"member_of": "group_billing"},
        provenance="inferred",
        note="由 SSO 组成员表推断（未直接枚举该组）",
    )

    observed_triples = [
        (fact["subject"], (fact["attrs"] or {}).get("resource"), (fact["attrs"] or {}).get("operation"))
        for fact in model.facts()
    ]
    unobserved = ("role_A", "resource_invoice_88", "read")
    assert unobserved not in observed_triples, "该组合必须从未被直接观测过"

    prediction = model.predict_access(*unobserved)
    assert prediction == "allowed", prediction
    explained = model.explain(*unobserved)
    assert explained["basis"] == "inferred"
    assert explained["chain"][-1]["provenance"] == "inferred"
    # 成员事实本身是 inferred 的，链上必须如实标注，不得升级成 observed
    membership_steps = [s for s in explained["chain"] if s["step"] == "membership"]
    assert membership_steps and all(s["provenance"] == "inferred" for s in membership_steps)
    # 组授权那一环是 observed 的，照实标注
    assert [s for s in explained["chain"] if s["step"] == "grant"][0]["provenance"] == "observed"
    # 未被覆盖的兄弟组合仍然 unknown：推断 != 泛化
    assert model.predict_access("role_A", "resource_invoice_88", "write") == "unknown"
    assert model.predict_access("role_B", "resource_invoice_88", "read") == "unknown"
