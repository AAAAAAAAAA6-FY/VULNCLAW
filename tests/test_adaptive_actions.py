
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""自适应动作选择（core/adaptive_actions.py）回归锁 —— 9 例，全离线。

锁的口径（对应 Astra 第 ⑤ 步的硬要求）：
  1. orchestrator 四道闸（scope / prerequisites / side effects / cost）**各自**都能拦下动作；
     未核验（None）也拦（fail-closed：没核验 != 通过）。
  2. destructive 副作用**默认拒**；只有显式 allow_destructive=True 才放行；未知等级也拒。
  3. 四道全过 ⇒ ok=True（且成本等于预算的边界放行）。
  4-6. 记账必须**由 actual_result 决定**：三类 kind 各能 hit；不符 ⇒ miss；
      字段缺失/类型不对 ⇒ inconclusive（**绝不猜 hit** —— 否则指标自证）。
  7. 聚合出 prediction_accuracy 与 requests_per_hit（astra 的控制变量口径），
     且 inconclusive / not_executed **不进准确率分母**、无请求数的 hit **不稀释**比值。
  8. 简单策略三类提案都能生成，且**按增益/成本降序**；已办结 case 跳过；每 case 最多一条。
  9. 静态守卫：模块**不 import 任何 ML 库、不读 settings**；且四个公开函数对恶意输入
     fail-open（不抛异常，返回空但结构完整的结果）。

变异验证（人工执行过一次，结论记录在此）：把 _judge_outcome 的判定改成恒返回 "hit"
⇒ 用例 5、6 变红（miss/inconclusive 全被写成 hit）⇒ 改回后全绿。
"""
import ast
import json
import re
from pathlib import Path

import pytest

from vulnclaw.core import adaptive_actions as aa


def _prop(kind="distinguish_explanation", action_id="act-1", **over):
    """构造提案的便捷工厂（默认值 = 一个"可判定"的判别类动作）。"""
    kw = dict(
        target="https://t.example/api/user?id=1",
        params={"variant": "v1"},
        explanation_id="E1",
        expected_discriminating_result="观测=500 语法错误",
        resolves_prerequisite_for="",
        cost_estimate=1.0,
    )
    kw.update(over)
    return aa.ActionProposal(action_id, kind, **kw)


# ----------------------------------------------------------------------
# 1) 四道闸：每一条都能独立拦下动作
# ----------------------------------------------------------------------
def test_four_gates_each_block():
    p = _prop()
    # 闸 1：scope
    r_scope = aa.validate_proposal(p, scope_ok=False, prerequisites_met=True)
    assert r_scope["ok"] is False
    assert r_scope["blocked_by"] == "scope"
    # 闸 2：prerequisites
    r_pre = aa.validate_proposal(p, scope_ok=True, prerequisites_met=False)
    assert r_pre["ok"] is False
    assert r_pre["blocked_by"] == "prerequisites"
    # 闸 3：side effects
    r_se = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                side_effect_level="destructive")
    assert r_se["ok"] is False
    assert r_se["blocked_by"] == "side_effects"
    # 闸 4：cost（超预算 / 超单动作上限 两条路径）
    r_cost = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True, budget_remaining=0.5)
    assert r_cost["ok"] is False
    assert r_cost["blocked_by"] == "cost"
    r_cost2 = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                   budget_remaining=100.0, max_cost=0.5)
    assert r_cost2["ok"] is False
    assert r_cost2["blocked_by"] == "cost"
    # 未核验 != 通过（fail-closed）：不传 scope_ok / prerequisites_met ⇒ 拒
    r_none = aa.validate_proposal(p)
    assert r_none["ok"] is False
    assert r_none["blocked_by"] == "scope"
    assert r_none["reason"] == "scope_not_verified"
    r_none2 = aa.validate_proposal(p, scope_ok=True)
    assert r_none2["blocked_by"] == "prerequisites"
    assert r_none2["reason"] == "prerequisites_not_verified"


# ----------------------------------------------------------------------
# 2) destructive 默认拒；显式 allow 才放行；未知等级也拒
# ----------------------------------------------------------------------
def test_destructive_denied_by_default():
    p = _prop()
    denied = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                  side_effect_level="destructive")
    assert denied["ok"] is False
    assert denied["blocked_by"] == "side_effects"
    assert denied["reason"] == "destructive_side_effect_denied"
    # 显式承担才放行
    allowed = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                   side_effect_level="destructive", allow_destructive=True)
    assert allowed["ok"] is True
    assert allowed["allow_destructive"] is True
    # 不认识的等级也拒（fail-closed：不认识的等级不能当读操作）
    unknown = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                   side_effect_level="melt_the_target")
    assert unknown["ok"] is False
    assert unknown["blocked_by"] == "side_effects"
    assert unknown["reason"] == "unknown_side_effect_level"
    # 普通写操作不是破坏性 ⇒ 放行
    write_ok = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                                    side_effect_level="write")
    assert write_ok["ok"] is True


# ----------------------------------------------------------------------
# 3) 四道全过 ⇒ ok=True（成本 == 预算的边界也放行）
# ----------------------------------------------------------------------
def test_all_checks_pass():
    p = _prop(cost_estimate=3.0)
    r = aa.validate_proposal(p, scope_ok=True, prerequisites_met=True,
                            side_effect_level="read", budget_remaining=3.0, max_cost=5.0)
    assert r["ok"] is True
    assert r["blocked_by"] == ""
    assert r["reason"] == "all_checks_passed"
    assert all(r["checks"].values())
    # 关键：只有四道全过才可能 ok=True（任一 False ⇒ ok=False）
    for kwargs in ({"scope_ok": False}, {"prerequisites_met": False},
                   {"side_effect_level": "destructive"}, {"budget_remaining": 0.1}):
        base = dict(scope_ok=True, prerequisites_met=True, side_effect_level="read")
        base.update(kwargs)
        assert aa.validate_proposal(p, **base)["ok"] is False


# ----------------------------------------------------------------------
# 4) 三类 kind 各能 hit（记账由 actual_result 决定，不是预测说了算）
# ----------------------------------------------------------------------
def test_record_outcome_hits_for_each_kind(tmp_path):
    path = tmp_path / "action_outcomes.jsonl"
    r1 = aa.record_outcome(
        _prop("distinguish_explanation", action_id="a-dist",
              expected_discriminating_result="观测=500 语法错误"),
        {"discriminating_result": "  观测=500   语法错误 ", "requests_used": 3,
         "cost_actual": 1.0}, path=path)
    assert r1["ok"] is True and r1["outcome"] == "hit" and r1["append_only"] is True
    r2 = aa.record_outcome(
        _prop("resolve_prerequisite", action_id="a-pre",
              resolves_prerequisite_for="sqlmap 阶段"),
        {"prerequisite_resolved": True, "requests_used": 1}, path=path)
    assert r2["outcome"] == "hit"
    r3 = aa.record_outcome(_prop("close_case", action_id="a-close"),
                           {"case_closed": True, "requests_used": 2}, path=path)
    assert r3["outcome"] == "hit"
    lines = [json.loads(x) for x in path.read_text(encoding="utf-8").strip().splitlines()]
    assert len(lines) == 3                      # append-only：三条各留一行
    assert [x["prediction_outcome"] for x in lines] == ["hit", "hit", "hit"]
    assert all(x["module"] == "adaptive_actions" for x in lines)


# ----------------------------------------------------------------------
# 5) 反例：预测与实际**不符** ⇒ miss（防"永远 hit"）
# ----------------------------------------------------------------------
def test_prediction_mismatch_is_miss(tmp_path):
    path = tmp_path / "action_outcomes.jsonl"
    # 判别类：预测"500 语法错误"，实际"200 正常页面" ⇒ miss
    m1 = aa.record_outcome(
        _prop("distinguish_explanation", expected_discriminating_result="观测=500 语法错误"),
        {"discriminating_result": "观测=200 正常页面"}, path=path)
    assert m1["outcome"] == "miss"
    # 前置类：prerequisite_resolved=False ⇒ miss
    m2 = aa.record_outcome(_prop("resolve_prerequisite"),
                           {"prerequisite_resolved": False}, path=path)
    assert m2["outcome"] == "miss"
    # 收尾类：case_closed=False ⇒ miss
    m3 = aa.record_outcome(_prop("close_case"), {"case_closed": False}, path=path)
    assert m3["outcome"] == "miss"
    rep = aa.proposal_effectiveness(path=path)
    assert rep["totals"]["hit"] == 0
    assert rep["totals"]["miss"] == 3
    assert rep["prediction_accuracy"] == 0.0


# ----------------------------------------------------------------------
# 6) 字段缺失 / 类型不对 ⇒ inconclusive（**绝不猜 hit**）
# ----------------------------------------------------------------------
def test_missing_fields_are_inconclusive_never_hit(tmp_path):
    path = tmp_path / "action_outcomes.jsonl"
    cases = [
        # 观测字段整个缺失
        (_prop("distinguish_explanation"), {}),
        # 预测为空（没有可证伪判据），观测有
        (_prop("distinguish_explanation", expected_discriminating_result=""),
         {"discriminating_result": "随便什么"}),
        # 前置类：字段缺失
        (_prop("resolve_prerequisite"), {}),
        # 前置类：字符串 "yes" 不是 bool ⇒ 不猜 True
        (_prop("resolve_prerequisite"), {"prerequisite_resolved": "yes"}),
        # 前置类：None
        (_prop("resolve_prerequisite"), {"prerequisite_resolved": None}),
        # 收尾类：字段缺失
        (_prop("close_case"), {"requests_used": 4}),
        # kind 不认识 ⇒ 无法判定
        (_prop("shoot_in_the_dark"), {"case_closed": True}),
    ]
    outcomes = []
    for prop, actual in cases:
        res = aa.record_outcome(prop, actual, path=path)
        assert res["ok"] is True
        outcomes.append(res["outcome"])
    assert outcomes == ["inconclusive"] * len(cases)
    assert "hit" not in outcomes
    # 显式未执行 ⇒ not_executed（闸拦下不等于预测错，不进准确率分母）
    ne = aa.record_outcome(_prop(), {"executed": False}, path=path)
    assert ne["outcome"] == "not_executed"
    rep = aa.proposal_effectiveness(path=path)
    assert rep["totals"]["hit"] == 0
    assert rep["decided"] == 0
    assert rep["prediction_accuracy"] is None      # 没有已判定样本 != 准确率为 0
    assert rep["totals"]["inconclusive"] == len(cases)
    assert rep["totals"]["not_executed"] == 1


# ----------------------------------------------------------------------
# 7) 聚合：prediction_accuracy + requests_per_hit（控制变量对照）
# ----------------------------------------------------------------------
def test_effectiveness_accuracy_and_requests_per_hit(tmp_path):
    path = tmp_path / "action_outcomes.jsonl"
    # 3 个 hit（其中 1 个没记请求数）+ 1 个 miss + 1 个 inconclusive
    aa.record_outcome(_prop("distinguish_explanation", action_id="h1"),
                      {"discriminating_result": "观测=500 语法错误", "requests_used": 4,
                       "cost_actual": 1.0}, path=path)
    aa.record_outcome(_prop("close_case", action_id="h2"),
                      {"case_closed": True, "requests_used": 6}, path=path)
    aa.record_outcome(_prop("resolve_prerequisite", action_id="h3"),
                      {"prerequisite_resolved": True}, path=path)      # 缺 requests_used
    aa.record_outcome(_prop("distinguish_explanation", action_id="m1"),
                      {"discriminating_result": "别的东西", "requests_used": 2}, path=path)
    aa.record_outcome(_prop("distinguish_explanation", action_id="i1"),
                      {"requests_used": 9}, path=path)
    rep = aa.proposal_effectiveness(path=path)
    assert rep["exists"] is True and rep["records"] == 5 and rep["malformed_lines"] == 0
    assert rep["totals"] == {"hit": 3, "miss": 1, "inconclusive": 1, "not_executed": 0}
    # 准确率分母 = hit + miss（inconclusive 不进分母）
    assert rep["decided"] == 4
    assert rep["prediction_accuracy"] == pytest.approx(0.75)
    # 无请求数的 hit 不稀释比值：只对 2 个有数字的 hit 求均值 (4+6)/2 = 5.0
    assert rep["hits_with_requests"] == 2
    assert rep["requests_total"] == 10
    assert rep["requests_per_hit"] == pytest.approx(5.0)
    assert rep["cost_per_hit"] == pytest.approx(1.0)
    # 全记录口径：(4+6+2+9)/3 = 7.0 —— 含 miss/inconclusive 的白耗，才不会把
    # "跑满变体表只中一个"算成便宜（固定表对照必须看这个数）。
    assert rep["requests_all_records"] == 21
    assert rep["requests_per_hit_all_records"] == pytest.approx(7.0)
    assert rep["control_comparison"]["requests_per_hit_all_records"] == pytest.approx(7.0)
    assert rep["control_comparison"]["requests_per_hit"] == pytest.approx(5.0)
    assert rep["control_comparison"]["misses_inconclusive_requests"] == 11
    # per_kind 恒有四档计数
    assert rep["per_kind"]["distinguish_explanation"] == {
        "hit": 1, "miss": 1, "inconclusive": 1, "not_executed": 0, "total": 3}
    assert rep["per_kind"]["close_case"]["hit"] == 1
    assert rep["per_kind"]["resolve_prerequisite"]["hit"] == 1
    # 坏行只计数不抛；不存在的 path ⇒ 空结构且 None（不是 0.0）
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("this is not json\n")
    rep2 = aa.proposal_effectiveness(path=path)
    assert rep2["malformed_lines"] == 1 and rep2["records"] == 5
    empty = aa.proposal_effectiveness(path=tmp_path / "nope.jsonl")
    assert empty["exists"] is False and empty["records"] == 0
    assert empty["prediction_accuracy"] is None and empty["requests_per_hit"] is None
    assert empty["requests_per_hit_all_records"] is None and empty["requests_all_records"] == 0
    assert set(empty["per_kind"]) == set(aa.ACTION_KINDS)


# ----------------------------------------------------------------------
# 8) 简单策略：三类提案都能生成，且按"增益/成本"降序
# ----------------------------------------------------------------------
def test_suggest_actions_three_kinds_sorted(tmp_path):
    cases = [
        # ① 被前置条件挡住：gain 1.2 + 0.3(解锁目标可见) = 1.5，cost 1.5 ⇒ ratio 1.0
        {"case_id": "A", "target": "https://t.example/a",
         "blocking_prerequisite": "需要有效低权会话", "resolves_prerequisite_for": "sqlmap 阶段"},
        # ② 三个竞争解释 + 可证伪预测：gain 1.0 + 0.2*1 + 0.3 = 1.5，cost 1.0 ⇒ ratio 1.5
        {"case_id": "B", "target": "https://t.example/b",
         "explanations": [{"id": "E1"}, {"id": "E2"}, {"id": "E3"}],
         "expected_discriminating_result": "E1 为真 ⇒ 500 语法错误"},
        # ③ 证据已足够：gain 0.8，cost 0.4 ⇒ ratio 2.0（增益最低但最便宜 ⇒ 比值居首）
        {"case_id": "C", "target": "https://t.example/c", "evidence_sufficient": True},
        # 已办结 ⇒ 跳过
        {"case_id": "D", "case_closed": True, "evidence_sufficient": True},
        # 非 dict（脏输入）⇒ 跳过，不影响其余
        "garbage",
    ]
    props = aa.suggest_actions(cases, max_proposals=5)
    assert [p.kind for p in props] == ["close_case", "distinguish_explanation",
                                       "resolve_prerequisite"]
    assert all(p.kind in aa.ACTION_KINDS for p in props)
    ratios = [p.priority for p in props]
    assert ratios == sorted(ratios, reverse=True)                 # 降序
    assert ratios == pytest.approx([2.0, 1.5, 1.0])
    assert [p.info_gain for p in props] == pytest.approx([0.8, 1.5, 1.5])
    assert props[0].action_id == "C:close"
    assert props[1].expected_discriminating_result == "E1 为真 ⇒ 500 语法错误"
    assert props[2].resolves_prerequisite_for == "sqlmap 阶段"
    assert all("D" not in p.action_id for p in props)             # 已办结的不提动作
    # 上限生效 + 每 case 最多一条
    assert len(aa.suggest_actions(cases, max_proposals=2)) == 2
    assert aa.suggest_actions(cases, max_proposals=0) == []
    # 一个 case 同时"多解释"且"被前置挡" ⇒ 只出一条，取比值更高者
    both = {"case_id": "E", "blocking_prerequisite": "需要凭证",
            "explanations": [{"id": "E1"}, {"id": "E2"}],
            "expected_discriminating_result": "E1 为真 ⇒ 500"}
    one = aa.suggest_actions([both])
    assert len(one) == 1 and one[0].kind == "distinguish_explanation"   # 1.3 > 1.0
    # 正常 case 也不该抛（无提案的 case 只是不产出）
    assert aa.suggest_actions([]) == []


# ----------------------------------------------------------------------
# 9) 静态守卫 + fail-open（不引 ML / 不读 settings / 恶意输入不抛）
# ----------------------------------------------------------------------
def _code_identifiers(source):
    """源码里**真实被引用的标识符**（ast.Name / ast.Attribute），不含注释与字符串。

    —— 守卫必须看代码，不能看散文：模块文档里写"没有 sklearn / numpy / torch"是在
    声明边界，不该被判成引入了它们（曾经的第一版守卫就是这么误报的）。
    """
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def test_no_ml_no_settings_and_fail_open(tmp_path):
    src = Path(aa.__file__).read_text(encoding="utf-8")
    # (a) 不得 import 任何 ML / 配置库：允许的顶层模块只有标准库 + 路径单源
    imported = {m.split(".")[0] for m in re.findall(r"^(?:from|import)\s+([A-Za-z_][\w.]*)",
                                                    src, re.M)}
    assert imported <= {"json", "time", "pathlib", "typing", "__future__", "vulnclaw"}
    # 连 vulnclaw 内部也只许引 paths（不许引 settings —— 预算/范围一律走参数）
    full_imports = re.findall(r"^(?:from|import)\s+([A-Za-z_][\w.]*)", src, re.M)
    assert set(full_imports) <= {"json", "time", "pathlib", "typing", "__future__",
                                 "vulnclaw.paths"}
    # (b) 代码标识符里不得出现 ML / settings 痕迹（无权重、无训练、无全局配置读取）
    banned = {"sklearn", "numpy", "scipy", "torch", "tensorflow", "xgboost",
              "settings", "random_forest", "logreg", "fit", "predict_proba"}
    leaked = banned & _code_identifiers(src)
    assert leaked == set(), "自适应动作选择不得引入 %s" % sorted(leaked)
    # (c) 判定 / 打分逻辑必须存在（守卫自身也不许变成空跑）
    assert "_judge_outcome" in _code_identifiers(src)
    assert "_score_proposal" in _code_identifiers(src)

    hostile = [None, "", 123, object(), ["x"], {"kind": None}]
    for bad in hostile:                       # 四个公开函数对恶意输入一律不抛
        assert aa.validate_proposal(bad, scope_ok=True, prerequisites_met=True)["ok"] in (True, False)
        assert aa.record_outcome(bad, None, path=tmp_path / "h.jsonl")["ok"] in (True, False)
        assert isinstance(aa.proposal_effectiveness(path=tmp_path / "h.jsonl"), dict)
        assert isinstance(aa.suggest_actions(bad if not isinstance(bad, dict) else [bad]), list)
    assert aa.suggest_actions(None) == []
    assert aa.ActionProposal("x", "not_a_kind").kind_valid is False
    assert aa.ActionProposal("x", "close_case").kind_valid is True
