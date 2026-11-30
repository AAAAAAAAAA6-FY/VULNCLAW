# -*- coding: utf-8 -*-
"""tests/test_capability_impact_wiring.py —— 能力契约字段必须有真实消费者

缺口（2026-11-07 核实）
-------------------
`Capability` 的 `effect_scope` / `cleanup` / `budget_s` / `inputs` 四个字段，
此前**只有定义和 `to_dict`，零判定消费**（grep 只命中声明文件本身）。
这是本项目「声明≠接线」的又一例：字段写在那里，但没有任何代码读它。

本轮把它接进 `verify_chain` 的 trace（规划链校验是唯一需要"这一步会写什么"的地方）。

口径（写入代码与测试双重固定）
------------------------------
· `effect_scope` / `cleanup` / `budget_s` / `inputs` **只如实报告**到 `trace.impact`，
  **不参与 `ok` 判定** —— 避免用声明值改变既有闭合语义（那是另一类风险）。
· 未到达的步也要报告 impact：审批方要知道"这一步本来会写什么"。
"""

from vulnclaw.ai.orchestration.planning.capabilities import build_capabilities
from vulnclaw.ai.orchestration.planning.chain_verifier import verify_chain
from vulnclaw.ai.orchestration.planning.planner import plan_goal

_SSRF = {"type": "SSRF", "severity": "High",
         "url": "http://t/fetch?u=1", "parameter": "u"}


def _chain():
    caps = build_capabilities(None, [_SSRF])
    return caps, plan_goal("internal", ["access:internal_service"], caps,
                           ["finding:ssrf"], max_depth=6)


def test_trace_carries_effect_scope():
    """trace 必须带 effect_scope（此前该字段零消费）。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, ["finding:ssrf"])
    assert r["trace"], "trace 不得为空"
    impacts = [t.get("impact") or {} for t in r["trace"]]
    assert any(i.get("effect_scope") for i in impacts), (
        f"effect_scope 未被消费，实测 impact={impacts}")


def test_trace_carries_budget_and_inputs():
    """budget_s 与 inputs 同样必须出现在 trace。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, ["finding:ssrf"])
    impacts = [t.get("impact") or {} for t in r["trace"]]
    assert any(float(i.get("budget_s") or 0) > 0 for i in impacts), (
        f"budget_s 未被消费，实测 {impacts}")
    assert any(i.get("inputs") for i in impacts), f"inputs 未被消费，实测 {impacts}"


def test_impact_does_not_change_ok_verdict():
    """**核心不变量**：影响范围只报告，不改变闭合判定。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, ["finding:ssrf"])
    # 该链在既有语义下是闭合的；加了 impact 之后必须仍然 ok
    assert r["ok"] is True, "impact 接入改变了 ok 判定: " + str(r["violations"])
"""tests/test_capability_impact_wiring.py —— 能力契约字段必须有真实消费者

缺口（2026-11-07 核实）
-------------------
`Capability` 的 `effect_scope` / `cleanup` / `budget_s` / `inputs` 四个字段，
此前**只有定义和 `to_dict`，零判定消费**（grep 只命中声明文件本身）。
这是本项目「声明≠接线」的又一例：字段写在那里，但没有任何代码读它。

本轮把它接进 `verify_chain` 的 trace（规划链校验是唯一需要"这一步会写什么"的地方）。

口径（写入代码与测试双重固定）
------------------------------
· `effect_scope` / `cleanup` / `budget_s` / `inputs` **只如实报告**到 `trace.impact`，
  **不参与 `ok` 判定** —— 避免用声明值改变既有闭合语义（那是另一类风险）。
· 未到达的步也要报告 impact：审批方要知道"这一步本来会写什么"。
"""

from vulnclaw.ai.orchestration.planning.capabilities import build_capabilities
from vulnclaw.ai.orchestration.planning.chain_verifier import verify_chain
from vulnclaw.ai.orchestration.planning.planner import plan_goal

_SSRF = {"type": "SSRF", "severity": "High",
         "url": "http://t/fetch?u=1", "parameter": "u"}


def _chain():
    caps = build_capabilities(None, [_SSRF])
    return caps, plan_goal("internal", ["access:internal_service"], caps,
                           ["finding:ssrf"], max_depth=6)


def test_trace_carries_effect_scope():
    """trace 必须带 effect_scope（此前该字段零消费）。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, ["finding:ssrf"])
    assert r["trace"], "trace 不得为空"
    impacts = [t.get("impact") or {} for t in r["trace"]]
    assert any(i.get("effect_scope") for i in impacts), (
        f"effect_scope 未被消费，实测 impact={impacts}")


def test_trace_carries_budget_and_inputs():
    """budget_s 与 inputs 同样必须出现在 trace。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, ["finding:ssrf"])
    impacts = [t.get("impact") or {} for t in r["trace"]]
    assert any(float(i.get("budget_s") or 0) > 0 for i in impacts), (
        f"budget_s 未被消费，实测 {impacts}")
    assert any(i.get("inputs") for i in impacts), f"inputs 未被消费，实测 {impacts}"


def test_impact_does_not_change_ok_verdict():
    """**核心不变量**：影响范围只报告，不改变闭合判定。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, ["finding:ssrf"])
    # 该链在既有语义下是闭合的；加了 impact 之后必须仍然 ok
    assert r["ok"] is True, "impact 接入改变了 ok 判定: " + str(r["violations"])


def test_impact_does_not_change_violations():
    """反例：缺前置时仍判不闭合，且 violations 结构不变。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, [])   # 不给初始事实
    assert r["ok"] is False
    assert r["violations"], "缺前置必须产生 violation"
    v = r["violations"][0]
    assert "missing" in v and "step" in v and "capability" in v, (
        f"violations 结构被改动：{v}")


def test_unreached_step_still_reports_impact():
    """未到达的步也要报告影响范围（审批方要知道它本来会写什么）。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, [])      # 第一步就断
    # 至少有一个 reached=False 的 trace 项，且它带 impact
    unreached = [t for t in r["trace"] if not t.get("reached")]
    assert unreached, "应存在未到达的步"
    assert unreached[0].get("impact") is not None, "未到达的步缺 impact"


def test_missing_precondition_reports_required_inputs():
    """缺前置时额外给出 required_inputs（谁该提供这些输入）。"""
    caps, ch = _chain()
    r = verify_chain(ch, caps, [])
    missing_steps = [t for t in r["trace"] if t.get("missing")]
    assert missing_steps, "应存在缺前置的步"
    assert "required_inputs" in missing_steps[0], "缺前置的步未给出 required_inputs"
