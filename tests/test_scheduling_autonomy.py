# -*- coding: utf-8 -*-
"""tests/test_scheduling_autonomy.py —— 阶段⑤ 调度权分级（回归护栏）

路线图 §5 验收判据（docs/design/ASTRA_NEXT_PHASE_ROADMAP.md）
-------------------------------------------------------
  『保留确定性基线，采用三组对照：现有流程、LLM 规划流程、混合流程。』
  『常见、明确且低成本的检测可以继续由确定性流程直接完成；上下文复杂、存在多个
   解释、需要设计对照的任务，更适合交给 LLM。』
  『不该交给 LLM 的权力，要在接口层锁死。』

本文件钉住
----------
1. DETERMINISTIC 档**一律**走确定性（三组对照的基线必须纯净）。
2. 低成本明确任务不进 LLM；需要对照/多解释的任务才进。
3. 未知任务类型 **fail-closed 到确定性**（不把不确定交给模型）。
4. 15 条锁死权力全部在运行期抛异常（不是靠注释或提示词约束）。
5. 摘要口径齐备（三组对照要能比较成本/覆盖，缺分母就无法评估）。
"""

import pytest

from vulnclaw.ai.orchestration.scheduling_autonomy import (
    FORBIDDEN_TO_LLM,
    ForbiddenToLLM,
    SchedulingTier,
    assert_not_forbidden_to_llm,
    classify_task_autonomy,
    is_power_forbidden,
    summarize_autonomy,
)


def test_deterministic_tier_never_uses_llm():
    """基线组必须纯净：DETERMINISTIC 档下**任何**任务都不交给 LLM。"""
    for task in ({"type": "chain"}, {"type": "business_logic"},
                 {"type": "engine_check", "engine": "sqli"}, {}):
        d = classify_task_autonomy(task, tier=SchedulingTier.DETERMINISTIC)
        assert d["owner"] == "deterministic"
        assert d["llm_eligible"] is False
        assert d["reason"], "reason 必须非空（禁止静默判定）"


def test_cheap_explicit_tasks_stay_deterministic():
    """『常见、明确且低成本』⇒ 确定性直接完成。"""
    for ttype in ("engine_check", "global_scan", "cve_scan", "artifact_scan"):
        d = classify_task_autonomy({"type": ttype}, tier=SchedulingTier.LLM)
        assert d["llm_eligible"] is False, f"{ttype} 不该进 LLM"
        assert "确定性" in d["reason"]


def test_complex_tasks_are_llm_eligible():
    """需要设计对照/多解释的任务 ⇒ 适合 LLM。"""
    for task in ({"type": "chain"}, {"type": "business_logic"}, {"type": "idor"},
                 {"type": "hypothesis"}, {"type": "engine_check", "engine": "business_logic"}):
        d = classify_task_autonomy(task, tier=SchedulingTier.LLM)
        assert d["llm_eligible"] is True, f"{task} 应可交给 LLM"
        assert d["owner"] == "llm"


def test_hybrid_tier_marks_owner_hybrid():
    """混合档：LLM 提议、确定性执行 ⇒ owner=hybrid（不是 llm）。"""
    d = classify_task_autonomy({"type": "chain"}, tier=SchedulingTier.HYBRID)
    assert d["llm_eligible"] is True
    assert d["owner"] == "hybrid"


def test_unknown_task_fails_closed_to_deterministic():
    """**核心不变量**：未知类型默认确定性（不把不确定交给模型）。"""
    d = classify_task_autonomy({"type": "some_new_type"}, tier=SchedulingTier.LLM)
    assert d["llm_eligible"] is False
    assert d["owner"] == "deterministic"
    assert "未知" in d["reason"]


def test_invalid_tier_falls_back_to_deterministic():
    """非法档名 ⇒ 退化到确定性（fail-closed，不静默走 LLM）。"""
    d = classify_task_autonomy({"type": "chain"}, tier="nonsense")
    assert d["tier"] == SchedulingTier.DETERMINISTIC.value
    assert d["llm_eligible"] is False


@pytest.mark.parametrize("power", [
    "target_scope", "identity_credential", "action_authorization",
    "raw_evidence", "state_transition", "refutation_priority",
    "confirmation_threshold", "budget_limit", "rate_limit", "concurrency",
    "stop_condition", "cleanup", "chain_proof", "oob_binding", "evaluation_truth",
])
def test_forbidden_powers_raise_at_runtime(power):
    """接口层锁死：15 条权力在**运行期**抛异常，不靠注释约束。"""
    assert is_power_forbidden(power) is True
    with pytest.raises(ForbiddenToLLM):
        assert_not_forbidden_to_llm(power, where="test")


def test_all_fifteen_powers_registered():
    """锁死清单必须齐备（少一条就是一条未被约束的权力）。"""
    assert len(FORBIDDEN_TO_LLM) == 15
    for p in FORBIDDEN_TO_LLM:
        assert FORBIDDEN_TO_LLM[p], f"{p} 缺中文说明"


def test_allowed_power_does_not_raise():
    """未登记的"普通"权力不应被误拦（否则闸变成万能拒绝）。"""
    assert is_power_forbidden("tool_choice") is False
    assert_not_forbidden_to_llm("tool_choice")  # 不抛即通过


def test_summary_provides_denominator_for_comparison():
    """三组对照必须有分母（否则无法评估成本/覆盖）。"""
    rows = [
        classify_task_autonomy({"type": "chain"}, tier=SchedulingTier.LLM),
        classify_task_autonomy({"type": "engine_check"}, tier=SchedulingTier.LLM),
        classify_task_autonomy({"type": "unknown_x"}, tier=SchedulingTier.LLM),
    ]
    s = summarize_autonomy(rows, tier=SchedulingTier.LLM)
    assert s["total_tasks"] == 3
    assert s["deterministic_only"] == 2
    assert s["llm_eligible"] == 1
    assert s["llm_ratio"] == pytest.approx(1 / 3, rel=1e-3)


def test_summary_handles_empty_without_zero_division():
    """空集不得除零（三组对照里某组可能无任务）。"""
    s = summarize_autonomy([], tier=SchedulingTier.HYBRID)
    assert s["total_tasks"] == 0
    assert s["llm_ratio"] == 0.0


# ---------------------------------------------------------------------------
# 真实任务形态下的三组对照（2026-11-07 收尾）
# ---------------------------------------------------------------------------
# 用「一次真实扫描会产生的一批任务形态」跑三档，验证分级原则在**混合任务集**上成立：
#   · deterministic 档必须 llm_ratio=0（基线纯净）
#   · llm/hybrid 档只把高价值任务交给 LLM（低成本明确任务仍走确定性）


REALISTIC_TASKS = [
    {"type": "engine_check", "engine": "sqli"},
    {"type": "engine_check", "engine": "xss"},
    {"type": "global_scan"},
    {"type": "cve_scan"},
    {"type": "engine_bundle", "engines": ["sqli", "cmdi"]},
    {"type": "chain"},
    {"type": "engine_check", "engine": "business_logic"},
]


def test_realistic_task_set_baseline_is_pure():
    """基线组必须 llm_ratio=0.00 —— 三组对照的干净性靠这条守。"""
    rows = [classify_task_autonomy(t, tier=SchedulingTier.DETERMINISTIC)
            for t in REALISTIC_TASKS]
    s = summarize_autonomy(rows, tier=SchedulingTier.DETERMINISTIC)
    assert s["total_tasks"] == 7
    assert s["llm_eligible"] == 0
    assert s["llm_ratio"] == 0.0


def test_realistic_task_set_only_high_value_goes_to_llm():
    """LLM 档只接高价值任务：7 个里恰好 2 个（chain + business_logic）。

    这个比例是**分级原则的直接体现**：低成本明确任务（engine_check/global_scan/
    cve_scan/engine_bundle）仍走确定性，不做无谓的模型消耗。
    """
    rows = [classify_task_autonomy(t, tier=SchedulingTier.LLM)
            for t in REALISTIC_TASKS]
    s = summarize_autonomy(rows, tier=SchedulingTier.LLM)
    assert s["llm_eligible"] == 2, f"实测 {s}"
    assert s["deterministic_only"] == 5
    assert s["llm_ratio"] == pytest.approx(2 / 7, rel=1e-3)
    # 被交给 LLM 的必须是这两类，不是别的
    _llm = [t for t, d in zip(REALISTIC_TASKS, rows) if d["llm_eligible"]]
    assert {x["type"] for x in _llm} == {"chain", "engine_check"}
    assert any(x.get("engine") == "business_logic" for x in _llm)


# ---------------------------------------------------------------------------
# 接线验证（2026-11-07）：阶段⑤ 从"只有定义"到"真的接进调度链路"
# ---------------------------------------------------------------------------
# 上一批提交只交付了判定函数，全仓**零消费者、无开关** ⇒ 阶段⑤ 只有壳。
# 本批补 `SCHEDULING_TIER` 开关 + 执行器观测 + 报告统计，三条断言钉住接线。


def test_settings_expose_scheduling_tier():
    """开关必须存在且有默认值（缺配置 ⇒ 阶段⑤ 等于没做）。"""
    from vulnclaw.core.settings import settings

    assert hasattr(settings, "scheduling_tier")
    assert hasattr(settings, "scheduling_tier_report")
    # 默认必须是确定性（路线图 §5：没有对照数据的开闸 = 拿误报率换噱头）
    assert str(settings.scheduling_tier).strip().lower() == "deterministic"


def test_executor_records_autonomy_decision():
    """派发点必须真的调用判定（不是只加了函数没人调）。"""
    import inspect
    from vulnclaw.ai.orchestration.phases import phases_executor as pe

    src = inspect.getsource(pe._execute_task)
    assert "classify_task_autonomy" in src, "_execute_task 未接判定 ⇒ 观测永远为空"
    assert "_autonomy_decisions" in src, "判定结果未落实例 ⇒ 报告拿不到分母"


def test_report_emits_scheduling_summary():
    """报告必须产出三组对照可用的分母。"""
    import inspect
    from vulnclaw.ai.orchestration.phases import phases_report as pr

    src = inspect.getsource(pr)
    assert "summarize_autonomy" in src, "报告未接统计 ⇒ 三组对照缺分母"
    assert "scheduling_autonomy" in src, "报告未写字段"


def test_deterministic_default_keeps_baseline_pure():
    """默认档下 llm_ratio 必须为 0（基线纯净，否则对照组被污染）。"""
    from vulnclaw.core.settings import settings

    tier = str(settings.scheduling_tier)
    rows = [classify_task_autonomy(t, tier=tier) for t in (
        {"type": "chain"}, {"type": "engine_check"}, {"type": "global_scan"})]
    s = summarize_autonomy(rows, tier=tier)
    assert s["llm_eligible"] == 0, f"默认档下不该有任何任务标记为 LLM 可接管，实测 {s}"
    assert s["llm_ratio"] == 0.0
