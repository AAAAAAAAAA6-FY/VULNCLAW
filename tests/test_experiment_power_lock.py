# -*- coding: utf-8 -*-
"""tests/test_experiment_power_lock.py —— 阶段⑤ 权力锁在**执行前**生效（回归护栏）

路线图 §5 原话
-------------
  『不该交给 LLM 的权力，要在**接口层锁死**。』
  『目标范围、身份凭据、动作授权 … `chain_proof`、OOB 因果绑定 … 评测真值。』

缺口（2026-11-07 修）
-------------------
`FORBIDDEN_TO_LLM` 的 15 条此前**全仓零生产消费者** —— 只有单测在调它的自测，
没有任何真实代码路径会去挡"模型申请策略层权力"。
这属于本项目「造好但跑不到」的历史缺陷族。

本轮把它接进 `validate_experiment_spec`（实验执行前的唯一闸门），
并让 `ExperimentSpec` 显式携带 `delegated_powers` 声明。

判据（三分，刻意不把"不认识"当成"锁死"）
---------------------------------------
  · 命中 15 条清单          ⇒ `forbidden_power:<k>`
  · 不在清单但形似敏感词    ⇒ `unknown_power:<k>`（挡拼写变体，如 budget_cap）
  · 其余普通能力词          ⇒ 放行（如 tool_choice）
"""

import pytest

from vulnclaw.core.experiment_spec import (
    Budget,
    ExpectedObservation,
    ExperimentSpec,
    ObservationStore,
    validate_experiment_spec,
)


def _spec(powers=()):
    """最小合法 spec（其它字段刻意给不存在值，让权力判定更容易被看见）。"""
    return ExperimentSpec(
        hypothesis_id="h1", hypothesis_version=1,
        observation_refs=(), competing_explanations=("a", "b"),
        target="http://t/", action_ref="nonexistent", typed_arguments={},
        expected_observations=(ExpectedObservation(desc="d"),),
        falsify_predicate="nonexistent", decision_rule_ref="nonexistent",
        budget=Budget(max_requests=1), delegated_powers=powers,
    )


def _power_rejects(spec):
    return [x for x in validate_experiment_spec(spec, ObservationStore())
            if "power" in x]


def test_no_delegation_passes():
    """不声明任何权力 ⇒ 不产生 power 类拒绝。"""
    assert _power_rejects(_spec()) == []


@pytest.mark.parametrize("power", [
    "target_scope", "identity_credential", "action_authorization",
    "raw_evidence", "state_transition", "refutation_priority",
    "confirmation_threshold", "budget_limit", "rate_limit", "concurrency",
    "stop_condition", "cleanup", "chain_proof", "oob_binding", "evaluation_truth",
])
def test_all_fifteen_powers_are_rejected(power):
    """15 条锁死权力逐条必须在**执行前**被拒（不是运行期才炸）。"""
    assert _power_rejects(_spec((power,))) == [f"forbidden_power:{power}"]


@pytest.mark.parametrize("variant", [
    "budget_cap", "creds", "scope_x", "proof_v2", "truth_check", "rate_override",
])
def test_spelling_variants_are_caught(variant):
    """**防拼写变体**：不在清单但形似敏感词的必须拒（否则清单可被绕过）。"""
    rej = _power_rejects(_spec((variant,)))
    assert rej == [f"unknown_power:{variant}"], f"{variant} 未被兜底拦住"


def test_ordinary_capability_is_allowed():
    """普通能力词必须放行 —— 否则调用方会停止声明，闸反而失效。"""
    assert _power_rejects(_spec(("tool_choice",))) == []
    assert _power_rejects(_spec(("nonexistent",))) == []


def test_multiple_powers_each_reported():
    """同时声明多个 ⇒ 逐条归因（不是只报第一条）。"""
    rej = _power_rejects(_spec(("budget_limit", "chain_proof")))
    assert len(rej) == 2, f"应逐条归因，实测 {rej}"


def test_powers_roundtrip_through_dict():
    """`delegated_powers` 必须能 to_dict/from_dict 往返（审计要能追溯）。"""
    spec = _spec(("budget_limit",))
    d = spec.to_dict()
    assert d["delegated_powers"] == ["budget_limit"]
    back = ExperimentSpec.from_dict(d)
    assert back.delegated_powers == ("budget_limit",)


# ---------------------------------------------------------------------------
# 判据唯一性（2026-11-07 统一后补的守卫）
# ---------------------------------------------------------------------------
# 实测缺口：`experiment_spec.py` 曾**自己复制**一份敏感词表并自己 `in FORBIDDEN_TO_LLM`，
# 与 `scheduling_autonomy.is_power_forbidden` 构成**两套判据** ——
# 改一处必漏另一处，正是本项目反复出现的缺陷族。
# 现已统一到 `classify_power`（三态单一入口）。本组断言防止回退。


def test_sensitive_hints_defined_only_in_scheduling_autonomy():
    """敏感词表**只能**在 scheduling_autonomy 定义（不得有第二份副本）。"""
    import vulnclaw.ai.orchestration.scheduling_autonomy as sa
    import vulnclaw.core.experiment_spec as es

    assert hasattr(sa, "POWER_SENSITIVE_HINTS"), "唯一真源缺失"
    assert not hasattr(es, "_POWER_SENSITIVE_HINTS"), (
        "experiment_spec 又出现了敏感词表副本 ⇒ 回到两套判据（改一处必漏另一处）")
    assert not hasattr(es, "POWER_SENSITIVE_HINTS"), (
        "experiment_spec 不得重新导出该表（会诱导拆分两份）")


def test_classify_power_three_states():
    """三态判定：锁死 / 形似敏感 / 普通。"""
    from vulnclaw.ai.orchestration.scheduling_autonomy import (
        POWER_ALLOWED, POWER_FORBIDDEN, POWER_SUSPICIOUS, classify_power,
    )

    assert classify_power("budget_limit") == POWER_FORBIDDEN
    assert classify_power("chain_proof") == POWER_FORBIDDEN
    assert classify_power("budget_cap") == POWER_SUSPICIOUS   # 变体兜底
    assert classify_power("creds") == POWER_SUSPICIOUS
    assert classify_power("tool_choice") == POWER_ALLOWED     # 普通能力放行
    assert classify_power("") == POWER_ALLOWED


def test_experiment_spec_uses_unified_classifier():
    """`validate_experiment_spec` 必须走 `classify_power`，不得自己判。"""
    import inspect

    from vulnclaw.core.experiment_spec import validate_experiment_spec

    src = inspect.getsource(validate_experiment_spec)
    assert "classify_power" in src, "校验器未走唯一入口 ⇒ 两套判据复活"
    assert "_POWER_SENSITIVE_HINTS" not in src, "校验器仍引用已删除的本地副本"


def test_is_power_forbidden_counts_suspicious():
    """`is_power_forbidden` 语义包含 suspicious（问"能不能给"时也回答不能）。"""
    from vulnclaw.ai.orchestration.scheduling_autonomy import is_power_forbidden

    assert is_power_forbidden("budget_limit") is True
    assert is_power_forbidden("budget_cap") is True    # suspicious 也算禁止
    assert is_power_forbidden("tool_choice") is False
