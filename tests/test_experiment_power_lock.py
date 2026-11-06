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
