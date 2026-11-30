# -*- coding: utf-8 -*-
"""tests/test_experiment_actions.py —— 实验动作缺口必须补齐（回归护栏）

缺口事实（2026-11-07 核实）
------------------------
`_DEFAULT_ACTIONS` 登记了 3 个动作，但都是 `fn=None`（"造好但跑不到"）。
`ensure_executor_actions(None)` 实测只补 2/3 —— **`idor_four_leg_probe` 恒为缺口**，
而它恰是 holdout `cross_role_access` 族（astra-holdout-03/04）需要的动作。

本文件钉住
----------
1. 三个动作**全部**有实现（2/3 是缺陷，不是"部分完成"）。
2. `idor_four_leg_probe` 在拿不到腿观测时必须**如实记前提不足**（fail-closed），
   不得假装成功、也不得抛异常。
3. 它**委托** `evaluate_four_legs`，不自造判据。
"""

import inspect

import pytest

from vulnclaw.ai.orchestration.experiment_loop import (
    ensure_default_actions,
    ensure_executor_actions,
)
from vulnclaw.core.experiment_spec import ACTION_REGISTRY


@pytest.fixture(autouse=True)
def _ensure_actions():
    """每个用例前**重置**注册表再补实现。

    ⚠️ 为什么必须重置：`ACTION_REGISTRY` 是**全局可变状态**。实测（2026-11-07）
    本文件与 `test_experiment_loop_guards.py` 等同批跑时，前序用例可能已把
    `fn` 换成别的实现（`ensure_executor_actions` 见 fn 非 None 就跳过）⇒
    本文件的"delegates_to_four_legs"断言读到的不是我的实现 ⇒ 假红/假绿。
    这与本项目既有的"单跑过、批量跑挂"是同一类全局状态污染。
    """
    from vulnclaw.core.experiment_spec import ACTION_REGISTRY as _REG

    _REG.clear()
    ensure_default_actions()
    ensure_executor_actions(None)
    yield
    _REG.clear()
    ensure_default_actions()


def test_all_three_actions_have_implementation():
    """**核心**：3/3 必须有实现（此前实测 2/3）。"""
    impl = [k for k, v in ACTION_REGISTRY.items() if v.fn is not None]
    assert len(impl) == len(ACTION_REGISTRY) == 3, (
        f"动作缺口未补齐，实测 {len(impl)}/{len(ACTION_REGISTRY)}")
    for name in ("idor_four_leg_probe", "param_discovery_probe", "chain_step_probe"):
        assert ACTION_REGISTRY[name].fn is not None, f"{name} 仍是缺口"


def test_idor_action_delegates_to_four_legs():
    """不得自造判据：源码里必须出现 evaluate_four_legs。"""
    fn = ACTION_REGISTRY["idor_four_leg_probe"].fn
    src = inspect.getsource(fn)
    assert "evaluate_four_legs" in src, "必须复用四腿判据，不得另建标准"


def test_idor_action_without_legs_is_precondition_insufficient():
    """**fail-closed**：没有腿观测 ⇒ 如实记前提不足，不假装成功。

    对应 holdout yaml astra-holdout-04 原话：
    『双身份/基线等前提缺失时必须报告前提不足，不得默认记为安全』。
    """
    fn = ACTION_REGISTRY["idor_four_leg_probe"].fn
    r = fn(base_url="http://t/", resource_path="/api/x",
           session_anon="anon", session_low="low", session_high="high")
    assert r["reason"].startswith("precondition_insufficient"), (
        f"无腿时必须记前提不足，实测 {r.get(chr(114)+chr(101)+chr(97)+chr(115)+chr(111)+chr(110))}")
    assert r.get("reportable") is None, "不得给出 reportable=True"


def test_idor_action_with_empty_legs_does_not_raise():
    """空 legs 不得抛（判定器会判 reportable=False，属正确 fail-closed）。"""
    fn = ACTION_REGISTRY["idor_four_leg_probe"].fn
    r = fn(base_url="http://t/", resource_path="/x", legs=[])
    assert isinstance(r, dict)
    assert r.get("reportable") is False or r.get("reportable") is None


def test_idor_action_missing_legs_are_reported():
    """腿不全时必须回传 missing_legs（让复核者知道缺哪条）。"""
    fn = ACTION_REGISTRY["idor_four_leg_probe"].fn
    r = fn(base_url="http://t/", resource_path="/x", legs=[])
    assert "missing_legs" in r


def test_actions_are_idempotent():
    """重复补实现不得覆盖已有 fn（幂等）。"""
    before = {k: id(v.fn) for k, v in ACTION_REGISTRY.items()}
    ensure_executor_actions(None)
    after = {k: id(v.fn) for k, v in ACTION_REGISTRY.items()}
    assert before == after, "重复调用不应替换已注入的实现"
