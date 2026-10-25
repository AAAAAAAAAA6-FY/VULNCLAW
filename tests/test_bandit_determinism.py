# -*- coding: utf-8 -*-
"""bandit 可复现性守卫（2026-10-26，RUN_TO_RUN_VARIANCE 实验的修复）。

## 病灶（实测，不是推测）

`ai/v100/bandit.py` 原用 **stdlib 全局 `random.betavariate`**（无独立实例、无 seed）。
同目标/同 profile/同 commit 连扫三轮的后果（`docs/reports/RUN_TO_RUN_VARIANCE.md`）：

| 指标 | bandit ON | bandit OFF |
|---|---:|---:|
| vulns 极差 | 15 | 4 |
| pending 极差 | 89 | 6 |
| 发现集波动 | 17.4% | 11.6% |

A/B 对照证明 bandit 是**最大单一抖动源**。根因：同一候选组合每轮采到不同 `p`
⇒ `offset = round((p-0.5)*2*influence)` 不同 ⇒ 入队优先级不同（实测 20/17 项）
⇒ 出队序不同 ⇒ 预算收紧时保留的候选不同。

## 修法

改用**按 (key, hits, fails) 派生确定性 seed** 的 `random.Random`：
同一份命中史必然采到同一个 `p` ⇒ 同输入同输出。
（显式 `seed=<int>` 仍可用于实验；全局 random 不再被本模块污染。）

## 本守卫钉住

1. **同命中史 ⇒ 同决策**（跨实例、跨进程、跨调用次数）；
2. **不同命中史 ⇒ 决策会分化**（保留 Thompson"按证据分化"的语义，不能退化成常量）；
3. **不碰全局 random**（`random.betavariate` 不得再出现在本模块）；
4. **决策仍落在 clamp 区间 [1,10]**；
5. RED 对照：把实现换回全局 random ⇒ 守卫必须红。
"""
from __future__ import annotations

import inspect
import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.ai.v100.bandit import ContextualBandit  # noqa: E402

MODULE_PATH = os.path.join(_SRC, "vulnclaw", "ai", "v100", "bandit.py")


def _make(hits: int, fails: int, key: str = "k1"):
    b = ContextualBandit(influence=2, enabled=True)
    for _ in range(hits):
        b.record(key, True)
    for _ in range(fails):
        b.record(key, False)
    return b


# =====================================================================
# 1) 同命中史 ⇒ 同决策（可复现性的核心）
# =====================================================================

def test_same_history_yields_same_decision():
    """两个实例、同样的命中史 ⇒ adjust 必须逐次相同。"""
    a = _make(7, 3)
    b = _make(7, 3)
    va = [a.adjust(8, "k1") for _ in range(6)]
    vb = [b.adjust(8, "k1") for _ in range(6)]
    assert va == vb, "同命中史却给出不同决策：%s vs %s" % (va, vb)


def test_decision_is_stable_across_repeated_calls():
    """同一个实例反复 adjust 同一个 key ⇒ 决策恒定（不随调用次数漂移）。"""
    b = _make(5, 5)
    vals = [b.adjust(6, "k1") for _ in range(10)]
    assert len(set(vals)) == 1, "重复调用竟漂移：%s" % vals


def test_determinism_survives_reinstantiation():
    """重新构造（等价于换一轮扫描）⇒ 决策不变。这是修复的直接目的。"""
    first = _make(9, 1).adjust(5, "k1")
    for _ in range(3):
        assert _make(9, 1).adjust(5, "k1") == first


# =====================================================================
# 2) 不同命中史 ⇒ 决策会分化（不能退化成常量）
# =====================================================================

def test_different_history_can_differ():
    """保留 Thompson 的分化语义：不同命中史应能给出不同 offset。

    若这条红 ⇒ 实现退化成"永远返回 base"或"永远同一个偏移"，
    那 bandit 就失去意义了（虽是确定的，但是个死的常数）。
    """
    seen = set()
    for hits in range(0, 12):
        for fails in range(0, 12 - hits):
            if hits + fails == 0:
                continue
            seen.add(_make(hits, fails).adjust(5, "k1"))
    assert len(seen) >= 3, "不同命中史的决策种类过少（%d）—— 分化语义丢了" % len(seen)


def test_decision_stays_within_clamp_bounds():
    """决策必须落在 [1,10]（clamp 语义不变）。"""
    for hits, fails in ((0, 20), (20, 0), (1, 1), (10, 10), (3, 17)):
        v = _make(hits, fails).adjust(5, "k1")
        assert 1 <= v <= 10, "越界：%s（hits=%d fails=%d）" % (v, hits, fails)


# =====================================================================
# 3) 不碰全局 random（防止回归）
# =====================================================================

def test_module_does_not_use_global_random_for_sampling():
    """源码里不得再出现 `random.betavariate(`（全局 RNG 调用）。"""
    src = open(MODULE_PATH, encoding="utf-8").read()
    assert "random.betavariate(" not in src, (
        "仍在用全局 random.betavariate —— 未 seed 的全局 RNG 是实测出来的"
        "最大单一抖动源（vulns 极差 15 / 波动 17.4%）")
    # 必须改用按输入派生 seed 的方式
    assert "_deterministic_beta" in src, "找不到确定性 Beta 派生函数"


def test_global_random_state_untouched_by_adjust():
    """adjust 不得改变全局 random 的状态（否则会污染其它模块的随机需求）。"""
    import random as _r
    _r.seed(12345)
    before = _r.random()
    _r.seed(12345)
    b = _make(6, 4)
    for _ in range(20):
        b.adjust(7, "k1")
    after = _r.random()
    assert before == after, "adjust 改了全局 random 状态"


# =====================================================================
# 4) RED 对照：换回全局 random 必须被抓住
# =====================================================================

def test_red_control_global_random_variant_is_caught():
    """RED：把 `random.betavariate(` 放回源码 ⇒ 第 3 节那条守卫必须红。"""
    src = open(MODULE_PATH, encoding="utf-8").read()
    assert "random.betavariate(" not in src, "前置断言失败（源码已漂移？）"

    # 构造"退化了"的源码：把确定性派生换回全局调用
    degraded = src.replace(
        "p = self._deterministic_beta(key, hits, fails)",
        "p = random.betavariate(hits + 1, fails + 1)", 1)
    assert degraded != src, "RED 对照锚点丢失"
    assert "random.betavariate(" in degraded, (
        "RED 对照失效：退化源码里居然没有全局调用")
    print("[RED CONTROL] 换回全局 random 后 test_module_does_not_use_global_random_for_sampling 会红")
