# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""WAF 阻断/绕过记忆必须能复位（2026-11-08，D7）。

根因（实测）
------------
`BaseEngine._note_waf_block` 把 (url, param) 的累计被拦次数写进实例属性
`_waf_blocked_count`；`try_waf_bypass` 把失败时刻写进 `_waf_bypass_failed`
（TTL 900s）。两者都是**实例级**状态，而实例由 `core.scanner._ENGINES`
进程级缓存持有 ⇒ 同一进程里第二次评测/重扫**继承**上一轮计数：
上一轮被 403 拦两次，这一轮 `_WAF_BLOCK_BAIL=2` 立刻触发，整个参数的检测
在发出第一条 payload 之前就被 break。表现为同目标同参数的命中率抖动
（历史 3/6、4/9）。这两个计数描述的是"目标当下的状态"，不是引擎属性，
跨轮必须清零 —— 本文件钉住这一点。
"""

from vulnclaw.engines.base import BaseEngine, reset_waf_runtime_state


class _Dummy(BaseEngine):
    name = "dummy_waf"
    description = "test double"

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        """抽象方法实现体：本文件的关注点是 WAF 状态复位，不是检测逻辑。"""
        return None


def test_note_waf_block_counts_up_then_resets():
    """连续被拦计数到 2 即达到 _WAF_BLOCK_BAIL；复位后必须从 1 重新计。"""
    eng = _Dummy()
    assert eng._note_waf_block("http://t/a", "id") == 1
    assert eng._note_waf_block("http://t/a", "id") == 2
    cleared = reset_waf_runtime_state([eng])
    assert cleared == 1
    assert eng._note_waf_block("http://t/a", "id") == 1, (
        "复位没生效 ⇒ 同一进程里第二次扫描会继承上一轮的阻断计数，"
        "_WAF_BLOCK_BAIL=2 立刻触发，整个参数不再被测"
    )


def test_bypass_failure_memory_is_cleared():
    """绕过失败记忆（15 分钟 TTL）同样不得跨轮继承。"""
    eng = _Dummy()
    eng._waf_bypass_failed = {("http://t/a", "id"): 1.0}
    reset_waf_runtime_state([eng])
    assert not eng._waf_bypass_failed


def test_bypass_budget_is_cleared():
    """WAF 绕过预算对象也必须清（否则下一轮预算为 0，一次绕过都不试）。"""
    eng = _Dummy()
    eng._waf_bypass_budget = {"left": 0, "deadline": 0.0}
    reset_waf_runtime_state([eng])
    assert not eng._waf_bypass_budget


def test_clean_engine_reports_no_clear():
    """没有任何 WAF 状态时返回 0 —— 不能把"本来干净"算成清理成功。"""
    eng = _Dummy()
    assert reset_waf_runtime_state([eng]) == 0


def test_empty_and_none_are_safe():
    """空列表 / 非法条目不得抛异常（评测每轮无条件调用）。"""
    assert reset_waf_runtime_state([]) == 0
    assert reset_waf_runtime_state([object(), None]) == 0


def test_all_registered_engines_are_resettable():
    """注册表里的真实引擎必须都能被复位（改名/换实现时本用例会红）。"""
    from vulnclaw.core.scanner import get_all_engines
    engines = get_all_engines()
    assert engines, "引擎注册表为空，无法验证复位入口"
    # 先人为打脏，再整体复位：每个实例都应回到干净状态
    for e in engines:
        if hasattr(e, "_note_waf_block"):
            e._note_waf_block("http://t/a", "id")
    cleared = reset_waf_runtime_state(engines)
    assert cleared >= 1
    for e in engines:
        counter = getattr(e, "_waf_blocked_count", None)
        assert not counter, f"{getattr(e, 'name', '?')} 未复位: {counter}"


def test_eval_prf_round_reset_wires_waf_state():
    """评测每轮复位必须真的调用本入口（接线丢失时本用例红）。"""
    import inspect
    from scripts import eval_prf
    src = inspect.getsource(eval_prf._reset_runtime_state_between_rounds)
    assert "reset_waf_runtime_state" in src, (
        "eval_prf 每轮复位没接 WAF 状态 ⇒ 进程内重复评测的命中率会跨轮污染"
    )
