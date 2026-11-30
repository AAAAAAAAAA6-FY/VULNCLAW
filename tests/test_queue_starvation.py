# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""队列饥饿（anti-starvation）红绿测试。

缺陷背景（2026-10-21，R13/R14 实测）：
SmartTaskQueue.PrioritizedTask.__lt__ 是 self.priority > other.priority
（数值大者先出队）。覆盖兜底任务原先被压到 min(3, ...) 最低档，排在 85~114 个
任务末尾；攻击预算只够 ~27 次 pick，队列永不排空 => 21 个尾部引擎 ran=0。

把兜底抬到 11/12 只是治标：只要上游持续产生更高优先级的任务（动态补测、
param_mining 回灌…），任何低档任务都会永远排在队尾。本测试锁定队列层的兜底
能力：低优先级任务必须在有界出队次数内必然被取出。

用例 1/2 在纯 priority 排序的旧实现上必然失败（红），引入老化加成后转绿；
用例 3 是零回归底线（老化生效前的出队顺序必须与旧实现逐字一致）。
"""
import pytest

from vulnclaw.ai.orchestration.smart_queue import (
    _STARVATION_AGING_CAP,
    _STARVATION_AGING_STEP,
    SmartTaskQueue,
)

_LOW_ENGINE = "coverage_fallback_probe"


def _td(engine, priority, target, param):
    """构造 (target, param, engine) 唯一的任务，避免被入队去重吃掉。"""
    return {
        "type": "engine_bundle",
        "engines": [engine],
        "target": target,
        "param": param,
        "priority": priority,
    }


def _engines_of(task_data):
    eng = task_data.get("engines")
    if isinstance(eng, (list, tuple)):
        return list(eng)
    e = task_data.get("engine")
    return [e] if e else []


@pytest.mark.asyncio
async def test_low_priority_task_not_starved_by_high_priority_flood():
    """红：高优先级洪流持续补货时，低优先级任务必须在有界出队次数内被取出。

    旧实现（纯 priority 降序）下，每次 pick 后立刻补一个新 high 任务，
    队列里永远有 priority=10 的任务排在 priority=3 之前 => 低档任务永不命中。
    """
    q = SmartTaskQueue()
    await q.add_task(_td(_LOW_ENGINE, 3, "http://127.0.0.1:9/low?q=1", "q"), priority=3)
    # 必须在派发开始前预灌高优先级任务：否则第一次 get_next_full 时队列里只有这个
    # 低优先级任务，它必然第 0 次就命中，开不开老化都能通过（空转用例、无判别力）。
    for _i in range(8):
        await q.add_task(
            _td(f"pre_{_i}", 10, f"http://127.0.0.1:9/pre{_i}/p?p=1", "p"),
            priority=10,
        )

    _budget = 40
    picked_at = None
    for round_i in range(_budget):
        item = await q.get_next_full()
        assert item is not None, "队列空了 —— 测试构造失效（高优先级任务应始终有货）"
        task_id, task_data = item
        await q.complete_task(task_id, True)
        if _LOW_ENGINE in _engines_of(task_data):
            picked_at = round_i
            break
        # 立刻补一个新的高优先级任务：模拟动态补测 / 回灌持续抢占队列头部
        await q.add_task(
            _td(f"hot_{round_i}", 10, f"http://127.0.0.1:9/hi{round_i}/p?p=1", "p"),
            priority=10,
        )

    assert picked_at is not None, (
        f"低优先级任务被饿死：{_budget} 次出队全部是 priority=10 的任务，"
        f"priority=3 的兜底任务一次都没被取出"
    )
    assert picked_at <= 12, (
        f"公平性必须有界：低优先级任务在第 {picked_at} 次出队才被取出（阈值 12）"
    )


@pytest.mark.asyncio
async def test_aging_never_rewrites_business_priority_and_stays_bounded():
    """红：老化只能加 boost，不得改写 task.priority，且加成有硬上限。

    task.priority / task_data["priority"] 是业务口径（任务生成阶段分类、报告与
    调度分析都读它），公平性修复绝不能污染它 => 必须是独立的可加字段。
    """
    q = SmartTaskQueue()
    await q.add_task(_td(_LOW_ENGINE, 2, "http://127.0.0.1:9/low?q=1", "q"), priority=2)
    for i in range(8):
        await q.add_task(
            _td(f"hot_{i}", 10, f"http://127.0.0.1:9/hi{i}/p?p=1", "p"),
            priority=10,
        )

    low = next(t for t in q._pending_tasks.values() if _LOW_ENGINE in _engines_of(t.task_data))
    picked = False
    # 2026-11-07：boost 现在**派发即复位**（见 test_smart_queue_boost_reset.py）。
    # 因此"老化是否真的生效"只能在**出队前**观察，出队后再断言 low.boost > 0 等于
    # 断言旧缺陷（虚高 boost 一直挂到 retry）⇒ 改为记录排队期的峰值加成。
    _peak_boost = 0
    for round_i in range(40):
        if not picked:
            assert low.priority == 2, f"业务优先级被改写: {low.priority}"
            assert low.task_data["priority"] == 2, "task_data 里的业务优先级被改写"
            assert 0 <= low.boost <= _STARVATION_AGING_CAP, f"加成越界: {low.boost}"
            _peak_boost = max(_peak_boost, low.boost)
        item = await q.get_next_full()
        assert item is not None
        task_id, task_data = item
        await q.complete_task(task_id, True)
        if _LOW_ENGINE in _engines_of(task_data):
            picked = True
            break
        await q.add_task(
            _td(f"fresh_{round_i}", 10, f"http://127.0.0.1:9/f{round_i}/p?p=1", "p"),
            priority=10,
        )

    assert picked, "低优先级任务始终没被取出"
    assert _peak_boost > 0, "老化未生效：低优先级任务在排队期没有拿到任何加成"
    assert low.priority + _peak_boost <= 2 + _STARVATION_AGING_CAP
    assert low.boost == 0, "派发后 boost 必须归零（否则 retry 会带虚高 rank 回来）"


@pytest.mark.asyncio
async def test_priority_order_unchanged_before_aging_kicks_in():
    """零回归底线：老化生效前，出队顺序必须与旧实现逐字一致（数值大者先出队）。

    不能为了让低档任务出队而牺牲尚未饿死的高价值任务。
    """
    q = SmartTaskQueue()
    plan = [(1, 5), (2, 10), (3, 7), (4, 3)]
    for i, prio in plan:
        await q.add_task(_td(f"e{i}", prio, f"http://127.0.0.1:9/{i}?z=1", "z"), priority=prio)

    got = []
    for _ in range(len(plan)):
        item = await q.get_next_full()
        assert item is not None
        got.append(int(item[1]["priority"]))

    assert got == [10, 7, 5, 3], f"出队顺序回归：期望 [10, 7, 5, 3]，实际 {got}"


def test_aging_constants_sane():
    """老化参数自洽：步长正、上限足够跨过一档优先级差（10 - 1 = 9）。"""
    assert _STARVATION_AGING_STEP >= 1
    assert _STARVATION_AGING_CAP >= 9, (
        f"加成上限 {_STARVATION_AGING_CAP} 不足以让最低档任务追上最高档任务"
    )

