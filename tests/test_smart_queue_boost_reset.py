# -*- coding: utf-8 -*-
"""tests/test_smart_queue_boost_reset.py —— anti-starvation boost 出队复位（回归护栏）

缺陷（2026-11-07 修）
-------------------
`PrioritizedTask.boost` 只由 `_bump()` 单调累加（上限 `_STARVATION_AGING_CAP`=10），
全类**没有任何复位点**（`dataclasses.fields` 只有 boost 字段，无 reset 方法）。
`rank = priority + boost` ⇒ 任务被老化顶到 cap 后，若被 `retry_task` 复入队
（走 `heapq.heappush` 直入、复用同一对象），会带 `rank=priority+10` 回来，
**永久压过同档新任务** —— 饥饿从"老任务"转移到"新任务"，问题只是换了受者。

老化加成的使命只在**排队期**（防止被后来者反复插队）；派发成功即已兑现，故出队复位。
"""

import asyncio
import logging

import pytest

from vulnclaw.ai.orchestration.smart_queue import (
    _STARVATION_AGING_CAP,
    DONE_SENTINEL_TASK_ID,
    PrioritizedTask,
    SmartTaskQueue,
)

logging.disable(logging.INFO)


def test_boost_accumulates_and_is_capped():
    """前置事实：boost 只增不减、且有上限（否则本缺陷不成立）。"""
    t = PrioritizedTask(priority=5, created_at=1.0, task_id="t1", task_data={})
    for _ in range(20):
        t._bump()
    assert t.boost > 0, "老化必须真的累加（否则本守卫失去意义）"
    assert t.rank == t.priority + t.boost


def test_boost_is_reset_after_dispatch():
    """**核心不变量**：出队派发成功后 boost 必须归零。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        await q.add_task({"engine": "sqli", "target": "http://t/"}, priority=5)
        # 手工顶到 cap（模拟"被后来的高优先级任务反复插队"）。
        # 注意 _age_outranked_by 只在 _dispatch_started 之后生效，
        # 这里直接对堆内对象 _bump，等价于老化已发生。
        victim = None
        for t in q._queue:
            if t.task_id != DONE_SENTINEL_TASK_ID and hasattr(t, "boost"):
                victim = t
                break
        assert victim is not None, "队列里应当有刚入队的任务"
        victim._bump(step=_STARVATION_AGING_CAP)
        assert victim.boost == _STARVATION_AGING_CAP, "必须顶到 cap（复现缺陷前提）"

        res = await q.get_next_full()
        assert res is not None, "队列非空时 get_next_full 必须返回任务"
        assert victim.boost == 0, (
            f"出队后 boost 必须归零，实测 {victim.boost}（未复位会带虚高 rank 复入队）")

    asyncio.run(_run())


def test_dispatch_still_returns_task_identity():
    """复位不得影响返回值契约（task_id + task_data 原样返回）。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        tid = await q.add_task({"engine": "xss", "target": "http://t/"}, priority=6)
        task_id, data = await q.get_next_full()
        assert task_id == tid
        assert isinstance(data, dict)
        assert data.get("task_id") == tid, "task_id 注入契约必须保持"

    asyncio.run(_run())


def test_sentinel_not_affected():
    """sentinel 是退出信号，不参与老化/复位（行为与之前一致）。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        await q.mark_production_done(num_consumers=1)
        got = await q.get_next_full()
        assert got is not None
        assert got[1] == {"__done_sentinel__": True}

    asyncio.run(_run())


def test_rank_still_applies_while_still_queued():
    """**未出队前** rank 必须仍然生效（复位只在派发后，不能提前抹掉老化效果）。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        a_id = await q.add_task(
            {"engine": "sqli", "target": "http://t/a", "param": "a"}, priority=5)
        filler_id = await q.add_task(
            {"engine": "xss", "target": "http://t/f", "param": "f"}, priority=10)
        first = await q.get_next_full()
        assert first is not None and first[0] == filler_id, "填充任务应首个出队"
        # 此刻 A 仍在队列中排队，尚未派发
        a = q._pending_tasks[a_id]
        assert a.boost == 0

        for i in range(_STARVATION_AGING_CAP):
            await q.add_task(
                {"engine": f"hot{i}", "target": f"http://t/h{i}", "param": f"h{i}"},
                priority=10,
            )
        assert q._dispatch_started, "派发应已开始（老化才允许生效）"
        assert a.boost > 0, "排队期的老化加成必须生效（不得被提前抹掉）"
        assert a.rank == a.priority + a.boost > a.priority, "rank 必须随 boost 抬升"

        # 同档（priority=5）新任务：A 靠 boost 必须排在它前面
        b_id = await q.add_task(
            {"engine": "lfi", "target": "http://t/b", "param": "b"}, priority=5)
        b = q._pending_tasks[b_id]
        assert a.rank > b.rank, f"A.rank={a.rank} 应高于同档新任务 B.rank={b.rank}"

        nxt = await q.get_next_full()
        assert nxt is not None and nxt[0] == a_id, (
            "未出队前 rank 必须生效：老化后的 A 应先于同档新任务出队")
        # 出队这一刻才复位（使命已兑现）
        assert a.boost == 0, "派发成功后 boost 必须归零"

    asyncio.run(_run())


def test_retried_task_does_not_return_with_inflated_rank():
    """真实缺陷形态：顶到 cap 的任务被 retry_task 复入队，不得带着虚高 boost 回来。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        a_id = await q.add_task(
            {"engine": "sqli", "target": "http://t/a", "param": "a"}, priority=5)
        # 出队前手工顶到 cap（等价于"已被后来的高优先级任务反复插队"）
        a = q._pending_tasks[a_id]
        a._bump(step=_STARVATION_AGING_CAP)
        assert a.rank == 5 + _STARVATION_AGING_CAP

        got = await q.get_next_full()
        assert got is not None and got[0] == a_id
        assert a.boost == 0, "派发后必须复位，否则重试会带 rank=15 回来"

        ok = await q.retry_task(a_id)
        assert ok is True, "任务应可重试（retry_count < max_retries）"
        # retry_task 复用同一 PrioritizedTask 对象 + heapq.heappush 直入
        assert a.boost == 0, "retry 复入队时不得带着旧的虚高 boost"
        assert a.rank == a.priority, (
            f"重试后 rank 应等于业务优先级 {a.priority}，实测 {a.rank}")

        # 复入队后的 A(rank=4) 不得压过新来的优先任务 C(priority=10)
        c_id = await q.add_task(
            {"engine": "xss", "target": "http://t/c", "param": "c"}, priority=10)
        nxt = await q.get_next_full()
        assert nxt is not None and nxt[0] == c_id, (
            "带虚高 boost 复入队的任务压过了新任务（饥饿只是转移了受者）")

    asyncio.run(_run())


# ============================================================
# 2026-11-18 实扫：残留 sentinel 让「drain 到空」永远等不到
# ============================================================
# 实测（ginandjuice.shop，真实扫描）：
#   07:30:21 三个 worker 各收到一个 sentinel 后退出；
#   之后 10 分钟一直是 `queue=1 pending=0 drained=False workers_alive=0
#   stale=300s:__SMART_TASK_QUEUE_DONE__` —— 堆里剩的 sentinel 被 len(self._queue)
#   当成「还有 1 个任务」，而 SCAN_COMPLETENESS_MODE=1 的攻击阶段等的是「队列 drain 到空」，
#   于是扫描挂到墙钟（MAX_SCAN_TIME）才结束。sentinel 不是活，不能进任何盈亏口径。
def test_leftover_sentinel_does_not_block_drain():
    """worker 全退出后，堆里只剩 sentinel ⇒ 必须判定为已 drain。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        await q.add_task({"engine": "sqli", "target": "http://t/"}, priority=5)
        # 生产端封板，塞的 sentinel 比实际消费的多一个（历史实测的残留形态）
        await q.mark_production_done(num_consumers=2)
        assert await q.is_drained() is False, "还有真任务时不该判 drain"

        # 一个 worker 先干完真任务
        real = await q.get_next_full()
        assert real is not None and real[0] != DONE_SENTINEL_TASK_ID, real
        await q.complete_task(real[0])
        # 只有一个 worker 取到 sentinel 退出 ⇒ 堆里**剩一个** sentinel（正是线上形态）
        got = await q.get_next_full()
        assert got is not None and got[0] == DONE_SENTINEL_TASK_ID, got

        assert q.pending_count() == 0, (
            f"真任务已被取走，pending_count 必须为 0，实测 {q.pending_count()}"
            "（残留 sentinel 被当成任务 ⇒ 预算分母与 drain 判据都被污染）")
        assert await q.is_drained() is True, (
            "worker 全部退出且无真任务，堆里剩下的 sentinel 不得让 is_drained 恒 False"
            "（否则完整性模式永远等不到 drain，扫描挂到墙钟）")

    asyncio.run(_run())


def test_sentinel_only_queue_is_drained_from_the_start():
    """只有 sentinel、没有任何真任务的空跑场景同样必须判 drain（防止反向回归）。"""

    async def _run():
        q = SmartTaskQueue(max_size=100)
        await q.mark_production_done(num_consumers=1)
        assert q.pending_count() == 0, q.pending_count()
        assert await q.is_drained() is True
        assert (await q.get_next_full())[0] == DONE_SENTINEL_TASK_ID

    asyncio.run(_run())
