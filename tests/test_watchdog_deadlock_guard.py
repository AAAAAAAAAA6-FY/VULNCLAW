# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""attack 阶段调度死锁守卫（2026-11-12 rest.vulnweb.com 真扫实证）。

事故链：全局 per-host 预算耗尽 → worker 走 _budget_exhausted_global 分支
queue_ended.set() 后静默全灭；_sweep_budget_exhausted_tasks 只清堆内任务，
遗留 2 个与堆失联的孤儿 pending ⇒ is_drained() 恒 False ⇒ _sentinel_guard
的 while True 死等（它不看 queue_ended，而 worker 看）⇒ await guard 永不返回
⇒ attack 阶段挂死 40min（watchdog 82 次 workers_alive=0/pending=2）。

_sentinel_guard / _watchdog 是 _execute_with_limiting 内的局部闭包，不可 import。
故本文件用「同构行为测试（证明设计能解死锁） + 源码级锚点断言（证明生产代码
确实是该设计）」两条腿，缺一不可。
"""
import asyncio
import pathlib

import pytest

from vulnclaw.ai.orchestration.phases import phases_executor as _pe
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue


def _t(engine="xss"):
    return {"type": "engine_bundle", "engines": [engine],
            "target": "http://t/x", "priority": 8}


def _src() -> str:
    return pathlib.Path(_pe.__file__).read_text(encoding="utf-8")


def _guard_body(src: str) -> str:
    """切出 _sentinel_guard 函数体（到下一个同级 def / 分隔线为止）。"""
    i = src.index("async def _sentinel_guard():")
    j = src.find("    async def ", i + 10)
    if j < 0:
        j = src.find("    # ============================================================", i + 10)
    return src[i:j if j > 0 else len(src)]


async def _make_orphan_pending(q: SmartTaskQueue, n: int = 2):
    """复刻事故形态：堆被 sweep 取空，但 pending 里 n 个 task 从未 complete。"""
    for i in range(n):
        await q.add_task(_t(engine=f"e{i}"), priority=8)
    while (await q.get_next_full()) is not None:
        pass  # 只清堆，不调 complete_task ⇒ pending 与堆失联


class TestOrphanPendingDeadlock:
    """腿1：同构行为测试——复现死锁 + 证明新设计解挂 + 证明孤儿可收口。"""

    def test_orphan_pending_makes_is_drained_false(self):
        async def _main():
            q = SmartTaskQueue()
            await _make_orphan_pending(q, 2)
            assert len(q._pending_tasks) == 2
            assert await q.is_drained() is False  # 事故前提：恒 False
        asyncio.run(_main())

    def test_legacy_guard_deadlocks_on_queue_ended(self):
        """旧 guard 不读 queue_ended ⇒ worker 全灭后死等 is_drained()。"""
        async def _main():
            q = SmartTaskQueue()
            await _make_orphan_pending(q, 2)
            queue_ended = asyncio.Event()
            queue_ended.set()  # worker 已提前收队，但 guard 看不见

            async def legacy_guard():
                while True:
                    if await q.is_drained():
                        break
                    await asyncio.sleep(0.01)

            g = asyncio.create_task(legacy_guard())
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(asyncio.shield(g), timeout=0.15)
            g.cancel()
            try:
                await g
            except asyncio.CancelledError:
                pass
        asyncio.run(_main())

    def test_fixed_guard_exits_on_queue_ended(self):
        """新 guard 读同一个权威信号 ⇒ 0.2s 内退出，不再挂死。"""
        async def _main():
            q = SmartTaskQueue()
            await _make_orphan_pending(q, 2)
            queue_ended = asyncio.Event()
            queue_ended.set()
            early = {"v": False}

            async def fixed_guard():
                while True:
                    if queue_ended.is_set():
                        early["v"] = True
                        break
                    if await q.is_drained():
                        break
                    await asyncio.sleep(0.01)

            await asyncio.wait_for(fixed_guard(), timeout=0.5)
            assert early["v"] is True
        asyncio.run(_main())

    def test_orphan_pending_reaped_after_early_exit(self):
        """完整闭环：early 退出 → fail_all_pending(protect=False) → 收口。"""
        async def _main():
            q = SmartTaskQueue()
            await _make_orphan_pending(q, 2)
            queue_ended = asyncio.Event()
            queue_ended.set()
            early = False
            while True:
                if queue_ended.is_set():
                    early = True
                    break
                if await q.is_drained():
                    break
                await asyncio.sleep(0.01)
            # 生产收口块同构：仅 early 路径且未 drained 才 reap
            if early and not await q.is_drained():
                await q.fail_all_pending(reason="attack 收口", protect=False)
            assert await q.is_drained() is True
            assert q.get_pending_count() == 0
        asyncio.run(_main())

    def test_normal_drained_exit_does_not_reap(self):
        """零回归对照：guard 因 drained 退出（early=False）时收口不触发。"""
        async def _main():
            q = SmartTaskQueue()
            await _make_orphan_pending(q, 2)
            # 正常路径：任务全部 complete ⇒ drained ⇒ guard break
            for tid in list(q._pending_tasks.keys()):
                await q.complete_task(tid, success=True)
            assert await q.is_drained() is True
            calls = {"n": 0}
            orig = q.fail_all_pending

            async def counting(*a, **k):
                calls["n"] += 1
                return await orig(*a, **k)

            q.fail_all_pending = counting
            early = False  # 正常 drained 退出
            if early and not await q.is_drained():
                await q.fail_all_pending(reason="attack 收口", protect=False)
            assert calls["n"] == 0
        asyncio.run(_main())


class TestProductionWiring:
    """腿2：源码级锚点断言——生产 phases_executor.py 确实是该设计。"""

    def test_guard_body_has_queue_ended_break_and_early_flag(self):
        body = _guard_body(_src())
        assert "if queue_ended.is_set():" in body
        assert "break" in body
        assert "self._guard_early_exit = True" in body, "guard 提前退出必须打标记，供收口精确 reap"
        assert "await self.task_queue.is_drained()" in body

    def test_reaper_is_gated_and_precedes_worker_gather(self):
        src = _src()
        init = src.index("self._guard_early_exit = False")
        gate = src.index('getattr(self, "_guard_early_exit", False) and not await self.task_queue.is_drained()')
        reap = src.index("reap orphan pending after guard")
        gather = src.index("await asyncio.gather(*workers, return_exceptions=True)", reap)
        assert init < gate < reap < gather, "flag 初始化 < reap 门 < reaper < gather(workers)"
        # reaper 必须在 await guard 之后
        assert src.index("await guard") < gate

    def test_reaper_uses_protect_false_and_fail_all_pending(self):
        src = _src()
        i = src.index("reap orphan pending after guard")
        block = src[i - 400:i + 200]
        assert "await self.task_queue.fail_all_pending(" in block
        assert "protect=False" in block, "受保护任务若保留 ⇒ is_drained 仍 False ⇒ 死锁不解"

    def test_flag_init_is_unique(self):
        src = _src()
        assert src.count("self._guard_early_exit = False") == 1
        assert src.count("self._guard_early_exit = True") == 1

