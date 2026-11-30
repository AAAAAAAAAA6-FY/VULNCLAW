# -*- coding: utf-8 -*-
"""D1.1 孤儿协程诊断口径测试（2026-09-16）。

回归背景（真扫实证）
-------------------
旧实现把 ``asyncio.all_tasks()`` 里所有非 worker/guard/enforcer/watchdog 的任务
都算作"孤儿协程泄漏"，但其中绝大多数是**正在工作的子任务**：
``asyncio.gather`` 出来的 bundle/engine 子协程（定位点 ``phases_executor.py:799``）、
subprocess 的管道读取协程（``subprocess.py:181``）、aiohttp 内部任务等。

同一靶场 fast 档扫描的 19 次采样显示该数值为：

    381 → 408 → 364 → 374 → 368 → 463 → 415 → 428 → 391 → 365 → 357 →
    351 → 306 → 307 → 248 → 238 → 169 → 140 → 121

**波动并随收尾单调递减** —— 真泄漏不会回落。即旧口径报的是误报，且把真正的
泄漏信号淹没在数百条噪声里。

修复：判据改为「存活时长超过 ``settings.orphan_task_age_s``（默认 180s）才算孤儿」，
逻辑抽为模块级纯函数 ``_orphan_leak_locations`` 以便本测试钉死语义。
"""
from types import SimpleNamespace

from vulnclaw.ai.orchestration.phases.phases_executor import _orphan_leak_locations


def _mk_task(loc="C:\\proj\\src\\vulnclaw\\ai\\orchestration\\phases\\phases_executor.py",
             lineno=799, done=False):
    """构造最小假 Task：只需 ``done()`` 与 ``get_coro().cr_frame``。"""
    frame = SimpleNamespace(
        f_lineno=lineno,
        f_code=SimpleNamespace(co_filename=loc),
    )
    return SimpleNamespace(
        done=lambda: done,
        get_coro=lambda: SimpleNamespace(cr_frame=frame),
    )


class TestOrphanLeakLocations:
    """钉死「长期存活才算孤儿」这一判据。"""

    def test_young_tasks_are_not_reported(self):
        """首次采样时所有任务都很年轻 → 一条都不报（旧口径在这里就会报几百条）。"""
        t1, t2 = _mk_task(lineno=799), _mk_task(lineno=812)
        leaks, alive = _orphan_leak_locations([t1, t2], set(), {}, now=1000.0, age_limit=180.0)
        assert leaks == []
        # 但必须记住它们（首次观测时间已写入 first_seen）
        assert alive == {id(t1), id(t2)}
        assert len(alive) == 2

    def test_long_lived_task_is_reported_with_age(self):
        """跨采样仍存活且累计超过阈值 → 才计入，并带上存活时长。"""
        t = _mk_task(lineno=799)
        first_seen = {}
        # 第 1 次采样：不报，但登记
        leaks, _ = _orphan_leak_locations([t], set(), first_seen, now=1000.0, age_limit=180.0)
        assert leaks == []
        # 第 2 次采样（+200s）：报出，age 约 200
        leaks, _ = _orphan_leak_locations([t], set(), first_seen, now=1200.0, age_limit=180.0)
        assert len(leaks) == 1
        assert "age=200s" in leaks[0]
        assert "phases_executor.py:799" in leaks[0]

    def test_below_threshold_still_silent(self):
        """存活但未达阈值 → 静默（这是修掉 121~463 噪声的关键）。"""
        t = _mk_task()
        first_seen = {}
        _orphan_leak_locations([t], set(), first_seen, now=0.0, age_limit=180.0)
        leaks, _ = _orphan_leak_locations([t], set(), first_seen, now=179.9, age_limit=180.0)
        assert leaks == []

    def test_done_tasks_ignored(self):
        """已结束的任务天然不是孤儿，且不应占用 first_seen。"""
        t = _mk_task(done=True)
        leaks, alive = _orphan_leak_locations([t], set(), {}, now=5000.0, age_limit=0.0)
        assert leaks == []
        assert alive == set()

    def test_managed_tasks_ignored(self):
        """worker/guard 等已知任务即便长存活也不报。"""
        t = _mk_task(lineno=100)
        leaks, alive = _orphan_leak_locations(
            [t], {id(t)}, {}, now=5000.0, age_limit=0.0
        )
        assert leaks == []
        assert alive == set()

    def test_alive_ids_enables_record_reclaim(self):
        """返回的 alive_ids 用于回收 first_seen —— 必须只含本轮仍存活且未被过滤的 id。"""
        kept, gone = _mk_task(lineno=1), _mk_task(lineno=2)
        first_seen = {id(kept): 0.0, id(gone): 0.0, 999999: 0.0}
        _, alive = _orphan_leak_locations([kept], set(), first_seen, now=10.0, age_limit=0.0)
        assert alive == {id(kept)}
        for tid in [k for k in first_seen if k not in alive]:
            first_seen.pop(tid, None)
        assert id(kept) in first_seen
        assert id(gone) not in first_seen and 999999 not in first_seen

    def test_mixed_workload_only_reports_the_leaker(self):
        """混合负载：数百条短命工作协程 + 1 个真孤儿 → 只报那 1 个（本修复的核心价值）。

        复现真扫形态：第 1 轮采样时数百个工作协程在飞（旧口径会全报成"泄漏"）；
        第 2 轮时它们已完成（done），新一批工作协程才刚起来（age=0），
        只有真正的 leaker 跨轮存活 → 唯一被报出的应是它。
        """
        busy_workers = [_mk_task(lineno=799) for _ in range(300)]
        leaker = _mk_task(lineno=1234)
        first_seen = {}
        leaks_round1, _ = _orphan_leak_locations(
            busy_workers + [leaker], set(), first_seen, now=0.0, age_limit=180.0
        )
        assert leaks_round1 == []  # 旧口径在这里会报 301 条

        finished = [_mk_task(lineno=799, done=True) for _ in range(300)]
        fresh_workers = [_mk_task(lineno=799) for _ in range(50)]
        leaks, _ = _orphan_leak_locations(
            finished + fresh_workers + [leaker], set(), first_seen, now=300.0, age_limit=180.0
        )
        assert len(leaks) == 1, f"应只报真孤儿，实际: {leaks}"
        assert "age=300s" in leaks[0]
        assert "1234" in leaks[0]

    def test_broken_task_object_does_not_raise(self):
        """畸形任务对象（取 frame 抛异常）→ 记 '?' 而不是击穿诊断线程。"""
        class _Broken:
            def done(self):
                return False

            def get_coro(self):
                raise RuntimeError("boom")

        t = _Broken()
        leaks, _ = _orphan_leak_locations([t], set(), {}, now=1000.0, age_limit=0.0)
        assert leaks == ["?(age=0s)"] or leaks[0].endswith("(age=0s)")
