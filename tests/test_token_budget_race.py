# -*- coding: utf-8 -*-
"""Token 预算单例并发守卫（2026-10-04）。

`_TOKEN_BUDGET_LOCK` 早被创建但**全仓库从未被使用**——纯粹的"虚假安全感"。
类型也不对：`asyncio.Lock` 需`async with`，而 `get_token_budget` 是**同步函数**。

为何是**正确性**问题：`TokenBudget` 是**成本计数器**。check-then-set 竞态会造出
两个实例，后写覆盖先写，而**先拿到实例的调用方仍在用它** ⇒ 同一 scan 出现两份
独立计数器 ⇒ **预算上限失效（超支一倍）**。
"""

import inspect
import threading
from concurrent.futures import ThreadPoolExecutor

from vulnclaw.ai import core
from vulnclaw.ai.core import get_token_budget, release_token_budget


class TestSemantics:
    def setup_method(self):
        release_token_budget()

    def teardown_method(self):
        release_token_budget()

    def test_singleton_reused(self):
        assert get_token_budget() is get_token_budget()

    def test_per_scan_isolated(self):
        a, b = get_token_budget(scan_id="s1"), get_token_budget(scan_id="s2")
        assert a is not b, "不同 scan 必须独立"
        assert get_token_budget(scan_id="s1") is a, "同 scan 必须复用"

    def test_release_drops(self):
        a = get_token_budget(scan_id="s1")
        release_token_budget("s1")
        assert get_token_budget(scan_id="s1") is not a

    def test_release_unknown_is_noop(self):
        # 原用例只调用不验证 ⇒ "no-op"这个承诺（释放一个不存在的 scan
        # **不得影响任何在用的计数器**）从未被检查：若 release 误清空整张表，
        # 这条用例依然全绿。此处显式验证不变性。
        a = get_token_budget(scan_id="s-live")
        used_before = a.total_tokens_used
        release_token_budget("never-existed")
        assert get_token_budget(scan_id="s-live") is a, (
            "释放不存在的 scan_id 不得替换/清空在用的预算实例"
        )
        assert a.total_tokens_used == used_before, (
            "释放不存在的 scan_id 不得改动在用计数器的已用量"
        )

    def test_concurrent_never_splits(self):
        seen, lock, barrier = [], threading.Lock(), threading.Barrier(8)

        def worker():
            barrier.wait()
            b = get_token_budget(scan_id="race")
            with lock:
                seen.append(id(b))

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(lambda _: worker(), range(64)))
        assert len(set(seen)) == 1, f"并发下分裂成 {len(set(seen))} 个实例"

    def test_get_release_concurrently_no_error(self):
        barrier, errors = threading.Barrier(6), []

        def run(fn):
            try:
                barrier.wait()
                for _ in range(50):
                    fn("mix")
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        with ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(run, get_token_budget) for _ in range(3)]
            futs += [ex.submit(run, release_token_budget) for _ in range(3)]
            for f in futs:
                f.result()
        assert not errors, f"并发抛异常: {errors!r}"


class TestLockActuallyUsed:
    """回归：防止再退化成"锁定义了但从不用"。"""

    def test_is_threading_lock(self):
        assert isinstance(core._TOKEN_BUDGET_LOCK, type(threading.Lock())), \
            "必须 threading.Lock：同步函数里 asyncio.Lock 无法 await"

    def test_getter_uses_lock(self):
        assert "_TOKEN_BUDGET_LOCK" in inspect.getsource(core.get_token_budget)

    def test_release_uses_same_lock(self):
        assert "_TOKEN_BUDGET_LOCK" in inspect.getsource(core.release_token_budget)
