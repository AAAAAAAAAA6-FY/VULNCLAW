"""并发行为回归测试：AdaptiveRateLimiter 不得因锁内 sleep 而全局串行化。

2026-10-22 背景（旧实现的缺陷）：`acquire()` 在 `async with self._lock:` 内部
`await asyncio.sleep(...)`，任何一个桶的等待都占着**全局**锁不放，其它桶只能排队；
等锁期间各自又要凑满 1/qps 间隔 ⇒ 并发越多，等待被重复叠加。
实测（R24，10 路并发）：每路 elapsed 76.8~81.4s、累计 wait 790.68s，
与引擎 deadline 76.5s 直接撞车 ⇒ SQLi 布尔 A/B 确认前预算耗尽、finding=0。

新语义：**锁内预约槽位 + 锁外睡眠**。
  * 槽位链：slot_i = max(now, slot_{i-1} + 1/qps)（history 记录计划发送时刻）
  * 等待：锁外 await asyncio.sleep(max(0, slot - now))，返回真实等待秒数
  * 严格 1/qps 间隔语义不变，但等待期间不占用全局锁

本文件只做并发行为断言，不依赖外网。
"""
import asyncio
import time

from vulnclaw.ai.orchestration.rate_limiter import AdaptiveRateLimiter


def run(coro):
    return asyncio.run(coro)


class TestConcurrentPacing:
    """N 路并发 acquire 的总墙钟必须是 (N-1)/qps 量级，而不是 N×N/qps 量级。"""

    def test_total_wallclock_scales_with_n_minus_one(self):
        qps = 2
        n = 10
        need = 1.0 / qps
        rl = AdaptiveRateLimiter(initial_qps=qps)

        async def go():
            t0 = time.time()
            waits = await asyncio.gather(*[rl.acquire("glm-4-flash") for _ in range(n)])
            return time.time() - t0, waits

        elapsed, waits = run(go())

        # 新语义：最后一个槽位在 (n-1)*need 之后 ⇒ 总墙钟 ≈ (n-1)/qps
        assert elapsed >= need * (n - 1) * 0.8, (
            f"并发节流失效（过快）: elapsed={elapsed:.3f}, 期望 ≥ {need * (n - 1) * 0.8:.3f}"
        )
        # 旧串行语义下总墙钟 ≈ need*n*(n-1)/2 = 22.5s（O(N²)）；新实现必须显著快于它
        serial = need * n * (n - 1) / 2.0
        assert elapsed < serial * 0.6, (
            f"疑似仍在全局串行化: elapsed={elapsed:.3f}, 串行期望≈{serial:.3f}"
        )

    def test_waits_monotonic_and_slots_strictly_increasing(self):
        qps = 2
        n = 8
        need = 1.0 / qps
        rl = AdaptiveRateLimiter(initial_qps=qps)

        async def go():
            return await asyncio.gather(*[rl.acquire("glm-4-flash") for _ in range(n)])

        waits = sorted(run(go()))

        # 等待值应随槽位单调不减（允许浮点抖动）
        for i in range(1, len(waits)):
            assert waits[i] >= waits[i - 1] - 0.05, f"waits 非单调不减: {waits}"
        # 最后一个等待 ≈ (n-1)*need
        assert waits[-1] >= need * (n - 1) * 0.8, f"末位等待过小: {waits}"
        # 槽位（history 记录的计划发送时刻）严格递增且间隔 ≈ 1/qps
        hist = list(rl._request_history["glm-4-flash"])
        assert len(hist) == n, f"history 长度异常: {len(hist)}"
        for i in range(1, len(hist)):
            gap = hist[i] - hist[i - 1]
            assert gap > 0, f"槽位未严格递增: {hist}"
            assert gap >= need * 0.9, f"槽位间隔不足 1/qps: gap={gap:.4f} < {need}"

    def test_concurrent_acquire_not_all_zero_wait(self):
        """并发下不能出现「全部 wait=0」（= 没有节流）。"""
        qps = 2
        n = 10
        rl = AdaptiveRateLimiter(initial_qps=qps)

        async def go():
            return await asyncio.gather(*[rl.acquire("glm-4-flash") for _ in range(n)])

        waits = run(go())
        zero = [w for w in waits if w <= 0.0]
        assert len(zero) <= 1, f"并发下过多零等待（等于没节流）: {waits}"
        assert sum(waits) > 0.0, f"并发下全部 wait=0: {waits}"
        assert max(waits) >= (n - 1) / qps * 0.8, f"最大等待过小: {waits}"


class TestCrossBucketParallelism:
    """不同桶的等待互不阻塞（旧实现里 A 桶的 sleep 占着全局锁，B 桶被连坐）。"""

    def test_lock_is_free_while_a_bucket_is_sleeping(self):
        """A 桶在冷却里睡 1s 时，B 桶必须能立刻完成（否则说明锁仍被 sleep 占用）。"""
        rl = AdaptiveRateLimiter(initial_qps=10)
        rl._max_wait_time = 3.0
        # 用默认模型桶，避免 _ensure_model 首次建桶时把 cooldown 重置为 0
        rl._cooldown_until["glm-4-flash"] = time.time() + 1.0

        async def go():
            task_a = asyncio.create_task(rl.acquire("glm-4-flash"))
            await asyncio.sleep(0.05)  # 让 A 先拿到锁并进入睡眠
            t1 = time.time()
            await rl.acquire("glm-4.7")
            b_done = time.time() - t1
            await task_a
            return b_done

        b_done = run(go())
        assert b_done < 0.5, (
            f"B 桶被 A 桶的睡眠连坐（锁未在 sleep 期间释放）: b_done={b_done:.3f}"
        )

    def test_two_buckets_sleep_in_parallel(self):
        """两个桶各自都需等 ~1/qps 时，总时长应为 ~1/qps（并行）而非 ~2/qps（串行）。"""
        rl = AdaptiveRateLimiter(initial_qps=2)

        async def go():
            # 预热：两个桶各占一个槽位
            await asyncio.gather(rl.acquire("glm-4-flash"), rl.acquire("glm-4.7"))
            t0 = time.time()
            await asyncio.gather(rl.acquire("glm-4-flash"), rl.acquire("glm-4.7"))
            return time.time() - t0

        elapsed = run(go())
        assert elapsed < 0.9, f"不同桶仍被全局锁连坐: elapsed={elapsed:.3f}"

    def test_cold_bucket_does_not_delay_other_bucket(self):
        """A 桶冷却 1.0s（实际睡眠 1.5s 含 0.5 缓冲）时，B 桶（qps=2，需等 0.5s）
        不应被拖到 A 之后串行执行。"""
        rl = AdaptiveRateLimiter(initial_qps=2)
        rl._max_wait_time = 3.0
        rl._cooldown_until["glm-4-flash"] = time.time() + 1.0

        async def go():
            await rl.acquire("glm-4.7")  # 预热 B 桶（占一个槽位）
            t0 = time.time()
            await asyncio.gather(rl.acquire("glm-4-flash"), rl.acquire("glm-4.7"))
            return time.time() - t0

        elapsed = run(go())
        # 并行 ⇒ ≈max(1.5, 0.5)=1.5s；旧串行语义 ⇒ ≈1.5+0.5=2.0s
        assert elapsed < 1.9, f"B 桶被 A 桶冷却连坐: elapsed={elapsed:.3f}"


class TestCooldownSemanticsPreserved:
    """冷却语义与封顶语义保持不变。"""

    def test_cooldown_wait_is_capped_by_max_wait_time(self):
        rl = AdaptiveRateLimiter(initial_qps=3)
        rl._max_wait_time = 1.0
        rl._cooldown_until["glm-4-flash"] = time.time() + 30

        t0 = time.time()
        wait = run(rl.acquire("glm-4-flash"))
        elapsed = time.time() - t0
        assert wait > 0, "冷却期 acquire 应返回正等待"
        assert wait <= 1.0 + 1e-6, f"等待未被 _max_wait_time 封顶: {wait}"
        assert elapsed < 2.0, f"实际睡眠超出封顶: {elapsed}"

    def test_cooldown_slot_not_earlier_than_cooldown_end(self):
        """槽位不得早于冷却结束时刻。"""
        rl = AdaptiveRateLimiter(initial_qps=10)
        rl._max_wait_time = 5.0
        t0 = time.time()
        rl._cooldown_until["glm-4-flash"] = t0 + 0.8

        run(rl.acquire("glm-4-flash"))
        slot = list(rl._request_history["glm-4-flash"])[-1]
        assert slot >= t0 + 0.8 - 0.05, f"槽位早于冷却结束: slot={slot} t0={t0}"

    def test_strict_interval_preserved_across_buckets(self):
        """同一桶的槽位链严格 1/qps 递增（与旧语义一致）。"""
        rl = AdaptiveRateLimiter(initial_qps=4)
        need = 0.25

        async def go():
            return await asyncio.gather(*[rl.acquire("glm-4-flash") for _ in range(6)])

        waits = run(go())
        hist = list(rl._request_history["glm-4-flash"])
        for i in range(1, len(hist)):
            gap = hist[i] - hist[i - 1]
            assert gap >= need * 0.9, f"同桶槽位间隔被破坏: gap={gap:.4f}"
        assert sum(1 for w in waits if w <= 0.0) <= 1, f"零等待过多: {waits}"
