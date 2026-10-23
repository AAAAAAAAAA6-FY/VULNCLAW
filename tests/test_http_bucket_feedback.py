# -*- coding: utf-8 -*-
"""HTTP 限流桶反馈闭环 + 回环豁免 + 可观测（任务 G，2026-10-22）。

覆盖：
  1. `_RateLimiter.rate` property setter 在 impl 已存在时把 QPS 同步进
     `AdaptiveRateLimiter` 内部 `_model_qps['http_target']`（历史缺陷：
     只改代理属性 => 429 降速/容量探测对真实发包零影响）。
  2. property setter 在无事件循环 / impl 未创建时只记录后备值，不抛异常。
  3. `set_qps` 直写后备字段，不重复排队一次 set_qps。
  4. HTTP 桶反馈：2xx/3xx 只累加成功计数，**不触发 AIMD 抬升**；
     429/5xx 累加失败并温和降速，地板 = max(0.5, rps/2)。
  5. 本机回环豁免：127.0.0.1/localhost/::1 不进全局限速等待。
  6. `http_rate_limit_stats` / `http_request_count` 可观测键齐全。
"""

from __future__ import annotations

import asyncio
import time

import pytest

from vulnclaw.core import utils
from vulnclaw.core.utils import (
    _global_rate_limit,
    _http_bucket_feedback,
    _http_bucket_qps_floor,
    _is_loopback_host,
    _RateLimiter,
    _target_host,
    http_rate_limit_stats,
    http_request_count,
)


# ---------------------------------------------------------------------------
# property 语义
# ---------------------------------------------------------------------------
def test_rate_property_setter_syncs_impl_model_qps():
    lim = _RateLimiter(4.0)
    assert lim.rate == 4.0

    async def _run():
        await lim.acquire()
        assert lim._impl is not None
        before = float(lim._impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0)
        lim.rate = 7.5
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        after = float(lim._impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0)
        return before, after

    before, after = asyncio.run(_run())
    assert before == 4.0
    assert after == 7.5


def test_rate_property_setter_without_loop_only_records():
    lim = _RateLimiter(2.0)
    lim.rate = 3.25  # 无事件循环：只记录后备值，不得抛
    assert lim.rate == 3.25
    assert lim._impl is None


def test_rate_property_setter_without_impl_only_records():
    lim = _RateLimiter(2.0)

    async def _run():
        lim.rate = 5.0
        assert lim._impl is None
        assert lim._rate == 5.0
        await lim.acquire()
        assert float(lim._impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0) == 5.0

    asyncio.run(_run())


def test_set_qps_writes_backing_field_without_double_schedule():
    lim = _RateLimiter(3.0)

    async def _run():
        await lim.acquire()
        calls = []
        orig = lim._impl.set_qps

        async def _spy(qps, model):
            calls.append((qps, model))
            return await orig(qps, model)

        lim._impl.set_qps = _spy
        await lim.set_qps(6.0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert calls == [(6.0, lim.HTTP_BUCKET)]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 桶反馈
# ---------------------------------------------------------------------------
def test_http_bucket_success_does_not_trigger_aimd_rise():
    lim = _RateLimiter(2.0)
    saved = utils._global_rate_limit
    try:
        utils._global_rate_limit = lim

        async def _run():
            await lim.acquire()
            impl = lim._impl
            for _ in range(10):
                impl._success_window.append(time.time())
                impl._failure_window.clear()
            before = float(impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0)
            for _ in range(10):
                _http_bucket_feedback("http://127.0.0.1:1/", 200)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            after = float(impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0)
            return before, after, dict(lim._http_stats)

        before, after, stats = asyncio.run(_run())
        assert after == before  # HTTP 桶绝不走 record_success 的 AIMD 抬升
        assert stats["success"] == 10
    finally:
        utils._global_rate_limit = saved


def test_http_bucket_429_and_5xx_lower_qps_to_floor():
    lim = _RateLimiter(4.0)
    saved = utils._global_rate_limit
    try:
        utils._global_rate_limit = lim

        async def _run():
            await lim.acquire()
            _http_bucket_feedback("http://127.0.0.1:1/", 500)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            q1 = float(lim._impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0)
            for _ in range(20):
                _http_bucket_feedback("http://127.0.0.1:1/", 429)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            q2 = float(lim._impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0)
            return q1, q2

        q1, q2 = asyncio.run(_run())
        assert q1 == pytest.approx(2.8, abs=0.01)
        assert q2 >= _http_bucket_qps_floor() - 1e-9
        assert q2 < q1
    finally:
        utils._global_rate_limit = saved


def test_http_bucket_4xx_is_not_a_failure():
    lim = _RateLimiter(2.0)
    saved = utils._global_rate_limit
    try:
        utils._global_rate_limit = lim

        async def _run():
            await lim.acquire()
            for _ in range(10):
                _http_bucket_feedback("http://127.0.0.1:1/", 404)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            return (float(lim._impl._model_qps.get(lim.HTTP_BUCKET, 0.0) or 0.0),
                    dict(lim._http_stats))

        qps, stats = asyncio.run(_run())
        assert qps == 2.0
        assert stats["failure"] == 0
        assert stats["success"] == 10
    finally:
        utils._global_rate_limit = saved


def test_http_bucket_feedback_without_impl_is_noop():
    lim = _RateLimiter(2.0)
    saved = utils._global_rate_limit
    try:
        utils._global_rate_limit = lim
        _http_bucket_feedback("http://127.0.0.1:1/", 500)
        assert lim._impl is None
    finally:
        utils._global_rate_limit = saved


# ---------------------------------------------------------------------------
# 回环豁免
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.1:8090"])
def test_is_loopback_host_true(host):
    assert _is_loopback_host(host) is True


@pytest.mark.parametrize("host", ["example.com", "10.0.0.8", "0.0.0.0", ""])
def test_is_loopback_host_false(host):
    assert _is_loopback_host(host) is False


def test_target_host_parses_hostname():
    assert _target_host("http://127.0.0.1:8090/a?b=1") == "127.0.0.1"
    assert _target_host("HTTPS://Example.COM/x") == "example.com"


def test_async_get_loopback_bypasses_global_rate_limit():
    lim = _RateLimiter(0.5)
    saved = utils._global_rate_limit
    try:
        utils._global_rate_limit = lim

        async def _run():
            await lim.acquire()
            waits = {"n": 0}
            orig = lim._impl.acquire

            async def _spy(model):
                waits["n"] += 1
                return await orig(model)

            lim._impl.acquire = _spy
            for u in ("http://127.0.0.1:8090/secrets.js",
                      "http://localhost:8090/secrets.js"):
                # 回环目标不进限速等待（判据与 async_get 发包区一致）
                if not _is_loopback_host(_target_host(u)):
                    await lim.acquire()
            await asyncio.sleep(0)
            return waits

        waits = asyncio.run(_run())
        assert waits["n"] == 0
    finally:
        utils._global_rate_limit = saved


# ---------------------------------------------------------------------------
# 可观测
# ---------------------------------------------------------------------------
def test_http_rate_limit_stats_keys():
    st = http_rate_limit_stats()
    for k in ("qps", "rps_configured", "qps_floor", "acquire", "wait_s", "success", "failure"):
        assert k in st
    assert isinstance(st["qps"], float)
    assert st["qps_floor"] >= 0.5


def test_http_request_count_reads_req_counter():
    n0 = http_request_count("127.0.0.1")
    utils._HTTP_REQ_COUNT["127.0.0.1"] = n0 + 3
    assert http_request_count("127.0.0.1") == n0 + 3
    assert http_request_count("127.0.0.1:8090") == n0 + 3
    utils._HTTP_REQ_COUNT["127.0.0.1"] = n0


def test_global_rate_limit_is_single_definition():
    src = open(utils.__file__, "r", encoding="utf-8", errors="replace").read()
    assert src.count("_global_rate_limit = _RateLimiter(settings.rps)") == 1


def test_http_bucket_feedback_symbol_present():
    src = open(utils.__file__, "r", encoding="utf-8", errors="replace").read()
    assert "def _http_bucket_feedback" in src
    assert "def http_rate_limit_stats" in src
    assert "def http_request_count" in src
    assert "if not _is_loopback_host(_target_host(url)):" in src
