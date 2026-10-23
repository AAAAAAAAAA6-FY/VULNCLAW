# -*- coding: utf-8 -*-
"""守卫：safe_request 必须把控制平面哨兵元组当**传输失败**处理。

背景（2026-10-19 R6 实测）：utils._http_request 在 no_retry=True（safe_request 固定传）
时把 aiohttp 异常吞成 `(0, "[REQUEST-FAILED] Network error: ...", {})` 返回；
safe_request 把它当正常响应：不日志、落缓存（status<500 ⇒ cache.set ttl=300）、
原样返回 ⇒ _fetch_normal_response 把 status=0 当基线 ⇒ 「基线不可用」⇒ diff 类
判据全哑。R6 里 46 字节哨兵串（32+14）就是这么进基线路径的。

契约：哨兵元组 = 传输失败 ⇒ 最终返回 None，绝不落缓存。
重试分档（2026-10-20）：仅 [REQUEST-FAILED] 与 "Blocked by egress/" 退避重试；
[REQUEST-DEDUPLICATED]/[REQUEST-BREAKER]/[REQUEST-BUDGET]/[REQUEST-KILLSWITCH]
属控制面决策，立即放弃（重试必然同样失败，纯浪费墙钟）。
"""
import asyncio

import pytest


# (status, text, headers, 是否应退避重试)
# 2026-10-20（R9 实测）：重试策略必须分档——只有**瞬时传输失败**值得重试；
# 去重/熔断/预算/急停是**控制面决策**，重试也不会变，只会白烧墙钟与预算。
# R9 证据：预算耗尽后 187 条 [REQUEST-BUDGET] 哨兵 × 4 次尝试 × 1s sleep
# ≈ 560s 纯等待（scan 阶段总耗时 602s 的大半），且第 2-4 次必然同样失败。
SENTINELS = [
    (0, "[REQUEST-FAILED] Network error: Connection reset", {}, True),
    (0, "[REQUEST-BREAKER] 127.0.0.1 熔断冷却中，跳过（剩余 60s）", {}, False),
    (0, "[REQUEST-BUDGET] 预算耗尽", {}, False),
    (0, "[REQUEST-KILLSWITCH] 已触发急停", {}, False),
    (0, "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过", {}, False),
    (0, "Blocked by egress/SSRF guard: 目标落在内网段", {}, True),
]


class _Pinned:  # 替身 async_get/async_post
    def __init__(self, results):
        self.results = list(results)
        self.calls = 0

    async def __call__(self, url, session=None, timeout=None, **kw):
        self.calls += 1
        r = self.results[min(self.calls - 1, len(self.results) - 1)]
        if r is None:
            return None
        return r


@pytest.fixture
def _fake_cache(monkeypatch):
    from vulnclaw.core import scanner as S
    store = {}
    class _C:
        def get(self, k):
            return store.get(k)

        def set(self, k, v, ttl=300):
            store[k] = v
    monkeypatch.setattr(S, "cache", _C())
    return store


@pytest.mark.parametrize("status,text,headers,retryable", SENTINELS)
def test_sentinel_tuple_treated_as_failure_never_cached(status, text, headers, retryable, _fake_cache, monkeypatch):
    """哨兵元组：⇒ None；缓存零写入。

    重试次数按档位分：瞬时传输失败 = 1+scan_max_retries；控制面决策 = 恰好 1 次。
    """
    from vulnclaw.core import scanner as S
    # 不能用 "import vulnclaw.config.settings as st_mod"：Python>=3.7 下该语法取包属性，
    # 而 vulnclaw/config/__init__.py 已把同名属性遮蔽成 Settings 单例实例 ⇒ AttributeError
    from vulnclaw.config.settings import settings
    pin = _Pinned([(status, text, headers)])
    monkeypatch.setattr(S, "async_get", pin)
    monkeypatch.setattr(S, "async_post", pin)
    monkeypatch.setattr(S, "_impersonate_available", lambda: False)
    monkeypatch.setattr(S, "_http2_available", lambda: False)
    monkeypatch.setattr(S, "_is_local_target", lambda u: True)
    monkeypatch.setattr(settings, "scan_max_retries", 2)
    # 退避 sleep 打桩（测试不真等）
    monkeypatch.setattr(S.asyncio, "sleep", _async_noop)

    out = _asyncio_run(S.safe_request("http://t.local/x", None, "GET", timeout=5, no_dedup=True))
    assert out is None, "哨兵元组必须最终返回 None（=传输失败）"
    if retryable:
        assert pin.calls == 3, "瞬时传输失败必须重试 scan_max_retries 次（1+2）"
    else:
        assert pin.calls == 1, (
            "控制面决策（去重/熔断/预算/急停）重试也不会变，必须立即放弃——"
            f"实收 {pin.calls} 次调用")
    assert _fake_cache == {}, "哨兵失败绝不可落缓存"


@pytest.mark.parametrize("status,text,headers,retryable", SENTINELS[:1])
def test_sentinel_then_recovery_returns_real_response(status, text, headers, retryable, _fake_cache, monkeypatch):
    """第 1 次哨兵、第 2 次真 200 ⇒ 返回真响应并落缓存（正常路径不受影响）。"""
    from vulnclaw.core import scanner as S
    # 同测试 1：必须用 from ... import settings（包属性被 Settings 单例实例遮蔽）
    from vulnclaw.config.settings import settings
    pin = _Pinned([(status, text, headers), (200, "<html>ok</html>", {"X": "1"})])
    monkeypatch.setattr(S, "async_get", pin)
    monkeypatch.setattr(S, "async_post", pin)
    monkeypatch.setattr(S, "_impersonate_available", lambda: False)
    monkeypatch.setattr(S, "_http2_available", lambda: False)
    monkeypatch.setattr(S, "_is_local_target", lambda u: True)
    monkeypatch.setattr(settings, "scan_max_retries", 2)
    monkeypatch.setattr(S.asyncio, "sleep", _async_noop)

    out = _asyncio_run(S.safe_request("http://t.local/x", None, "GET", timeout=5, no_dedup=True))
    assert out == (200, "<html>ok</html>", {"X": "1"})
    assert len(_fake_cache) == 1, "真响应应落缓存"


def test_zero_status_alone_is_not_always_sentinel(monkeypatch, _fake_cache):
    """status=0 但正文是普通空串（无哨兵前缀）——按既有 None 同族语义处理（仍失败），
    但这条用例锁定：识别走 is_transport_sentinel 口径，正文非哨兵时不误伤缓存。"""
    # status<=0 在 is_transport_sentinel 里恒 True ⇒ 同样视为失败。此处锁定不落缓存即可。
    from vulnclaw.core import scanner as S
    from vulnclaw.config.settings import settings  # 包属性被单例遮蔽，不能写成 import ... as st_mod
    pin = _Pinned([(0, "", {})])
    monkeypatch.setattr(S, "async_get", pin)
    monkeypatch.setattr(S, "async_post", pin)
    monkeypatch.setattr(S, "_impersonate_available", lambda: False)
    monkeypatch.setattr(S, "_http2_available", lambda: False)
    monkeypatch.setattr(S, "_is_local_target", lambda u: True)
    monkeypatch.setattr(settings, "scan_max_retries", 1)
    monkeypatch.setattr(S.asyncio, "sleep", _async_noop)

    out = _asyncio_run(S.safe_request("http://t.local/x", None, "GET", timeout=5))
    assert out is None
    assert _fake_cache == {}


async def _async_noop(_s=None):
    return None


def _asyncio_run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)