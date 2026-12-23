# -*- coding: utf-8 -*-
"""R17c 守卫 3：503 风暴不得打开断路器、也不得消费任务（端到端走 _http_request 真记账）。

用假 aiohttp response（只实现 async context manager / status / url / headers / content.read /
text）+ 非回环 host（RFC 5737 TEST-NET，免 DNS 免实网：假 session.request 直接给响应）：
- 前 30 次 503 → http_breaker_kind == closed、tripped False、._TARGET_FAIL["fails"] 不涨；
- 连续 10 次 503 时 QPS 减半（只降一次/再 10 次再降），不熔断；
- 之后注入真 transport 失败（status 0 / 超时）连续 25 次 → open，且此时才 [REQUEST-BREAKER]；
- 503 期间任务不被消费：_execute_engine_check 面对 503 基线（正常响应字节）不记 skipped、
  不触发 retry；撞上真正 open 的熔断才挂回队列。
"""
from __future__ import annotations

import asyncio
import time

import pytest

from vulnclaw.core import utils as U
from vulnclaw.config.settings import settings


URL = "https://s503-guard.example.test/probe"
HOST = "s503-guard.example.test"


class _FakeContent:
    def __init__(self, body: bytes):
        self._body = body
        self._done = False

    async def read(self, n: int = -1):
        if self._done:
            return b""
        self._done = True
        return self._body


class _FakeResp:
    def __init__(self, status: int, body: bytes = b"error"):
        self.status = status
        self.url = URL
        self.headers = {}
        self.content = _FakeContent(body)

    async def text(self, errors="ignore"):
        return self.content._body.decode("utf-8", "ignore")


class _FakeRequestCM:
    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        return self._resp

    async def __aexit__(self, *a):
        return False


class _FakeSession:
    def __init__(self, status: int):
        self.status = status
        self.calls = 0

    def request(self, *a, **kw):
        self.calls += 1
        return _FakeRequestCM(_FakeResp(self.status))


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    U.reset_http_breaker()
    U._TRANSPORT_FAILS.clear()
    monkeypatch.delenv("HTTP_BREAKER_EXEMPT_LOOPBACK", raising=False)
    monkeypatch.setattr(settings, "http_dedup_enabled", False)
    monkeypatch.setattr(settings, "http_budget_auto_enabled", False)
    monkeypatch.setattr(settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(settings, "rps", 4.0)
    monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
    monkeypatch.setattr(settings, "http_breaker_cooldown_s", 60.0)
    monkeypatch.setattr(settings, "target_429_qps_floor", 2.0)
    yield
    U.reset_http_breaker()
    U._TRANSPORT_FAILS.clear()


def _call(status: int, n: int = 1):
    sess = _FakeSession(status)
    for _ in range(n):
        r = asyncio.run(U._http_request("GET", URL, session=sess, timeout=3, no_retry=True))
    return r, sess


class Test503DoesNotOpen:
    def test_30_503_never_opens_breaker(self):
        r, sess = _call(503, 30)
        assert sess.calls == 30, f"30 次 503 都应真实发出（不被 BREAKER 短路），实发 {sess.calls}"
        assert r[0] == 503, f"最后一次应是真实 503 响应，实收 {r[0]!r}"
        assert U.http_breaker_kind(HOST) == "closed", "503 风暴不得打开断路器"
        assert U.http_breaker_tripped(URL) is False
        st = U._TARGET_FAIL.get(HOST, {})
        assert float(st.get("fails", 0.0)) == 0.0, f"503 不得计入 transport 连击，实收 {st}"
        assert "[REQUEST-BREAKER]" not in str(r[1])

    def test_503_sequence_halves_qps_every_10(self):
        # QPS 地板 = max(0.5, rps/2)（与 429 同一地板）；rps=4 ⇒ 地板 2.0 ⇒ 只能减半一次。
        saved = U._global_rate_limit
        lim = U._RateLimiter(4.0)
        try:
            U._global_rate_limit = lim
            _call(503, 9)
            assert lim.rate == pytest.approx(4.0), "前 9 次 503 不降速"
            _call(503, 1)
            assert lim.rate == pytest.approx(2.0), "第 10 次 503 把 QPS 减半至地板"
            _call(503, 10)
            assert lim.rate == pytest.approx(2.0), "已到地板，再 10 次不得继续降"
            assert U.http_breaker_kind(HOST) == "closed"
        finally:
            U._global_rate_limit = saved

    def test_after_503_storm_transport_still_can_open(self, monkeypatch):
        _call(503, 30)
        assert U.http_breaker_kind(HOST) == "closed"
        # 20 次真正的 transport 失败（status 0）仍应触发熔断
        for _ in range(20):
            U.note_target_fail(URL, kind="transport")
        assert U.http_breaker_kind(HOST) == "closed", "未到 25 不得 open"
        for _ in range(5):
            U.note_target_fail(URL, kind="transport")
        assert U.http_breaker_kind(HOST) == "open"
        assert U.http_breaker_tripped(URL) is True
        # open 之后 _http_request 才返回 [REQUEST-BREAKER] 短路
        sess = _FakeSession(200)
        r = asyncio.run(U._http_request("GET", URL, session=sess, timeout=3, no_retry=True))
        assert r[0] == 0 and "[REQUEST-BREAKER]" in r[1], r
        assert sess.calls == 0, "open 期间不得发出真实请求"

    def test_503_does_not_trip_retry_or_mark_skipped(self):
        """503 有真实响应字节 ⇒ 不是证据饥饿，杀不进 starve 分支。"""
        from vulnclaw.ai.orchestration.phases import phases_executor as pe
        _call(503, 30)
        resp = {"status_code": 503, "text": "Service Unavailable", "headers": {}}
        assert pe._evidence_starve_reason(URL, resp) == ""
        assert pe._evidence_starve_reason(URL) == "" or pe._evidence_starve_reason(URL) != pe._STARVE_BREAKER
