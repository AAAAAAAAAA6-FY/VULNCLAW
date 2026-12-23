# -*- coding: utf-8 -*-
"""R17c 守卫 1：断路器分型状态机 closed → open → half_open → closed。

只测 utils 的状态机本体（零 HTTP、零真实等待）：
- closed：transport 连击达阈值 → open，冷却=settings.http_breaker_cooldown_s；冷却期内 tripped=True；
- open 冷却到期 → half_open；half_open 只放 1 个探测请求（_http_breaker_claim_probe），
  探测成功（note_target_success）→ closed；探测失败（transport）→ open 且冷却×2（上限 300s）；
- 5xx（server_error）绝不打开断路器；连续 10 次只把 QPS 减半；
- 429 / blocked 分型不进熔断计数；
- HTTP_BREAKER_EXEMPT_LOOPBACK 开关默认豁免，置 0 后 loopback 走真实状态机。
"""
from __future__ import annotations

import pytest

from vulnclaw.core import utils as U
from vulnclaw.config.settings import settings


URL = "https://breaker-guard.example.test/probe"
HOST = "breaker-guard.example.test"


@pytest.fixture(autouse=True)
def _clean_breaker_state(monkeypatch):
    U.reset_http_breaker()
    U._TRANSPORT_FAILS.clear()
    monkeypatch.delenv("HTTP_BREAKER_EXEMPT_LOOPBACK", raising=False)
    yield
    U.reset_http_breaker()
    U._TRANSPORT_FAILS.clear()


def _transport_fail(n: int, url: str = URL):
    for _ in range(n):
        U.note_target_fail(url, kind="transport")


class TestClosedToOpen:
    def test_transport_threshold_opens_breaker(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        monkeypatch.setattr(settings, "http_breaker_cooldown_s", 60.0)
        assert U.http_breaker_kind(HOST) == "closed"
        assert U.http_breaker_tripped(URL) is False

        _transport_fail(24)
        assert U.http_breaker_kind(HOST) == "closed", "未达阈值不得打开"
        assert U.http_breaker_tripped(URL) is False

        _transport_fail(1)
        assert U.http_breaker_kind(HOST) == "open"
        assert U.http_breaker_tripped(URL) is True
        assert 55.0 < U.http_breaker_remaining(URL) <= 60.5
        assert U._TARGET_FAIL[HOST]["fails"] == 0.0, "开闸后连击归零（兼容旧快照字段）"

    def test_success_resets_transport_streak(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        _transport_fail(24)
        U.note_target_success(URL)
        _transport_fail(24)
        assert U.http_breaker_kind(HOST) == "closed", "成功响应必须清零 transport 连击"


class TestServerErrorNeverOpens:
    def test_thirty_5xx_do_not_open_and_halve_qps(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        saved = U._global_rate_limit
        lim = U._RateLimiter(4.0)
        try:
            U._global_rate_limit = lim
            before = lim.rate
            for _ in range(9):
                U.note_target_fail(URL, kind="server_error")
            assert U.http_breaker_kind(HOST) == "closed", "9 次 5xx 不得打开"
            assert lim.rate == before, "连续 10 次之前不得降速"
            U.note_target_fail(URL, kind="server_error")
            assert U.http_breaker_kind(HOST) == "closed", "10 次 5xx 必须只降速、不熔断"
            assert lim.rate == pytest.approx(before * 0.5, rel=1e-6), (
                f"10 次 5xx 应把 QPS 减半：{before} → {lim.rate}")
            for _ in range(20):
                U.note_target_fail(URL, kind="server_error")
            assert U.http_breaker_kind(HOST) == "closed"
            assert U.http_breaker_tripped(URL) is False
        finally:
            U._global_rate_limit = saved

    def test_5xx_after_transport_resets_fails(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        _transport_fail(20)
        U.note_target_fail(URL, kind="server_error")
        _transport_fail(20)
        assert U.http_breaker_kind(HOST) == "closed", (
            "5xx 说明传输层可达 ⇒ 必须把 transport 连击清零（不累计到 open）")

    def test_rate_limited_and_blocked_never_count_as_transport(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        monkeypatch.setattr(settings, "target_429_qps_floor", 2.0)
        for _ in range(30):
            U.note_target_fail(URL, kind="rate_limited")
            U.note_target_fail(URL, kind="blocked")
        assert U.http_breaker_kind(HOST) == "closed"
        assert U.http_breaker_tripped(URL) is False


class TestHalfOpen:
    def _open_with_cooldown(self, monkeypatch, cooldown=60.0):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        monkeypatch.setattr(settings, "http_breaker_cooldown_s", cooldown)
        _transport_fail(25)
        assert U.http_breaker_kind(HOST) == "open"
        U._TARGET_FAIL[HOST]["until"] = __import__("time").time() - 1.0

    def test_cooldown_elapsed_enters_half_open(self, monkeypatch):
        self._open_with_cooldown(monkeypatch)
        assert U.http_breaker_kind(HOST) == "half_open"
        assert U.http_breaker_tripped(URL) is False, "half_open 不拦截（允许放 1 个探测）"
        assert U.http_breaker_remaining(URL) == 0.0

    def test_only_one_probe_claimed_at_a_time(self, monkeypatch):
        self._open_with_cooldown(monkeypatch)
        assert U._http_breaker_claim_probe(URL) is True, "第一个请求拿到唯一探测槽"
        assert U.http_breaker_kind(HOST) == "half_open"
        assert U.http_breaker_tripped(URL) is True, "探测在途时并发请求必须被拦下"
        assert U._http_breaker_claim_probe(URL) is False, "第二个并发请求不得再拿探测槽"

    def test_probe_success_closes(self, monkeypatch):
        self._open_with_cooldown(monkeypatch)
        assert U._http_breaker_claim_probe(URL) is True
        U.note_target_success(URL)
        assert U.http_breaker_kind(HOST) == "closed"
        assert U.http_breaker_tripped(URL) is False
        assert U._TARGET_FAIL[HOST]["cooldown"] == 0.0

    def test_probe_failure_reopens_with_doubled_cooldown(self, monkeypatch):
        self._open_with_cooldown(monkeypatch, cooldown=60.0)
        assert U._http_breaker_claim_probe(URL) is True
        U.note_target_fail(URL, kind="transport")
        st = U._TARGET_FAIL[HOST]
        assert U.http_breaker_kind(HOST) == "open"
        assert st["cooldown"] == pytest.approx(120.0), (
            f"探测失败后冷却应翻倍为 120s，实收 {st['cooldown']}")
        assert U.http_breaker_tripped(URL) is True

    def test_reopen_cooldown_doubles_until_cap_300(self, monkeypatch):
        self._open_with_cooldown(monkeypatch, cooldown=200.0)
        assert U._http_breaker_claim_probe(URL) is True
        U.note_target_fail(URL, kind="transport")
        assert U._TARGET_FAIL[HOST]["cooldown"] == pytest.approx(300.0), "×2 后必须封顶 300s"
        # 再来一轮探测失败仍封顶 300s
        U._TARGET_FAIL[HOST]["until"] = __import__("time").time() - 1.0
        assert U._http_breaker_claim_probe(URL) is True
        U.note_target_fail(URL, kind="transport")
        assert U._TARGET_FAIL[HOST]["cooldown"] == pytest.approx(300.0)

    def test_probe_5xx_counts_as_reachable_and_closes(self, monkeypatch):
        self._open_with_cooldown(monkeypatch)
        assert U._http_breaker_claim_probe(URL) is True
        U.note_target_fail(URL, kind="server_error")
        assert U.http_breaker_kind(HOST) == "closed", "5xx 说明传输层可达 ⇒ 探测算成功关闭"


class TestLoopbackSwitch:
    def test_loopback_exempt_by_default(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        monkeypatch.delenv("HTTP_BREAKER_EXEMPT_LOOPBACK", raising=False)
        _transport_fail(30, "http://127.0.0.1:9/x")
        assert U.http_breaker_kind("127.0.0.1") == "closed"
        assert U.http_breaker_tripped("http://127.0.0.1:9/x") is False
        assert U._TARGET_FAIL == {}, "默认豁免不得在 _TARGET_FAIL 里留条目"

    def test_loopback_switch_off_enables_real_state_machine(self, monkeypatch):
        monkeypatch.setattr(settings, "http_breaker_fail_threshold", 25)
        monkeypatch.setenv("HTTP_BREAKER_EXEMPT_LOOPBACK", "0")
        _transport_fail(25, "http://127.0.0.1:9/x")
        assert U.http_breaker_kind("127.0.0.1") == "open"
        assert U.http_breaker_tripped("http://127.0.0.1:9/x") is True
