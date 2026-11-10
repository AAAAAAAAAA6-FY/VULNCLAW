"""CachePoisonEngine._test_cache_deception 恒真放大器护栏（2026-11-09）。

旧判据：/test.{ext} 返回 200 + html/json + body>100 + 含 <html 或 大括号 ⇒ High。
无基线对照、无缓存前提、无随机 marker ⇒ SPA catch-all 与明确 no-store 页必误报。

本守卫钉住：同形 catch-all 不报 / no-store 不报 / fixture 正例（异形动态页）仍报。
"""
import asyncio
import inspect
from unittest.mock import AsyncMock, patch

from vulnclaw.engines.http_engines import (
    CachePoisonEngine,
    _expires_allows_shared_cache,
    response_allows_shared_cache,
)


def _run(coro):
    return asyncio.run(coro)


def _make_get(static_body, static_headers, baseline_body):
    async def _get(url, **kwargs):
        if "/test." in url:
            return (200, static_body, dict(static_headers))
        return (200, baseline_body, {"Cache-Control": "no-store"})
    return _get


class TestCacheDeceptionGuards:
    def test_catch_all_same_body_is_not_reported(self):
        # SPA 对 / 与 /test.css 返回同一个 index.html ⇒ 旧判据恒真命中
        body = "<html><head><title>SPA</title></head><body>" + "A" * 200 + "</body></html>"
        eng = CachePoisonEngine()
        with patch("vulnclaw.engines.http_engines.async_get", side_effect=_make_get(body, {"Content-Type": "text/html"}, body)):
            got = _run(eng._test_cache_deception("http://t/app", {}, object(), normal_text=body, normal_status=200))
        assert got == [], got

    def test_no_store_response_is_not_reported(self):
        baseline = "<html><body>app shell</body></html>"
        dyn = "<html><head><title>Account</title></head><body>" + "B" * 160 + "</body></html>"
        eng = CachePoisonEngine()
        hdr = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store, private"}
        with patch("vulnclaw.engines.http_engines.async_get", side_effect=_make_get(dyn, hdr, baseline)):
            got = _run(eng._test_cache_deception("http://t/app", {}, object(), normal_text=baseline, normal_status=200))
        assert got == [], got

    def test_fixture_positive_still_reported(self):
        # 对齐 cache_poison.yaml:137：基线短页，/test.css 返回不同的长动态页、无 no-store
        baseline = "<html><body>app shell</body></html>"
        dyn = "<html><head><title>Account</title></head><body><h1>Your account dashboard</h1><p>Static asset path but dynamic HTML body returned.</p></body></html>"
        eng = CachePoisonEngine()
        hdr = {"Content-Type": "text/html; charset=utf-8"}
        with patch("vulnclaw.engines.http_engines.async_get", side_effect=_make_get(dyn, hdr, baseline)):
            got = _run(eng._test_cache_deception("http://t/cp-deception", {}, object(), normal_text=baseline, normal_status=200))
        assert len(got) == 1, got
        assert "缓存欺骗" in got[0]["type"]
        assert "可能存在缓存欺骗" in got[0]["evidence"]

    def test_source_has_both_guards_by_ast(self):
        src = inspect.getsource(CachePoisonEngine._test_cache_deception)
        assert "normal_text" in src and "_ratio < 0.1" in src
        assert "is_shared_cacheable" in src and "not is_shared_cacheable" in src

class TestSharedCacheResponseJudge:
    """response_allows_shared_cache / _expires_allows_shared_cache 判据护栏（2026-11-09）。

    这两函数存在的唯一理由：把「这份**响应**能不能被共享缓存」收成唯一入口，
    免得调用方各自补 Expires 分支再造第二套子串判据。因此必须钉住三件事：
    ① Expires 的日期语义（0/1970 是「已过期」，不是「可缓存」）；
    ② Cache-Control 一旦出现就优先于 Expires（RFC 9111 §4.2）；
    ③ 判据升级不得丢证据 —— 解析不了的值退化为「存在即真」。
    """

    def test_expires_zero_is_expired(self):
        assert _expires_allows_shared_cache("0") is False
        assert _expires_allows_shared_cache("-1") is False
        assert _expires_allows_shared_cache("") is False
        assert _expires_allows_shared_cache(None) is False

    def test_expires_epoch_is_expired(self):
        assert _expires_allows_shared_cache("Thu, 01 Jan 1970 00:00:00 GMT") is False

    def test_expires_future_is_cacheable(self):
        assert _expires_allows_shared_cache("Wed, 01 Jan 2098 00:00:00 GMT") is True

    def test_expires_unparsable_falls_back_to_lenient(self):
        # 判据升级不得丢证据：看不懂就按老行为（存在即真）
        assert _expires_allows_shared_cache("not-a-date") is True

    def test_shared_cacheable_only_via_cache_control(self):
        assert response_allows_shared_cache({"Cache-Control": "public, max-age=60"}) is True
        assert response_allows_shared_cache({"Cache-Control": "max-age=0"}) is False

    def test_cache_control_wins_over_expires(self):
        # no-store + 未来 Expires：仍然禁止存储（旧实现会判可缓存）
        hdr = {"Cache-Control": "no-store", "Expires": "Wed, 01 Jan 2098 00:00:00 GMT"}
        assert response_allows_shared_cache(hdr) is False

    def test_expires_used_only_without_cache_control(self):
        assert response_allows_shared_cache({"Expires": "Wed, 01 Jan 2098 00:00:00 GMT"}) is True
        assert response_allows_shared_cache({"Expires": "0"}) is False
        assert response_allows_shared_cache({}) is False

    def test_non_mapping_headers_do_not_raise(self):
        assert response_allows_shared_cache(None) is False
        assert response_allows_shared_cache([]) is False

    def test_engine_has_no_second_substring_judge(self):
        # 源码级：头注入两处不得退回自写子串判据。注释行会被历史说明引用原文，
        # 因此只看可执行行（剥离 # 之后的内容再判）。
        src = inspect.getsource(CachePoisonEngine._test_header_injection)
        code_lines = [ln.split('#', 1)[0] for ln in src.splitlines()]
        assert any("response_allows_shared_cache" in ln for ln in code_lines)
        joined = "\n".join(code_lines)
        assert "'no-store' not in" not in joined and "'private' not in" not in joined
