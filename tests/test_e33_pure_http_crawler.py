# -*- coding: utf-8 -*-
"""E3.3 纯 HTTP 兜底爬虫专项测试：_extract_links_from_html / _normalize_url / _fallback_crawl。

运行: pytest tests/test_e33_pure_http_crawler.py -v
"""
import sys
import types
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from vulnclaw.modules.recon import (  # noqa: E402
    _extract_links_from_html,
    _normalize_url,
)

# 协议推断与兜底爬虫，属于 loopback 语义 ⇒ 用 LOOPBACK_*（刻意不随
# VULNCLAW_TEST_LAB_BASE 漂移，否则换基址后测的就不是 loopback 推断了）。
from tests.lab import LOOPBACK_BASE, LOOPBACK_BASE_HTTPS, LOOPBACK_HOSTPORT  # noqa: E402


# ---------- fake aiohttp（纯内存，零网络） ----------
# 注意：aiohttp 的 session.get() 返回 _RequestContextManager（async context manager），
# 代码里 `async with sess.get(...) as resp` 不会 await 协程，所以 get 必须是同步方法。
class FakeResp:
    def __init__(self, status, html=""):
        self._status = status
        self._html = html

    @property
    def status(self):
        return self._status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def text(self):
        return self._html


class FakeSession:
    """pages: {url: (status, html)}"""

    def __init__(self, pages):
        self._pages = pages
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def get(self, url, timeout=None, ssl=False, proxy=None):
        # 2026-09-30 补 `proxy`：`_fallback_crawl` 自 2026-09-20 起显式传
        # `proxy=_px`（"自建会话不得绕过平台代理"，recon.py:1610）。旧桩签名缺该参数 ⇒
        # TypeError 被宽 except 吞掉 ⇒ 爬虫恒返回空集（实测 3 个用例全红，且"空集"
        # 与"真的没链接"无法区分，属最危险的自欺型失败）。桩本就该镜像真实接口。
        self.calls.append(url)
        status, html = self._pages.get(url, (404, ""))
        return FakeResp(status, html)


def _install_fake_aiohttp(monkeypatch, pages):
    fake = types.ModuleType("aiohttp")
    fake.ClientSession = lambda: FakeSession(pages)
    monkeypatch.setitem(sys.modules, "aiohttp", fake)


# ---------- _extract_links_from_html ----------
class TestExtractLinks:
    def test_href_src_action_datasrc_and_srcset(self):
        html = (
            '<a href="/a">A</a>'
            '<img src="/img.png" srcset="/s1.png 1x, /s2.png 2x">'
            '<script src="/app.js"></script>'
            '<form action="/submit"></form>'
            '<div data-src="/data"></div>'
        )
        links = _extract_links_from_html(html)
        assert "/a" in links
        assert "/img.png" in links
        assert "/app.js" in links
        assert "/submit" in links
        assert "/data" in links
        assert "/s1.png" in links
        assert "/s2.png" in links

    def test_empty_html(self):
        assert _extract_links_from_html("") == []
        assert _extract_links_from_html(None) == []


# ---------- _normalize_url ----------
class TestNormalizeUrl:
    def test_relative_path_resolved(self):
        assert _normalize_url("https://t.com/a/b", "/c") == "https://t.com/c"
        assert _normalize_url("https://t.com/a/b", "c") == "https://t.com/a/c"
        assert _normalize_url("https://t.com/a/b/", "../c") == "https://t.com/a/c"

    def test_fragment_stripped_query_kept(self):
        assert _normalize_url("https://t.com/p", "/p?x=1#sec") == "https://t.com/p?x=1"
        assert _normalize_url("https://t.com/p", "/p#sec") == "https://t.com/p"

    def test_protocol_relative(self):
        assert _normalize_url("https://t.com/p", "//cdn.t.com/x.js") == "https://cdn.t.com/x.js"

    def test_pseudo_protocol_filtered(self):
        for bad in ("javascript:alert(1)", "data:text/html,x", "mailto:a@b.c", "#frag", ""):
            assert _normalize_url("https://t.com/p", bad) == ""

    def test_absolute_same(self):
        assert _normalize_url("https://t.com/p", "https://t.com/q") == "https://t.com/q"


# ---------- _fallback_crawl (BFS) ----------
def _collector():
    from vulnclaw.modules.recon import EndpointCollector
    return EndpointCollector(session=None)


class TestFallbackCrawl:
    @pytest.mark.asyncio
    async def test_no_links_returns_empty(self, monkeypatch):
        pages = {"https://t.com": (200, "<html><body>hello</body></html>")}
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl("t.com")
        assert out == set()

    @pytest.mark.asyncio
    async def test_follows_same_origin_one_level(self, monkeypatch):
        pages = {
            "https://t.com": (200, '<a href="/b">B</a><a href="/img.png">x</a>'),
            "https://t.com/b": (200, '<a href="/c">C</a>'),
            "https://t.com/c": (200, "<p>leaf</p>"),
        }
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl("t.com")
        assert "https://t.com/b" in out
        assert "https://t.com/c" in out
        assert "https://t.com/img.png" not in out  # 静态资源被过滤

    @pytest.mark.asyncio
    async def test_cross_domain_filtered(self, monkeypatch):
        pages = {
            "https://t.com": (200, '<a href="https://evil.com/x">x</a><a href="//cdn.t.com/y.js">y</a>'),
        }
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl("t.com")
        assert "https://evil.com/x" not in out
        assert "https://cdn.t.com/y.js" not in out  # 不同 host 一并过滤

    @pytest.mark.asyncio
    async def test_non_200_skipped(self, monkeypatch):
        pages = {
            "https://t.com": (200, '<a href="/b">B</a>'),
            "https://t.com/b": (500, "<html>err</html>"),
        }
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl("t.com")
        assert out == {"https://t.com/b"}  # 提取到但子页 500，无新端点；b 本身是有效端点

    @pytest.mark.asyncio
    async def test_max_urls_limit(self, monkeypatch):
        pages = {
            "https://t.com": (200, "".join(f'<a href="/p{i}">x</a>' for i in range(50))),
        }
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl("t.com", max_depth=1, max_urls=10)
        assert len(out) <= 10

    @pytest.mark.asyncio
    async def test_http_scheme_domain(self, monkeypatch):
        pages = {"http://t.com": (200, '<a href="/a">A</a>')}
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl("http://t.com")
        assert "http://t.com/a" in out


# ---------- 2026-10-20：协议推断（回归：明文目标上兜底爬虫恒空） ----------
class TestSchemeInference:
    """历史缺陷：`_fallback_crawl` 对无 scheme 的 domain 一律硬拼 `https://`。

    `collect()` 传入的正是 `urlparse(target).netloc`（无 scheme），所以对明文
    HTTP 目标（本地靶场/内网资产）TLS 必然失败 ⇒ 兜底爬虫恒返回空集，
    而它的 docstring 自称"保证任何环境下端点收集不归零"。
    实测：裸 host:port 形态 → 0；带 http:// 的同主机形态 → 17。
    """

    def test_default_scheme_prefers_http_for_loopback_and_private(self):
        from vulnclaw.modules.recon import _default_scheme

        for host in (LOOPBACK_HOSTPORT, "localhost:8080", "192.168.1.5",
                     "10.0.0.7:443", "172.16.0.9"):
            assert _default_scheme(host) == "http", host
        for host in ("example.com", "app.example.com:8443"):
            assert _default_scheme(host) == "https", host

    def test_scheme_candidates_keep_explicit_scheme(self):
        from vulnclaw.modules.recon import _with_scheme_candidates

        assert _with_scheme_candidates("http://t.com") == ["http://t.com"]
        assert _with_scheme_candidates("https://t.com") == ["https://t.com"]
        assert _with_scheme_candidates(LOOPBACK_HOSTPORT) == [
            LOOPBACK_BASE,
            LOOPBACK_BASE_HTTPS,
        ]
        assert _with_scheme_candidates("") == []

    @pytest.mark.asyncio
    async def test_no_scheme_plain_http_target_still_crawls(self, monkeypatch):
        """回归主用例：无 scheme + 明文目标必须能爬出端点（修复前恒为空集）。"""
        pages = {
            LOOPBACK_BASE: (
                200,
                '<a href="/xss?s=1">x</a><a href="/sqli?id=1">y</a>',
            )
        }
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl(LOOPBACK_HOSTPORT)
        assert LOOPBACK_BASE + "/xss?s=1" in out
        assert LOOPBACK_BASE + "/sqli?id=1" in out

    @pytest.mark.asyncio
    async def test_falls_back_to_second_candidate_when_first_fails(self, monkeypatch):
        """首选协议不通时要自动换备选协议，而不是直接返回空集。"""
        pages = {LOOPBACK_BASE_HTTPS: (200, '<a href="/a">A</a>')}
        _install_fake_aiohttp(monkeypatch, pages)
        out = await _collector()._fallback_crawl(LOOPBACK_HOSTPORT)
        assert LOOPBACK_BASE_HTTPS + "/a" in out


# ---------- 2026-12-08 R139: 无引号 href 守卫（爬虫覆盖面回归） ----------
# 历史事故: href 提取正则只匹配带引号属性, 无引号 HTML（href=/item?id=1, HTML5 合法语法）全部漏配
# → 同源爬虫只回首页一个端点, 参数级引擎（SQLi/XSS/LFI）饿死（R138 实测 /item 零覆盖）。
# 修复后正则 href=["\"]?([^"\" >]+)["\"]? 要求无引号形态也能提取。
class TestUnquotedHrefCrawl:
    def test_unquoted_href_endpoints_enter_pool(self, monkeypatch):
        """无引号 href（HTML5 合法）必须入端点池——R138 /item 零覆盖回归锁。"""
        import vulnclaw.core.utils as _cu
        pages = {
            LOOPBACK_BASE + "/": LOOPBACK_BASE + '/ <a href=/item?id=1>i</a> <a href=/search?q=x>s</a>',
            LOOPBACK_BASE + "/item?id=1": LOOPBACK_BASE + '/item <a href=/file?path=./>f</a>',
            LOOPBACK_BASE + "/search?q=x": LOOPBACK_BASE + '/search',
            LOOPBACK_BASE + "/file?path=./": LOOPBACK_BASE + '/file',
        }
        async def fake_get(url, **kw):
            body = pages.get(url)
            if body is None:
                return 404, "", {}
            return 200, body, {}
        monkeypatch.setattr(_cu, "async_get", fake_get)
        from vulnclaw.modules.recon import crawl_same_origin
        import asyncio
        out = asyncio.run(crawl_same_origin(LOOPBACK_BASE + "/", session=None, max_depth=2))
        assert any("/item" in u for u in out), "unquoted /item missing"
        assert any("/search" in u for u in out), "unquoted /search missing"
        assert any("/file" in u for u in out), "unquoted /file missing"
        assert out.get(LOOPBACK_BASE + "/item?id=1") == ["id"], out

    def test_quoted_href_still_extracted(self, monkeypatch):
        """带引号 href 原行为不回归。"""
        import vulnclaw.core.utils as _cu
        pages = {
            LOOPBACK_BASE + "/": LOOPBACK_BASE + '/ <a href="/q?a=1">q</a>',
            LOOPBACK_BASE + "/q?a=1": LOOPBACK_BASE + '/q',
        }
        async def fake_get(url, **kw):
            body = pages.get(url)
            return (200, body, {}) if body is not None else (404, "", {})
        monkeypatch.setattr(_cu, "async_get", fake_get)
        from vulnclaw.modules.recon import crawl_same_origin
        import asyncio
        out = asyncio.run(crawl_same_origin(LOOPBACK_BASE + "/", session=None, max_depth=2))
        assert LOOPBACK_BASE + "/q?a=1" in out, sorted(out)
