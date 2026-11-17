# -*- coding: utf-8 -*-
"""Unit tests for the FormPostEngine (2026-11-16 production POST chain)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.engines.form_post_engines import FormPostEngine  # noqa: E402


def _engine():
    return FormPostEngine()


class _StubAsync:
    """Monkeypatch target helpers: record calls, return scripted responses."""

    def __init__(self, get_responses, post_responses):
        self.get_responses = get_responses
        self.post_responses = post_responses
        self.calls = []

    async def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if kwargs.get("data") is not None:
            return self.post_responses.pop(0)
        return self.get_responses.pop(0)


@pytest.mark.asyncio
async def test_fail_closed_when_no_fields(monkeypatch):
    eng = _engine()
    stub = _StubAsync([], [])
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", stub)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", stub)
    assert await eng.scan("http://x", None, form_fields=[], form_pages=[]) == []
    assert await eng.scan("http://x", None) == []


@pytest.mark.asyncio
async def test_framework_state_tokens_dropped(monkeypatch):
    eng = _engine()
    assert await eng.scan("http://x", None,
                          form_fields=["__VIEWSTATE", "__EVENTVALIDATION", ""],
                          form_pages=["http://x/login.aspx"]) == []


@pytest.mark.asyncio
async def test_marker_reflection_2xx_produces_low_finding(monkeypatch):
    page = "<form action=\"/Comments.aspx\"><input name=\"tbBody\"/></form>"
    marker_holder = {}

    async def fake_post(url, **kw):
        data = kw.get("data") or {}
        marker_holder["m"] = list(data.values())[0]
        return (200, "<html>echo " + marker_holder["m"] + "</html>", {})

    async def fake_get(url, **kw):
        return (200, page, {})

    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", fake_get)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", fake_post)

    eng = _engine()
    out = await eng.scan("http://x/Comments.aspx", None,
                         form_fields=["tbBody"], form_pages=["http://x/Comments.aspx"],
                         deadline=None)
    assert len(out) == 1
    f = out[0]
    assert f["severity"] == "Low"
    assert f["needs_manual"] is True
    assert f["parameter"] == "tbBody"
    assert "reflected" in f["evidence"]


@pytest.mark.asyncio
async def test_sqli_error_fingerprint_absent_in_baseline_gives_medium(monkeypatch):
    page = "<form action=\"/Search.aspx\"><input name=\"q\"/></form>"

    async def fake_post(url, **kw):
        return (500, "Unclosed quotation mark after the character string", {})

    async def fake_get(url, **kw):
        return (200, page, {})

    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", fake_get)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", fake_post)

    eng = _engine()
    out = await eng.scan("http://x/Search.aspx", None,
                         form_fields=["q"], form_pages=["http://x/Search.aspx"])
    assert len(out) == 1
    assert out[0]["severity"] == "Medium"
    assert "unclosed quotation" in out[0]["evidence"].lower()


@pytest.mark.asyncio
async def test_deadline_breaks_out(monkeypatch):
    import time as _t
    page = "<form action=\"/Comments.aspx\"><input name=\"tbBody\"/></form>"

    async def fake_post(url, **kw):
        return (200, "<html>fine</html>", {})

    async def fake_get(url, **kw):
        return (200, page, {})

    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", fake_get)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", fake_post)

    eng = _engine()
    out = await eng.scan("http://x/Comments.aspx", None,
                         form_fields=["tbBody"], form_pages=["http://x/Comments.aspx"],
                         deadline=_t.monotonic() - 1)
    assert out == []


@pytest.mark.asyncio
async def test_postback_hidden_tokens_carried_verbatim(monkeypatch):
    """2026-11-17: __VIEWSTATE/__EVENTVALIDATION must ride back UNCHANGED while
    only the user field carries the payload (WebForms rejects token-less posts)."""
    page = (
        '<form action="/Comments.aspx">'
        '<input type="hidden" name="__VIEWSTATE" value="VS_SECRET_TOKEN"/>'
        '<input type="hidden" name="__EVENTVALIDATION" value="EV_SECRET_TOKEN"/>'
        '<input name="tbBody"/>'
        '</form>'
    )
    seen = {}

    async def fake_get(url, **kw):
        return (200, page, {})

    async def fake_post(url, **kw):
        seen.update(kw.get("data") or {})
        return (200, "<html>stored</html>", {})

    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", fake_get)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", fake_post)

    eng = _engine()
    await eng.scan("http://x/Comments.aspx", None,
                   form_fields=["tbBody"], form_pages=["http://x/Comments.aspx"])
    assert seen.get("__VIEWSTATE") == "VS_SECRET_TOKEN", "state token 被篡改或丢失"
    assert seen.get("__EVENTVALIDATION") == "EV_SECRET_TOKEN", "event validation 丢失"
    assert "tbBody" in seen and seen["tbBody"] != ""


_LOGIN_PAGE = (
    "<html><head><title>login</title></head><body>"
    '<form name="frmLogin" method="post" action="login.aspx" id="frmLogin">'
    '<input type="hidden" name="__VIEWSTATE" value="VS_SECRET_TOKEN"/>'
    '<input type="hidden" name="__EVENTVALIDATION" value="EV_SECRET_TOKEN"/>'
    '<input type="text" name="tbUsername"/>'
    '<input type="password" name="tbPassword"/>'
    '<input type="submit" name="btnLogin" value="Login"/>'
    "</form></body></html>"
)
_LOGGED_IN_PAGE = (
    "<html><head><title>acublog news</title></head><body>"
    '<a href="logout.aspx">logout</a><div>welcome admin</div></body></html>'
)


@pytest.mark.asyncio
async def test_auth_swing_emits_high_auth_bypass(monkeypatch):
    """2026-11-17: a postback that flips the title and adds a logout link is a
    proven authentication bypass -- High, confidence high, not 疑似, and the
    evidence carries both the title before/after and the logout proof.

    The stub also pins the postback contract: without the submit control name
    in the body the real engine never reaches this branch (live discriminator
    on login.aspx: hidden-only body -> delta -1B, title stays "login")."""
    seen = []

    async def fake_get(url, **kw):
        return (200, _LOGIN_PAGE, {})

    async def fake_post(url, **kw):
        data = kw.get("data") or {}
        seen.append(dict(data))
        if data.get("tbUsername") == "admin'--":
            assert data.get("btnLogin") == "Login", "submit 控件未随 POST 回放 -> WebForms 不回发"
            return (200, _LOGGED_IN_PAGE, {})
        return (200, _LOGIN_PAGE, {})

    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", fake_get)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", fake_post)

    eng = _engine()
    out = await eng.scan("http://x/login.aspx", None,
                         form_fields=["tbUsername", "tbPassword", "btnLogin"],
                         form_pages=["http://x/login.aspx"], deadline=None)

    assert len(out) == 1, out
    f = out[0]
    assert f["type"] == "认证绕过(表单SQL注入)", f["type"]
    assert f["severity"] == "High"
    assert f["confidence"] == "high"
    assert f["exploited"] is True, "证明登录态必须打上实锤标志"
    assert "疑似" not in f["type"]
    assert "login" in f["evidence"] and "acublog news" in f["evidence"]
    assert "登出链接" in f["evidence"]
    assert any(str(d.get("tbUsername", "")).startswith("wrong") for d in seen), seen


@pytest.mark.asyncio
async def test_weak_findings_dedupe_across_pages(monkeypatch):
    """2026-11-17: one reflected-marker signal must not be multiplied by page
    count -- (host, field, probe) keeps a single row and later pages only bump
    also_seen_on."""

    def page(path):
        return (
            '<form action="%s"><input type="hidden" name="__VIEWSTATE" value="VS"/>'
            '<input name="tbComment"/></form>' % path
        )

    async def fake_get(url, **kw):
        return (200, page("/a.aspx" if "a.aspx" in url else "/b.aspx"), {})

    async def fake_post(url, **kw):
        data = kw.get("data") or {}
        return (200, "<html>echo " + str(data.get("tbComment", "")) + "</html>", {})

    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_get", fake_get)
    monkeypatch.setattr("vulnclaw.engines.form_post_engines.async_post", fake_post)

    eng = _engine()
    out = await eng.scan("http://x/a.aspx", None,
                         form_fields=["tbComment"],
                         form_pages=["http://x/a.aspx", "http://x/b.aspx"],
                         deadline=None)
    assert len(out) == 1, [(f["url"], f.get("also_seen_on")) for f in out]
    f = out[0]
    assert f["type"] == "表单POST注入-疑似"
    assert f["also_seen_on"] == 1, f
    assert f["url"].endswith("/a.aspx"), "首次命中页必须保留为 url"
    assert "also_seen_on=1" in f["evidence"], f["evidence"]

@pytest.mark.asyncio
async def test_harvester_finds_sink_the_crawl_missed(monkeypatch):
    """The pooled crawl routinely misses the POST sink; one hop must recover it.

    Live 2026-11-17: a run whose page pool held only the site shell scored 0
    findings on a stored XSS that reproduces by hand (Comments.aspx never made it
    into the pool). Discovery is only worth anything if it survives that.
    """
    import vulnclaw.engines.form_post_engines as fpe

    pages = {
        "http://t.local": '<a href="/about.aspx">a</a><a href="/login.aspx">l</a>',
        "http://t.local/about.aspx": '<a href="/Comments.aspx?id=0">c</a>',
        "http://t.local/login.aspx": '<a href="/Signup.aspx">s</a>',
    }

    async def _fake_fetch(page, session=None, timeout=6, attempts=3):
        body = pages.get(page)
        return (200, body) if body else (404, "")

    monkeypatch.setattr(fpe, "_fetch_page", _fake_fetch)
    pool = ["http://t.local", "http://t.local/about.aspx", "http://t.local/login.aspx"]
    out = await fpe._harvest_form_pages("http://t.local", pool, None, limit=8)

    assert "http://t.local/Comments.aspx?id=0" in out, out
    assert "http://t.local/login.aspx" in out, "known pages must never be dropped"


@pytest.mark.asyncio
async def test_harvester_is_bounded_and_fail_closed(monkeypatch):
    """Unreachable pages must not abort discovery nor blow past the cap."""
    import vulnclaw.engines.form_post_engines as fpe

    async def _boom(page, session=None, timeout=6, attempts=3):
        raise RuntimeError("network down")

    monkeypatch.setattr(fpe, "_fetch_page", _boom)
    pool = ["http://t.local", "http://t.local/about.aspx"]
    out = await fpe._harvest_form_pages("http://t.local", pool, None, limit=4)
    assert out == pool, out
