# -*- coding: utf-8 -*-
"""第二道 XSS 来源闸门回归（2026-11-12）。

事故：web_xss_engines.py::_test_xss_payload 调用模块级 `_wx_origin_fn`，但该名字
一度只在 _is_param_reflected 内部局部 import ⇒ NameError 被 except Exception 吞掉
⇒ 闸门对所有响应都是死闸。守卫钉住：① 符号在模块级可解析；② edge/generic_error
来源的整页回显被排除；③ application/unknown 的真实反射不被误杀（不得放宽口径）。
"""
import types
import pytest
import vulnclaw.engines.web_xss_engines as wx

PL = "<script>alert(1)</script>"
NORMAL = (200, "<html>ok</html>", {})
LIVE = "<html><body>search result: " + PL + "</body></html>"

def _origin(source):
    return types.SimpleNamespace(source=source)

def _install(monkeypatch, source):
    calls = {"n": 0}
    def _forced(status, text, headers=None, template_id=""):
        calls["n"] += 1
        return _origin(source)
    monkeypatch.setattr(wx, "_wx_origin_fn", _forced)
    async def _fake(url, *a, **kw):
        return (200, LIVE, {"content-type": "text/html"})
    monkeypatch.setattr(wx, "async_get", _fake)
    eng = wx.XSSEngine()
    async def _no_browser(self, url, payload=""):
        return False
    eng._verify_xss_browser = types.MethodType(_no_browser, eng)
    return eng, calls

def test_module_level_origin_fn_is_wired():
    """红绿金丝雀：模块级缺符号时 :331 会抛 NameError 被吞 ⇒ 死闸。"""
    assert callable(getattr(wx, "_wx_origin_fn", None)), (
        "_wx_origin_fn 不是模块级符号：第二道来源闸门会抛 NameError 并被 except 吞掉")

@pytest.mark.asyncio
async def test_edge_origin_suppresses_reflection(monkeypatch):
    eng, calls = _install(monkeypatch, "edge")
    res = await eng._test_xss_payload("http://t/x?q=1", "q", PL, "basic", NORMAL, "q=1", None)
    assert res is None, f"edge 来源错误页回显仍被上报 XSS: {res}"
    assert calls["n"] >= 1, "来源闸门根本没调用 classify_origin（仍是死闸）"

@pytest.mark.asyncio
async def test_generic_error_origin_suppresses_reflection(monkeypatch):
    eng, calls = _install(monkeypatch, "generic_error")
    res = await eng._test_xss_payload("http://t/x?q=1", "q", PL, "basic", NORMAL, "q=1", None)
    assert res is None, f"generic_error 来源仍被上报 XSS: {res}"
    assert calls["n"] >= 1

@pytest.mark.asyncio
async def test_application_origin_keeps_true_reflection(monkeypatch):
    """unknown 按契约不得被排除；application 的真实反射必须仍出 High。"""
    for source in ("application", "unknown"):
        with monkeypatch.context() as m:
            eng, _ = _install(m, source)
            res = await eng._test_xss_payload("http://t/x?q=1", "q", PL, "basic", NORMAL, "q=1", None)
            assert res and res.get("severity") == "High", (
                f"source={source} 的真实反射被误杀（闸门放宽过头）: {res}")
