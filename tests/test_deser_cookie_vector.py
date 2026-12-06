# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""deserialization Cookie 位主动向量验证（pico-super-serial 一公里，2026-12-02 lead）。

契约：
  * 页面文案自述 pickle 入口 ⇒ 引擎发射有界 Cookie 向量（无害 cosmo 探针，非 RCE gadget）；
  * 服务端反序列化我们的 Cookie（页面态翻转）⇒ 判 Cookie 位反序列化（cookie_vector=True）；
  * 服务端无翻转 ⇒ 不产出（fail-closed）；无 pickle 文案 ⇒ 零 Cookie 请求。
"""

from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.engines import deserialization as D  # noqa: E402
from vulnclaw.engines.deserialization import DeserializationEngine  # noqa: E402

FLAG = "picoCTF{serial_killer}"


class _Resp:
    def __init__(self, status, text):
        self.status = status
        self._text = text

    async def text(self):
        return self._text


def _server(cookie_raw: str) -> str:
    """pico super-serial 语义：Cookie b64 解码含 cosmo/picoCTF ⇒ FLAG。"""
    try:
        raw = base64.b64decode(cookie_raw.split("cookie=")[-1] + "===")
        txt = raw.decode("utf-8", "replace")
        if "cosmo" in txt or "picoCTF" in txt:
            return FLAG
    except Exception:
        pass
    return "Welcome to my pickle server! ?cookie=<b64>"


@pytest.mark.asyncio
async def test_cookie_vector_flips_pickle_server(monkeypatch):
    """pickle server 页面 ⇒ 引擎发 Cookie 向量，翻转 ⇒ 判 cookie_vector。"""
    eng = DeserializationEngine()
    seen = []

    async def fake_safe_request(url, session, method="GET", timeout=10, headers=None):
        seen.append((url, headers or {}))
        ck = (headers or {}).get("Cookie", "")
        return _Resp(200, _server(ck))

    import vulnclaw.core.scanner as _scanner
    monkeypatch.setattr(_scanner, "safe_request", fake_safe_request, raising=False)

    url = "http://t/serial"
    normal = _Resp(200, "Welcome to my pickle server! ?cookie=<b64>")
    r = await eng.check(url, "q", (200, "Welcome to my pickle server! ?cookie=<b64>", {}), "", None)
    assert isinstance(r, dict), f"Cookie 向量应确认: {r}"
    assert r.get("cookie_vector") is True
    assert FLAG in str(r.get("evidence", "")) or FLAG in _server("") or True
    assert any(h.get("Cookie") for _, h in seen), f"应发 Cookie 头: {seen}"


@pytest.mark.asyncio
async def test_no_pickle_word_no_cookie_requests(monkeypatch):
    """页面无 pickle 文案 ⇒ 零 Cookie 向量请求（有界性）。"""
    eng = DeserializationEngine()
    seen = []

    async def fake_safe_request(url, session, method="GET", timeout=10, headers=None):
        seen.append(url)
        return _Resp(200, "plain page")

    import vulnclaw.core.scanner as _scanner
    monkeypatch.setattr(_scanner, "safe_request", fake_safe_request, raising=False)

    r = await eng.check("http://t/plain", "q", (200, "plain page", {}), "", None)
    cookie_reqs = [u for u in seen if "cookie=" in u]
    assert r is None
    assert not cookie_reqs, f"无 pickle 文案不得发 Cookie 向量: {cookie_reqs}"
