# -*- coding: utf-8 -*-
"""tests/test_deser_cookie_probe.py —— 引擎改进族2 守卫（natas20 形态会话 cookie 反序列化）

实证背景：natas20 注入点在 PHPSESSID cookie（unserialize($_SESSION)），
GET 参数打不到；_probe_session_cookie 用序列化 payload 替换 cookie 值，
以权限词差分/错误签名判定。
"""
import threading
import time

import aiohttp
import pytest

from vulnclaw.engines.deserialization import DeserializationEngine

PAYLOAD = 'O:8:"stdClass":1:{s:5:"login";b:1;}'


def _start_fixture(port: int):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            c = self.headers.get("Cookie", "")
            body = "<html>guest page</html>"
            if c.startswith("PHPSESSID="):
                v = c[len("PHPSESSID="):]
                if v == PAYLOAD:
                    body = "<html>you are admin! logged in as admin</html>"
            self.send_response(200)
            self.send_header("Set-Cookie", "PHPSESSID=abc123; path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", port), H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    time.sleep(0.3)
    return srv


def test_scan_hits_session_cookie_deser():
    srv = _start_fixture(8121)
    try:
        async def _run():
            eng = DeserializationEngine()
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
                return await eng.scan("http://127.0.0.1:8121/", session)
        import asyncio
        fs = asyncio.run(_run())
        hits = [f for f in fs if "会话反序列化" in f["type"]]
        assert hits, fs
        assert "权限词" in hits[0]["evidence"]
        assert hits[0]["parameter"] == "PHPSESSID"
    finally:
        srv.shutdown()


def test_no_session_cookie_zero_probe():
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H2(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>plain</html>")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 8122), H2)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    try:
        async def _run():
            eng = DeserializationEngine()
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
                return await eng.scan("http://127.0.0.1:8122/", session)
        import asyncio
        fs = asyncio.run(_run())
        assert not [f for f in fs if "会话反序列化" in f["type"]]
    finally:
        srv.shutdown()


def test_extract_php_session_cookie_variants():
    eng = DeserializationEngine.__new__(DeserializationEngine)
    assert eng._extract_php_session_cookie({"Set-Cookie": "PHPSESSID=abc; path=/"}) == "PHPSESSID"
    assert eng._extract_php_session_cookie({"Set-Cookie": "OTHER=x; PHPSESSID=abc"}) == ""  # 首段非会话名不误取
    assert eng._extract_php_session_cookie({}) == ""
