# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.
"""tests/test_render_crawler.py — 渲染面/SPA 深爬模块测试。

自带独立 fixture：测试内 http.server 绑定随机端口，服务内嵌 SPA-ish 页面
（<a href="#/admin">、script 里 fetch('/api/hidden')、<div onclick> 内联端点）。
不依赖 8090、不改 local_lab.py（那是其他代理的写范围）。

chromium 不可用时：真实渲染用例 pytest.skip；static_extract 用例（必有、
非 skip）仍然全跑 —— 保证降级路径本身有硬覆盖。
"""

import json
import os
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnclaw.modules.render_crawler import (
    BrowserRenderError,
    RenderCrawler,
    static_extract,
)

INDEX_HTML = """<!DOCTYPE html>
<html>
<head><title>SPA fixture</title></head>
<body>
  <a href="#/admin">admin</a>
  <a href="#/user/settings">settings</a>
  <a href="/about">about</a>
  <div onclick="fetch('/api/track')">click me</div>
  <script>
    fetch('/api/hidden');
    fetch("/api/hidden2").then(function (r) { return r.json(); });
    axios.get('/api/axios-endpoint');
    window.addEventListener('hashchange', function () {
      document.title = location.hash;
    });
  </script>
</body>
</html>
"""

class _SpaHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith("/api"):
            body = json.dumps({"ok": True, "path": path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        else:
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

@pytest.fixture(scope="module")
def spa_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SpaHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "base": "http://127.0.0.1:%d" % server.server_address[1],
            "port": server.server_address[1],
        }
    finally:
        server.shutdown()
        server.server_close()

def _launch_chromium():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        version = browser.version
        browser.close()
    return version or True


def _repo_browsers_dir():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "_runtime_cache", "tools", "ms-playwright")


@pytest.fixture(scope="module")
def chromium_ok():
    # 本机 %LOCALAPPDATA%\ms-playwright 对 Python 子进程不可写（与 conftest 记录的
    # TEMP 坑同族）：先按默认/已设 PLAYWRIGHT_BROWSERS_PATH 尝试；失败再回退
    # 仓库本地浏览器目录（_runtime_cache，gitignored）。回退成功后保留该 env，
    # 让同一进程内后续 RenderCrawler 真实渲染也走同一浏览器目录。
    try:
        return _launch_chromium()
    except Exception:
        pass
    repo_dir = _repo_browsers_dir()
    if os.path.isdir(repo_dir):
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = repo_dir
        try:
            return _launch_chromium()
        except Exception:
            os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
    return None

def test_static_extract_hash_routes_positive_negative():
    html = (
        '<a href="#/admin">A</a>'
        '<a href="#/user/settings">B</a>'
        '<a href="#">top</a>'
        '<a href="/plain">p</a>'
    )
    res = static_extract(html)
    assert res["routes"] == ["#/admin", "#/user/settings"]
    assert res["degraded"] is True
    res2 = static_extract("<p>no routes here</p>")
    assert res2["routes"] == []
    assert res2["degraded"] is True

def test_static_extract_endpoints_fetch_and_axios():
    html = """<script>
      fetch('/api/hidden');
      fetch("/api/hidden2");
      axios.get('/api/axios-endpoint');
      axios.post("/api/submit");
    </script>
    <div onclick="fetch('/api/track')">x</div>"""
    res = static_extract(html)
    for ep in ("/api/hidden", "/api/hidden2", "/api/axios-endpoint", "/api/submit", "/api/track"):
        assert ep in res["endpoints"], ep
    res2 = static_extract("<script>var a = 1;</script>")
    assert res2["endpoints"] == []

def test_static_extract_links_with_base_url():
    html = (
        '<a href="/about">about</a>'
        '<a href="https://example.com/ext">ext</a>'
        '<a href="javascript:void(0)">js</a>'
    )
    res = static_extract(html, base_url="http://127.0.0.1:9000/")
    assert "http://127.0.0.1:9000/about" in res["links"]
    assert "https://example.com/ext" in res["links"]
    assert all(not u.startswith("javascript:") for u in res["links"])

@pytest.mark.parametrize(
    "bad",
    ["", "<html><script>fetch('   ", "<<>>", "<a href='\">x", None],
)
def test_static_extract_never_raises_on_garbage(bad):
    res = static_extract(bad)
    assert set(res.keys()) == {"routes", "endpoints", "links", "degraded"}
    assert res["degraded"] is True
    assert res["routes"] == []
    assert res["endpoints"] == []
    assert res["links"] == []

def test_static_extract_on_fixture_server_html(spa_server):
    with urllib.request.urlopen(spa_server["base"] + "/", timeout=10) as resp:
        html = resp.read().decode("utf-8")
    res = static_extract(html, base_url=spa_server["base"] + "/")
    assert "#/admin" in res["routes"]
    assert "#/user/settings" in res["routes"]
    for ep in ("/api/hidden", "/api/hidden2", "/api/axios-endpoint", "/api/track"):
        assert ep in res["endpoints"], ep
    assert spa_server["base"] + "/about" in res["links"]

def test_render_real_browser_routes_and_endpoints(spa_server, chromium_ok):
    if not chromium_ok:
        pytest.skip("chromium 不可用：真实渲染用例 skip；static_extract 用例仍全跑")
    crawler = RenderCrawler()
    res = crawler.render(spa_server["base"] + "/", max_pages=5, budget_s=25)
    assert res["degraded"] is False
    assert "#/admin" in res["routes"]
    assert "#/user/settings" in res["routes"]
    assert any("/api/hidden" in ep for ep in res["endpoints"])
    assert any("/about" in link for link in res["links"])

def test_render_degraded_when_browser_fails(spa_server, monkeypatch):
    def boom(self, url, max_pages=10, budget_s=60):
        raise BrowserRenderError("simulated chromium failure")

    monkeypatch.setattr(RenderCrawler, "_render_with_playwright", boom)
    crawler = RenderCrawler()
    res = crawler.render(spa_server["base"] + "/")
    assert res["degraded"] is True
    assert "#/admin" in res["routes"]
    assert "/api/hidden" in res["endpoints"]
    assert spa_server["base"] + "/about" in res["links"]

def test_render_never_raises_on_unreachable_url():
    crawler = RenderCrawler()
    res = crawler.render("http://127.0.0.1:1/", max_pages=2, budget_s=6)
    assert set(res.keys()) == {"routes", "endpoints", "links", "degraded"}
    assert res["degraded"] is True
