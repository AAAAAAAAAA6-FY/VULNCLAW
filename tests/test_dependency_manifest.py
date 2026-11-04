# -*- coding: utf-8 -*-
# 2026-10-19：依赖清单深度解析引擎（DependencyManifestEngine）单元/冒烟测试。
# 覆盖：两级 severity（基线 Medium / 危险包升级 High+Critical）、packages 结构化字段、
# 非清单 URL 零发包、404/空 body fail-closed、畸形清单 fail-closed 基线不炸。
import asyncio
import json

import pytest

from vulnclaw.engines import ENGINE_REGISTRY, DependencyManifestEngine


# ────────────────────────── 纯解析层（离线，无 HTTP）──────────────────────────


@pytest.fixture
async def aiohttp_server():
    """Accepts an aiohttp app, starts TestServer, yields its base URL string."""
    from aiohttp.test_utils import TestServer
    servers = []
    async def _make(app):
        srv = TestServer(app)
        await srv.start_server()
        servers.append(srv)
        return str(srv.make_url('/'))
    yield _make
    for srv in servers:
        await srv.close()

def test_parse_npm_json():
    body = json.dumps({'name': 'demo', 'dependencies': {'lodash': '3.10.1', 'axios': '0.21.1'}, 'devDependencies': {'debug': '2.6.8'}})
    pkgs = DependencyManifestEngine()._parse_npm_json(body)
    d = dict(pkgs)
    assert d.get('lodash') == '3.10.1'
    assert d.get('debug') == '2.6.8'

def test_parse_maven_fastjson():
    body = ('<project><dependencies><dependency><groupId>com.alibaba</groupId>'
            '<artifactId>fastjson</artifactId><version>1.2.24</version></dependency>'
            '</dependencies></project>')
    pkgs = DependencyManifestEngine()._parse_maven(body)
    assert any(n.endswith('fastjson') and v == '1.2.24' for n, v in pkgs)

def test_detect_format_dispatch():
    e = DependencyManifestEngine()
    assert e._detect_format('package-lock.json', '') == 'npm_lock'
    assert e._detect_format('yarn.lock', '') == 'yarn_lock'
    assert e._detect_format('spring-pom.xml', '') == 'maven'
    assert e._detect_format('requirements-extra.txt', '') == 'requirements'
    assert e._detect_format('deps-npm-extra.json', '') == 'deps_json'
    assert e._detect_format('gradle.lockfile', '') == 'gradle_lock'
    assert e._detect_format('poetry.lock', '') == 'poetry_lock'
    assert e._detect_format('Pipfile.lock', '') == 'pipfile_lock'
    assert e._detect_format('Gemfile.lock', '') == 'gemfile_lock'
    assert e._detect_format('go.mod', '') == 'go_mod'
    assert e._detect_format('composer.lock', '') == 'composer_lock'


# ────────────────────────── HTTP 冒烟（标准库 ThreadingHTTPServer，零外部依赖）──────────────────────────

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    # route 表：path → (status, body, content_type)；未命中 → 200 空体
    routes = {}

    def do_GET(self):
        status, body, ctype = self.routes.get(self.path, (200, "", "text/plain"))
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):  # 静音
        pass


def _serve(routes):
    handler = type("H", (_Handler,), {"routes": routes})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop(srv):
    srv.shutdown()
    srv.server_close()


def _run_scan(routes, path):
    srv = _serve(routes)
    try:
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        eng = DependencyManifestEngine()
        async def _go():
            # session 必须与 scan 同一事件循环：async_get(session=None) 会回退到模块级
            # _SHARED_SESSION（绑定第一个 asyncio.run 的循环，循环关闭后复用静默失败）。
            import aiohttp
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
                return await eng.scan(base + path, session=session)

        return asyncio.run(_go())
    finally:
        _stop(srv)


DM = 'dependency_manifest'  # registry key under test


def test_registry_has_engine():
    # 注册守卫：引擎必须在 ENGINE_REGISTRY（自动发现注册；注释注册行跑红用）
    assert DM in ENGINE_REGISTRY


# ── ① npm json 含 lodash 3.10.1 → High + packages ──
def test_npm_json_lodash_upgrade():
    body = json.dumps({
        "name": "demo-app",
        "dependencies": {"lodash": "3.10.1", "axios": "0.21.1"},
    })
    findings = _run_scan({"/package.json": (200, body, "application/json")}, "/package.json")
    assert findings, "至少应产出基线 finding"
    types = [f.get("type", "") for f in findings]
    assert any("依赖清单泄露" in t for t in types), types
    up = [f for f in findings if f.get("severity") in ("High", "Critical") and f.get("packages")]
    assert up, findings
    f0 = up[0]
    assert any(p["name"] == "lodash" and p["version"] == "3.10.1" for p in f0["packages"]), f0
    assert "lodash==3.10.1" in (f0.get("evidence") or "") or "lodash==3.10.1" in (f0.get("payload") or ""), f0


# ── ② pom.xml 含 fastjson 1.2.24 → Critical ──
def test_maven_fastjson_critical():
    body = (
        "<project><dependencies>"
        "<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId>"
        "<version>1.2.24</version></dependency>"
        "</dependencies></project>"
    )
    findings = _run_scan({"/pom.xml": (200, body, "application/xml")}, "/pom.xml")
    assert findings
    crit = [f for f in findings if f.get("severity") == "Critical"]
    assert crit, findings
    assert any("fastjson==1.2.24" in json.dumps(f, ensure_ascii=False) for f in crit), crit


# ── ③ requirements.txt 含 flask → Medium，无 packages 升级 ──
def test_requirements_flask_baseline_only():
    body = "Flask==2.0.1\nrequests==2.25.0"
    findings = _run_scan({"/requirements.txt": (200, body, "text/plain")}, "/requirements.txt")
    assert findings
    base = [f for f in findings if "依赖清单泄露" in f.get("type", "")]
    assert base, findings
    assert base[0]["severity"] == "Medium"
    # flask==2.0.1 / requests==2.25.0 不在危险包表 ⇒ 不产升级 finding / 不带 packages 字段
    assert not [f for f in findings if f.get("packages")], findings


# ── ④ 非清单 URL → 无 finding ──
def test_non_manifest_url_no_finding():
    findings = _run_scan({"/safe": (200, "<html>normal page</html>", "text/html")}, "/safe")
    assert findings == [], findings


# ── ⑤ 404 / 空 body → 无 finding（fail-closed）──
def test_404_and_empty_body_no_finding():
    routes = {
        "/package.json": (200, "", "application/json"),  # 200 空体
        "/missing.json": (404, "not found", "text/plain"),  # 404
    }
    findings = _run_scan(routes, "/package.json") + _run_scan(routes, "/missing.json")
    assert findings == [], findings


# ── ⑥ 畸形 json → 基线 finding 不炸（fail-closed）──
def test_malformed_json_baseline_survives():
    body = "{ dependencies: { lodash: 3.10.1, ,,, broken"
    findings = _run_scan({"/package.json": (200, body, "application/json")}, "/package.json")
    assert findings, "畸形清单仍应产基线 finding"
    assert all("依赖清单泄露" in f.get("type", "") for f in findings), findings
    assert all(not f.get("packages") for f in findings), findings
    assert all(f.get("severity") == "Medium" for f in findings), findings
