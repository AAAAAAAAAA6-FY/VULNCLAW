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
    # 本套件聚焦自研 DANGEROUS_PACKAGES 判定路径（零网络口径）：osv-scanner 二进制
    # 探测打桩为缺失；外包分支专项单测见下方 _run_scan_with_osv 组（2026-11-25 接线）。
    _orig_resolve = DependencyManifestEngine._resolve_osv_binary
    DependencyManifestEngine._resolve_osv_binary = staticmethod(lambda: "")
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
        # 2026-12-11 R10.11：恢复必须包回 staticmethod——_orig_resolve 取出时是
        # 底层裸函数（staticmethod 属性访问解包），裸赋回会让 self._resolve_osv_binary()
        # 多传 self ⇒ TypeError ⇒ 后续依赖该引擎的套件全量序 5F（finding_type）。
        DependencyManifestEngine._resolve_osv_binary = staticmethod(_orig_resolve)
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


# ────────────────── osv-scanner 外包分支（2026-11-25，mock 零网络零进程）──────────────────

_OSV_JSON_HIT = json.dumps({
    "results": [{
        "source": {"path": "/tmp/requirements.txt", "type": "lockfile"},
        "packages": [{
            "package": {"name": "django", "version": "3.0.0"},
            "vulnerabilities": [
                {"id": "GHSA-test-0001", "database_specific": {"severity": "HIGH"}},
                {"id": "CVE-2022-28346"},
                {"id": "CVE-2022-28347"},
            ],
            "groups": [],
        }],
    }],
})

# 外包成功且真正扫到包但 0 命中 ⇒ 权威干净（packages 里必须有实际提取的包）
_OSV_JSON_CLEAN = json.dumps({"results": [{"packages": [
    {"package": {"name": "flask", "version": "99.0"}, "vulnerabilities": [], "groups": []},
]}]})


def _run_scan_with_osv(routes, path, fake_run_tool=None, resolve=None):
    """_run_scan 变体：可注入 osv 二进制解析与 run_tool 假实现（零网络、零进程）。

    resolve=None ⇒ 打桩为假二进制路径（激活外包分支但绝不真跑）；resolve 返回空串
    ⇒ 外包分支关闭（模拟缺二进制）。fake_run_tool 必须提供，否则真 run_tool 会被调到。
    """
    srv = _serve(routes)
    try:
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        eng = DependencyManifestEngine()
        _orig_resolve = DependencyManifestEngine._resolve_osv_binary
        DependencyManifestEngine._resolve_osv_binary = staticmethod(
            (lambda: "fake-osv-scanner.exe") if resolve is None else resolve)
        import vulnclaw.core.tool_registry as _tr
        _orig_run_tool = _tr.run_tool
        if fake_run_tool is not None:
            _tr.run_tool = fake_run_tool
        try:
            import aiohttp
            async def _go():
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
                    return await eng.scan(base + path, session=session)
            return asyncio.run(_go())
        finally:
            # 2026-12-11 R10.11：恢复包回 staticmethod（同 _run_scan 注释）。
            DependencyManifestEngine._resolve_osv_binary = staticmethod(_orig_resolve)
            _tr.run_tool = _orig_run_tool
    finally:
        _stop(srv)


def test_parse_osv_json_severity_and_reason():
    d = DependencyManifestEngine._parse_osv_json(_OSV_JSON_HIT)
    assert len(d) == 1
    name, version, sev, reason = d[0]
    assert (name, version, sev) == ("django", "3.0.0", "High")
    assert "GHSA-test-0001" in reason and "OSV" in reason
    assert DependencyManifestEngine._parse_osv_json(_OSV_JSON_CLEAN) == []
    assert DependencyManifestEngine._parse_osv_json("not json at all") == []
    assert DependencyManifestEngine._parse_osv_json("") == []


def test_parse_osv_json_groups_max_severity_path():
    """实测结构回归（2026-11-25 对真实 v2.7.1 输出取证）：PYSEC 族 vuln 记录无
    database_specific/severity 字段，档位只在 groups[].max_severity（数值 CVSS）。"""
    raw = json.dumps({
        "results": [{
            "packages": [{
                "package": {"name": "django", "version": "3.0.0"},
                "groups": [
                    {"ids": ["PYSEC-2020-31", "GHSA-wpjr-j57x-wxfw"], "max_severity": "9.8"},
                    {"ids": ["PYSEC-2020-32"], "max_severity": "3.1"},
                ],
                "vulnerabilities": [{"id": "PYSEC-2020-31"}, {"id": "PYSEC-2020-32"}],
            }],
        }],
    })
    d = DependencyManifestEngine._parse_osv_json(raw)
    assert len(d) == 1
    name, version, sev, reason = d[0]
    assert (name, version) == ("django", "3.0.0")
    assert sev == "Critical", f"groups max_severity 9.8 ⇒ Critical，实际 {sev}"
    assert "PYSEC-2020-31" in reason and "9.8" in reason
    assert "2 组" in reason, reason


def test_osv_branch_mock_hit():
    """外包命中：假 run_tool 喂 OSV JSON ⇒ 版本级 finding 以 osv-scanner 为判定源。"""
    captured = {}

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        captured["name"] = name
        captured["args"] = list(args or [])
        return {"success": True, "returncode": 1, "stdout": _OSV_JSON_HIT, "stderr": ""}

    findings = _run_scan_with_osv({"/requirements.txt": (200, "django==3.0.0\n", "text/plain")},
                                  "/requirements.txt", fake_run_tool=_fake_run_tool)
    danger = [f for f in findings if f.get("packages")]
    assert danger and len(danger) == 1, findings
    f0 = danger[0]
    assert f0["severity"] == "High"
    assert any(p["name"] == "django" and p["version"] == "3.0.0" for p in f0["packages"])
    assert "osv-scanner" in (f0.get("evidence") or "")
    # 治理网契约：run_tool("osv-scanner") + scan source --lockfile=<tmp> --format json
    assert captured["name"] == "osv-scanner"
    assert captured["args"][:2] == ["scan", "source"]
    assert any(a.startswith("--lockfile=") for a in captured["args"])
    assert "--format" in captured["args"] and "json" in captured["args"]
    # 临时 lockfile 已清理
    lock = [a for a in captured["args"] if a.startswith("--lockfile=")][0].split("=", 1)[1]
    import os as _os
    assert not _os.path.exists(lock), f"临时 lockfile 未清理: {lock}"


def test_osv_missing_binary_falls_back_builtin():
    """缺二进制 ⇒ 维持自研 DANGEROUS_PACKAGES 路径（fail-closed 铁律）。"""
    findings = _run_scan_with_osv({"/requirements.txt": (200, "django==3.0.0\n", "text/plain")},
                                  "/requirements.txt", resolve=lambda: "")
    danger = [f for f in findings if f.get("packages")]
    assert danger, "自研表必须兜底（django<3.2.12 ⇒ High）"
    assert "危险包特征" in (danger[0].get("evidence") or ""), danger[0].get("evidence")


def test_osv_scan_failure_falls_back_builtin():
    """osv 扫描失败（rc=2 无输出）⇒ fail-closed 回退自研表，绝不空转。"""

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        return {"success": False, "returncode": 2, "stdout": "", "stderr": "boom"}

    findings = _run_scan_with_osv({"/requirements.txt": (200, "django==3.0.0\n", "text/plain")},
                                  "/requirements.txt", fake_run_tool=_fake_run_tool)
    danger = [f for f in findings if f.get("packages")]
    assert danger and "危险包特征" in (danger[0].get("evidence") or "")


def test_osv_clean_lockfile_is_authoritative():
    """外包成功且 OSV 无命中 ⇒ 以 OSV 精确区间为准（版本级判定外包语义）。"""

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        return {"success": True, "returncode": 0, "stdout": _OSV_JSON_CLEAN, "stderr": ""}

    findings = _run_scan_with_osv({"/requirements.txt": (200, "django==3.0.0\n", "text/plain")},
                                  "/requirements.txt", fake_run_tool=_fake_run_tool)
    # 基线「信息暴露」仍在（引擎保清单暴露检测），但版本级 finding 无
    assert any("信息暴露" in f.get("type", "") for f in findings)
    assert not [f for f in findings if f.get("packages")]


def test_osv_zero_packages_inconclusive_falls_back_builtin():
    """扫描器提取 0 包（格式嗅探失败/内容解析不出包）⇒ 结论不可信 ⇒ fail-closed 回退自研表。

    fail-open 红线：绝不把「没解析出来」当成「干净」去压制自研 DANGEROUS_PACKAGES 判定。
    """

    async def _fake_run_tool(name, args=None, timeout=None, **kw):
        return {"success": True, "returncode": 0, "stdout": json.dumps({"results": []}), "stderr": ""}

    findings = _run_scan_with_osv({"/requirements.txt": (200, "django==3.0.0\n", "text/plain")},
                                  "/requirements.txt", fake_run_tool=_fake_run_tool)
    danger = [f for f in findings if f.get("packages")]
    assert danger and "危险包特征" in (danger[0].get("evidence") or ""), \
        "0 包提取必须回退自研表产出 django 命中"
