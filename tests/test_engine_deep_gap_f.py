# -*- coding: utf-8 -*-
"""DependencyManifestEngine 的 deep 行为级测试（gap F 专用文件）。

口径（与 scripts/test_coverage_audit.py 的 DEPTH 判定对齐）：
- 每个测试函数名含 `_deep_`，函数体内真实例化 `DependencyManifestEngine()`
  并真实调用它的 `check()` / `scan()`；
- 断言落在真实字段：url / type / severity / confidence / evidence / payload /
  packages，绝不写恒真式占位断言；
- **零外连**：引擎模块命名空间里的 `async_get` / `async_post` / `safe_request`
  全部打桩成假响应，`_scan_osv`（osv.dev 查询通道）也打桩成假命中/硬失败，
  绝不真的请求 osv.dev 或任何公网；
- 含**变异反证**（负控）：破坏触发条件后 findings 必须变空/变少，见
  `test_dependency_manifest_deep_negative_mutation_*` 两个用例。
"""
import json

import pytest

import vulnclaw.core.utils as vulnclaw_utils
import vulnclaw.engines.dependency_manifest_engine as dep_engine
from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine


# ============================================================
# 本地助手（tests 目录不是 python package，禁止 from tests.xxx import）
# 语义对齐 tests/test_engines_core.py:1476 的同名函数。
# ============================================================
def _deep_positive(finding, type_sub, evidence_markers, payload_sub=None):
    """深度正例四件套：检出 + 类型 + evidence + payload 复现信息。"""
    assert finding, "深度正例未检出"
    assert type_sub in str(finding.get("type", "")), f"finding 类型异常: {finding.get('type')}"
    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), f"evidence 为空: {finding}"
    for m in evidence_markers:
        assert m in evidence, f"evidence 缺关键标记 {m!r}: {evidence!r}"
    payload = str(finding.get("payload") or "")
    assert payload.strip(), f"缺 payload 复现信息: {finding}"
    if payload_sub:
        assert payload_sub in payload, f"payload 复现信息异常: {payload!r}"


# ============================================================
# 零外连脚手架
# ============================================================
class _Transport:
    """记录被调用的 URL，并按路由表返回假响应（绝不触网）。"""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def response_for(self, url):
        path = str(url).split("?")[0]
        for suffix, (status, body) in self.routes.items():
            if path.endswith(suffix):
                return (status, body, {"Content-Type": "text/plain; charset=utf-8"})
        return (404, "", {"Content-Type": "text/plain; charset=utf-8"})


def _install_transport(monkeypatch, routes):
    """把引擎用到的所有出网入口打成假实现，返回 _Transport 记录器。"""
    transport = _Transport(routes)

    async def _fake_async_get(url, session=None, headers=None, timeout=None,
                              no_retry=False, **kwargs):
        transport.calls.append(url)
        return transport.response_for(url)

    async def _fake_async_post(url, data=None, json=None, session=None, headers=None,
                               timeout=None, no_retry=False, **kwargs):
        transport.calls.append(url)
        raise AssertionError("dependency_manifest deep 测试不得发起 POST 请求")

    # 引擎模块是 `from vulnclaw.core.utils import async_get` ⇒ 名字已绑到自己命名空间，
    # 两处都要打桩，否则引擎仍会走真实实现。
    monkeypatch.setattr(dep_engine, "async_get", _fake_async_get)
    monkeypatch.setattr(vulnclaw_utils, "async_get", _fake_async_get)
    monkeypatch.setattr(dep_engine, "async_post", _fake_async_post, raising=False)
    monkeypatch.setattr(vulnclaw_utils, "async_post", _fake_async_post)
    if hasattr(vulnclaw_utils, "safe_request"):
        monkeypatch.setattr(vulnclaw_utils, "safe_request", _fake_async_post)

    async def _never_osv(self, *args, **kwargs):
        raise AssertionError("_scan_osv 不得被调用（会真的请求 osv.dev）")

    monkeypatch.setattr(DependencyManifestEngine, "_scan_osv", _never_osv)
    # 默认：本用例走自研 DANGEROUS_PACKAGES 判定（osv-scanner 二进制探测打桩为缺失）
    monkeypatch.setattr(DependencyManifestEngine, "_resolve_osv_binary",
                        staticmethod(lambda: ""))
    return transport


def _findings_by_type(findings, type_sub):
    return [f for f in findings if type_sub in str(f.get("type") or "")]


# ============================================================
# 正例 1：package.json（npm 范围清单）+ 旧版 lodash ⇒ 基线 + 危险依赖版本
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_positive_npm_json_lodash_vulnerable(monkeypatch):
    body = json.dumps({
        "name": "demo-app",
        "version": "1.0.0",
        "dependencies": {"lodash": "3.10.1", "react": "18.2.0"},
    })
    transport = _install_transport(monkeypatch, {"/package.json": (200, body)})
    eng = DependencyManifestEngine()
    target = "http://127.0.0.1:18080/package.json"

    findings = await eng.scan(target, session=None)

    # 该引擎是清单被动扫描型：check() 恒 None（真实调用，禁止臆造参数级 finding）。
    assert await eng.check(target, "", (200, body, {}), "", None) is None

    assert len(findings) == 2, f"期望 2 条 finding（基线 + 危险依赖版本），实得 {findings}"
    baseline, dangerous = findings

    _deep_positive(
        baseline,
        "依赖审计：信息暴露",
        ("package.json 可公开访问（状态 200）", "解析出 2 个依赖", "lodash==3.10.1"),
        "package.json",
    )
    assert baseline["type"] == "依赖清单泄露（依赖审计：信息暴露）"
    assert baseline["url"] == target
    assert baseline["severity"] == "Medium"
    assert baseline["confidence"] == "high"
    assert baseline["payload"] == "package.json"

    _deep_positive(
        dangerous,
        "依赖审计：危险依赖版本",
        ("package.json 命中危险包特征 1 项", "lodash==3.10.1 → High", "原型污染"),
        "package.json",
    )
    assert dangerous["type"] == "依赖清单泄露（依赖审计：危险依赖版本）"
    assert dangerous["url"] == target
    assert dangerous["severity"] == "High"
    assert dangerous["engine_confidence"] == "高"
    assert dangerous["payload"] == "package.json"
    assert dangerous["packages"] == [{"name": "lodash", "version": "3.10.1"}]

    # 只发了 1 次请求，且打到了清单文件本身
    assert transport.calls == [target]


# ============================================================
# 正例 2：pom.xml（maven）+ fastjson 1.2.24 ⇒ Critical
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_positive_maven_fastjson_critical(monkeypatch):
    body = (
        "<project><modelVersion>4.0.0</modelVersion><dependencies>"
        "<dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId>"
        "<version>1.2.24</version></dependency>"
        "</dependencies></project>"
    )
    transport = _install_transport(monkeypatch, {"/pom.xml": (200, body)})
    eng = DependencyManifestEngine()
    target = "http://127.0.0.1:18081/pom.xml"

    findings = await eng.scan(target, session=None)

    dangerous = _findings_by_type(findings, "危险依赖版本")
    assert len(dangerous) == 1, f"期望 1 条危险依赖版本 finding，实得 {findings}"
    hit = dangerous[0]
    _deep_positive(
        hit,
        "依赖审计：危险依赖版本",
        ("pom.xml 命中危险包特征 1 项", "com.alibaba:fastjson==1.2.24 → Critical",
         "autoType"),
        "pom.xml",
    )
    assert hit["url"] == target
    assert hit["severity"] == "Critical"
    assert hit["engine_confidence"] == "高"
    assert hit["packages"] == [{"name": "com.alibaba:fastjson", "version": "1.2.24"}]

    baseline = _findings_by_type(findings, "信息暴露")
    assert len(baseline) == 1
    _deep_positive(
        baseline[0],
        "依赖审计：信息暴露",
        ("pom.xml 可公开访问（状态 200）", "解析出 1 个依赖"),
        "pom.xml",
    )
    assert baseline[0]["severity"] == "Medium"
    assert transport.calls == [target]


# ============================================================
# 正例 3：requirements.txt（pip）+ PyYAML 5.3 ⇒ High
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_positive_requirements_pyyaml_vulnerable(monkeypatch):
    body = "PyYAML==5.3\nrequests==2.31.0\n"
    transport = _install_transport(monkeypatch, {"/requirements.txt": (200, body)})
    eng = DependencyManifestEngine()
    target = "http://127.0.0.1:18082/requirements.txt"

    findings = await eng.scan(target, session=None)

    dangerous = _findings_by_type(findings, "危险依赖版本")
    assert len(dangerous) == 1, f"期望 1 条危险依赖版本 finding，实得 {findings}"
    hit = dangerous[0]
    _deep_positive(
        hit,
        "依赖审计：危险依赖版本",
        ("requirements.txt 命中危险包特征 1 项", "PyYAML==5.3 → High", "full_load"),
        "requirements.txt",
    )
    assert hit["url"] == target
    assert hit["severity"] == "High"
    assert hit["packages"] == [{"name": "PyYAML", "version": "5.3"}]
    assert transport.calls == [target]


# ============================================================
# 正例 4：版本级判定走 osv-scanner 外包通道（_scan_osv 打桩成假命中）
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_positive_osv_scanner_judge_source(monkeypatch):
    body = json.dumps({
        "name": "demo-app",
        "lockfileVersion": 2,
        "packages": {
            "": {"name": "demo-app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "3.10.1"},
        },
    })
    transport = _install_transport(monkeypatch, {"/package-lock.json": (200, body)})
    osv_calls = []

    async def _fake_osv(self, osv_bin, basename, osv_body):
        osv_calls.append((osv_bin, basename, osv_body))
        return [("lodash", "3.10.1", "High",
                 "OSV 影响区间命中 1 组（判定源 osv-scanner：GHSA-35jh-r3h4-6jhm）")]

    monkeypatch.setattr(DependencyManifestEngine, "_scan_osv", _fake_osv)
    monkeypatch.setattr(DependencyManifestEngine, "_resolve_osv_binary",
                        staticmethod(lambda: "thirdparty/osv-scanner/osv-scanner.exe"))

    eng = DependencyManifestEngine()
    target = "http://127.0.0.1:18083/package-lock.json"
    findings = await eng.scan(target, session=None)

    dangerous = _findings_by_type(findings, "危险依赖版本")
    assert len(dangerous) == 1, f"期望 1 条危险依赖版本 finding，实得 {findings}"
    hit = dangerous[0]
    _deep_positive(
        hit,
        "依赖审计：危险依赖版本",
        ("package-lock.json 命中 OSV 影响区间 1 包",
         "版本级判定外包 osv-scanner", "lodash==3.10.1 → High",
         "OSV 影响区间命中 1 组"),
        "package-lock.json",
    )
    assert hit["url"] == target
    assert hit["severity"] == "High"
    assert hit["packages"] == [{"name": "lodash", "version": "3.10.1"}]
    # 外包通道确实被走到，且拿到的是锁文件名 + 原文
    assert osv_calls == [("thirdparty/osv-scanner/osv-scanner.exe",
                          "package-lock.json", body)]
    assert transport.calls == [target]


# ============================================================
# 正例 5：畸形清单 ⇒ fail-closed 只产基线（不产版本级结论）
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_positive_malformed_manifest_fail_closed(monkeypatch):
    body = "this-is-not-json <<<"
    transport = _install_transport(monkeypatch, {"/package.json": (200, body)})
    eng = DependencyManifestEngine()
    target = "http://127.0.0.1:18084/package.json"

    findings = await eng.scan(target, session=None)

    assert len(findings) == 1, f"畸形清单只应产 1 条基线 finding，实得 {findings}"
    baseline = findings[0]
    _deep_positive(
        baseline,
        "依赖审计：信息暴露",
        ("package.json 可公开访问（状态 200）", "内容无法解析出依赖包（fail-closed）",
         "泄露项目技术栈信息"),
        "package.json",
    )
    assert baseline["severity"] == "Medium"
    assert baseline["confidence"] == "medium"
    assert _findings_by_type(findings, "危险依赖版本") == []
    assert transport.calls == [target]


# ============================================================
# 变异反证（负控）A：URL 不是清单文件 ⇒ 零 finding、零请求
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_negative_mutation_non_manifest_url_zero_findings(monkeypatch):
    transport = _install_transport(monkeypatch, {"/index.html": (200, "<html>ok</html>")})
    eng = DependencyManifestEngine()

    findings = await eng.scan("http://127.0.0.1:18085/index.html", session=None)

    assert findings == [], f"非清单 URL 必须零 finding，实得 {findings}"
    assert transport.calls == [], f"非清单 URL 连请求都不该发，实得 {transport.calls}"


# ============================================================
# 变异反证（负控）B：把危险版本换成安全版本 ⇒ 危险依赖版本 finding 必须消失
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_negative_mutation_safe_version_drops_dangerous_finding(monkeypatch):
    vulnerable = json.dumps({"name": "demo-app", "dependencies": {"lodash": "3.10.1"}})
    patched = json.dumps({"name": "demo-app", "dependencies": {"lodash": "4.17.21"}})
    transport = _install_transport(monkeypatch, {"/package.json": (200, vulnerable)})
    eng = DependencyManifestEngine()
    target = "http://127.0.0.1:18086/package.json"

    findings = await eng.scan(target, session=None)
    assert len(_findings_by_type(findings, "危险依赖版本")) == 1
    assert len(_findings_by_type(findings, "信息暴露")) == 1

    # 变异：只把 lodash 版本改到 >= 4.17.12（阈值之外）
    transport.routes["/package.json"] = (200, patched)
    mutated = await eng.scan(target, session=None)

    assert _findings_by_type(mutated, "危险依赖版本") == [], \
        f"安全版本不应再产危险依赖版本 finding，实得 {mutated}"
    assert len(mutated) == 1, f"变异后应只剩 1 条基线 finding，实得 {mutated}"
    _deep_positive(
        mutated[0],
        "依赖审计：信息暴露",
        ("package.json 可公开访问（状态 200）", "解析出 1 个依赖", "lodash==4.17.21"),
        "package.json",
    )
    assert mutated[0]["severity"] == "Medium"
    assert mutated[0]["payload"] == "package.json"


# ============================================================
# 路由层：scan() 消费 endpoints 候选池，只对真清单 URL 发请求
# ============================================================
@pytest.mark.asyncio
async def test_dependency_manifest_deep_positive_endpoints_pool_routes_manifest_only(monkeypatch):
    body = json.dumps({"name": "demo-app", "dependencies": {"lodash": "3.10.1"}})
    transport = _install_transport(monkeypatch, {"/package.json": (200, body)})
    eng = DependencyManifestEngine()
    base = "http://127.0.0.1:18087"
    endpoints = [base + "/index.html", base + "/api/v1/users", base + "/package.json"]

    findings = await eng.scan(base + "/", session=None, endpoints=endpoints)

    assert len(findings) == 2, f"期望 2 条 finding，实得 {findings}"
    assert transport.calls == [base + "/package.json"], \
        f"只应请求清单端点，实得 {transport.calls}"
    _deep_positive(
        _findings_by_type(findings, "危险依赖版本")[0],
        "依赖审计：危险依赖版本",
        ("package.json 命中危险包特征 1 项", "lodash==3.10.1 → High"),
        "package.json",
    )
