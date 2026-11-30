# -*- coding: utf-8 -*-
"""container_engines 暴露面检测回归：结构化判据 + FP 守卫。

覆盖（对应重构要求逐条）：
1. Docker /version 200 合法 daemon JSON => Critical（evidence 带原始片段 + evidence_kinds）
2. K8s pods 200 合法 PodList => Critical；同一 origin 同类暴露只报一条（去重）
3. 401/403 => 无 finding（受保护不是漏洞）
4. 普通网页正文出现 runAsUser: 0 与 /etc/passwd => 无 finding（FP 守卫）
5. yaml 清单页 => 降级 finding 且 severity 不为 Critical
6. check() 对普通 HTML / 散文正文不产出容器风险
7. 单个探针抛异常不得中断其它探针
"""
import json
from urllib.parse import urlparse

import pytest

from vulnclaw.engines import container_engines
from vulnclaw.engines.container_engines import ContainerSecurityEngine

ORIGIN = "http://127.0.0.1:8080"

DOCKER_VERSION = {
    "Platform": {"Name": "Docker Engine - Community"},
    "Version": "24.0.7",
    "ApiVersion": "1.43",
    "MinAPIVersion": "1.12",
    "GitCommit": "afdd53b",
    "GoVersion": "go1.20.10",
    "Os": "linux",
    "Arch": "amd64",
    "KernelVersion": "5.15.0-88-generic",
}

POD_LIST = {
    "kind": "PodList",
    "apiVersion": "v1",
    "metadata": {"resourceVersion": "12345"},
    "items": [{"metadata": {"name": "kube-proxy-x9k2", "namespace": "kube-system"}}],
}

# 普通文档页：正文里**确实**出现 runAsUser: 0 / privileged: true / /etc/passwd，
# 但它是 HTML 页面而不是清单文件 —— 旧实现会在这里报 High，新实现必须不报。
HTML_PAGE = (
    "<html><body><h1>K8s 安全加固指南</h1>\n"
    "<p>示例：runAsUser: 0 表示以 root 运行；容器内挂载后能读到 /etc/passwd。</p>\n"
    "<code>securityContext:\n  privileged: true\n  readOnlyRootFilesystem: false</code>\n"
    "</body></html>"
)

# 散文版（text/plain）：只有单个清单键出现在正文，也不是清单文件
PROSE = "排查记录：runAsUser: 0 时容器内可以读 /etc/passwd，privileged 容器可逃逸。"

YAML_MANIFEST = (
    "apiVersion: v1\n"
    "kind: Pod\n"
    "metadata:\n"
    "  name: debug\n"
    "spec:\n"
    "  containers:\n"
    "    - name: c\n"
    "      image: busybox\n"
    "      securityContext:\n"
    "        privileged: true\n"
    "        runAsUser: 0\n"
)


def _install(monkeypatch, routes):
    """按 URL path 路由的 async_get 替身；未声明的路径一律 404（不打扰其它探针）。"""
    async def _fake_async_get(url, session=None, headers=None, timeout=None,
                              no_retry=False, **kwargs):
        path = urlparse(url).path or "/"
        spec = routes.get(path)
        if spec is None:
            return (404, "Not Found", {"Content-Type": "text/plain"})
        body = spec.get("body", "")
        if not isinstance(body, str):
            body = json.dumps(body)
        return (
            int(spec.get("status", 200)),
            body,
            spec.get("headers", {"Content-Type": "text/plain"}),
        )

    monkeypatch.setattr(container_engines, "async_get", _fake_async_get)


def _all_paths(body, status=200, headers=None):
    return {
        path.split("?")[0]: {"status": status, "body": body, "headers": headers or {}}
        for path in ContainerSecurityEngine.PROBE_PATHS
    }


@pytest.mark.asyncio
async def test_docker_engine_version_is_critical(monkeypatch):
    """Docker /version 返回合法 daemon JSON => Critical，evidence 带原始片段。"""
    _install(monkeypatch, {
        "/version": {"body": DOCKER_VERSION,
                     "headers": {"Content-Type": "application/json"}},
    })
    findings = await ContainerSecurityEngine().scan(ORIGIN, session=None)

    assert len(findings) == 1, findings
    finding = findings[0]
    assert "Docker Engine API" in finding["type"], finding
    assert finding["severity"] == "Critical"
    assert finding["method"] == "GET"
    assert finding["url"] == ORIGIN + "/version"
    assert finding["parameter"] == ""
    assert finding["evidence_kinds"] == ["service_banner", "response_body"]
    assert "ApiVersion" in finding["evidence"], finding["evidence"]
    assert "原始片段" in finding["evidence"]
    assert set(finding) == {
        "url", "method", "type", "severity", "confidence",
        "evidence", "evidence_kinds", "parameter",
    }, finding


@pytest.mark.asyncio
async def test_k8s_podlist_is_critical_and_deduped(monkeypatch):
    """pods 返回 kind=PodList => Critical；两个 namespace 路径只报一条。"""
    pod_body = {"body": POD_LIST, "headers": {"Content-Type": "application/json"}}
    _install(monkeypatch, {
        "/api/v1/namespaces/default/pods": pod_body,
        "/api/v1/namespaces/kube-system/pods": pod_body,
    })
    findings = await ContainerSecurityEngine().scan(ORIGIN, session=None)

    assert len(findings) == 1, findings
    finding = findings[0]
    assert "Kubernetes API Server" in finding["type"], finding
    assert finding["severity"] == "Critical"
    assert finding["url"].endswith("/api/v1/namespaces/default/pods")
    assert "PodList" in finding["evidence"], finding["evidence"]


@pytest.mark.asyncio
async def test_forbidden_paths_produce_no_finding(monkeypatch):
    """401/403 只写 debug 日志，绝不产出 finding。"""
    _install(monkeypatch, _all_paths("Forbidden", status=403))
    assert await ContainerSecurityEngine().scan(ORIGIN, session=None) == []

    _install(monkeypatch, _all_paths("Unauthorized", status=401))
    assert await ContainerSecurityEngine().scan(ORIGIN, session=None) == []


@pytest.mark.asyncio
async def test_plain_web_page_never_produces_container_finding(monkeypatch):
    """FP 守卫：普通 HTML 页面正文里出现 runAsUser: 0 与 /etc/passwd 也不得报。"""
    _install(monkeypatch, _all_paths(HTML_PAGE, headers={"Content-Type": "text/html"}))
    findings = await ContainerSecurityEngine().scan(ORIGIN, session=None)
    assert findings == [], findings

    engine = ContainerSecurityEngine()
    html_resp = (200, HTML_PAGE, {"Content-Type": "text/html"})
    assert await engine.check(ORIGIN + "/docs", "id", html_resp, "id=1", None) is None

    prose_resp = (200, PROSE, {"Content-Type": "text/plain"})
    assert await engine.check(ORIGIN + "/notes", "id", prose_resp, "id=1", None) is None

    # JSON API 响应（不是清单）同样不得匹配：Content-Type=json 但无清单键/风险特征
    api_resp = (200, json.dumps({"items": [{"id": 1}], "total": 3}),
                {"Content-Type": "application/json"})
    assert await engine.check(ORIGIN + "/api/items", "id", api_resp, "id=1", None) is None


@pytest.mark.asyncio
async def test_yaml_manifest_page_is_downgraded(monkeypatch):
    """清单文件上下文命中 => 产出 finding，但 severity 降级（不为 Critical）。"""
    engine = ContainerSecurityEngine()
    finding = await engine.check(
        ORIGIN + "/pod.yaml", "cfg",
        (200, YAML_MANIFEST, {"Content-Type": "text/yaml"}), "cfg=1", None,
    )

    assert finding is not None, "yaml 清单页应命中（清单上下文内）"
    assert finding["severity"] in ("Medium", "Low"), finding
    assert finding["severity"] != "Critical"
    assert "容器配置风险" in finding["type"], finding
    assert finding["evidence_kinds"] == ["response_body"]
    assert "privileged" in finding["evidence"], finding["evidence"]
    assert finding["method"] == "GET"


@pytest.mark.asyncio
async def test_manifest_without_specific_header_still_detected():
    """text/plain 提供的短清单（nginx 默认行为）也要命中，否则清单通道形同关闭。"""
    finding = await ContainerSecurityEngine().check(
        ORIGIN + "/pod", "config",
        (200, YAML_MANIFEST, {}), "config=x", None,
    )
    assert finding is not None, "以 apiVersion: 开头的短文档应视为清单上下文"
    assert finding["severity"] in ("Medium", "Low")


@pytest.mark.asyncio
async def test_single_probe_exception_does_not_break_scan(monkeypatch):
    """单个探针抛异常 => 其它探针照跑（T15 容错口径）。"""
    async def _fake(url, session=None, headers=None, timeout=None,
                    no_retry=False, **kwargs):
        if url.endswith("/info"):
            raise RuntimeError("boom")
        if url.endswith("/version"):
            return (200, json.dumps(DOCKER_VERSION),
                    {"Content-Type": "application/json"})
        return (404, "Not Found", {})

    monkeypatch.setattr(container_engines, "async_get", _fake)
    findings = await ContainerSecurityEngine().scan(ORIGIN, session=None)
    assert len(findings) == 1, findings
    assert findings[0]["severity"] == "Critical"
