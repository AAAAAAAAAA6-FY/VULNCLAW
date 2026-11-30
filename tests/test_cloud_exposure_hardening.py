# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""云/容器暴露面引擎加固验收：结构化判定 + 低误报（2026-11-19）。

被测模块：`src/vulnclaw/engines/framework_zero_day_engines_2.py`
  - `ContainerPlatformExposureEngine`（Docker Registry v2 / Kubernetes API）
  - `CloudAndContainerExposureEngine`（K8s 控制面面板 + 云元数据直连）

背景：改前这两个引擎的判据只有「状态码 + 正文含某子串」两档 —— 普通页面回显
`items` / `kubelet` / `ami-id` 之类字样就会被报成 High；且云元数据探针发往
**扫描器自己所在的** 169.254.169.254，把本机状态记到目标头上。本组用例把新的结构化
判据钉死：**哪条结构成立才报、哪条必须不报**（正例 + 反例成对出现，避免"永远不报"的假绿）。

用例与需求一一对应：
  1. registry 200 + JSON.repositories 数组 ⇒ High（evidence 带仓库名样本）
  2. registry 401 + WWW-Authenticate: Bearer ⇒ Info，且**不得**出现"未授权"结论
  3. AWS 元数据纯文本目录清单 ⇒ Critical
  4. GCP：没真带 Metadata-Flavor: Google ⇒ 不命中（防 FP）；真带了才命中
  5. 普通网页正文出现 ami-id 字样 ⇒ 不命中（子串判据回归守卫）
  6. k8s dashboard ServiceList ⇒ 命中（控制面暴露 + 需人工确认鉴权）
  7. 单探针异常不得中断其它探针
"""
from __future__ import annotations

import pytest

from vulnclaw.engines import framework_zero_day_engines_2 as fz
from vulnclaw.engines.framework_zero_day_engines_2 import (
    CloudAndContainerExposureEngine,
    ContainerPlatformExposureEngine,
)

# 非回环目标：云元数据 / 容器控制面探针必须真的跑（回环目标按设计跳过，见引擎 docstring）
TARGET = "http://10.20.30.40:8080"

AWS_ROOT_LISTING = (
    "ami-id\n"
    "ami-launch-index\n"
    "ami-manifest-path\n"
    "block-device-mapping/\n"
    "hostname\n"
    "instance-id\n"
    "instance-type\n"
    "local-ipv4\n"
    "placement/\n"
    "security-groups\n"
)

DASHBOARD_BODY = (
    '{"kind":"ServiceList","apiVersion":"v1","items":['
    '{"metadata":{"name":"kubernetes-dashboard","namespace":"kubernetes-dashboard"},'
    '"spec":{"clusterIP":"10.0.0.10"}}]}'
)


@pytest.fixture(autouse=True)
def _engine_enabled(monkeypatch):
    """引擎总闸（默认 True，这里显式钉住，防止宿主环境变量关掉后整组用例假绿）。"""
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "cloud_container_exposure", True)


class _Routes:
    """按「URL 后缀 == 探针路径」路由的假 async_get（记录 calls，含请求头）。"""

    def __init__(self, table):
        self.table = dict(table)
        self.calls = []

    async def __call__(self, url, session=None, headers=None, timeout=None, no_retry=False, **kwargs):
        self.calls.append({"url": str(url), "headers": dict(headers or {})})
        for path, resp in self.table.items():
            if str(url).endswith(path):
                if callable(resp):
                    return resp(str(url), dict(headers or {}))
                return resp
        return 404, "", {}

    def headers_for(self, suffix):
        return [call["headers"] for call in self.calls if call["url"].endswith(suffix)]


def _types(findings):
    return [item.get("type", "") for item in findings]


# ============================================================
# 1) Docker Registry v2：/v2/_catalog 结构化（200 + JSON.repositories 数组）⇒ High
# ============================================================
@pytest.mark.asyncio
async def test_registry_catalog_with_repositories_array_is_high(monkeypatch):
    routes = _Routes({
        "/v2/_catalog": (200, '{"repositories":["app/api","app/worker","db/postgres"]}', {}),
        "/v2/": (200, "", {"Docker-Distribution-Api-Version": "registry/2.0"}),
        "/version": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await ContainerPlatformExposureEngine().scan(TARGET, None)

    hits = [f for f in findings if "Registry" in f.get("type", "") and "未授权" in f.get("type", "")]
    assert hits, f"200 + JSON.repositories 数组应判未授权，实际: {_types(findings)}"
    hit = hits[0]
    assert hit["severity"] == "High", hit
    assert hit["path"] == "/v2/_catalog"
    assert hit["method"] == "GET"
    assert hit["url"] == TARGET + "/v2/_catalog"
    assert "app/api" in hit["evidence"], "evidence 必须带仓库名样本"
    assert len(hit["evidence"]) <= 400, f"evidence 超长: {len(hit['evidence'])}"
    assert "json.key:repositories(array)" in hit["evidence_kinds"], hit["evidence_kinds"]
    # 已证明匿名可枚举时不再叠加 Medium/Info 噪声（同类只报一条）
    assert len(findings) == 1, f"catalog 已命中却仍报其它 registry 结论: {_types(findings)}"


@pytest.mark.asyncio
async def test_registry_catalog_with_html_body_is_not_reported(monkeypatch):
    """/v2/_catalog 返回 200 但正文是普通 HTML（SPA 回退页）⇒ 不命中。"""
    routes = _Routes({
        "/v2/_catalog": (200, "<!doctype html><html><body>repositories</body></html>", {}),
        "/v2/": (404, "", {}),
        "/version": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await ContainerPlatformExposureEngine().scan(TARGET, None)
    assert not [f for f in findings if "Registry" in f.get("type", "")], _types(findings)


# ============================================================
# 2) Registry 401 + Bearer：只能是 Info，不得冒充未授权
# ============================================================
@pytest.mark.asyncio
async def test_registry_401_bearer_is_info_not_unauthorized(monkeypatch):
    routes = _Routes({
        "/v2/_catalog": (401, '{"errors":[{"code":"UNAUTHORIZED"}]}', {}),
        "/v2/": (401, "", {"WWW-Authenticate": 'Bearer realm="https://auth.example/token",service="registry"'}),
        "/version": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await ContainerPlatformExposureEngine().scan(TARGET, None)

    assert findings, "存在受控 registry 时至少应登记一条 Info"
    assert not [f for f in findings if f["severity"] in ("High", "Critical")], (
        f"401 受控不得报高/严重: {[(f['type'], f['severity']) for f in findings]}"
    )
    assert not [f for f in findings if "未授权" in f.get("type", "")], (
        f"401 受控不得声称未授权: {_types(findings)}"
    )
    info = [f for f in findings if f["severity"] == "Info"]
    assert info, _types(findings)
    assert info[0]["path"] == "/v2/"
    assert info[0]["status_code"] == 401
    assert "http.status:401" in info[0]["evidence_kinds"]
    assert "response_header:www-authenticate" in info[0]["evidence_kinds"]
    assert "Bearer" in info[0]["evidence"] or "bearer" in info[0]["evidence"].lower()


# ============================================================
# 3) AWS 元数据：纯文本目录清单（精确行命中 ami-id/instance-id）⇒ Critical
# ============================================================
@pytest.mark.asyncio
async def test_aws_metadata_listing_is_critical(monkeypatch):
    routes = _Routes({
        "/latest/meta-data/": (200, AWS_ROOT_LISTING, {}),
        "/computeMetadata/v1/": (404, "", {}),
        "/metadata/v1/": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)

    aws = [f for f in findings if "AWS" in f.get("type", "")]
    assert aws, f"AWS 元数据目录清单应判 Critical，实际: {_types(findings)}"
    hit = aws[0]
    assert hit["severity"] == "Critical", hit
    assert hit["path"] == "/latest/meta-data/"
    assert hit["url"] == TARGET + "/latest/meta-data/", "URL 必须是目标自身（不是扫描器的 169.254.169.254）"
    assert "ami-id" in hit["evidence"]
    assert "text.aws_metadata_listing" in hit["evidence_kinds"]
    assert len(hit["evidence"]) <= 400


# ============================================================
# 4) GCP：必须真带 Metadata-Flavor: Google —— 没带 ⇒ 不命中；带了 ⇒ Critical
# ============================================================
def test_gcp_classifier_refuses_without_sent_header():
    """纯函数：没有"真发出去的" Metadata-Flavor 头 ⇒ 即使 body 是 GCP 形状也不判。"""
    engine = CloudAndContainerExposureEngine()
    assert engine._classify_metadata("gcp", 200, '{"instance":{"id":"123"}}', {}) is None
    assert engine._classify_metadata("gcp", 200, "instance/\nproject/\n", {}) is None
    verdict = engine._classify_metadata("gcp", 200, '{"instance":{"id":"123"}}',
                                        {"Metadata-Flavor": "Google"})
    assert verdict and verdict[0] == "Critical", verdict


@pytest.mark.asyncio
async def test_gcp_scan_without_true_header_does_not_report(monkeypatch):
    """端到端：请求头在链路里丢了（sent 为空）⇒ 不得报 GCP 元数据暴露。"""
    routes = _Routes({
        "/computeMetadata/v1/": (200, '{"instance":{"id":"123","zone":"z1"}}', {}),
        "/latest/meta-data/": (404, "", {}),
        "/metadata/v1/": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    real_fetch = fz._fetch_probe

    async def _fetch_without_headers(url, session, headers=None, timeout=None):
        res = dict(await real_fetch(url, session, headers=headers, timeout=timeout))
        res["sent"] = {}  # 模拟代理剥离/请求头没真发出去
        return res

    monkeypatch.setattr(fz, "_fetch_probe", _fetch_without_headers)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)
    assert not [f for f in findings if "GCP" in f.get("type", "")], _types(findings)


@pytest.mark.asyncio
async def test_gcp_scan_with_header_really_sent_is_critical(monkeypatch):
    routes = _Routes({
        "/computeMetadata/v1/": (200, '{"instance":{"id":"123","zone":"z1"}}', {}),
        "/latest/meta-data/": (404, "", {}),
        "/metadata/v1/": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)

    gcp = [f for f in findings if "GCP" in f.get("type", "")]
    assert gcp, f"带 Metadata-Flavor + JSON 对象应命中，实际: {_types(findings)}"
    assert gcp[0]["severity"] == "Critical"
    sent_headers = routes.headers_for("/computeMetadata/v1/")
    assert sent_headers and sent_headers[0].get("Metadata-Flavor") == "Google", (
        f"GCP 探针必须真带 Metadata-Flavor: Google，实际请求头: {sent_headers}"
    )


# ============================================================
# 5) 普通网页正文出现 ami-id 字样 ⇒ 不命中（禁止子串判定）
# ============================================================
@pytest.mark.asyncio
async def test_plain_page_mentioning_ami_id_is_not_metadata(monkeypatch):
    html_page = (
        "<html><body><p>排障笔记：如果访问到 ami-id 或 instance-id，"
        "说明该环境开了 IMDS，请勿外泄。</p></body></html>"
    )
    text_page = "关于 ami-id 字段的说明文档，本页只是普通说明，不是元数据服务。"
    routes = _Routes({
        "/latest/meta-data/": (200, html_page, {}),
        "/metadata/v1/": (200, text_page, {}),
        "/computeMetadata/v1/": (404, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)
    assert not [f for f in findings if "元数据" in f.get("type", "")], (
        f"正文提到 ami-id 的普通页面被误判成元数据暴露: {_types(findings)}"
    )


@pytest.mark.asyncio
async def test_page_with_kubelet_word_is_not_container_exposure(monkeypatch):
    """同族回归：普通页面含 "kubelet"/"items" 字样不得命中容器控制面（子串判据已删）。"""
    page = '<html><body>kubelet items etcd health manage pods</body></html>'
    routes = _Routes({
        "/api/v1/namespaces/kube-system/pods": (200, page, {}),
        "/pods": (200, page, {}),
        "/api/v1/nodes": (200, page, {}),
        "/v2/members": (200, page, {}),
        "/health": (200, page, {}),
        "/manage": (200, page, {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)
    assert not [f for f in findings if any(k in f.get("type", "") for k in ("K8s", "Kubelet", "Etcd"))], (
        _types(findings)
    )


# ============================================================
# 6) Kubernetes Dashboard：JSON kind == ServiceList ⇒ 命中（Medium + 需人工确认鉴权）
# ============================================================
@pytest.mark.asyncio
async def test_k8s_dashboard_service_list_is_reported(monkeypatch):
    routes = _Routes({
        "/api/v1/namespaces/kubernetes-dashboard/services/": (200, DASHBOARD_BODY, {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)

    dash = [f for f in findings if "Dashboard" in f.get("type", "")]
    assert dash, f"ServiceList 应命中 dashboard 暴露，实际: {_types(findings)}"
    hit = dash[0]
    assert hit["severity"] == "Medium"
    assert hit["path"] == "/api/v1/namespaces/kubernetes-dashboard/services/"
    assert "控制面暴露" in hit["evidence"] and "人工确认" in hit["evidence"], hit["evidence"]
    assert "json.key:kind=ServiceList" in hit["evidence_kinds"]


@pytest.mark.asyncio
async def test_k8s_dashboard_non_service_list_json_is_not_reported(monkeypatch):
    """反例：同路径返回 {"kind":"PodList"}（不是 ServiceList）⇒ 不命中。"""
    routes = _Routes({
        "/api/v1/namespaces/kubernetes-dashboard/services/": (
            200, '{"kind":"PodList","items":[]}', {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)
    assert not [f for f in findings if "Dashboard" in f.get("type", "")], _types(findings)


# ============================================================
# 7) 单探针异常不得中断其它探针
# ============================================================
@pytest.mark.asyncio
async def test_cloud_engine_probe_exception_does_not_block_others(monkeypatch):
    """/metrics 抛异常 ⇒ 其它探针（AWS 元数据）仍必须产出结论。"""

    async def _flaky(url, session=None, headers=None, timeout=None, no_retry=False, **kwargs):
        if str(url).endswith("/metrics"):
            raise RuntimeError("probe boom")
        if str(url).endswith("/latest/meta-data/"):
            return 200, AWS_ROOT_LISTING, {}
        return 404, "", {}

    monkeypatch.setattr(fz, "async_get", _flaky)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)
    assert [f for f in findings if "AWS" in f.get("type", "")], (
        f"一次探针异常导致整轮静默: {_types(findings)}"
    )


@pytest.mark.asyncio
async def test_container_engine_probe_exception_does_not_block_others(monkeypatch):
    """/v2/_catalog 抛异常 ⇒ /version 探针仍必须产出结论。"""

    async def _flaky(url, session=None, headers=None, timeout=None, no_retry=False, **kwargs):
        if str(url).endswith("/v2/_catalog"):
            raise RuntimeError("probe boom")
        if str(url).endswith("/version"):
            return 200, '{"major":"1","minor":"28","gitVersion":"v1.28.0","platform":"linux/amd64"}', {}
        return 404, "", {}

    monkeypatch.setattr(fz, "async_get", _flaky)

    findings = await ContainerPlatformExposureEngine().scan(TARGET, None)
    k8s = [f for f in findings if "Kubernetes" in f.get("type", "")]
    assert k8s, f"/v2/_catalog 异常拖垮了 /version 判定: {_types(findings)}"
    assert k8s[0]["severity"] == "High"
    assert "gitVersion" in k8s[0]["evidence"]


# ============================================================
# 8) 401/403 只 debug：受控返回应不产生容器/元数据结论
# ============================================================
@pytest.mark.asyncio
async def test_unauthorized_responses_are_debug_only(monkeypatch):
    routes = _Routes({
        "/api/v1/namespaces/kube-system/pods": (403, '{"kind":"Status","reason":"Forbidden"}', {}),
        "/pods": (401, "", {}),
        "/metrics": (403, "", {}),
        "/api/v1/namespaces/kubernetes-dashboard/services/": (403, "", {}),
        "/latest/meta-data/": (401, "", {}),
        "/metadata/v1/": (403, "", {}),
        "/computeMetadata/v1/": (403, "", {}),
    })
    monkeypatch.setattr(fz, "async_get", routes)

    findings = await CloudAndContainerExposureEngine().scan(TARGET, None)
    assert findings == [], f"401/403 只允许 debug，实际产出: {_types(findings)}"
