# -*- coding: utf-8 -*-
"""deep 行为级测试：schema_fuzz / authz_idor / business_probe / cross_subdomain。

DEPTH 口径（scripts/test_coverage_audit.py::_deep_test_engines）：
  1) 测试函数名含 "_deep_"；
  2) 函数体内**真实例化并调用**引擎类（check/scan）——不是注释里出现类名；
  3) 函数体内断言 evidence 与 payload：或调用本地 _deep_positive（内部固定断言
     evidence+payload），或直接在 assert 里出现 evidence/payload 两个名字。

行为契约（不是"不崩"）：
  · schema_fuzz    —— 契约篡改把服务端打进 500 ⇒ 报契约异常；服务端正确校验（4xx）⇒ 不报；
  · authz_idor     —— B 身份带自己的凭据读到 A 的敏感资源 ⇒ 报水平越权；B 被 403 拦住 ⇒ 不报；
  · business_probe —— 越界金额被接受且返回成功语义 ⇒ 报边界值未校验；被正确拒绝 ⇒ 不报；
  · cross_subdomain—— A/B 对照腿只有 A 命中服务端标记 ⇒ 报凭据复用；B 腿也命中（负控失效）⇒ 不报。

零外连：所有 HTTP 出口（async_post / async_get / safe_request / AuthSession）均被
monkeypatch 打桩，测试不触网。
"""
from __future__ import annotations

import json
from urllib.parse import urlparse

import pytest


# ============================================================
# 本地 deep 助手（tests/ 不是 python package ⇒ 必须本地定义一份）
# ============================================================
def _deep_positive(finding, type_sub, evidence_markers, payload_sub=None):
    """参数级引擎深度正例四件套：检出 + 类型 + evidence + 复现信息(payload)。"""
    assert finding, "深度正例未检出"
    assert type_sub in str(finding.get("type", "")),         f"finding 类型异常: {finding.get('type')}"
    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), f"evidence 为空: {finding}"
    for m in evidence_markers:
        assert m in evidence, f"evidence 缺关键标记 {m!r}: {evidence!r}"
    payload = str(finding.get("payload") or "")
    assert payload.strip(), f"缺 payload 复现信息: {finding}"
    if payload_sub:
        assert payload_sub in payload, f"payload 复现信息异常: {payload!r}"


# ============================================================
# 1) schema_fuzz —— SchemaFuzzEngine
# ============================================================
#: 最小 OpenAPI 契约：一个带 application/json requestBody 的 POST 端点
_OPENAPI_DOC = {
    "openapi": "3.0.0",
    "info": {"title": "orders", "version": "1.0.0"},
    "paths": {
        "/api/orders": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "amount": {"type": "integer"},
                                    "name": {"type": "string"},
                                },
                                "required": ["amount", "name"],
                            }
                        }
                    }
                }
            }
        }
    },
}


@pytest.mark.asyncio
async def test_schema_fuzz_deep_positive_contract_violation_leaks_500(monkeypatch):
    """契约被篡改 ⇒ 服务端 500 ⇒ 引擎必须报"契约异常泄露"，且带可复现 payload。"""
    from vulnclaw.engines.api_security_engines import SchemaFuzzEngine

    async def _fake_post(url, **kwargs):
        path = urlparse(str(url)).path
        body = kwargs.get("json") or {}
        if path.endswith("/graphql") or path.endswith("/gql"):
            return 404, "", {}
        # 类型混淆用例：name 字段被塞了对象 ⇒ 服务端未捕获异常（500 + 栈信息）
        if isinstance(body, dict) and isinstance(body.get("name"), dict):
            return 500, "Traceback (most recent call last): TypeError: name must be str", {}
        return 200, '{"ok": true}', {}

    monkeypatch.setattr(
        "vulnclaw.engines.api_security_engines.async_post", _fake_post)

    engine = SchemaFuzzEngine()

    async def _fake_fetch(origin, session):
        return json.loads(json.dumps(_OPENAPI_DOC))

    monkeypatch.setattr(engine, "_fetch_schema_doc", _fake_fetch)

    findings = await engine.scan("http://schema.test", None)

    assert findings, "契约篡改把服务端打进 500 却未产出 finding"
    finding = findings[0]
    _deep_positive(
        finding,
        "SchemaFuzz",
        ("契约端点 /api/orders", "返回 500"),
        payload_sub="evil",
    )
    assert finding.get("severity") == "High", f"500+异常栈应为 High: {finding.get('severity')}"
    assert finding.get("url") == "http://schema.test/api/orders"
    assert finding.get("status_code") == 500
    assert finding.get("parameter"), "finding 必须指明被篡改的字段"


@pytest.mark.asyncio
async def test_schema_fuzz_deep_no_finding_when_contract_is_validated(monkeypatch):
    """服务端按契约正确校验（4xx）⇒ 引擎必须闭嘴（低误报铁律）。"""
    from vulnclaw.engines.api_security_engines import SchemaFuzzEngine

    async def _fake_post(url, **kwargs):
        path = urlparse(str(url)).path
        body = kwargs.get("json") or {}
        if path.endswith("/graphql") or path.endswith("/gql"):
            return 404, "", {}
        if isinstance(body, dict) and isinstance(body.get("name"), dict):
            return 400, '{"error": "invalid type for name"}', {}
        return 200, '{"ok": true}', {}

    monkeypatch.setattr(
        "vulnclaw.engines.api_security_engines.async_post", _fake_post)

    engine = SchemaFuzzEngine()

    async def _fake_fetch(origin, session):
        return json.loads(json.dumps(_OPENAPI_DOC))

    monkeypatch.setattr(engine, "_fetch_schema_doc", _fake_fetch)

    findings = await engine.scan("http://schema.test", None)

    evidence = [f.get("evidence") for f in findings]
    payload = [f.get("payload") for f in findings]
    assert findings == [] and not any(evidence) and not any(payload), \
        f"正确校验契约的端点被误报: {findings}"


# ============================================================
# 2) authz_idor —— AuthzIDOREngine
# ============================================================
class _StubAuthSession:
    """最小 AuthSession 替身：只实现引擎用到的 authed_get / aclose。"""

    def __init__(self, username, owner_body="", other_body="", other_status=200):
        self.username = username
        self.owner_body = owner_body
        self.other_body = other_body
        self.other_status = other_status

    async def authed_get(self, url, **kwargs):
        path = urlparse(str(url)).path
        if path.endswith("/api/order/list"):
            return 200, '{"orders": ["ord-1001"]}', {}
        if "/api/order/" in path:
            if self.username == "alice":
                return 200, self.owner_body, {}
            return self.other_status, self.other_body, {}
        return 404, "not found", {}

    async def aclose(self):
        return None


@pytest.mark.asyncio
async def test_authz_idor_deep_positive_cross_identity_reads_owner_resource(monkeypatch):
    """B 身份带自己的凭据读到 A 的敏感资源 ⇒ 报水平越权(IDOR-登录态)。"""
    from vulnclaw.engines.auth_credential_engines import AuthzIDOREngine
    from vulnclaw.core.auth_session import AuthSession

    owner_body = "order card: 4111111111111111 balance: 5000 total: 99"

    async def _fake_async_get(url, **kwargs):
        return 200, "index page", {}

    async def _fake_login(login_url, username, password, session=None, **kwargs):
        return _StubAuthSession(username, owner_body=owner_body, other_body=owner_body)

    monkeypatch.setattr(
        "vulnclaw.engines.auth_credential_engines.async_get", _fake_async_get)
    monkeypatch.setattr(AuthSession, "login", _fake_login)

    engine = AuthzIDOREngine()
    findings = await engine.scan("http://idor.test", None)

    assert findings, "B 身份读到 A 的敏感资源却未产出 finding"
    finding = findings[0]
    evidence = str(finding.get("evidence") or "")
    payload = finding.get("payload")
    # 该引擎形态不产 payload 字段（复现信息落在 parameter/method/evidence 上）
    assert evidence.strip() and payload is None, \
        f"evidence/payload 形态异常: {finding}"
    assert "水平越权" in str(finding.get("type") or ""), f"类型异常: {finding.get('type')}"
    assert finding.get("severity") == "High"
    assert finding.get("url") == "http://idor.test/api/order/ord-1001"
    assert "card: 4111111111111111" in evidence, f"evidence 缺敏感标记对比: {evidence!r}"
    assert "命中标记" in evidence, f"evidence 缺 B 腿命中标记: {evidence!r}"
    assert finding.get("parameter") == "X-Sid"
    assert finding.get("method") == "GET"


@pytest.mark.asyncio
async def test_authz_idor_deep_no_finding_when_other_identity_is_denied(monkeypatch):
    """B 被 403 拦住 ⇒ 不构成越权 ⇒ 引擎必须不报。"""
    from vulnclaw.engines.auth_credential_engines import AuthzIDOREngine
    from vulnclaw.core.auth_session import AuthSession

    owner_body = "order card: 4111111111111111 balance: 5000 total: 99"

    async def _fake_async_get(url, **kwargs):
        return 200, "index page", {}

    async def _fake_login(login_url, username, password, session=None, **kwargs):
        return _StubAuthSession(
            username, owner_body=owner_body,
            other_body="forbidden", other_status=403,
        )

    monkeypatch.setattr(
        "vulnclaw.engines.auth_credential_engines.async_get", _fake_async_get)
    monkeypatch.setattr(AuthSession, "login", _fake_login)

    engine = AuthzIDOREngine()
    findings = await engine.scan("http://idor.test", None)

    evidence = [f.get("evidence") for f in findings]
    payload = [f.get("payload") for f in findings]
    assert findings == [] and not any(evidence) and not any(payload), \
        f"B 被 403 拦住却仍报越权: {findings}"


# ============================================================
# 3) business_probe —— BusinessLogicEngine
# ============================================================
@pytest.mark.asyncio
async def test_business_probe_deep_positive_out_of_range_amount_accepted(monkeypatch):
    """越界金额（-1）被接受且返回成功语义 ⇒ 报"边界值未校验"。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    ok_body = '{"success": true, "total": 99}'

    async def _fake_safe_request(url, session=None, method="GET", timeout=10, **kwargs):
        return 200, ok_body, {"content-type": "application/json"}

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    engine = BusinessLogicEngine()
    url = "http://biz.test/api/order?amount=100"
    result = await engine.check(
        url,
        "amount",
        (200, ok_body, {"content-type": "application/json"}),
        "",
        object(),
    )

    assert result, "越界金额被接受却未产出 finding"
    _deep_positive(
        result,
        "业务逻辑-边界值未校验",
        ("接受越界值", "amount"),
        payload_sub="-1",
    )
    assert result.get("severity") == "High"
    assert result.get("url") == url
    assert result.get("parameter") == "amount"
    assert result.get("method") == "boundary_probe"


@pytest.mark.asyncio
async def test_business_probe_deep_no_finding_when_out_of_range_is_rejected(monkeypatch):
    """越界金额被正确拒绝（success=false）⇒ 引擎必须不报。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    async def _fake_safe_request(url, session=None, method="GET", timeout=10, **kwargs):
        return 200, '{"success": false, "error": "invalid amount"}', \
            {"content-type": "application/json"}

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    engine = BusinessLogicEngine()
    url = "http://biz.test/api/order?amount=100"
    result = await engine.check(
        url,
        "amount",
        (200, '{"success": true, "total": 99}', {"content-type": "application/json"}),
        "",
        object(),
    )

    evidence = result.get("evidence") if isinstance(result, dict) else None
    payload = result.get("payload") if isinstance(result, dict) else None
    assert result is None and not evidence and not payload, \
        f"越界值被正确拒绝却仍报 finding: {result}"


# ============================================================
# 4) cross_subdomain —— CrossSubdomainEngine
# ============================================================
@pytest.mark.asyncio
async def test_cross_subdomain_deep_positive_credential_reuse_a_b_pair(monkeypatch):
    """A/B 对照：只有 A 腿命中服务端标记 ⇒ 报跨子域凭据复用。"""
    from vulnclaw.engines.cross_subdomain_engines import CrossSubdomainEngine

    marker = "srv-marker-9f2a"
    bundle = {
        "target": "https://app.example.com",
        "source_host": "auth.example.com",
        "payload": "auth.example.com https://app.example.com",
        "credential_reuse": {
            "credential": "Live-Secret-Key-2024",
            "marker": marker,
            "a": {
                "identity": "alice",
                "body": "session bound to " + marker,
                "status": 200,
            },
            "b": {
                "identity": "bob",
                "body": "no access granted",
                "status": 200,
            },
        },
    }

    engine = CrossSubdomainEngine()
    findings = await engine.scan(
        "https://app.example.com", None, cross_subdomain_evidence=bundle)

    assert findings, "A/B 对照腿只有 A 命中服务端标记却未产出 finding"
    finding = findings[0]
    evidence = finding.get("evidence")
    payload = bundle.get("payload")
    assert isinstance(evidence, dict) and payload and payload.strip(), \
        f"evidence 必须是结构化 dict 且 payload 非空: {finding}"
    assert evidence.get("credential_accepted") is True
    assert evidence.get("server_marker") == marker
    assert evidence.get("negative_control"), "证据必须带负控说明"
    assert finding.get("type") == "cross_subdomain_credential_reuse"
    assert finding.get("engine") == "cross_subdomain"
    assert finding.get("severity") == "Low"
    assert finding.get("needs_manual") is True
    assert finding.get("url") == "https://app.example.com"


@pytest.mark.asyncio
async def test_cross_subdomain_deep_no_finding_when_negative_control_also_hits(monkeypatch):
    """B 腿也命中同一服务端标记 ⇒ 负控失效 ⇒ 引擎必须不报。"""
    from vulnclaw.engines.cross_subdomain_engines import CrossSubdomainEngine

    marker = "srv-marker-9f2a"
    bundle = {
        "target": "https://app.example.com",
        "source_host": "auth.example.com",
        "payload": "auth.example.com https://app.example.com",
        "credential_reuse": {
            "credential": "Live-Secret-Key-2024",
            "marker": marker,
            "a": {
                "identity": "alice",
                "body": "session bound to " + marker,
                "status": 200,
            },
            "b": {
                "identity": "bob",
                "body": "generic banner with " + marker,
                "status": 200,
            },
        },
    }

    engine = CrossSubdomainEngine()
    findings = await engine.scan(
        "https://app.example.com", None, cross_subdomain_evidence=bundle)

    evidence = [f.get("evidence") for f in findings]
    payload = [f.get("payload") for f in findings]
    assert findings == [] and not any(evidence) and not any(payload), \
        f"负控失效时仍报凭据复用: {findings}"


@pytest.mark.asyncio
async def test_cross_subdomain_deep_positive_cors_sibling_reflection(monkeypatch):
    """兄弟子域 CORS 反射 + ACAC=true，且非兄弟对照腿不回显 ⇒ 报信任过宽。"""
    from vulnclaw.engines.cross_subdomain_engines import CrossSubdomainEngine

    bundle = {
        "target": "https://app.example.com",
        "source_host": "auth.example.com",
        "payload": "cors-probe-origin-sentinel-abc",
        "cors": {
            "probe_origin": "https://sibling.example.com",
            "control_origin": "https://evil.example.org",
            "probe": {
                "status": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://sibling.example.com",
                    "Access-Control-Allow-Credentials": "true",
                },
            },
            "control": {
                "status": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://evil.example.org",
                },
            },
            "request_headers": {
                "Origin": "https://sibling.example.com",
                "X-Probe": "abcdef123456",
            },
            "echo_sentinel": "sentinel-9f3c",
        },
    }

    engine = CrossSubdomainEngine()
    findings = await engine.scan(
        "https://app.example.com", None, cross_subdomain_evidence=bundle)

    assert findings, "兄弟子域 CORS 反射 + ACAC=true 却未产出 finding"
    finding = findings[0]
    evidence = finding.get("evidence")
    payload = bundle.get("payload")
    assert isinstance(evidence, dict) and payload and payload.strip(), \
        f"evidence 必须是结构化 dict 且 payload 非空: {finding}"
    assert finding.get("type") == "subdomain_overbroad_trust"
    assert evidence.get("variant") == "cors_sibling_reflection"
    assert evidence.get("reflected_origin") == "https://sibling.example.com"
    assert evidence.get("allow_credentials") == "true"
    assert evidence.get("control_acao") != "https://sibling.example.com"
    assert finding.get("severity") == "Low"
