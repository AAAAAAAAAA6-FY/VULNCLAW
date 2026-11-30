# -*- coding: utf-8 -*-
"""mobile_api 引擎的「差分证据」守卫（BOLA / 明文传输 / 弱认证令牌）。

为什么需要这个文件
------------------
旧实现把"URL 里的对象 ID +1 再请求一次，返回 200 就报越权"当成判定：
公共数据（任意 ID 都读到同一份目录）会被判成 High。本文件用 monkeypatch 驱动
**真实引擎**，每条判据都同时给正例与反向对照：

* 公共数据两端同形            -> 只允许 Info 级 mobile_object_id_enumerable
* 两个 ID 返回不同 owner 字段 -> 才允许 Critical/High 越权
* alg=none 的 JWT             -> 命中 jwt_alg_none
* http + 业务 JSON             -> 命中 http_transport
* https 正常业务 API           -> 不得报 http_transport / missing_hsts
* 令牌出现在 URL query         -> 命中 token_in_url 且证据里令牌被打码
* 移动端 UA 401 / 桌面 UA 200  -> 命中 mobile_ua_auth_bypass

另外守卫 finding 形状（rule_id / evidence<=400 / evidence_kinds）与规则库字段
（id / severity / remediation），防止"改了引擎忘了改规则库"。
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from vulnclaw.engines import mobile_engines
from vulnclaw.engines.mobile_engines import MobileAPIEngine

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "src" / "vulnclaw" / "rules" / "mobile_weak_auth.yaml"

HSTS = "max-age=31536000; includeSubDomains"


def _headers(json_body: bool = True, hsts: bool = True) -> dict:
    h = {"Content-Type": "application/json" if json_body else "text/plain"}
    if hsts:
        h["Strict-Transport-Security"] = HSTS
    return h


def _install(monkeypatch, handler):
    """把引擎模块级 async_get 换成本地假服务；返回记录到的 (url, headers)。"""
    calls: list = []

    async def fake_get(url, session=None, headers=None, timeout=None, no_retry=False, **kwargs):
        calls.append((url, dict(headers or {})))
        return handler(url, headers or {})

    monkeypatch.setattr(mobile_engines, "async_get", fake_get, raising=True)
    return calls


def _scan(target: str):
    return asyncio.run(MobileAPIEngine().scan(target, None))


def _by_rule(findings, rule_id: str):
    return [f for f in findings if f.get("rule_id") == rule_id]


def _assert_shape(findings):
    """每条 finding：rule_id 非空、evidence <=400、evidence_kinds 非空。"""
    assert findings, "本用例至少应产出 1 条 finding"
    for f in findings:
        assert f.get("rule_id"), f"finding 缺 rule_id: {f}"
        assert isinstance(f.get("evidence"), str) and f["evidence"], f"finding 缺 evidence: {f}"
        assert len(f["evidence"]) <= 400, f"evidence 超 400 字符（{len(f['evidence'])}）: {f}"
        kinds = f.get("evidence_kinds")
        assert isinstance(kinds, list) and kinds, f"finding 缺 evidence_kinds: {f}"


def _b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# ---------------------------------------------------------------------------
# 1. BOLA 反向对照：公共数据"任意 ID 同形" => 只出 Info 可枚举
# ---------------------------------------------------------------------------

PUBLIC_BODY = json.dumps(
    {"items": [{"id": 1, "name": "public-catalog", "price": 10}], "total": 1},
    ensure_ascii=False,
)


def test_public_data_same_shape_only_info_enumerable(monkeypatch):
    def handler(url, headers):
        path = urlparse(url).path
        if path in ("/api/users/1", "/api/users/2"):
            return (200, PUBLIC_BODY, _headers())
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("https://public.example.com/api")

    _assert_shape(findings)
    assert [f["type"] for f in findings] == ["mobile_object_id_enumerable"], findings
    assert [f["rule_id"] for f in findings] == ["object_id_enumerable"], findings
    assert findings[0]["severity"] == "Info", findings
    assert findings[0]["engine_confidence"] == "低", findings
    assert not _by_rule(findings, "object_id_access"), "公共数据同形被误判成越权（历史 FP 回归）"


# ---------------------------------------------------------------------------
# 2. BOLA 正例：两个 ID 的归属字段（owner_id / email）不同 => Critical
# ---------------------------------------------------------------------------

OWNER_A = json.dumps({"id": 1, "owner_id": 7, "email": "bob@example.com",
                      "order_ref": "A-1", "total": 99.5})
OWNER_B = json.dumps({"id": 2, "owner_id": 8, "email": "eve@example.com",
                      "order_ref": "B-2", "total": 12.0})


def test_different_owner_fields_prove_bola(monkeypatch):
    def handler(url, headers):
        path = urlparse(url).path
        if path == "/api/users/1":
            return (200, OWNER_A, _headers())
        if path == "/api/users/2":
            return (200, OWNER_B, _headers())
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("https://api.example.com/api")

    _assert_shape(findings)
    bola = _by_rule(findings, "object_id_access")
    assert len(bola) == 1, findings
    assert bola[0]["severity"] in ("Critical", "High"), bola
    assert bola[0]["severity"] == "Critical", "归属字段(owner_id/email)差异应升到 Critical"
    assert "owner_id" in bola[0]["evidence"], bola[0]["evidence"]
    assert "bob" in bola[0]["evidence"] and "eve" in bola[0]["evidence"], bola[0]["evidence"]
    assert bola[0]["pair"][0].endswith("/users/1") and bola[0]["pair"][1].endswith("/users/2")
    assert not _by_rule(findings, "mobile_object_id_enumerable"), "已证明越权时不应再退化成 Info"


# ---------------------------------------------------------------------------
# 3. 弱认证：alg=none 的 JWT
# ---------------------------------------------------------------------------

NONE_JWT = _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "1", "role": "admin"}) + "."


def test_jwt_alg_none_is_reported(monkeypatch):
    body = json.dumps({"token": NONE_JWT, "user": {"id": 1, "email": "a@b.c"}, "scope": "mobile"})

    def handler(url, headers):
        path = urlparse(url).path
        if path == "/api":
            return (200, body, _headers())
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("https://jwt.example.com/api")

    _assert_shape(findings)
    hits = _by_rule(findings, "jwt_alg_none")
    assert len(hits) == 1, findings
    assert hits[0]["severity"] == "High"
    assert "alg=none" in hits[0]["evidence"], hits[0]["evidence"]


# ---------------------------------------------------------------------------
# 4. 明文传输：http + 业务 JSON 命中；https 正常 API 不命中
# ---------------------------------------------------------------------------

PLAIN_BODY = json.dumps({"user_id": 1, "email": "a@example.com", "sku": "SKU-1", "price": 20})


def test_http_business_api_is_cleartext(monkeypatch):
    def handler(url, headers):
        if urlparse(url).path == "/api/catalog":
            return (200, PLAIN_BODY, _headers())
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("http://plain.example.com/api/catalog")

    _assert_shape(findings)
    hits = _by_rule(findings, "http_transport")
    assert len(hits) == 1, findings
    assert hits[0]["severity"] == "High"
    assert "明文传输" in hits[0]["evidence"], hits[0]["evidence"]
    assert not _by_rule(findings, "missing_hsts"), "http 端点不应报 HSTS 缺失"


def test_https_business_api_is_not_cleartext(monkeypatch):
    def handler(url, headers):
        if urlparse(url).path == "/api/catalog":
            return (200, PLAIN_BODY, _headers(hsts=True))
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("https://secure.example.com/api/catalog")

    assert not _by_rule(findings, "http_transport"), "https 正常 API 被误报成明文传输"
    assert not _by_rule(findings, "missing_hsts"), "响应带 HSTS 却报 HSTS 缺失"


# ---------------------------------------------------------------------------
# 5. 弱认证：令牌出现在 URL query（证据必须打码，不能二次泄露凭据）
# ---------------------------------------------------------------------------


def test_token_in_url_query_is_reported_and_masked(monkeypatch):
    def handler(url, headers):
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("https://api.example.com/api/users/1?access_token=SECRET_TOKEN_123")

    _assert_shape(findings)
    hits = _by_rule(findings, "token_in_url")
    assert len(hits) == 1, findings
    assert hits[0]["severity"] == "Medium"
    assert "access_token" in hits[0]["evidence"], hits[0]["evidence"]
    assert "SECRET_TOKEN_123" not in hits[0]["evidence"], "证据把明文令牌抄进去了"


# ---------------------------------------------------------------------------
# 6. 弱认证：移动端 UA 401 / 桌面 UA 200 => 认证依赖 UA
# ---------------------------------------------------------------------------


def test_mobile_ua_bypass_reported(monkeypatch):
    def handler(url, headers):
        path = urlparse(url).path
        ua = str((headers or {}).get("User-Agent") or "").lower()
        if path == "/api/user":
            if "vulnclaw-mobile" in ua:
                return (401, '{"error":"unauthorized"}', _headers())
            return (200, PLAIN_BODY, _headers())
        return (404, "not found", _headers(json_body=False))

    _install(monkeypatch, handler)
    findings = _scan("https://ua.example.com/api")

    _assert_shape(findings)
    hits = _by_rule(findings, "mobile_ua_auth_bypass")
    assert len(hits) == 1, findings
    assert hits[0]["severity"] == "Medium"
    assert "401" in hits[0]["evidence"], hits[0]["evidence"]


# ---------------------------------------------------------------------------
# 7. 规则库字段齐备（id / severity / remediation）+ 引擎引用的 id 都在库内
# ---------------------------------------------------------------------------

REQUIRED_RULE_IDS = {
    "anonymous_access",
    "token_in_url",
    "jwt_alg_none",
    "mobile_ua_auth_bypass",
    "http_transport",
    "missing_hsts",
    "object_id_access",
    "object_id_enumerable",
}


def test_rule_library_fields_are_complete():
    data = yaml.safe_load(RULES.read_text(encoding="utf-8")) or {}
    rules = data.get("mobile_weak_auth") or {}
    assert rules, "规则库根键 mobile_weak_auth 丢了"

    seen = set()
    for section, items in rules.items():
        assert items, f"{section} 为空"
        for item in items:
            rid = item.get("id")
            assert rid, f"{section} 里有规则缺 id: {item}"
            assert item.get("severity"), f"{rid} 缺 severity"
            assert item.get("remediation"), f"{rid} 缺 remediation"
            assert item.get("name"), f"{rid} 缺 name"
            seen.add(rid)

    missing = REQUIRED_RULE_IDS - seen
    assert not missing, f"规则库缺引擎会引用的 id: {sorted(missing)}"
