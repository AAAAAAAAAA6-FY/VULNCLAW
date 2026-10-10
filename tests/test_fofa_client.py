# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P0-4: FOFA 客户端单元测试（**全程 mock，不发任何真实请求**）。

覆盖：
1. 无凭据 → 干净跳过：不抛、返回空、日志给出明确 SKIPPED 原因（且不发请求）；
2. 有凭据（mock ``core.utils.async_get``）→ URL 拼装正确，**qbase64 真的是 base64**，
   返回体被正确解析（二维数组 → 资产字典 + 聚合字段），命中缓存不重复请求；
3. 业务报错 ``{"error": true, "errmsg": ...}`` → 不抛、记日志、返回空；
4. 401 / ScopeGuardError → 不抛、降级返回空；401 在本进程内停用（不重复请求）。

注：本仓库 asyncio_mode=strict ⇒ 每个 async 用例必须显式 ``@pytest.mark.asyncio``。
"""

import base64
import json
import logging

import pytest

import vulnclaw.core.utils as core_utils
from vulnclaw.config.settings import settings
from vulnclaw.core.http_client import ScopeGuardError
from vulnclaw.core.logger import logger as _project_logger
from vulnclaw.modules.intelligence.fofa_client import (
    FOFA_FIELDS,
    FOFA_SEARCH_API,
    FofaClient,
    domain_query,
    encode_query,
)

#: 项目 logger 名实测为 pentest_agent（root 默认 WARNING ⇒ 不显式抬级别的话
#: INFO 记录根本不进 caplog，「日志守卫」就成了永远绿的假守卫）。**常量引用，勿硬编码。**
PROJECT_LOGGER_NAME = _project_logger.name

QUERY = 'domain="example.com"'

_ASSET_ROWS = [
    ["https://a.example.com", "1.1.1.1", "443", "A 站", "a.example.com"],
    ["http://b.example.com", "2.2.2.2", "80", "B 站", "b.example.com"],
]
_OK_PAYLOAD = {"error": False, "size": 2, "page": 1, "results": _ASSET_ROWS}


def _install_get(monkeypatch, status=200, payload=None, text=None):
    """打桩 ``core.utils.async_get``（客户端在方法内 import ⇒ 桩模块属性即生效）。

    Returns:
        记录 ``(url, kwargs)`` 的列表，供断言 URL 拼装与调用参数。
    """
    calls = []

    async def _fake_get(url, **kwargs):
        calls.append((url, kwargs))
        body = text if text is not None else json.dumps(payload)
        return (status, body, {})

    monkeypatch.setattr(core_utils, "async_get", _fake_get)
    return calls


@pytest.fixture
def creds(monkeypatch):
    """注入假凭据：证明客户端确实从 settings 读 fofa_email / fofa_key。"""
    monkeypatch.setattr(settings, "fofa_email", "analyst@example.com")
    monkeypatch.setattr(settings, "fofa_key", "deadbeef" * 4)


# ============================================================
# 1. 无凭据：干净跳过
# ============================================================
@pytest.mark.asyncio
async def test_no_credentials_skips_cleanly(monkeypatch, caplog):
    """无 FOFA 凭据 ⇒ disabled、返回空 list、有明确 SKIPPED 原因，且**不发请求**。"""
    monkeypatch.setattr(settings, "fofa_email", "")
    monkeypatch.setattr(settings, "fofa_key", "")

    async def _must_not_be_called(*args, **kwargs):
        raise AssertionError("无凭据时不得发起任何网络请求")

    monkeypatch.setattr(core_utils, "async_get", _must_not_be_called)

    client = FofaClient()
    assert client.enabled is False

    with caplog.at_level(logging.INFO, logger=PROJECT_LOGGER_NAME):
        out = await client.search(QUERY)

    assert out == []
    msgs = [r.getMessage() for r in caplog.records]
    skipped = [m for m in msgs if "SKIPPED" in m and "FOFA_EMAIL" in m]
    assert skipped, f"无凭据却没有明确的 SKIPPED 原因日志: {msgs}"


@pytest.mark.asyncio
async def test_no_credentials_repeat_call_does_not_raise(monkeypatch):
    """重复调用同样不抛、不刷屏（原因不变只提示一次）。"""
    monkeypatch.setattr(settings, "fofa_email", "")
    monkeypatch.setattr(settings, "fofa_key", "")
    client = FofaClient()
    assert await client.search(QUERY) == []
    assert await client.search(QUERY) == []


def test_settings_are_the_credential_source(creds):
    """凭据来自 settings（死配置守卫要求的真实消费点）。"""
    client = FofaClient()
    assert client.email == "analyst@example.com"
    assert client.api_key == settings.fofa_key
    assert client.timeout == settings.intel_timeout
    assert client.enabled is True
    # 显式入参优先，便于单测/多账号场景
    override = FofaClient(email="x@y.z", api_key="k", timeout=3)
    assert (override.email, override.api_key, override.timeout) == ("x@y.z", "k", 3)


# ============================================================
# 2. 有凭据（mock）：URL / qbase64 / 结构解析
# ============================================================
def test_encode_query_is_real_base64():
    """qbase64 的语义：base64(查询语法)，可无损解回。"""
    encoded = encode_query(QUERY)
    assert base64.b64decode(encoded).decode("utf-8") == QUERY
    assert encode_query(QUERY) == base64.b64encode(QUERY.encode("utf-8")).decode("ascii")
    assert encode_query("  " + QUERY + "  ") == encode_query(QUERY)


def test_domain_query_syntax():
    """域名 → FOFA 查询语法（空域名返回空串，不发无意义查询）。"""
    assert domain_query("example.com") == QUERY
    assert domain_query(" example.com ") == QUERY
    assert domain_query("") == ""


@pytest.mark.asyncio
async def test_search_url_and_asset_parsing(creds, monkeypatch):
    """URL 拼装（含真 base64 的 qbase64）+ 返回结构解析。"""
    calls = _install_get(monkeypatch, payload=_OK_PAYLOAD)

    client = FofaClient()
    assets = await client.search(domain_query("example.com"))

    assert len(calls) == 1, "应只发一次请求"
    url, kwargs = calls[0]
    assert url.startswith(FOFA_SEARCH_API + "?"), url
    assert "email=analyst@example.com" in url
    assert f"key={settings.fofa_key}" in url
    assert "size=100" in url
    assert f"fields={FOFA_FIELDS}" in url
    assert kwargs.get("no_retry") is True
    assert kwargs.get("timeout") == settings.intel_timeout

    # 关键：qbase64 解回来必须等于原始查询语法（不是 URL 编码、不是明文字段名）
    raw_qbase64 = url.split("qbase64=", 1)[1].split("&", 1)[0]
    assert base64.b64decode(raw_qbase64).decode("utf-8") == QUERY

    assert len(assets) == 2
    first = assets[0]
    assert first["host"] == "https://a.example.com"
    assert first["ip"] == "1.1.1.1"
    assert first["port"] == "443"
    assert first["title"] == "A 站"
    assert first["domain"] == "a.example.com"

    # 聚合口径（供上层情报注入复用）
    normalized = FofaClient._normalize(_OK_PAYLOAD, QUERY)
    assert normalized["provider"] == "fofa"
    assert normalized["total"] == 2 and normalized["page"] == 1
    assert normalized["ports"] == [80, 443]
    assert normalized["ips"] == ["1.1.1.1", "2.2.2.2"]
    assert normalized["hosts"] == [
        "http://b.example.com",
        "https://a.example.com",
    ]


@pytest.mark.asyncio
async def test_normalize_tolerates_odd_rows(creds, monkeypatch):
    """对象数组 / 短行 / 全空行 / 噪声 ⇒ 不抛，只丢弃无效行。"""
    payload = {
        "error": False,
        "size": "3",  # 字符串形态的 total
        "results": [
            {"host": "https://c.example.com", "ip": "3.3.3.3", "port": "8080",
             "title": "", "domain": "c.example.com"},
            ["https://d.example.com"],          # 短行：缺列补空
            ["", "", "", "", ""],               # 全空行 ⇒ 丢弃
            None,                               # 非法行 ⇒ 丢弃
        ],
    }
    _install_get(monkeypatch, payload=payload)
    assets = await FofaClient().search(QUERY)
    assert [a["ip"] for a in assets] == ["3.3.3.3", ""]
    normalized = FofaClient._normalize(payload, QUERY)
    assert normalized["total"] == 3
    assert normalized["ports"] == [8080]


@pytest.mark.asyncio
async def test_search_caches_within_process(creds, monkeypatch):
    """同一 (query,size) 进程内命中缓存 ⇒ 不重复发请求。"""
    calls = _install_get(monkeypatch, payload=_OK_PAYLOAD)
    client = FofaClient()
    first = await client.search(QUERY)
    second = await client.search(QUERY)
    assert first == second and len(first) == 2
    assert len(calls) == 1, "命中缓存仍发了第二次请求"


# ============================================================
# 3. 业务报错 / HTTP 失败：不抛、记日志、返回空
# ============================================================
@pytest.mark.asyncio
async def test_api_error_returns_empty(creds, monkeypatch, caplog):
    """``{"error": true, "errmsg": ...}`` ⇒ 不抛、warning 记明原因、返回空。"""
    payload = {"error": True, "errmsg": "[-100] 账号未认证"}
    _install_get(monkeypatch, payload=payload)

    with caplog.at_level(logging.WARNING, logger=PROJECT_LOGGER_NAME):
        out = await FofaClient().search(QUERY)

    assert out == []
    msgs = [r.getMessage() for r in caplog.records]
    assert any("账号未认证" in m for m in msgs), msgs
    assert any(r.levelno == logging.WARNING for r in caplog.records), msgs


@pytest.mark.asyncio
async def test_invalid_json_and_non_200_do_not_raise(creds, monkeypatch):
    """非法 JSON / 5xx ⇒ 静默降级为空列表。"""
    _install_get(monkeypatch, text="<html>502 Bad Gateway</html>")
    assert await FofaClient().search(QUERY) == []

    _install_get(monkeypatch, status=500, text="")
    assert await FofaClient().search(QUERY) == []


@pytest.mark.asyncio
async def test_auth_failure_disables_client(creds, monkeypatch, caplog):
    """401 ⇒ warning + 本进程内停用，后续查询不再发请求。"""
    calls = _install_get(monkeypatch, status=401, text="")
    client = FofaClient()
    assert client.enabled is True

    with caplog.at_level(logging.WARNING, logger=PROJECT_LOGGER_NAME):
        assert await client.search(QUERY) == []

    assert client.enabled is False
    warns = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("401" in m for m in warns), warns

    assert await client.search(QUERY) == []
    assert len(calls) == 1, "停用后仍在重试请求"


@pytest.mark.asyncio
async def test_scope_guard_error_degrades(creds, monkeypatch, caplog):
    """allowed_scope 非空时 async_get 抛 ScopeGuardError ⇒ catch-all 兜住，不中断扫描。"""
    async def _raise_scope(url, **kwargs):
        raise ScopeGuardError("目标不在 ALLOWED_SCOPE 白名单内")

    monkeypatch.setattr(core_utils, "async_get", _raise_scope)

    with caplog.at_level(logging.DEBUG, logger=PROJECT_LOGGER_NAME):
        out = await FofaClient().search(QUERY)

    assert out == []
    assert any("降级跳过" in r.getMessage() for r in caplog.records)


# ============================================================
# 4. 第二落点：enrich_brief_with_intel 的 FOFA 支路
#    （只配 FOFA 时不得整体跳过；资产必须并入 recon_brief["intel"]）
# ============================================================
@pytest.mark.asyncio
async def test_enrich_brief_only_fofa_still_enriches(creds, monkeypatch):
    """只配 FOFA（Shodan/Censys 禁用）⇒ 仍继续补全，资产并入 brief["intel"]。

    反向证明：把 `enrich_brief_with_intel` 里的 FOFA 支路删掉 ⇒ 本用例
    KeyError（brief 里没有 intel["fofa"]）变红。
    """
    from vulnclaw.modules.intelligence import shodan_client as intel_mod

    monkeypatch.setattr(intel_mod.ShodanClient, "enabled", property(lambda self: False))
    monkeypatch.setattr(intel_mod.CensysClient, "enabled", property(lambda self: False))

    async def _fake_search(self, query, size=None):
        assert query == QUERY, "必须用 domain=... 语法查询"
        return [
            {"host": "https://a.example.com", "ip": "1.1.1.1", "port": "443",
             "title": "A 站", "domain": "a.example.com"},
            {"host": "http://b.example.com", "ip": "2.2.2.2", "port": "80",
             "title": "B 站", "domain": "b.example.com"},
        ]

    monkeypatch.setattr(FofaClient, "search", _fake_search)

    brief = await intel_mod.enrich_brief_with_intel(
        {"target": "example.com"}, domain="example.com"
    )

    intel = brief["intel"]
    assert intel["fofa"]["count"] == 2
    assert intel["fofa"]["query"] == QUERY
    assert intel["fofa"]["hosts"] == [
        "http://b.example.com", "https://a.example.com",
    ]
    assert intel["ports"] == [80, 443]
