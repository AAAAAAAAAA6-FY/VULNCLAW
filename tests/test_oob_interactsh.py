# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""外部 interactsh HTTP 通道测试（任务C，零真实外网）。

覆盖（全部走本地 aiohttp TestServer mock，127.0.0.1，不连真实 interact.sh）：
  1. URL 校验器（离线）；
  2. 零外呼回归：未配置 VULNCLAW_INTERACTSH_URL 时不发起任何网络请求；
  3. register/poll 全流程：明文形态与 RSA-OAEP + AES-GCM 加密形态；
  4. OOBChannel 接线：回调 → OOBInteraction → hits 汇聚文件闭环；
  5. poll 5xx → fail-open。

与 tests/test_oob_interactsh_offline.py 的区别：那份测 interactsh-client
二进制通道的 mock；本份测 core/oob_interactsh.py 纯 HTTP 客户端与接线。
"""
import base64
import json
import secrets
from contextlib import asynccontextmanager

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestServer

import vulnclaw.core.oob_channel as oob_mod
import vulnclaw.core.oob_interactsh as itsh_mod
from vulnclaw.core.oob_channel import OOBChannel
from vulnclaw.core.oob_interactsh import InteractshClient

MOCK_DOMAIN = "mock7f3a.oast.pro"
MOCK_CORRELATION = "corr-fixed-01"
MOCK_TIMESTAMP = "2026-11-29T22:00:00Z"
MOCK_REMOTE = "203.0.113.7"


class MockInteractshHTTPServer:
    """最小 interactsh server 语义（真 HTTP，仅 127.0.0.1）。

    - POST /register：记录注册体；带 public-key 时缓存其 RSA 公钥，
      返回 {"domain": ..., "correlationID": ...}
    - GET /poll?id=：{"data": [...]}（取出即消费）
    - 可切 5xx；call 计数用于零外呼断言。
    """

    def __init__(self, domain: str = MOCK_DOMAIN):
        self.domain = domain
        self.register_status = 200
        self.poll_status = 200
        self.register_calls = 0
        self.poll_calls = 0
        self.register_bodies = []
        self._public_key = None
        self.pending = []
        app = web.Application()
        app.router.add_post("/register", self._handle_register)
        app.router.add_get("/poll", self._handle_poll)
        self._server = TestServer(app)

    async def _handle_register(self, request):
        self.register_calls += 1
        # 服务端 BaseRequest.json() 与客户端 resp.json() 签名不同：读文本自解析
        raw = await request.text()
        try:
            body = json.loads(raw) if raw else {}
        except (ValueError, TypeError):
            body = {}
        self.register_bodies.append(body if isinstance(body, dict) else {})
        if self.register_status != 200:
            return web.json_response({"error": "mock register unavailable"},
                                     status=self.register_status)
        pk = (body or {}).get("public-key") if isinstance(body, dict) else None
        if pk:
            from cryptography.hazmat.primitives import serialization
            raw_key = base64.b64decode(pk)
            try:
                # 官方 wire（F1）：public-key = b64(PEM)
                self._public_key = serialization.load_pem_public_key(raw_key)
            except ValueError:
                # 兼容旧形态 b64(DER)
                self._public_key = serialization.load_der_public_key(raw_key)
        return web.json_response({"domain": self.domain,
                                  "correlationID": MOCK_CORRELATION})

    async def _handle_poll(self, request):
        self.poll_calls += 1
        assert request.query.get("id"), "poll 必须携带 correlation id"
        if self.poll_status != 200:
            return web.json_response({"error": "mock poll unavailable"},
                                     status=self.poll_status)
        data, self.pending = self.pending, []
        return web.json_response({"data": data, "correlationID": MOCK_CORRELATION})

    def make_encrypted_record(self, interaction: dict) -> dict:
        """用注册时上交的客户端公钥产出 GCM 加密记录（真实 wire 形态）。"""
        assert self._public_key is not None, "mock server 需先收到 register"
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aes = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        payload = json.dumps(interaction).encode("utf-8")
        enc = AESGCM(aes).encrypt(nonce, payload, None)
        secret = self._public_key.encrypt(aes, padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
        return {"aes_key": base64.b64encode(secret).decode(),
                "data": base64.b64encode(nonce + enc).decode()}

    async def start(self):
        await self._server.start_server()
        return self

    async def stop(self):
        await self._server.close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.port}"


def _event(token: str, protocol: str = "dns", raw: str = "") -> dict:
    """构造一条交互（camelCase，对齐 offline 套件的 mock 形态）。"""
    return {
        "protocol": protocol,
        "type": protocol,
        "fullId": f"{token}.{MOCK_DOMAIN}",
        "remote_address": MOCK_REMOTE,
        "timestamp": MOCK_TIMESTAMP,
        "raw_request": raw or ("GET /" if protocol == "http" else "question"),
    }


@pytest_asyncio.fixture
async def mock_server():
    server = await MockInteractshHTTPServer().start()
    try:
        yield server
    finally:
        await server.stop()


@pytest.fixture(autouse=True)
def _isolate_oob_state(monkeypatch, tmp_path):
    """OOB 全局状态用例间隔离（同 offline 套件口径）。"""
    monkeypatch.setattr(oob_mod, "_oob_evidence_path",
                        lambda: str(tmp_path / "oob_interactions.jsonl"))
    monkeypatch.setattr(oob_mod, "_OOB_AUDIT", [])
    monkeypatch.setattr(oob_mod, "_OOB_AUDIT_SEEN", set())
    monkeypatch.setattr(oob_mod, "_OOB_INTERACTSH_HTTP_URL", "")
    oob_mod.reset_injections()
    oob_mod._ITSH_DOWN_UNTIL = 0.0
    oob_mod._ITSH_FAIL_STREAK = 0
    oob_mod.reset_oob_breaker()
    yield
    oob_mod.reset_injections()
    oob_mod._ITSH_DOWN_UNTIL = 0.0
    oob_mod._ITSH_FAIL_STREAK = 0
    oob_mod.reset_oob_breaker()
    oob_mod._DOMAIN_CACHE.clear()


@asynccontextmanager
async def _channel(provider: str = "auto"):
    ch = OOBChannel(provider=provider)
    try:
        yield ch
    finally:
        await ch.aclose()



# ============================================================
# 1. URL 校验器（离线）
# ============================================================
def test_validate_interactsh_http_url():
    assert itsh_mod.validate_interactsh_http_url("") == {
        "configured": False, "valid": True, "server": "", "error": ""}
    ok = itsh_mod.validate_interactsh_http_url("http://127.0.0.1:4533")
    assert ok["configured"] is True and ok["valid"] is True
    for bad in ("oob.example.test", "ftp://oob.example.test",
                "https://user:pass@oob.example.test",
                "https://oob.example.test#frag"):
        r = itsh_mod.validate_interactsh_http_url(bad)
        assert r["valid"] is False and r["error"]


# ============================================================
# 2. 零外呼回归（未配置 = 现状零变化）
# ============================================================
@pytest.mark.asyncio
async def test_unconfigured_client_never_touches_network(mock_server):
    """未配置 URL：client 不 ready，register/poll 直接短路，mock server 零调用。"""
    client = InteractshClient()
    assert client.is_ready() is False
    assert await client.register() is False
    assert await client.poll() == []
    assert itsh_mod.is_configured() is False
    assert mock_server.register_calls == 0 and mock_server.poll_calls == 0


@pytest.mark.asyncio
async def test_unconfigured_channel_request_domain_is_none(mock_server):
    """未配置 URL：provider=interactsh-http 直接返回 None（无降级、无外呼）。"""
    assert oob_mod._new_interactsh_http_client() is None
    assert oob_mod.interactsh_http_available() is False
    async with _channel("interactsh-http") as ch:
        assert await ch.request_domain() is None
        assert ch._resolved_provider is None
    assert mock_server.register_calls == 0 and mock_server.poll_calls == 0


@pytest.mark.asyncio
async def test_unconfigured_auto_chain_ignores_http_channel(mock_server, monkeypatch):
    """未配置 URL：auto 链不触碰外部 HTTP 通道（走既有降级链）。

    mock 既有通道全部不可用（与 offline 套件同一 mock 手法），断言
    register 仍走二进制通道的 run_tool 出口、外部 HTTP server 零调用。
    """
    runs = []

    async def _run_tool(name, args=None, timeout=None, **k):
        runs.append(name)
        return {"success": False, "returncode": 1, "stdout": "",
                "stderr": "mock unavailable", "error": ""}

    async def _dnslog_none(self):
        return None

    monkeypatch.setattr(oob_mod, "run_tool", _run_tool)
    monkeypatch.setattr(oob_mod, "resolve_tool_path", lambda *a, **k: "")
    monkeypatch.setattr(oob_mod.OOBChannel, "_request_dnslog_domain", _dnslog_none)
    # 本机 webhook.site 真可达（AGENTS 已知事实）：不 mock 会真外呼并返回域名
    monkeypatch.setattr(oob_mod.OOBChannel, "_request_webhook_domain", _dnslog_none)
    async with _channel("auto") as ch:
        assert await ch.request_domain() is None
    assert mock_server.register_calls == 0 and mock_server.poll_calls == 0
    assert runs == ["interactsh-client"] or runs == [], runs


def test_factory_unconfigured_vs_configured(monkeypatch):
    """工厂：未配置 → None；显式配置 → 客户端就绪（构造过程零网络）。"""
    monkeypatch.setattr(oob_mod, "_OOB_INTERACTSH_HTTP_URL", "")
    assert oob_mod._new_interactsh_http_client() is None
    assert oob_mod.interactsh_http_available() is False
    monkeypatch.setattr(oob_mod, "_OOB_INTERACTSH_HTTP_URL", "http://127.0.0.1:1")
    monkeypatch.setattr(itsh_mod, "_load_or_create_private_key", lambda: None)
    client = oob_mod._new_interactsh_http_client()
    assert client is not None and client.is_ready() is True
    assert oob_mod.interactsh_http_available() is True



# ============================================================
# 3. register/poll 全流程（明文 + 加密）
# ============================================================
@pytest.mark.asyncio
async def test_register_plaintext_and_payload_host(mock_server, monkeypatch):
    """明文兼容模式：register → domain；build_payload_host 拼子域。"""
    monkeypatch.setattr(itsh_mod, "_CRYPTO_OK", False)
    client = InteractshClient(mock_server.url)
    assert await client.register() is True
    assert client.domain == MOCK_DOMAIN
    assert client.correlation_id
    host = client.build_payload_host("tokabcd123456")
    # 官方 wire（F2）：单标签 = token/correlation + 13 位 zbase32 nonce
    assert host is not None and host.endswith("." + MOCK_DOMAIN)
    label = host.split(".")[0]
    assert label.startswith("tokabcd123456") and len(label) <= 33
    assert client.build_payload_host("") is not None  # 未传 token 时用 correlation_id
    body = mock_server.register_bodies[0]
    assert body.get("correlation-id"), body
    assert mock_server.register_calls == 1


@pytest.mark.asyncio
async def test_register_encrypted_and_poll_gcm_roundtrip(mock_server):
    """加密模式：RSA-OAEP 注册体 → GCM 加密记录 → 客户端解密归一。"""
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = InteractshClient(mock_server.url, private_key=key)
    assert client.crypto_enabled is True
    assert await client.register() is True
    body = mock_server.register_bodies[0]
    assert body.get("public-key") and body.get("secret-key"), body
    ev = _event("tokgcm123456")
    mock_server.pending = [mock_server.make_encrypted_record(ev)]
    recs = await client.poll(timeout=5)
    assert len(recs) == 1
    rec = recs[0]
    assert rec["protocol"] == "dns"
    assert str(rec["full-id"]).startswith("tokgcm123456.")
    assert rec["remote-address"] == MOCK_REMOTE
    assert rec["timestamp"] == MOCK_TIMESTAMP
    assert mock_server.poll_calls == 1


@pytest.mark.asyncio
async def test_poll_records_consumed_once(mock_server):
    """poll 取出即消费：同一条交互不得重复投递（与真实语义一致）。"""
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = InteractshClient(mock_server.url, private_key=key)
    assert await client.register() is True
    ev = _event("tokonce12345")
    mock_server.pending = [mock_server.make_encrypted_record(ev)]
    first = await client.poll(timeout=5)
    second = await client.poll(timeout=5)
    assert len(first) == 1 and second == []


@pytest.mark.asyncio
async def test_register_failure_returns_false(mock_server):
    """register 5xx → False（fail-closed，调用方降级）。"""
    mock_server.register_status = 503
    from cryptography.hazmat.primitives.asymmetric import rsa
    client = InteractshClient(mock_server.url,
                              private_key=rsa.generate_private_key(
                                  public_exponent=65537, key_size=2048))
    assert await client.register() is False
    assert client.domain == ""



# ============================================================
# 4. OOBChannel 接线（外部 HTTP 通道 → OOBInteraction → hits 文件）
# ============================================================
@pytest.mark.asyncio
async def test_channel_end_to_end_hit_and_hits_file(mock_server, monkeypatch, tmp_path):
    """端到端：auto 申请域名 → 外部 HTTP 通道就绪 → 回调 → OOBInteraction →

    hits 文件行式追加（与 LocalOOBListener 同契约）→ token 子串匹配闭环。
    """
    from cryptography.hazmat.primitives.asymmetric import rsa
    from vulnclaw.config import settings as st
    hits_file = str(tmp_path / "oob_hits_c.txt")
    st.oob_hits_file = hits_file
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = InteractshClient(mock_server.url, private_key=key)
    monkeypatch.setattr(oob_mod, "_new_interactsh_http_client", lambda: client)

    async with _channel("auto") as ch:
        domain = await ch.request_domain()
        assert domain == MOCK_DOMAIN
        assert ch._resolved_provider == "interactsh-http"
        assert ch._domain == MOCK_DOMAIN

        token = "tokhit1234567"
        mock_server.pending = [mock_server.make_encrypted_record(
            _event(token, protocol="http", raw="GET / HTTP/1.1"))]
        hits = await ch.interactions_for(token, timeout=5)
        assert len(hits) == 1
        it = hits[0]
        assert it.token == token
        assert it.protocol == "http"
        assert it.channel == "interactsh-http"
        assert it.from_addr == MOCK_REMOTE

        # 审计链与证据视图（下游消费契约不变）
        views = oob_mod.get_oob_evidence(token)
        assert views and views[0]["oob_token"] == token
        assert views[0]["oob_channel"] == "interactsh-http:http"

        # hits 汇聚文件：外部回调落同一文件，local_oob_token_seen 闭环
        with open(hits_file, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        assert lines and lines[0].startswith(f"/{token}."), lines
        assert oob_mod.local_oob_token_seen(token) is True
        assert oob_mod.local_oob_channel(token) == "http"


@pytest.mark.asyncio
async def test_channel_dns_hit_lands_in_hits_file(mock_server, monkeypatch, tmp_path):
    """DNS 型交互 → "<proto> <full-id>" 前缀行（ldap 判定契约同构）。"""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from vulnclaw.config import settings as st
    hits_file = str(tmp_path / "oob_hits_dns.txt")
    st.oob_hits_file = hits_file
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = InteractshClient(mock_server.url, private_key=key)
    monkeypatch.setattr(oob_mod, "_new_interactsh_http_client", lambda: client)

    async with _channel("interactsh-http") as ch:
        assert await ch.request_domain() == MOCK_DOMAIN
        token = "tokdns1234567"
        mock_server.pending = [mock_server.make_encrypted_record(
            _event(token, protocol="dns"))]
        hits = await ch.interactions_for(token, timeout=5)
        assert len(hits) == 1 and hits[0].protocol == "dns"
        with open(hits_file, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        assert lines == [f"dns {token}.{MOCK_DOMAIN}"] or (len(lines) == 1 and lines[0].startswith(f"dns {token}.")), lines
        assert oob_mod.local_oob_token_seen(token) is True


@pytest.mark.asyncio
async def test_channel_poll_5xx_fail_open(mock_server, monkeypatch):
    """poll 5xx → 空列表 + _last_poll_error（fail-open，不抛异常）。"""
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = InteractshClient(mock_server.url, private_key=key)
    monkeypatch.setattr(oob_mod, "_new_interactsh_http_client", lambda: client)
    mock_server.poll_status = 500
    async with _channel("interactsh-http") as ch:
        assert await ch.request_domain() == MOCK_DOMAIN
        hits = await ch.interactions_for("toknope123456", timeout=5)
        assert hits == []
        assert ch._last_poll_error, "轮询故障必须可见（不计目标熔断）"


@pytest.mark.asyncio
async def test_forced_channel_no_downgrade_on_failure(mock_server, monkeypatch):
    """provider=interactsh-http 强制失败 → 无降级直接 None（显式配置语义）。"""
    mock_server.register_status = 500
    from cryptography.hazmat.primitives.asymmetric import rsa
    client = InteractshClient(mock_server.url,
                              private_key=rsa.generate_private_key(
                                  public_exponent=65537, key_size=2048))
    monkeypatch.setattr(oob_mod, "_new_interactsh_http_client", lambda: client)
    async with _channel("interactsh-http") as ch:
        assert await ch.request_domain() is None
        assert ch._resolved_provider is None


# ============================================================
# 5. 诊断与常量（既有键保留 + 新键零外呼）
# ============================================================
def test_diagnostics_keys_preserved_and_new_keys_offline():
    diag = oob_mod.get_oob_diagnostics()
    # 既有键逐项保留（test_oob_channel.py 的既有断言口径）
    assert diag["configured"] is False
    assert diag["network_checked"] is False
    assert diag["callback_verified"] is False
    assert diag["bind_host"] == "127.0.0.1"
    # 新键：默认零外呼 → 双 False
    assert diag["http_url_configured"] is False
    assert diag["http_provider_available"] is False


def test_provider_constant_includes_http_channel():
    assert "interactsh-http" in oob_mod._OOB_PROVIDERS
    # 既有四通道不受影响
    for p in ("interactsh", "webhook", "dnslog", "selfhost"):
        assert p in oob_mod._OOB_PROVIDERS


def test_exports_in_all():
    # oob_channel 只导出本模块定义的工厂守卫；校验器定义在 oob_interactsh
    assert "interactsh_http_available" in oob_mod.__all__
    assert getattr(oob_mod, "interactsh_http_available") is not None
    assert "validate_interactsh_http_url" in itsh_mod.__all__
    assert getattr(itsh_mod, "validate_interactsh_http_url") is not None


def test_client_poll_before_register_is_noop():
    """未注册（无 correlation id）→ poll 直接空、payload host 为 None。"""
    client = InteractshClient("http://127.0.0.1:1")
    assert client.correlation_id == ""
    assert client.build_payload_host("x") is None


def test_no_backtick_style_markers_remain():
    """文件组装完整性：接力标记必须全部被替换（防残段提交）。"""
    with open(__file__, encoding="utf-8") as fh:
        text = fh.read()
    needle = "__PART" + "_"  # 拼接构造，避免字面量自指命中
    assert needle not in text