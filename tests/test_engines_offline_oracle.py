# -*- coding: utf-8 -*-
"""「fixture 原理上驱动不了」的引擎 —— 离线 oracle 单元测试（2026-09-16）。

背景：fixture 健康检查（scripts/fixture_health_check.py）拉出 48 个假正例，
其中 26 个已通过 fixture/harness 能力修复；本文件覆盖剩余部分——它们的判定
依赖 fixture 无法表达的东西，逐一用 monkeypatch 桩掉外部依赖，在**零网络**
前提下验证引擎判据真实成立：

  - DnsSecurityEngine / dns_rebinding   → 桩 dns.resolver.resolve / _resolve_a
  - SymbolicLogicEngine                 → 直接传 IR（recon_brief.business_ir）
  - SequenceChainEngine.run_sequence    → 桩模块级 async_get/async_post
  - MetamorphicEngine.probe_*           → 桩 HTTP + settings 状态变更授权开关
  - TlsSecurityEngine                   → 桩 _handshake / _probe_protocol_support

与 fixture 互补：fixture 验证"声明的能力可被驱动"，本文件验证"引擎判据在
受控输入下确实成立"。
"""
from __future__ import annotations

import asyncio
import types
from typing import Dict



def _run(coro):
    return asyncio.run(coro)


# ============================================================
# DnsSecurityEngine —— 桩 dns.resolver.resolve（按 (name, rdtype) 分支）
# ============================================================
class _TXTRecord:
    """模拟 dnspython TXT rdata：`.strings` 为 bytes 列表。"""

    def __init__(self, text: str) -> None:
        self.strings = [text.encode("utf-8")]


class TestDnsSecurity:
    """SPF 缺失 / DNSSEC 未启用（fixture 的两个正例语义）。"""

    def _make_engine(self, monkeypatch, txt: Dict[str, str], no_ds: bool):
        import dns.resolver

        import vulnclaw.engines.net_engines as net_mod
        from vulnclaw.engines.net_engines import DnsSecurityEngine

        def fake_resolve(name, rdtype="A", lifetime=None):
            rdtype = str(rdtype).upper()
            if rdtype == "DS":
                if no_ds:
                    raise dns.resolver.NoAnswer()
                raise dns.resolver.NoAnswer()
            if rdtype == "TXT" and str(name) in txt:
                return [_TXTRecord(txt[str(name)])]
            raise dns.resolver.NoAnswer()

        monkeypatch.setattr(net_mod.dns.resolver, "resolve", fake_resolve)
        return DnsSecurityEngine()

    def test_spf_missing_detected(self, monkeypatch):
        eng = self._make_engine(monkeypatch, {"example.com": "no v=spf1 record"}, no_ds=False)
        found = _run(eng.scan("https://mail.example.com/", None))
        assert found, "SPF 缺失应检出"
        assert any("spf" in str(f).lower() for f in found), found

    def test_dnssec_missing_detected(self, monkeypatch):
        eng = self._make_engine(monkeypatch, {}, no_ds=True)
        found = _run(eng.scan("https://www.example.com/", None))
        assert found, "DNSSEC 缺失应检出"
        assert any("dnssec" in str(f).lower() for f in found), found


# ============================================================
# SymbolicLogicEngine —— 直接喂 IR（dry-run，零网络）
# ============================================================
class TestSymbolicLogic:
    """IR 驱动：无 IR → fail-closed；带值域参数 → solver 证明目标可满足。"""

    def _ir(self, param: str, domain: Dict) -> Dict:
        return {
            "unit_price": 10,
            "endpoints": [
                {
                    "id": "e1",
                    "path": "/order",
                    "method": "GET",
                    "params": [{"name": param, "domain": domain}],
                }
            ],
        }

    def _scan(self, ir):
        from vulnclaw.engines.symbolic_engine import SymbolicLogicEngine

        return _run(SymbolicLogicEngine().scan("http://127.0.0.1:8080", None, ir=ir))

    def test_no_ir_fail_closed(self):
        assert self._scan({}) == [], "无 IR 应 fail-closed"

    def test_quantity_overflow_solvable(self):
        found = self._scan(self._ir("quantity", {"kind": "int", "lo": 0, "hi": 9}))
        assert found, "数量越界目标应可满足"
        assert any("约束求解" in str(f.get("evidence", "")) for f in found), found

    def test_authz_escalation_solvable(self):
        found = self._scan(self._ir("role", {"kind": "enum", "values": [0, 1]}))
        assert found, "role 高权限取值目标应可满足"

    def test_amount_tamper_solvable(self):
        found = self._scan(self._ir("total", {"kind": "int", "lo": -100000, "hi": 100000}))
        assert found, "金额篡改目标应可满足"


# ============================================================
# SequenceChainEngine.run_sequence —— 桩模块级 async_get/async_post
# ============================================================
class TestSequenceChain:
    """多步业务链：末步由业务 oracle 裁决（成功信号 + 无失败信号）。"""

    def _patch_http(self, monkeypatch, routes: Dict[str, tuple]):
        import vulnclaw.engines.sequence_engines as seq_mod

        def _pick(url):
            for suffix, resp in routes.items():
                if suffix in str(url):
                    return resp
            return (404, "", {})

        async def fake_get(url, **kw):
            return _pick(url)

        async def fake_post(url, **kw):
            return _pick(url)

        monkeypatch.setattr(seq_mod, "async_get", fake_get)
        monkeypatch.setattr(seq_mod, "async_post", fake_post)

    def test_skip_guard_bypass(self, monkeypatch):
        self._patch_http(monkeypatch, {
            "/payflow/complete": (200, '{"ok":true,"order_id":"ORD20260915001"}', {}),
        })
        from vulnclaw.engines.sequence_engines import SequenceChainEngine

        found = _run(SequenceChainEngine().run_sequence(
            [{"url": "http://127.0.0.1:8080/payflow/complete?step=pay", "method": "GET"}]
        ))
        assert found, "末步被业务 oracle 接受应报（缺跨步骤校验）"
        assert "sequence" in str(found.get("type", "")).lower() or "多步" in str(found.get("title", "")), found

    def test_token_pwd_reset_chain(self, monkeypatch):
        self._patch_http(monkeypatch, {
            "/reset/request": (200, '{"ok":true,"token":"rs88213"}', {}),
            "/reset/confirm": (200, '{"ok":true,"message":"密码已更新","session":"RS-88213"}', {}),
        })
        from vulnclaw.engines.sequence_engines import SequenceChainEngine

        found = _run(SequenceChainEngine().run_sequence([
            {"url": "http://127.0.0.1:8080/reset/request", "method": "GET"},
            {"url": "http://127.0.0.1:8080/reset/confirm?step=finalize", "method": "GET"},
        ]))
        assert found, "改密链末步成功应报（一次性令牌未校验）"

    def test_order_enforced_not_reported(self, monkeypatch):
        self._patch_http(monkeypatch, {
            "/payflow/complete": (403, '{"error":"invalid sequence order"}', {}),
        })
        from vulnclaw.engines.sequence_engines import SequenceChainEngine

        found = _run(SequenceChainEngine().run_sequence(
            [{"url": "http://127.0.0.1:8080/payflow/complete?step=pay", "method": "GET"}]
        ))
        assert found is None, "服务端正确拒绝越序 → fail-closed 不报"


# ============================================================
# MetamorphicEngine.probe_* —— 桩 HTTP + 状态变更授权开关
# ============================================================
class TestMetamorphic:
    def _allow_state_changing(self, monkeypatch):
        from vulnclaw.core.settings import settings

        monkeypatch.setattr(settings, "metamorphic_allow_state_changing", True, raising=False)

    def test_replay_not_idempotent(self, monkeypatch):
        self._allow_state_changing(monkeypatch)
        import vulnclaw.engines.metamorphic_engines as met_mod

        calls = {"n": 0}

        async def fake_post(url, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return (200, '{"success":true,"coupon_code":"CP100001"}', {})
            return (200, '{"success":true,"coupon_code":"CP100002"}', {})

        monkeypatch.setattr(met_mod, "async_post", fake_post)
        from vulnclaw.engines.metamorphic_engines import MetamorphicEngine

        found = _run(MetamorphicEngine().probe_replay_idempotency(
            "http://127.0.0.1:8080/coupon/claim", {"coupon_id": "C1"}, None
        ))
        assert found, "重放两次各产生新资源（非幂等）应检出"
        assert "重放" in str(found.get("title", "")), found

    def test_idor_candidate_detected(self, monkeypatch):
        self._allow_state_changing(monkeypatch)
        import vulnclaw.engines.metamorphic_engines as met_mod

        async def fake_get(url, **kw):
            if "user_id=1002" in str(url):
                return (200, '{"success":true,"data":{"user":"bob","orders":[{"id":9001,"item":"laptop"}]}}', {})
            return (200, '{"success":true,"data":{"user":"alice"}}', {})

        monkeypatch.setattr(met_mod, "async_get", fake_get)
        from vulnclaw.engines.metamorphic_engines import MetamorphicEngine

        found = _run(MetamorphicEngine().probe_idor_candidate(
            "http://127.0.0.1:8080/profile", {"user_id": "1001"}, None
        ))
        assert found, "相邻 ID 返回他人业务数据应检出（IDOR 候选）"


# ============================================================
# TlsSecurityEngine —— 桩 _handshake / _probe_protocol_support（不真连）
# ============================================================
class TestTlsSecurity:
    def test_legacy_protocol_and_rc4(self, monkeypatch):
        from vulnclaw.engines.net_engines import TlsSecurityEngine

        async def fake_handshake(self, host, port):
            return {"version": "TLSv1", "cipher": "ECDHE-RSA-RC4-SHA"}

        async def fake_probe(self, host, port):
            # (最高可协商协议, 仍接受的废弃协议列表)
            return "TLSv1", ["TLSv1", "TLSv1.1"]

        monkeypatch.setattr(TlsSecurityEngine, "_handshake", fake_handshake)
        monkeypatch.setattr(TlsSecurityEngine, "_probe_protocol_support", fake_probe)
        found = _run(TlsSecurityEngine().scan("https://127.0.0.1:8443/app", None))
        assert found, "废弃协议 + RC4 弱套件应检出"
        joined = " ".join(str(f) for f in found).lower()
        assert ("rc4" in joined) or ("legacy" in joined) or ("废弃" in joined), found


# ============================================================
# DnsRebindingEngine —— 桩 _resolve_a（引擎注释明确支持测试注入）
# ============================================================
class TestDnsRebinding:
    def _engine(self):
        from vulnclaw.engines.net_engines import DnsRebindingEngine

        return DnsRebindingEngine()

    def test_mixed_network_a_records(self, monkeypatch):
        from vulnclaw.engines.net_engines import DnsRebindingEngine

        def fake_resolve_a(self, host):
            # 单查询同时返回公网 + 私网 IP → 混合网段特征；ttl=0 让竞争窗口最短
            return (["1.2.3.4", "10.0.0.5"], 0)

        monkeypatch.setattr(DnsRebindingEngine, "_resolve_a", fake_resolve_a)
        found = _run(self._engine().scan("http://lab.example.com/", None))
        assert found, "公网+私网混合 A 记录应检出"
        assert any("混合" in str(f.get("title", "")) for f in found), found

    def test_toctou_ip_flip(self, monkeypatch):
        from vulnclaw.engines.net_engines import DnsRebindingEngine

        calls = {"n": 0}

        def fake_resolve_a(self, host):
            calls["n"] += 1
            if calls["n"] == 1:
                return (["1.2.3.4"], 0)  # ttl=0 → 竞争窗口 0.5s（最短）
            return (["6.6.6.6"], 0)      # 第二次解析 IP 完全翻转

        monkeypatch.setattr(DnsRebindingEngine, "_resolve_a", fake_resolve_a)
        found = _run(self._engine().scan("http://lab.example.com/", None))
        assert found, "两次解析 IP 翻转（TOCTOU）应检出"


# ============================================================
# MetamorphicEngine.probe_price_tampering —— 金额篡改（强证据：回显）
# ============================================================
class TestMetamorphicPriceTampering:
    def test_price_tamper_echoed(self, monkeypatch):
        from vulnclaw.core.settings import settings

        monkeypatch.setattr(settings, "metamorphic_allow_state_changing", True, raising=False)
        import vulnclaw.engines.metamorphic_engines as met_mod

        async def fake_post(url, **kw):
            data = kw.get("data") or {}
            amount = str(data.get("amount", ""))
            if amount and amount != "100":
                # 服务端照单全收：原样回显篡改金额（强证据）
                return (200, f'{{"ok":true,"payable":{amount},"note":"accepted"}}', {})
            return (200, '{"ok":true,"payable":100,"note":"order"}', {})

        monkeypatch.setattr(met_mod, "async_post", fake_post)
        from vulnclaw.engines.metamorphic_engines import MetamorphicEngine

        found = _run(MetamorphicEngine().probe_price_tampering(
            "http://127.0.0.1:8080/order", {"amount": "100"}, None
        ))
        assert found, "篡改金额被服务端采信并回显应检出"
        assert "金额" in str(found.get("title", "")), found


# ============================================================
# RequestSmugglingEngine —— 桩 async_post（从走私前缀里反解 marker）
# ============================================================
class TestRequestSmuggling:
    def test_clte_smuggling_confirmed(self, monkeypatch):
        import re

        import vulnclaw.engines.auxiliary_engines as aux_mod

        async def fake_post(url, **kw):
            raw = str(kw.get("data") or "")
            m = re.search(r"smuggled-[0-9a-f]+", raw)
            # 走私前缀被后端当成下一个请求处理 → 本次响应即 marker 回显
            return (200, f"Reflect: GET /{m.group(0)}" if m else "", {})

        async def fake_get(url, **kw):
            return (200, '{"results":[]}', {})

        monkeypatch.setattr(aux_mod, "async_post", fake_post)
        monkeypatch.setattr(aux_mod, "async_get", fake_get)
        from vulnclaw.engines.auxiliary_engines import RequestSmugglingEngine

        found = _run(RequestSmugglingEngine().scan("http://127.0.0.1:8080/api/search", None))
        assert found, "CL.TE 走私 marker 回显应检出"
        assert "走私" in str(found[0].get("type", "")), found


# ============================================================
# HTTP2WebSocketEngine._analyze_ws_endpoint —— 假 aiohttp session（101 握手）
# ============================================================
class TestWebSocketAnalysis:
    def test_ws_endpoint_discovered(self):
        import base64
        import hashlib

        from vulnclaw.engines.auxiliary_engines import HTTP2WebSocketEngine

        ws_key = "vulnclaw-ws-probe-key"
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()

        class _Resp:
            status = 101
            headers = {"Upgrade": "websocket", "Sec-WebSocket-Accept": expected_accept}

            async def text(self):
                return ""

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        class _Sess:
            def get(self, url, **kw):
                return _Resp()

        found = _run(HTTP2WebSocketEngine()._analyze_ws_endpoint(
            "http://127.0.0.1:8080/ws", _Sess()
        ))
        assert found, "101 + Upgrade: websocket 应报端点发现"
        assert any("端点发现" in str(f.get("type", "")) for f in found), found

    def test_ws_accept_mismatch(self):
        from vulnclaw.engines.auxiliary_engines import HTTP2WebSocketEngine

        class _Resp:
            status = 101
            headers = {"Upgrade": "websocket", "Sec-WebSocket-Accept": "bogus-wrong-value"}

            async def text(self):
                return ""

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        class _Sess:
            def get(self, url, **kw):
                return _Resp()

        found = _run(HTTP2WebSocketEngine()._analyze_ws_endpoint(
            "http://127.0.0.1:8080/ws", _Sess()
        ))
        assert any("校验缺陷" in str(f.get("type", "")) for f in found), found


# ============================================================
# XPathInjectionEngine 布尔盲注 A/B —— 桩 safe_request（ab_verify 的通道）
# ============================================================
class TestXPathBooleanAB:
    def test_boolean_ab_verified(self, monkeypatch):
        import vulnclaw.core.scanner as scanner_mod
        import vulnclaw.engines.web_advanced_engines as web_mod

        normal = ("<users><count>2</count>"
                  "<user><name>alice</name><email>alice@corp.local</email></user>"
                  "<user><name>bob</name><email>bob@corp.local</email></user></users>")
        empty = "<users><count>0</count></users>"

        async def fake_safe_request(url, session=None, method="GET", timeout=30, **kw):
            # 恒假（'1'='2）返回空结果页，其余返回正常结果页
            if "1%27%3D%272" in str(url) or "1'='2" in str(url):
                return (200, empty, {})
            return (200, normal, {})

        async def fake_engine_get(url, **kw):
            # 第一段报错回显探测：恒返回正常页（无错误特征 → 落入第二段 A/B）
            return (200, normal, {})

        monkeypatch.setattr(scanner_mod, "safe_request", fake_safe_request)
        monkeypatch.setattr(web_mod, "async_get", fake_engine_get)
        from vulnclaw.engines.web_advanced_engines import XPathInjectionEngine

        found = _run(XPathInjectionEngine().check(
            "http://127.0.0.1:8080/find?q=x", "q", (200, normal, {}), "q=x", None
        ))
        assert found, "布尔盲注 A/B 差异应检出"
        assert "布尔盲注" in str(found.get("type", "")), found


# ============================================================
# DualSessionOracleEngine.diagnose —— 桩 dual_session_probe（差分通道）
# ============================================================
class TestIdorDualSession:
    """双会话差分：verdict 判据 = ok + 未被拦 + 命中 b_private → horizontal_leak。

    fixture 原理上做不到：diagnose 需要 IdentityMatrix 双身份矩阵输入。
    桩法：patch 引擎模块引用的 dual_session_probe，直接返回符合
    oracle_verdict 'horizontal_leak' 的差分签名。
    """

    @staticmethod
    def _identities():
        return types.SimpleNamespace(identity_a="sess-a", identity_b="sess-b", anon=False)

    @staticmethod
    def _patch_leak(monkeypatch, b_private=("private_token",)):
        import vulnclaw.engines.biz_oracle_engines as biz_mod

        async def fake_probe(url, method="GET", identity_a=None, identity_b=None,
                             identities=None, timeout=10):
            return {
                "ok": True, "b_blocked": False,
                "b_private": set(b_private),
                "a_status": 200, "b_status": 200,
                "body_sim": 0.42, "status_parity": True,
            }

        monkeypatch.setattr(biz_mod, "dual_session_probe", fake_probe)

    @staticmethod
    def _patch_enforced(monkeypatch):
        import vulnclaw.engines.biz_oracle_engines as biz_mod

        async def fake_probe(url, method="GET", identity_a=None, identity_b=None,
                             identities=None, timeout=10):
            return {"ok": True, "b_blocked": True, "b_private": set(),
                    "a_status": 200, "b_status": 403,
                    "body_sim": 0.9, "status_parity": False}

        monkeypatch.setattr(biz_mod, "dual_session_probe", fake_probe)

    def _diagnose(self, endpoint, own):
        from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine

        return _run(DualSessionOracleEngine().diagnose(
            endpoint, "id", own, self._identities()
        ))

    def test_cross_account_private_leak(self, monkeypatch):
        self._patch_leak(monkeypatch)
        found = self._diagnose("http://127.0.0.1:8080/api/profile?id=1", "1")
        assert found, "身份B 拿走身份A 私有资源应实锤水平越权"
        assert "水平越权" in str(found.get("type", "")), found

    def test_cross_account_write_target(self, monkeypatch):
        self._patch_leak(monkeypatch, b_private=("private_session",))
        found = self._diagnose("http://127.0.0.1:8080/api/records?id=2", "2")
        assert found, "写入目标同样应被差分证实"

    def test_cross_account_delete_target(self, monkeypatch):
        self._patch_leak(monkeypatch, b_private=("private_key",))
        found = self._diagnose("http://127.0.0.1:8080/api/doc?id=7", "7")
        assert found, "待删文档目标同样应被差分证实"

    def test_auth_enforced_fail_closed(self, monkeypatch):
        self._patch_enforced(monkeypatch)
        found = self._diagnose("http://127.0.0.1:8080/api/profile?id=1", "1")
        assert found is None, "身份B 被拦（授权已强制）→ fail-closed 不报"


# ============================================================
# WebSocketSecurityEngine —— websockets 库客户端接线（2026-11-24 Top5 接线一）
# 真实库内握手/帧层：进程内起 websockets 服务器，探测语义逐项验证。
# ============================================================
class TestWebSocketSecurity:
    def test_cswsh_and_echo_via_library_client(self):
        """CSWSH + 消息层回显：websockets 库客户端真实握手语义（101+Accept 由库校验）。"""
        import websockets

        from vulnclaw.engines.websocket_security import WebSocketSecurityEngine

        async def _scenario():
            async def handler(connection):
                try:
                    msg = await connection.recv()
                    await connection.send(msg)
                except Exception:
                    pass

            server = await websockets.serve(handler, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            eng = WebSocketSecurityEngine()
            try:
                finding = await eng._probe_ws_endpoint(f"ws://127.0.0.1:{port}/ws", None)
                assert finding and finding["type"] == "websocket_cswsh", finding
                echo = await eng._test_message_layer_injection(f"ws://127.0.0.1:{port}/ws", None)
                assert echo and echo["type"] == "websocket_message_echo", echo
                dead = await eng._probe_ws_endpoint("ws://127.0.0.1:1/ws", None)
                assert dead is None, dead
            finally:
                server.close()
                await server.wait_closed()

        _run(_scenario())

    def test_scan_fail_closed_on_plain_http_target(self, monkeypatch):
        """非 WS 目标（HTTP 200 / 连接拒绝）必须零产出——adversarial fail-closed 语义。"""
        import vulnclaw.engines.websocket_security as ws_mod
        from vulnclaw.engines.websocket_security import WebSocketSecurityEngine

        async def fake_get(url, **kw):
            return (200, "static page", {})

        monkeypatch.setattr(ws_mod, "async_get", fake_get)
        eng = WebSocketSecurityEngine()
        findings = _run(eng.scan("http://127.0.0.1:1/static", None))
        assert findings == [], findings


# ============================================================
# TlsSecurityEngine —— sslyze cipher suite 精确枚举接线（2026-11-24 Top5 接线一）
# ============================================================
class TestTlsSecuritySslyze:
    def test_weak_cipher_fallback_keeps_keyword_semantics(self, monkeypatch):
        """sslyze 枚举为空（缺失/失败）⇒ 回落协商套件关键词分类（既有桩测试语义不变）。"""
        from vulnclaw.engines.net_engines import TlsSecurityEngine

        async def fake_handshake(self, host, port):
            return {"version": "TLSv1", "cipher": "ECDHE-RSA-RC4-SHA"}

        async def fake_probe(self, host, port):
            return "TLSv1", ["TLSv1"]

        async def fake_enum(self, host, port):
            return []

        monkeypatch.setattr(TlsSecurityEngine, "_handshake", fake_handshake)
        monkeypatch.setattr(TlsSecurityEngine, "_probe_protocol_support", fake_probe)
        monkeypatch.setattr(TlsSecurityEngine, "_enumerate_weak_suites", fake_enum)
        found = _run(TlsSecurityEngine().scan("https://127.0.0.1:8443/app", None))
        assert found, "回落路径必须保住弱套件检出"
        joined = " ".join(str(f) for f in found).lower()
        assert "rc4" in joined, found

    def test_sslyze_enum_drives_weak_cipher_finding(self, monkeypatch):
        """sslyze 枚举命中弱套件 ⇒ tls_weak_cipher 由精确枚举驱动（Critical 套件升档 High）。"""
        from vulnclaw.engines.net_engines import TlsSecurityEngine

        async def fake_handshake(self, host, port):
            return {"version": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256"}

        async def fake_probe(self, host, port):
            return "TLSv1.2", []

        async def fake_enum(self, host, port):
            return [
                {"suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "version": "TLSv1.2", "critical": False},
                {"suite": "TLS_NULL_WITH_NULL_NULL", "version": "TLSv1.0", "critical": True},
            ]

        monkeypatch.setattr(TlsSecurityEngine, "_handshake", fake_handshake)
        monkeypatch.setattr(TlsSecurityEngine, "_probe_protocol_support", fake_probe)
        monkeypatch.setattr(TlsSecurityEngine, "_enumerate_weak_suites", fake_enum)
        found = _run(TlsSecurityEngine().scan("https://t.example/app", None))
        weak = [f for f in found if f.get("type") == "tls_weak_cipher"]
        assert weak, found
        assert weak[0]["severity"] == "High", weak
        assert "3DES" in str(weak[0]["evidence"]) and "NULL" in str(weak[0]["evidence"]), weak

    def test_classify_weak_suite_patterns(self):
        """OpenSSL 与 IANA 两种命名下的弱套件特征判定。"""
        from vulnclaw.engines.net_tls_dns_engines import TlsSecurityEngine

        cls = TlsSecurityEngine
        assert cls._classify_weak_suite("TLS_NULL_WITH_NULL_NULL") is True
        assert cls._classify_weak_suite("TLS_RSA_EXPORT_WITH_RC4_40_MD5") is True
        assert cls._classify_weak_suite("TLS_DH_anon_WITH_AES_128_CBC_SHA") is True
        assert cls._classify_weak_suite("ADH-AES128-SHA") is True
        assert cls._classify_weak_suite("TLS_RSA_WITH_RC4_128_SHA") is False
        assert cls._classify_weak_suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA") is False
        assert cls._classify_weak_suite("DES-CBC3-SHA") is False
        assert cls._classify_weak_suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") is None
