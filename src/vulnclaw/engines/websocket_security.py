# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""
WebSocket 深度安全检测引擎
- CSWSH (Cross-Site WebSocket Hijacking)：恶意 Origin 握手是否被接受
- Sec-WebSocket-Accept 校验（RFC 6455）
签名修复：check() 与 base 一致；scan(target, session) 与 global_scan 调用方一致。
"""

import asyncio
import base64
import hashlib
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine


__all__ = ['WebSocketSecurityEngine']
class WebSocketSecurityEngine(BaseEngine):
    """WebSocket 安全检测引擎"""

    name: str = "websocket_security"
    description: str = "WebSocket 深度安全检测（CSWSH、密钥校验）"

    WS_GUID: str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    WS_PATHS: List[str] = [
        "/ws", "/websocket", "/socket", "/socket.io/", "/sockjs",
        "/wss", "/chat", "/realtime", "/stream", "/live",
        "/api/ws", "/api/websocket", "/graphql/ws",
    ]

    EVIL_ORIGIN: str = "https://evil-cswsh-attacker.example.com"

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：WebSocket 检测与 URL 参数无关，统一走 scan() 全局扫描。"""
        return None

    async def scan(self, target: str, session, **kwargs: Any) -> List[Dict[str, Any]]:
        """扫描 WebSocket 安全问题：对常见 WS 路径做真实握手探测。"""
        findings: List[Dict[str, Any]] = []
        base_url = target.rstrip('/')

        for ws_path in self.WS_PATHS:
            ws_url = base_url + ws_path
            try:
                finding = await self._probe_ws_endpoint(ws_url, session)
                if finding:
                    findings.append(finding)
                    msg = await self._test_message_layer_injection(ws_url, session)
                    if msg:
                        findings.append(msg)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
                logger.debug(f"[websocket_security] 探测 {ws_url} 异常: {exc}")

        parsed = urlparse(target)
        if parsed.scheme == "https":
            clear_base = "ws://" + parsed.netloc
            own_origin = f"https://{parsed.netloc}"
            for ws_path in self.WS_PATHS:
                clear_url = clear_base + ws_path
                try:
                    finding = await self._probe_cleartext(clear_url, session, own_origin)
                    if finding:
                        findings.append(finding)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
                    logger.debug(f"[websocket_security] 明文探测 {clear_url} 异常: {exc}")

        for ep in (kwargs.get("endpoints") or []):
            if not isinstance(ep, str) or not ep.startswith("ws"):
                continue
            try:
                finding = await self._probe_ws_endpoint(ep, session)
                if finding:
                    findings.append(finding)
                    msg = await self._test_message_layer_injection(ep, session)
                    if msg:
                        findings.append(msg)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
                logger.debug(f"[websocket_security] 发现端点探测 {ep} 异常: {exc}")

        logger.info(f"WebSocketSecurityEngine: {len(findings)} findings")
        return findings

    #: websockets 库客户端握手开放超时（秒）：fail-closed 语义下不放大探测时延
    WS_OPEN_TIMEOUT: int = 4

    async def _probe_ws_endpoint(self, ws_url: str, session, evil_origin: str = None) -> Optional[Dict[str, Any]]:
        """对单个端点发起带恶意 Origin 的 WebSocket 升级探测，依据真实响应判定。

        2026-11-24 接线 websockets 库（ADOPTION_INV_ENGINES #2）：RFC6455 握手与帧解析
        改由 websockets 库客户端承担——库内完成 101 校验与 Sec-WebSocket-Accept 验证，
        连接建立成功即 CSWSH 实锤。库路径失败（非 WS 端点/连接拒绝/库缺失）时回落
        HTTP 层升级探测保底（探测语义保持，检测面不减）。
        """
        evil = evil_origin or self.EVIL_ORIGIN
        sec_key = base64.b64encode(os.urandom(16)).decode("utf-8")
        try:
            import websockets as _ws_lib
        except ImportError:
            _ws_lib = None
        if _ws_lib is not None:
            try:
                async with _ws_lib.connect(
                    ws_url,
                    origin=evil,
                    open_timeout=self.WS_OPEN_TIMEOUT,
                    close_timeout=2,
                    max_size=256 * 1024,
                ) as _conn:
                    _resp = getattr(_conn, "response", None)
                    _resp_headers = {}
                    _status = 101
                    if _resp is not None:
                        _status = int(getattr(_resp, "status_code", 101) or 101)
                        _resp_headers = {
                            str(k).lower(): str(v) for k, v in (_resp.headers or {}).items()
                        }
                    # websockets 库连接成功 ⇒ 101 与 Sec-WebSocket-Accept 已由库内校验通过，
                    # 这里不做 Accept 复核（不走 _build_finding 的 mismatch 分支——该分支
                    # 服务于 HTTP 层回落路径；库路径的 sec_key 与服务端算 Accept 所用密钥
                    # 不是同一把，复核必然假阳性）。
                    finding = {
                        "type": "websocket_cswsh",
                        "severity": "High",
                        "title": "WebSocket CSWSH（跨站 WebSocket 劫持）",
                        "description": (
                            f"WebSocket 端点接受任意 Origin（{evil}）的升级请求并完成 RFC6455 握手"
                            "（websockets 库客户端实测连接成功，Accept 校验由库内通过），"
                            "未做 Origin 白名单校验，攻击者页面可建立跨站 WebSocket 连接冒充用户。"
                        ),
                        "remediation": "服务端校验 Origin 头，仅允许白名单域名发起握手",
                        "payload": f"Origin: {evil}",
                        "cvss": 8.5,
                        "url": ws_url,
                        "parameter": "",
                        "evidence": f"HTTP {_status} (101 Switching Protocols)，恶意 Origin 握手成功（websockets 库客户端）",
                        "confidence": "high",
                        "method": "GET",
                    }
                    acao = _resp_headers.get("access-control-allow-origin")
                    if acao and acao.strip() == evil:
                        finding["evidence"] += f"；响应回显 Access-Control-Allow-Origin={acao}（Origin 反射），CSWSH 实锤性更高"
                        finding["origin_reflected"] = True
                    return finding
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - T15: 库路径失败回落保底探测
                logger.debug(f"[websocket_security] 库客户端握手 {ws_url} 未成（回落探测）: {type(exc).__name__}: {exc}")
        headers = {
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": sec_key,
            "Sec-WebSocket-Version": "13",
            "Origin": evil,
        }

        try:
            resp = await async_get(ws_url, session=session, timeout=8, no_retry=True, headers=headers, allow_redirects=False)
        except Exception:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None

        status = resp[0]
        resp_headers = resp[2] if len(resp) > 2 else {}

        if status != 101:
            return None

        expected_accept = self._compute_accept_key(headers["Sec-WebSocket-Key"])
        actual_accept = resp_headers.get("Sec-WebSocket-Accept")
        if actual_accept != expected_accept:
            return None

        finding = self._build_finding(
            ws_url,
            {
                "type": "websocket_cswsh",
                "severity": "High",
                "title": "WebSocket CSWSH（跨站 WebSocket 劫持）",
                "description": (
                    f"WebSocket 端点接受任意 Origin（{evil}）的升级请求并返回 101，"
                    "未做 Origin 白名单校验，攻击者页面可建立跨站 WebSocket 连接冒充用户。"
                ),
                "remediation": "服务端校验 Origin 头，仅允许白名单域名发起握手",
                "payload": f"Origin: {evil}",
                "cvss": 8.5,
            },
            sec_key=sec_key,
            resp_headers=resp_headers,
            status=status,
        )
        acao = next((str(v) for k, v in (resp_headers or {}).items()
                     if str(k).lower() == "access-control-allow-origin"), None)
        if acao and acao.strip() == evil:
            finding["evidence"] += f"；响应回显 Access-Control-Allow-Origin={acao}（Origin 反射），CSWSH 实锤性更高"
            finding["origin_reflected"] = True
        return finding

    async def _test_message_layer_injection(self, ws_url: str, session) -> Optional[Dict[str, Any]]:
        """B9: 消息层注入验证 —— 在 CSWSH/端点可用时，通过 websockets 库客户端建立真实 WS 连接，
        发送含唯一标记的探测消息，观察是否被原样回显（判定消息层注入/回显攻击面）。

        仅做只读回显验证，不注入恶意内容；回显端点存在本身即为信息泄露/逻辑风险点。
        2026-11-24：aiohttp ws_connect 换为 websockets 库客户端——RFC6455 帧编解码
        由库承担（send/recv 即帧层语义），session 参数保留兼容调用方签名。
        """
        marker = "vulnclaw_ws_echo_7f3c"
        if not ws_url.startswith(("ws://", "wss://")):
            return None
        try:
            import websockets
            async with websockets.connect(
                ws_url,
                open_timeout=self.WS_OPEN_TIMEOUT,
                close_timeout=2,
                max_size=256 * 1024,
            ) as ws:
                try:
                    await ws.send(marker)
                except Exception:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
                    return None
                try:
                    reply = await asyncio.wait_for(ws.recv(), timeout=4)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
                    return None
                if isinstance(reply, (bytes, bytearray)):
                    reply = reply.decode("utf-8", errors="replace")
                if marker in str(reply):
                    return {
                        "url": ws_url,
                        "type": "websocket_message_echo",
                        "title": "WebSocket 消息层回显泄漏",
                        "severity": "Medium",
                        "engine_confidence": "高",
                        "confidence": "medium",
                        "evidence": f"向 {ws_url} 发送含标记 {marker} 的消息被原样回显",
                        "remediation": "对 WebSocket 消息做服务端过滤/校验，禁止反射回显用户输入",
                    }
        except Exception as exc:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
            logger.debug(f"[websocket_security] 消息层探测 {ws_url} 异常: {exc}")
        return None

    async def _probe_cleartext(self, ws_url: str, session, own_origin: str) -> Optional[Dict[str, Any]]:
        """A7 增强：检测 HTTPS 站点是否同时接受明文 ws:// 升级（未强制 TLS）。

        2026-11-24：握手校验改由 websockets 库客户端承担（ws:// 直连成功即明文降级实锤），
        库路径失败时回落 HTTP 层探测保底。
        """
        sec_key = base64.b64encode(os.urandom(16)).decode("utf-8")
        try:
            import websockets as _ws_lib
        except ImportError:
            _ws_lib = None
        if _ws_lib is not None:
            try:
                async with _ws_lib.connect(
                    ws_url,
                    origin=own_origin,
                    open_timeout=self.WS_OPEN_TIMEOUT,
                    close_timeout=2,
                    max_size=256 * 1024,
                ) as _conn:
                    return {
                        "url": ws_url,
                        "parameter": "",
                        "type": "websocket_cleartext",
                        "severity": "Medium",
                        "title": "WebSocket 明文传输（ws:// 未强制 TLS）",
                        "description": (
                            "HTTPS 站点上的 WebSocket 端点同时接受明文 ws:// 升级"
                            "（websockets 库客户端 ws:// 连接成功），"
                            "未强制使用 wss://，攻击者可对 WebSocket 流量实施中间人窃听/篡改。"
                        ),
                        "remediation": "对所有 WebSocket 端点强制使用 wss://（TLS）",
                        "payload": f"Origin: {own_origin}",
                        "evidence": "websockets 库客户端于明文 ws:// 端点完成 RFC6455 握手（101 Switching Protocols）",
                        "confidence": "high",
                        "method": "GET",
                        "cvss": 6.0,
                    }
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - T15: 库路径失败回落保底探测
                logger.debug(f"[websocket_security] 库客户端明文握手 {ws_url} 未成（回落探测）: {type(exc).__name__}: {exc}")
        headers = {
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": sec_key,
            "Sec-WebSocket-Version": "13",
            "Origin": own_origin,
        }
        try:
            resp = await async_get(ws_url, session=session, timeout=8, no_retry=True, headers=headers, allow_redirects=False)
        except Exception:  # noqa: BLE001 - T15: Error-tolerant path, single-point exception must not interrupt the main process
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status = resp[0]
        resp_headers = resp[2] if len(resp) > 2 else {}
        if status != 101:
            return None
        expected_accept = self._compute_accept_key(sec_key)
        actual_accept = resp_headers.get("Sec-WebSocket-Accept")
        if actual_accept != expected_accept:
            return None
        return {
            "url": ws_url,
            "parameter": "",
            "type": "websocket_cleartext",
            "severity": "Medium",
            "title": "WebSocket 明文传输（ws:// 未强制 TLS）",
            "description": (
                "HTTPS 站点上的 WebSocket 端点同时接受明文 ws:// 升级（101），"
                "未强制使用 wss://，攻击者可对 WebSocket 流量实施中间人窃听/篡改。"
            ),
            "remediation": "对所有 WebSocket 端点强制使用 wss://（TLS）",
            "payload": f"Origin: {own_origin}",
            "evidence": f"HTTP {status} (101 Switching Protocols) 于明文 ws:// 端点",
            "confidence": "high",
            "method": "GET",
            "cvss": 6.0,
        }

    def _build_finding(
        self,
        ws_url: str,
        base: Dict[str, Any],
        sec_key: str,
        resp_headers: Dict[str, Any],
        status: int,
    ) -> Dict[str, Any]:
        """补充 Sec-WebSocket-Accept 校验与统一字段。"""
        finding = dict(base)
        finding.update({
            "url": ws_url,
            "parameter": "",
            "evidence": f"HTTP {status} (101 Switching Protocols)，恶意 Origin 握手成功",
            "confidence": "high",
            "method": "GET",
        })

        accept = None
        for k, v in (resp_headers or {}).items():
            if str(k).lower() == "sec-websocket-accept":
                accept = v
                break

        if accept:
            expected = self._compute_accept_key(sec_key)
            if expected != accept:
                finding["type"] = "websocket_accept_mismatch"
                finding["severity"] = "Medium"
                finding["title"] = "Sec-WebSocket-Accept 校验失败"
                finding["description"] = (
                    f"服务端返回的 Accept 值不正确 (expected: {expected}, got: {accept})，"
                    "握手实现不符合 RFC 6455。"
                )
                finding["remediation"] = "确保服务端正确实现 RFC 6455 的握手逻辑"
                finding["cvss"] = 5.0
                finding["evidence"] = f"Sec-WebSocket-Accept mismatch: got={accept}, expected={expected}"

        return finding

    def _compute_accept_key(self, key: str) -> str:
        """计算 RFC 6455 的 Sec-WebSocket-Accept"""
        combined = key.strip() + self.WS_GUID
        sha1 = hashlib.sha1(combined.encode("utf-8")).digest()
        return base64.b64encode(sha1).decode("utf-8")
