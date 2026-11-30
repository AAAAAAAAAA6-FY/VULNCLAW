# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auxiliary_engines.py
"""
合并辅助引擎模块（原 anti_scan / api_version_diff / http2_websocket / request_smuggling / waf_bypass）
功能：反制检测、API版本差异、HTTP2/WS、请求走私、WAF绕过工具集
修复：AntiScanDetector.is_honeypot 使用页面相似度检测替代关键词匹配
"""

import re
import base64
import hashlib
import random
import urllib.parse
import uuid
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Tuple


def _weak7_origin_gate(status, text, headers=None):
    """weak7 来源闸门：判据命中后判定响应来源。

    返回 (degrade: bool, src: str)。edge/generic_error → True（降 Info）；
    application/unknown → False（照常判定，契约规定 unknown 不降级）。
    接线错误大声报错，保守放行（参照 http_engines 既有先例）。
    """
    try:
        from vulnclaw.core.response_origin import classify_origin
    except ImportError as _wire_err:
        logger.error(f"❌ response_origin 接线错误（不得静默降级）: {_wire_err}")
        return False, "unknown"
    try:
        origin = classify_origin(status, text, headers)
        return origin.source in ("edge", "generic_error"), origin.source
    except Exception as _run_err:
        logger.debug(f"suppressed exception (response_origin 运行时异常，保守放行): {_run_err}")
        return False, "unknown"


# ============================================================
# ============================================================

def _afn(name, default):
    """读 anti_scan 配置项，失败/缺失回退默认值（保持向后兼容）。"""
    try:
        from vulnclaw.config.settings import settings
        return getattr(settings, name, default)
    except Exception:  # noqa: BLE001
        return default

def _resolve_anti(name, default, bidx):
    """反制判定阈值解析：用户显式配置 > 目标基线 > 出厂默认。

    用户显式修改过全局配置（现值 != 出厂默认）→ 用户优先；
    否则若存在目标反检测基线 → 用基线推导阈值（量体定制，SPA 大站免误判）；
    都不满足 → 出厂默认。
    """
    cur = _afn(name, default)
    if cur != default:
        return cur
    try:
        from vulnclaw.core.target_anti_scan_baseline import get_anti_scan_baseline
        bl = get_anti_scan_baseline()
        if bl is not None and getattr(bl, "probed", False):
            v = getattr(bl, bidx, 0) or 0
            if v > 0:
                return v
    except Exception:  # noqa: BLE001
        pass
    return default


class AntiScanDetector:
    """反制扫描检测器 - 修复版"""

    _page_cache = {}
    _cache_ttl = 60

    @staticmethod
    def is_honeypot(text: str, headers: Dict) -> Tuple[bool, str]:
        """
        检测是否为蜜罐 - 修复版
        使用页面相似度检测：多次请求返回几乎相同的随机占位符 => 疑似蜜罐
        """
        import re
        # Skip all content-based determinations (UUID/placeholder/keywords) in large responses, retain only strong signal headers.
        if len(text) >= _afn("anti_scan_honeypot_big_page", 512000):
            for h in (["X-Honeypot", "Honeypot", "X-Decoy", "X-Canary"]):
                if h in headers:
                    return True, f"响应头包含蜜罐标识: {h}"
            return False, ""

        uuid_pattern = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
        uuid_count = len(re.findall(uuid_pattern, text, re.I))

        _uuid_th = _resolve_anti("anti_scan_uuid_threshold", 15, "uuid_threshold")
        _min_len = _resolve_anti("anti_scan_honeypot_min_text", 8000, "min_text")
        if uuid_count > _uuid_th and len(text) > _min_len:
            return True, f"检测到大量动态UUID ({uuid_count}个)，疑似蜜罐动态生成页面"

        random_patterns = [
            r'\{\{[a-zA-Z_][a-zA-Z0-9_]*\}\}',  # {{placeholder}}
            r'__[a-zA-Z0-9]{16,}__',  # __random_id__
            r'data-[a-z]+-id="[a-zA-Z0-9]{16,}"',  # data-xxx-id="random"
            r'id="[a-zA-Z0-9]{20,}"',
        ]
        for pattern in random_patterns:
            matches = re.findall(pattern, text)
            if len(matches) > _resolve_anti("anti_scan_placeholder_threshold", 10, "placeholder_threshold"):
                return True, f"检测到大量随机占位符 ({len(matches)}个)，疑似蜜罐"

        honeypot_headers = ["X-Honeypot", "Honeypot", "X-Decoy", "X-Canary"]
        for h in honeypot_headers:
            if h in headers:
                return True, f"响应头包含蜜罐标识: {h}"

        legacy_keywords = ["honeypot", "honeyd", "cowrie", "kippo", "dionaea", "glastopf"]
        text_lower = text.lower()
        for kw in legacy_keywords:
            if kw in text_lower:
                if len(text) > 5000 or uuid_count > 5:
                    return True, f"蜜罐关键词 + 异常特征: {kw}"

        return False, ""

    @staticmethod
    def is_fake_404(text: str, status: int) -> Tuple[bool, str]:
        """检测是否为假 404

        见 docs/records/incidents/2026-09-08-spa-shell-keyword-false-positives.md —— SPA 软 404 外壳必含 login/home 等宽泛词 ⇒ 关键词判据全站误判（消极区/退避）。故改为：与正常页同量级即视为 SPA 软 404 外壳（正常现象）；content_indicators 收窄为强登录信号词。
        """
        if status != 404:
            return False, ""
        n = len(text)
        try:
            from vulnclaw.core.target_anti_scan_baseline import get_anti_scan_baseline
            _bl = get_anti_scan_baseline()
            if _bl is not None and getattr(_bl, "probed", False):
                _peak = int(getattr(_bl, "sample_max_len", 0) or 0)
                if _peak > 0 and n >= int(_peak * 0.8):
                    return False, ""
        except Exception:  # noqa: BLE001
            pass
        if n >= _resolve_anti("anti_scan_honeypot_big_page", 512000, "min_text"):
            return False, ""
        if n > _resolve_anti("anti_scan_fake404_min_text", 5000, "min_text"):
            return True, f"响应体过大 ({n} 字节)，可能为假404"
        content_indicators = ["login", "home", "index", "dashboard", "admin"]
        if any(ind in text.lower() for ind in content_indicators):
            return True, "假404包含正常内容"
        return False, ""

    @staticmethod
    def is_rate_limited(text: str, headers: Dict) -> Tuple[bool, str]:
        """检测是否被限流"""
        rate_limit_headers = [
            "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset",
            "Retry-After", "RateLimit-Limit"
        ]
        for h in rate_limit_headers:
            if h in headers:
                return True, f"限流响应头: {h}"

        rate_limit_text = _afn("anti_scan_rate_limit_keywords", ["rate limit", "too many requests", "429", "slow down", "try again later"])

        # Throttling. Previously, Audible misjudged throttling -> 3s/6s/12s request avoidance -> task timeout after 240s.
        full_page = False
        try:
            from vulnclaw.core.target_anti_scan_baseline import get_anti_scan_baseline
            _bl = get_anti_scan_baseline()
            if _bl is not None and getattr(_bl, "probed", False):
                _peak = int(getattr(_bl, "sample_max_len", 0) or 0)
                if _peak > 0 and len(text or "") >= int(_peak * 0.8):
                    full_page = True
        except Exception:  # noqa: BLE001
            pass
        if full_page:
            return False, ""
        if len(text or "") >= _resolve_anti("anti_scan_honeypot_big_page", 512000, "min_text"):
            return False, ""

        text_lower = text.lower()
        for ind in rate_limit_text:
            if ind == "429":
                continue
            if ind in text_lower:
                return True, "限流提示"

        return False, ""

    @staticmethod
    def is_ip_blocked(text: str, status: int) -> Tuple[bool, str]:
        """检测 IP 是否被封禁"""
        if status in [403, 401]:
            block_indicators = _afn("anti_scan_blocked_keywords", ["blocked", "banned", "blacklisted", "denied", "forbidden", "unauthorized"])
            if any(ind in text.lower() for ind in block_indicators):
                return True, f"IP被封禁: {text[:100]}"
        return False, ""

    @staticmethod
    def analyze_response(text: str, status: int, headers: Dict) -> Dict:
        """综合分析响应"""
        results = {
            "is_honeypot": False,
            "is_fake_404": False,
            "is_rate_limited": False,
            "is_ip_blocked": False,
            "issues": []
        }

        is_hp, hp_msg = AntiScanDetector.is_honeypot(text, headers)
        if is_hp:
            results["is_honeypot"] = True
            results["issues"].append(hp_msg)

        is_fake, fake_msg = AntiScanDetector.is_fake_404(text, status)
        if is_fake:
            results["is_fake_404"] = True
            results["issues"].append(fake_msg)

        is_rl, rl_msg = AntiScanDetector.is_rate_limited(text, headers)
        if is_rl:
            results["is_rate_limited"] = True
            results["issues"].append(rl_msg)

        is_ipb, ipb_msg = AntiScanDetector.is_ip_blocked(text, status)
        if is_ipb:
            results["is_ip_blocked"] = True
            results["issues"].append(ipb_msg)

        return results


# ============================================================
# 2. APIVersionDiffEngine
# ============================================================

class APIVersionDiffEngine(BaseEngine):
    """API 版本差异检测引擎"""

    name = "api_version_diff"
    description = "API 版本差异检测"

    VERSION_PATTERNS = [
        r'/v(\d+)/',
        r'/api/v(\d+)/',
        r'/version/v(\d+)/',
        r'version=(\d+)',
        r'api-version=(\d+)',
    ]

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        urlparse(target)
        timeout = settings.timeout

        logger.info(f"📌 [APIVersion] 检测 API 版本差异: {target}")

        current_version = None
        for pattern in self.VERSION_PATTERNS:
            match = re.search(pattern, target)
            if match:
                current_version = match.group(1)
                break

        if not current_version:
            try:
                resp = await async_get(target, session=session, timeout=timeout)
                text = resp[1] if isinstance(resp, tuple) else await resp.text()
                version_matches = re.findall(r'"version"\s*[:=]\s*"v?(\d+)"', text)
                if version_matches:
                    current_version = version_matches[0]
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")

        if current_version:
            versions_to_test = ["1", "2", "3", "4", "5"] if current_version == "1" else ["1"]
            versions_to_test = [v for v in versions_to_test if v != current_version]

            for v in versions_to_test:
                test_url = target.replace(f"v{current_version}", f"v{v}")
                if test_url == target:
                    test_url = target.replace("/api/", f"/api/v{v}/")
                try:
                    resp = await async_get(test_url, session=session, timeout=5)
                    status, text = self._parse_response(resp)
                    if status == 200 and len(text) > 50:
                        from vulnclaw.core.catch_all import is_catch_all
                        if await is_catch_all(test_url, status=status, body=text, session=session):
                            continue
                        findings.append({
                            'url': test_url,
                            'type': f'API版本差异-v{v}可访问',
                            'severity': 'High',
                            'engine_confidence': '高',
                            'evidence': f'API v{v} 可访问，可能包含未修复漏洞',
                            'method': 'api_version_diff'
                        })
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                    logger.debug("suppressed exception (engine audit)")

        logger.info(f"   ✅ APIVersion 完成，发现 {len(findings)} 个问题")
        return findings

    def _parse_response(self, resp):
        if isinstance(resp, tuple):
            return resp[0], resp[1] if resp[1] else ""
        from vulnclaw.core.utils import sync_resp_text
        return resp.status, sync_resp_text(resp)


# ============================================================
# 3. HTTP2WebSocketEngine
# ============================================================

class HTTP2WebSocketEngine(BaseEngine):
    """HTTP/2 与 WebSocket 检测引擎"""

    name = "http2_ws"
    description = "HTTP/2 与 WebSocket 漏洞检测"

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        timeout = settings.timeout

        logger.info(f"🔌 [HTTP2/WS] 检测 HTTP/2 与 WebSocket: {target}")

        try:
            # 2026-11-16 pool convergence (audit #3): reuse the scan session lane;
            # request-level timeout keeps per-probe semantics.
            from vulnclaw.core.utils import get_shared_session as _gss
            _sess = session or await _gss()
            async with _sess.get(target, timeout=timeout) as resp:
                if resp.version == (2, 0):
                        findings.append({
                            'url': target,
                            'type': 'HTTP/2 支持',
                            'severity': 'Info',
                            'engine_confidence': '信息',
                            'evidence': '服务器支持 HTTP/2，可能存在 HTTP/2 请求走私风险',
                            'method': 'http2_support'
                        })
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        ws_paths = ["/ws", "/websocket", "/socket", "/ws/", "/live", "/stream", "/events", "/push", "/realtime"]
        try:
            # 2026-11-16 pool convergence (audit #4): shared lane instead of a bare
            # per-engine session; ws probes stay request-level timed.
            from vulnclaw.core.utils import get_shared_session as _gss
            sess = session or await _gss()
            for path in ws_paths:
                    ws_url = base + path
                    try:
                        findings.extend(
                            await self._analyze_ws_endpoint(ws_url, sess, timeout=5)
                        )
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                        continue
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        logger.info(f"   ✅ HTTP2/WS 完成，发现 {len(findings)} 个问题")
        return findings

    async def _analyze_ws_endpoint(self, ws_url: str, sess, timeout: int = 5) -> List[Dict]:
        """WebSocket 端点安全检测：发现、Sec-WebSocket-Accept 校验、CSWSH、消息注入。"""
        import aiohttp
        findings = []
        ws_key = base64.b64encode(b"vulnclaw-ws-probe-key").decode()
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()

        try:
            headers = {
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Key": ws_key,
                "Sec-WebSocket-Version": "13",
            }
            async with sess.get(ws_url, headers=headers, timeout=timeout) as resp:
                upgrade = resp.headers.get("Upgrade", "").lower()
                accept = resp.headers.get("Sec-WebSocket-Accept", "")

                if resp.status == 101 or "websocket" in upgrade:
                    findings.append({
                        'url': ws_url,
                        'type': 'WebSocket 端点发现',
                        'severity': 'Medium',
                        'engine_confidence': '中',
                        'evidence': f'WebSocket 端点可访问: {ws_url}',
                        'method': 'websocket_discovery',
                    })

                if accept and accept != expected_accept:
                    findings.append({
                        'url': ws_url,
                        'type': 'WebSocket 握手校验缺陷',
                        'severity': 'High',
                        'engine_confidence': '高',
                        'evidence': (f'Sec-WebSocket-Accept 与 RFC6455 计算结果不一致: '
                                     f'期望 {expected_accept[:16]}…，实际 {accept[:16]}…'),
                        'method': 'websocket_accept_mismatch',
                    })

                if resp.status == 200:
                    logger.debug("WS probe got plain HTTP 200 (no upgrade) - not an unauth proof")
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        try:
            async with sess.ws_connect(
                ws_url,
                headers={"Origin": "https://evil.example"},
                receive_timeout=timeout,
                max_msg_size=0,
            ) as ws:
                findings.append({
                    'url': ws_url,
                    'type': 'CSWSH 跨站 WebSocket 劫持',
                    'severity': 'High',
                    'engine_confidence': '高',
                    'evidence': '恶意 Origin 成功建立 WebSocket 连接，若端点依赖 Cookie 认证则存在跨站劫持风险',
                    'method': 'websocket_cswsh',
                })
                payload = "<script>alert(document.domain)</script>"
                await ws.send_str(payload)
                try:
                    msg = await ws.receive(timeout=timeout)
                    if msg.type == aiohttp.WSMsgType.TEXT and payload in str(msg.data or ""):
                        findings.append({
                            'url': ws_url,
                            'type': 'WebSocket 消息回显注入',
                            'severity': 'High',
                            'engine_confidence': '高',
                            'evidence': '发送的 XSS 帧被原样回显，客户端渲染时可能造成持久 XSS',
                            'payload': payload,
                            'method': 'websocket_message_injection',
                        })
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    logger.debug("suppressed exception (engine audit)")
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        return findings


# ============================================================
# 4. RequestSmugglingEngine
# ============================================================

class RequestSmugglingEngine(BaseEngine):
    """HTTP 请求走私检测引擎"""

    name = "request_smuggling"
    description = "HTTP 请求走私检测"
    # —— 模式C（2026-11-23 接线 cl-te-http-smuggling，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = ("cl-te-http-smuggling",)
    NUCLEI_REQUIRED_SLICES = ("http/vulnerabilities/smuggling",)
    _TOOL_BACKING_TYPE_PREFIX = 'HTTP请求走私-CL.TE确认'

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_smuggling(self, findings: List[Dict], target: str = '') -> List[Dict]:
        """给 CL.TE 走私确认行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-23 接线 cl-te-http-smuggling（http/vulnerabilities/smuggling/，low，
        TLS 索引线 + 低档文件线双线放行）：
        · 模板事实 = POST CL+TE 冲突对 ⇒ 第二响应含 "Unrecognized method GPOST"
          （CL.TE desync 确认，8 请求）；
        · 引擎事实 = 走私前缀回显/连接污染确认（CL.TE 同一命题）；
        · 边缘页 Info 变体同样补出处（模板命中是真实 desync 证据，档位不覆盖）；
        · 排除：te-cl-http-smuggling（引擎无 TE.CL 探针行）、疑似行（超时推断≠desync
          确认）、h2c 行（无已加载模板）；
        · 模板打 BaseURL 根、引擎打 target ⇒ origin 级对齐，范围 same-origin；
        · 只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not findings:
            return findings
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target or str(findings[0].get('url') or ''),
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'走私工具背书查询失败: {e}')
            return findings
        if not _hits:
            return findings
        _tid = str(_hits[0].get('template_id') or '').strip()
        if _tid != 'cl-te-http-smuggling':
            return findings
        _forigin = self._tool_origin(str(findings[0].get('url') or ''))
        _hit_origin = self._tool_origin(str(_hits[0].get('url') or '') or str(_hits[0].get('parameter') or ''))
        if not _forigin or _hit_origin != _forigin:
            return findings
        _hit_sev = str(_hits[0].get('severity') or '')
        for _f in findings:
            if not str(_f.get('type') or '').startswith(self._TOOL_BACKING_TYPE_PREFIX):
                continue
            _f['judged_by'] = 'tool:nuclei'
            _f['template_id'] = _tid
            _f['tool_severity'] = _hit_sev
            _f['tool_endorsement_scope'] = 'same-origin'
            _f['evidence'] = str(_f.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一事实（模板档位 {_hit_sev}，"
                '同主机 CL.TE desync 确认）')
        return findings

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings = []
        timeout = settings.timeout

        logger.info(f"📦 [Smuggling] 检测 HTTP 请求走私: {target}")

        # The following normal requests will receive a response for /marker (marker appears) or connection is corrupted (timeout).
        marker = f"smuggled-{uuid.uuid4().hex[:10]}"
        host = urlparse(target).netloc
        smuggled_prefix = f"0\r\n\r\nGET /{marker} HTTP/1.1\r\nHost: {host}\r\n\r\n"
        try:
            headers = {
                "Content-Length": str(len(smuggled_prefix)),
                "Transfer-Encoding": "chunked",
            }
            resp = await async_post(
                target, data=smuggled_prefix, headers=headers,
                session=session, timeout=timeout, no_retry=True,
            )
            status, text = self._parse_response(resp)

            if marker in text:
                # (11-01 Incident: CDN 409 page echo injection string misjudged as High)
                _dg, _src = _weak7_origin_gate(status, text, resp[2] if isinstance(resp, tuple) and len(resp) >= 3 else None)
                _sev, _typ = 'Critical', 'HTTP请求走私-CL.TE确认'
                _evid = f'走私前缀 GET /{marker} 被后端直接处理并回显'
                if _dg:
                    _sev, _typ = 'Info', 'HTTP请求走私-CL.TE确认（边缘页回显，待人工确认）'
                    _evid += f'（response_origin={_src}：判据命中但响应来自边缘/错误页，回显不能证明走私，需人工复核）'
                findings.append({
                    'url': target,
                    'type': _typ,
                    'severity': _sev,
                    'engine_confidence': '高',
                    'confidence': 'high',
                    'evidence': _evid,
                    'method': 'request_smuggling_confirmed'
                })
            else:
                # (async_get timeout does not throw an exception, returns (0, "Timeout after Ns"))
                try:
                    follow = await async_get(target, session=session, timeout=10, no_retry=True)
                    f_status, f_text = self._parse_response(follow)
                    if marker in f_text:
                        _dg, _src = _weak7_origin_gate(f_status, f_text, follow[2] if isinstance(follow, tuple) and len(follow) >= 3 else None)
                        _sev, _typ = 'Critical', 'HTTP请求走私-CL.TE确认'
                        _evid = f'后续请求收到了走私前缀 GET /{marker} 的响应（连接被污染）'
                        if _dg:
                            _sev, _typ = 'Info', 'HTTP请求走私-CL.TE确认（边缘页回显，待人工确认）'
                            _evid += f'（response_origin={_src}：污染响应来自边缘/错误页，不能证明走私，需人工复核）'
                        findings.append({
                            'url': target,
                            'type': _typ,
                            'severity': _sev,
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': _evid,
                            'method': 'request_smuggling_confirmed'
                        })
                    elif f_status == 0 and 'timeout' in f_text.lower():
                        findings.append({
                            'url': target,
                            'type': 'HTTP请求走私-疑似',
                            'severity': 'Medium',
                            'engine_confidence': '中',
                            'confidence': 'medium',
                            'evidence': '走私探测后后续请求超时，连接疑似被污染（需手工复核）',
                            'method': 'request_smuggling_suspected'
                        })
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    logger.debug("suppressed exception (engine audit)")
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        findings = self._apply_tool_backing_smuggling(findings, target=str(target or ""))

        await self._detect_h2c_upgrade(target, session, timeout, findings)

        logger.info(f"   ✅ Smuggling 完成，发现 {len(findings)} 个问题")
        return findings

    async def _detect_h2c_upgrade(self, target: str, session, timeout, findings: List[Dict]) -> None:
        """h2c（HTTP/2 cleartext）升级走私检测。

        原理：边缘代理按 HTTP/1.1 解析（且不认识 h2c），后端支持 h2c。攻击者发
        `Upgrade: h2c` 让**后端**切到 HTTP/2 → 此后用 HTTP/2 语义（如 :method 伪造、
        双 Content-Length）绕过前端基于 HTTP/1.1 的长度检查，形成 H2.CL/H2.TE 类走私。

        判据（保守 —— 不接受"支持 h2c"就等同"可走私"这种过度推断）：
          - 服务端回 **101 Switching Protocols** → h2c 升级被接受，暴露面成立（High）；
          - 回 200/400/426 → 未接受明文升级，不报。
        """
        try:
            headers = {
                "Upgrade": "h2c",
                "Connection": "Upgrade, HTTP2-Settings",
                "HTTP2-Settings": "AAMAAABkAAQAAP__",
            }
            resp = await async_get(target, headers=headers, session=session,
                                   timeout=timeout, no_retry=True)
            status, _text = self._parse_response(resp)
            if status == 101:
                findings.append({
                    'url': target,
                    'type': 'HTTP请求走私-h2c升级暴露面',
                    'severity': 'High',
                    'engine_confidence': '中',
                    'confidence': 'medium',
                    'evidence': (
                        '服务端对 `Upgrade: h2c + HTTP2-Settings` 返回 101 Switching Protocols；'
                        '若前置代理仅按 HTTP/1.1 解析，攻击者可借 HTTP/2 承载语义'
                        '（H2.CL / H2.TE）绕过其长度检查实施走私'
                    ),
                    'recommendation': (
                        '边缘代理与后端保持一致的协议处理与规范化；'
                        '禁用不必要的 h2c 明文升级（仅在内网且已确认一致性时启用）；'
                        '统一由可信前端重写 Content-Length/Transfer-Encoding'
                    ),
                    'method': 'h2c_upgrade_accepted',
                })
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

    def _parse_response(self, resp):
        if isinstance(resp, tuple):
            return resp[0], resp[1] if resp[1] else ""
        from vulnclaw.core.utils import sync_resp_text
        return resp.status, sync_resp_text(resp)


# ============================================================
# 5. WAFBypass
# ============================================================

class WAFBypass:
    """WAF 绕过工具集"""

    @staticmethod
    def cloudflare_bypass(payload: str) -> List[str]:
        """Cloudflare 绕过"""
        variants = []
        variants.append(payload.replace(" ", "/**/"))
        variants.append(payload.replace(" ", "/*!*/"))
        variants.append(''.join(c.upper() if random.random() > 0.5 else c.lower() for c in payload))
        variants.append(urllib.parse.quote(payload))
        variants.append(urllib.parse.quote(urllib.parse.quote(payload)))
        variants.append(payload.replace(" ", "%0a"))
        variants.append(payload.replace(" ", "%0d"))
        variants.append(payload.replace(" ", "%09"))
        variants.append(payload.replace("OR", "||"))
        variants.append(payload.replace("AND", "&&"))
        variants.append(payload.replace("SELECT", "/*!50000SELECT*/"))
        return list(set(variants))

    @staticmethod
    def aws_waf_bypass(payload: str) -> List[str]:
        """AWS WAF 绕过"""
        variants = []
        variants.append(payload.replace("'", "´"))
        variants.append(payload.replace("'", "`"))
        variants.append(payload.replace(" ", "%20%20"))
        variants.append(payload.replace("=", " LIKE "))
        variants.append(payload + "-- -")
        variants.append(payload + "/*")
        variants.append(payload.replace("(", "(").replace(")", ") /*"))
        return list(set(variants))

    @staticmethod
    def f5_bigip_bypass(payload: str) -> List[str]:
        """F5 BigIP 绕过"""
        variants = []
        variants.append(payload.replace("'", "%27"))
        variants.append(payload.replace(" ", "%20"))
        variants.append(payload.replace("OR", "%4f%52"))
        variants.append(payload.replace("AND", "%41%4e%44"))
        variants.append(payload + "%00")
        variants.append(payload.replace("'", "’"))
        return list(set(variants))

    @staticmethod
    def modsecurity_bypass(payload: str) -> List[str]:
        """ModSecurity 绕过"""
        variants = []
        variants.append(payload.replace(" ", "\t"))
        variants.append(payload.replace(" ", "\n"))
        variants.append(payload.replace("=", "!="))
        variants.append(payload + "%00")
        variants.append(payload.replace("'", "\\'"))
        variants.append(payload.replace('"', '\\"'))
        return list(set(variants))

    @staticmethod
    def get_all_bypasses(payload: str, waf_type: str = None) -> List[str]:
        """获取所有绕过变体"""
        all_variants = [payload]
        if waf_type == "cloudflare" or not waf_type:
            all_variants.extend(WAFBypass.cloudflare_bypass(payload))
        if waf_type == "aws_waf" or not waf_type:
            all_variants.extend(WAFBypass.aws_waf_bypass(payload))
        if waf_type == "f5_bigip" or not waf_type:
            all_variants.extend(WAFBypass.f5_bigip_bypass(payload))
        if waf_type == "modsecurity" or not waf_type:
            all_variants.extend(WAFBypass.modsecurity_bypass(payload))
        return list(set(all_variants))


# ============================================================
# ============================================================

__all__ = [
    'AntiScanDetector',
    'APIVersionDiffEngine',
    'HTTP2WebSocketEngine',
    'RequestSmugglingEngine',
    'WAFBypass'
]
