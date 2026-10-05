# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/input_header_engines.py
"""input_header_engines —— 由 input_engines.py（input_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import asyncio
import re
import secrets
from urllib.parse import urlparse, urlunparse
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_options, build_attack_url
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple


class CORSEngine(BaseEngine):
    name = "cors"
    description = "CORS 配置错误检测引擎"

    ATTACKER_ORIGINS = [
        "https://evil-test-123456.com",
        "https://attacker.example.com",
        "http://evil.com",
        "https://evil.com",
        "https://hacker.test",
        "http://localhost:8080",
        "https://localhost:8443",
        "null",
        "https://evil.com.evil.com",
        "https://evil.com%2eexample.com",
    ]

    CORS_HEADERS = [
        "Access-Control-Allow-Origin",
        "Access-Control-Allow-Credentials",
        "Access-Control-Allow-Methods",
        "Access-Control-Allow-Headers",
        "Access-Control-Expose-Headers",
        "Access-Control-Max-Age",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ]

    UNSAFE_INDICATORS = [
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Credentials: true",
        "Access-Control-Allow-Origin: null",
        "Access-Control-Allow-Methods: *",
        "Access-Control-Allow-Headers: *",
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        if await self._is_cors_target(url, session):
            return {
                'url': url,
                'type': 'CORS 端点发现',
                'ai_verdict': '信息',
                'evidence': f'发现 CORS 端点: {url}',
                'diff_ratio': 0.0,
                'is_cors_endpoint': True
            }
        return None

    async def _is_cors_target(self, url: str, session) -> bool:
        settings.timeout
        try:
            resp = await async_get(url, session=session, timeout=5)
            if isinstance(resp, tuple):
                headers = resp[2] if len(resp) > 2 else {}
            else:
                headers = resp.headers

            for header in self.CORS_HEADERS:
                if header in headers:
                    return True
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")
        return False

    async def test_cors_config(
        self,
        url: str,
        session
    ) -> Dict:
        result = {
            "has_cors": False,
            "aca_origin": "",
            "acac": "",
            "allowed_methods": [],
            "allowed_headers": [],
            "exposed_headers": [],
            "max_age": "",
            "is_unsafe": False,
            "vulnerabilities": []
        }
        timeout = settings.timeout

        try:
            resp = await async_get(url, session=session, timeout=timeout)
            if isinstance(resp, tuple):
                headers = resp[2] if len(resp) > 2 else {}
            else:
                headers = resp.headers

            result["aca_origin"] = headers.get("Access-Control-Allow-Origin", "")
            result["acac"] = headers.get("Access-Control-Allow-Credentials", "")
            result["allowed_methods"] = self._parse_header_list(headers.get("Access-Control-Allow-Methods", ""))
            result["allowed_headers"] = self._parse_header_list(headers.get("Access-Control-Allow-Headers", ""))
            result["exposed_headers"] = self._parse_header_list(headers.get("Access-Control-Expose-Headers", ""))
            result["max_age"] = headers.get("Access-Control-Max-Age", "")

            if result["aca_origin"] or result["acac"]:
                result["has_cors"] = True

            if result["aca_origin"] == "*":
                result["is_unsafe"] = True
                result["vulnerabilities"].append({
                    "type": "CORS 通配符配置",
                    "severity": "Medium",
                    "detail": "Access-Control-Allow-Origin: * 允许任意域名跨域访问",
                    "fix": "使用具体的域名白名单"
                })

            if result["acac"].lower() == "true" and result["aca_origin"] == "*":
                result["vulnerabilities"].append({
                    "type": "CORS 通配符 + 凭证允许",
                    "severity": "Critical",
                    "detail": "Access-Control-Allow-Origin: * 且 Access-Control-Allow-Credentials: true，允许凭证跨域",
                    "fix": "禁止同时使用通配符和凭证"
                })

        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return result

    async def test_origin_reflection(
        self,
        url: str,
        session,
        test_origins: List[str] = None
    ) -> List[Dict]:
        if test_origins is None:
            test_origins = self.ATTACKER_ORIGINS[:5]

        findings = []
        timeout = settings.timeout

        for origin in test_origins:
            try:
                headers = {"Origin": origin}
                resp = await async_get(url, session=session, headers=headers, timeout=timeout)

                if isinstance(resp, tuple):
                    status = resp[0]
                    resp_headers = resp[2] if len(resp) > 2 else {}
                else:
                    status = resp.status
                    resp_headers = resp.headers

                acao = resp_headers.get("Access-Control-Allow-Origin", "")
                acac = resp_headers.get("Access-Control-Allow-Credentials", "")

                if acao == origin:
                    severity = "Critical" if acac.lower() == "true" else "High"
                    findings.append({
                        'url': url,
                        'type': 'CORS Origin 反射',
                        'severity': severity,
                        'origin': origin,
                        'evidence': f'Access-Control-Allow-Origin 反射了攻击者域名 {origin}',
                        'acac': acac,
                        'status': status,
                        'recommendation': '使用域名白名单，禁止反射任意 Origin'
                    })

                if origin in acao and acao != origin:
                    findings.append({
                        'url': url,
                        'type': 'CORS Origin 部分反射',
                        'severity': 'Medium',
                        'origin': origin,
                        'evidence': f'Access-Control-Allow-Origin 包含攻击者域名特征: {acao}',
                        'acac': acac,
                        'status': status,
                        'recommendation': '严格校验 Origin 白名单'
                    })

                if acao == "null":
                    findings.append({
                        'url': url,
                        'type': 'CORS null Origin 允许',
                        'severity': 'Medium',
                        'evidence': 'Access-Control-Allow-Origin: null 允许 null Origin 访问',
                        'recommendation': '禁止 null Origin 访问'
                    })

            except Exception as e:  # noqa: BLE001
                self.log_debug(f"Origin 反射测试失败 {origin}: {e}")

        return findings

    async def test_preflight(
        self,
        url: str,
        session
    ) -> Dict:
        result = {
            "supports_preflight": False,
            "allowed_methods": [],
            "allowed_headers": [],
            "max_age": "",
        }
        timeout = settings.timeout

        try:
            headers = {
                "Origin": "https://test.example.com",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Content-Type, Authorization"
            }

            resp = await async_options(url, session=session, headers=headers, timeout=timeout)

            if isinstance(resp, tuple):
                status = resp[0]
                resp_headers = resp[2] if len(resp) > 2 else {}
            else:
                status = resp.status
                resp_headers = resp.headers

            if status == 200 or status == 204:
                result["supports_preflight"] = True
                result["allowed_methods"] = self._parse_header_list(resp_headers.get("Access-Control-Allow-Methods", ""))
                result["allowed_headers"] = self._parse_header_list(resp_headers.get("Access-Control-Allow-Headers", ""))
                result["max_age"] = resp_headers.get("Access-Control-Max-Age", "")

                if "*" in result["allowed_methods"]:
                    result["allow_all_methods"] = True

                if "*" in result["allowed_headers"]:
                    result["allow_all_headers"] = True

        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return result

    def _parse_header_list(self, header_value: str) -> List[str]:
        if not header_value:
            return []
        return [h.strip() for h in header_value.split(",") if h.strip()]

    async def scan(
        self,
        target: str,
        session,
        **kwargs
    ) -> List[Dict]:
        # 升级：全局引擎现接收 recon 发现的 endpoints（含 /cors 等路径级端点），
        # 逐端点检测 CORS 配置错误，而非仅检测根 target（此前漏报路径级 CORS）。
        endpoints = kwargs.get("endpoints") or [target]
        findings: List[Dict] = []
        seen = set()
        for ep in endpoints:
            if not ep or ep.lower().startswith(("javascript:", "data:", "file:")):
                continue
            logger.info(f"🔐 开始 CORS 配置检测: {ep}")

            config = await self.test_cors_config(ep, session)

            if config.get("vulnerabilities"):
                for vuln in config["vulnerabilities"]:
                    key = (ep, vuln["type"])
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append({
                        'url': ep,
                        'type': vuln["type"],
                        'severity': vuln["severity"],
                        'evidence': vuln["detail"],
                        'recommendation': vuln["fix"],
                        'aca_origin': config["aca_origin"],
                        'acac': config["acac"],
                    })

            reflection_results = await self.test_origin_reflection(ep, session)
            findings.extend(reflection_results)

            preflight = await self.test_preflight(ep, session)

            if preflight.get("supports_preflight"):
                if preflight.get("allow_all_methods"):
                    findings.append({
                        'url': ep,
                        'type': 'CORS 允许所有方法',
                        'severity': 'Medium',
                        'evidence': 'Access-Control-Allow-Methods: * 允许任意 HTTP 方法',
                        'recommendation': '只允许必要的 HTTP 方法'
                    })

                if preflight.get("allow_all_headers"):
                    findings.append({
                        'url': ep,
                        'type': 'CORS 允许所有头',
                        'severity': 'Low',
                        'evidence': 'Access-Control-Allow-Headers: * 允许任意请求头',
                        'recommendation': '只允许必要的请求头'
                    })

                if preflight.get("max_age"):
                    try:
                        max_age = int(preflight["max_age"])
                        if max_age > 86400:
                            findings.append({
                                'url': ep,
                                'type': 'CORS Max-Age 过长',
                                'severity': 'Low',
                                'evidence': f'Access-Control-Max-Age: {max_age} 秒（超过24小时）',
                                'recommendation': '设置合理的 Max-Age（如 3600 秒）'
                            })
                    except Exception:  # noqa: BLE001
                        logger.debug("suppressed exception (engine audit)")

        logger.info(f"✅ CORS 扫描完成，发现 {len(findings)} 个问题")
        return findings


class CRLFEngine(BaseEngine):
    """CRLF 注入检测引擎"""

    name = "crlf"
    description = "CRLF 注入检测引擎"

    # ===== 优先测试的参数名 =====
    priority_params = [
        "url", "redirect", "return", "next", "to", "goto",
        "header", "set-cookie", "cookie", "location",
        "ref", "referer", "referrer", "origin",
        "host", "domain", "site", "path",
        "log", "message", "error", "status",
        "username", "user", "name", "email",
    ]

    # ===== CRLF Payload =====
    payloads = [
        # ===== 基础 CRLF =====
        ("%0d%0a", "基础CRLF"),
        ("%0a", "LF换行"),
        ("%0d", "CR回车"),
        ("%0d%0a%0d%0a", "双CRLF"),

        # ===== 头注入 =====
        ("%0d%0aX-Test: injected", "注入自定义头"),
        ("%0d%0aSet-Cookie: test=injected", "注入Cookie"),
        ("%0d%0aLocation: http://evil.com", "注入Location"),
        ("%0d%0aContent-Type: text/html", "注入Content-Type"),
        ("%0d%0aX-Forwarded-For: 127.0.0.1", "注入XFF"),
        ("%0d%0aX-Real-IP: 127.0.0.1", "注入Real-IP"),
        ("%0d%0aX-Originating-IP: 127.0.0.1", "注入Originating-IP"),
        ("%0d%0aX-Host: evil.com", "注入X-Host"),
        ("%0d%0aX-Original-URL: /admin", "注入X-Original-URL"),
        ("%0d%0aX-Rewrite-URL: /admin", "注入X-Rewrite-URL"),
        ("%0d%0aX-Forwarded-Host: evil.com", "注入X-Forwarded-Host"),
        ("%0d%0aX-Forwarded-Scheme: http", "注入X-Forwarded-Scheme"),
        ("%0d%0aX-Forwarded-Proto: http", "注入X-Forwarded-Proto"),

        # ===== 响应拆分 =====
        ("%0d%0aContent-Length: 0%0d%0a%0d%0a", "响应拆分-空响应"),
        ("%0d%0aContent-Length: 0%0d%0a%0d%0aHTTP/1.1 200 OK%0d%0aContent-Type: text/html%0d%0a%0d%0a<html><body>Hacked</body></html>", "响应拆分-注入响应"),
        ("%0d%0aContent-Length: 0%0d%0a%0d%0aLocation: http://evil.com", "响应拆分-Location"),
        ("%0d%0aContent-Length: 0%0d%0a%0d%0aSet-Cookie: session=evil", "响应拆分-Cookie"),

        # ===== 缓存投毒 =====
        ("%0d%0aCache-Control: private%0d%0a", "缓存投毒"),
        ("%0d%0aCache-Control: no-cache%0d%0a", "缓存投毒2"),
        ("%0d%0aExpires: -1%0d%0a", "缓存投毒3"),
        ("%0d%0aPragma: no-cache%0d%0a", "缓存投毒4"),

        # ===== 日志伪造 =====
        ("%0d%0a[ERROR] System compromised", "日志伪造"),
        ("%0d%0a[WARNING] Unauthorized access", "日志伪造2"),
        ("%0d%0a[SECURITY] Alert: exploit detected", "日志伪造3"),
        ("%0d%0a[INFO] Admin logged in", "日志伪造4"),
        ("%0d%0a[FATAL] Critical error", "日志伪造5"),

        # ===== Cookie 注入 =====
        ("%0d%0aSet-Cookie: admin=true%0d%0a", "Cookie注入-admin"),
        ("%0d%0aSet-Cookie: user=admin%0d%0a", "Cookie注入-user"),
        ("%0d%0aSet-Cookie: role=admin%0d%0a", "Cookie注入-role"),
        ("%0d%0aSet-Cookie: session=evil%0d%0a", "Cookie注入-session"),
        ("%0d%0aSet-Cookie: token=evil%0d%0a", "Cookie注入-token"),

        # ===== XSS 组合 =====
        ("%0d%0a<script>alert(1)</script>", "XSS组合"),
        ("%0d%0a<img src=x onerror=alert(1)>", "XSS组合2"),
        ("%0d%0a<svg onload=alert(1)>", "XSS组合3"),

        # ===== 编码绕过 =====
        ("%250d%250a", "双重编码"),
        ("%25250d%25250a", "三重编码"),
        ("%0D%0A", "大写CRLF"),
        ("%0a%0d", "反转CRLF"),
        ("%0d%0a", "标准CRLF"),
        ("%0a", "单独LF"),

        # ===== 多个头注入 =====
        ("%0d%0aX-Test: injected%0d%0aX-Test2: injected2", "多个头注入"),
        ("%0d%0aSet-Cookie: a=1%0d%0aSet-Cookie: b=2", "多个Cookie注入"),
        ("%0d%0aX-Header: value%0d%0a", "带值的头注入"),
    ]

    # ===== CRLF 响应特征 =====
    CRLF_INDICATORS = [
        # 注入的测试头
        "X-Test: injected",
        "X-Header: value",
        "X-Test2: injected2",
        "Set-Cookie: test=injected",
        "Set-Cookie: a=1",
        "Set-Cookie: b=2",
        "Location: http://evil.com",
        "Content-Type: text/html",
        "X-Forwarded-For: 127.0.0.1",
        "X-Real-IP: 127.0.0.1",
        "X-Host: evil.com",
        "X-Original-URL: /admin",
        "X-Rewrite-URL: /admin",
        "X-Forwarded-Host: evil.com",

        # 响应拆分特征
        "HTTP/1.1 200 OK",
        "HTTP/1.0 200 OK",
        "Content-Length: 0",

        # Cookie 注入
        "admin=true",
        "user=admin",
        "role=admin",
        "session=evil",
        "token=evil",

        # 日志伪造
        "[ERROR] System compromised",
        "[WARNING] Unauthorized access",
        "[SECURITY] Alert: exploit detected",
        "[INFO] Admin logged in",
        "[FATAL] Critical error",

        # XSS
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """
        检测 CRLF 注入漏洞

        检测流程：
        1. 快速探测：识别可能注入 CRLF 的参数
        2. 逐个测试 Payload
        3. 检测响应中是否包含注入的头
        4. 检测响应拆分
        5. WAF 检测与绕过
        """
        if isinstance(normal_resp, tuple):
            _normal_status, _normal_text = normal_resp[0], normal_resp[1]
            normal_resp[2] if len(normal_resp) > 2 else {}
        else:
            await normal_resp.text()

        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)

        # ===== 1. 快速探测 =====
        if not await self._is_crlf_target(url, param, session):
            self.log_debug(f"参数 {param} 不像是 CRLF 注入目标，跳过检测")
            return None

        # ===== 2. 获取 Payload =====
        payloads = self.reorder_payloads_by_param(param)

        # 如果是静态资源，减少 Payload
        if is_static:
            payloads = payloads[:10]

        # ===== 3. 主检测循环 =====
        # 见 docs/records/incidents/2026-09-20-crlf-double-encoding.md —— payload 表里的载荷是**已百分号编码**形态，而 build_attack_url 还会 urlencode 一次 ⇒ 实际发出字面量 `%0d%0a`（URL 里成 `%250d%250a`），真实 CRLF 从未被测试过。故先 unquote 还原语义载荷，再由 build_attack_url **单次**编码。
        from urllib.parse import unquote as _unquote_payload

        for payload, desc in payloads:
            if compliant:
                await asyncio.sleep(0.3)

            # 见 docs/records/incidents/2026-09-20-crlf-double-encoding.md —— finding 里的 payload 必须存**实际发送形态**（解码后再单次编码），否则报告/复现命令会再编码一次变回 `%250d%250a`，人工照抄复现不出真 CRLF。
            _sent_payload = _unquote_payload(payload)
            attack_url = build_attack_url(url, param, _sent_payload, parsed_query)

            try:
                resp = await async_get(attack_url, session=session, timeout=settings.timeout)

                if isinstance(resp, tuple):
                    status = resp[0]
                    headers = resp[2] if len(resp) > 2 else {}
                    text = resp[1]
                else:
                    status = resp.status
                    headers = resp.headers
                    text = await resp.text()

                # ===== 检测 WAF =====
                waf_type = await self.detect_waf(text)
                if waf_type:
                    self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        waf_type, normal_resp
                    )
                    if bypass_result:
                        return bypass_result
                    continue

                # ===== 检测 CRLF 注入 =====
                if self._has_crlf_injection(headers, text, payload):
                    evidence = self._extract_crlf_evidence(headers, text)
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': _sent_payload,
                        'type': f'CRLF注入({desc})',
                        'severity': 'High',
                        'ai_verdict': '高',
                        'evidence': evidence,
                        'injected_headers': self._find_injected_headers(headers),
                        'recommendation': '对用户输入进行严格过滤和编码'
                    }

                # ===== 检测响应拆分 =====
                if self._has_response_splitting(text):
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': _sent_payload,
                        'type': f'CRLF注入-响应拆分({desc})',
                        'severity': 'Critical',
                        'ai_verdict': '高',
                        'evidence': f'检测到响应拆分特征: {text[:200]}',
                        'recommendation': '禁止用户输入中的 CRLF 字符'
                    }

                # ===== 检测日志伪造 =====
                if self._has_log_forgery(text):
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': _sent_payload,
                        'type': f'CRLF注入-日志伪造({desc})',
                        'severity': 'Medium',
                        'ai_verdict': '高',
                        'evidence': f'检测到日志伪造特征: {text[:200]}',
                        'recommendation': '对日志输入进行过滤'
                    }

                # ===== 响应差异：仅作诊断，**不再产出 finding** =====
                # 2026-09-21 定点修复（人工复核实证为误报）：原实现在"响应内容差异 > 阈值"
                # 时直接产 `CRLF注入-疑似`。但实测该分支在真实目标上必然触发——加一个怪参数后
                # 整页都变了（diff_ratio 0.986，CDN/WAF 或前端路由差异），与被测 CRLF 毫无关系；
                # 更糟的是该 finding 会被 verify 写成 ai_verdict=真实漏洞/verdict=confirm。
                # 真信号已由上面三个分支覆盖（注入头出现 / 响应拆分特征 / 日志伪造特征）⇒
                # 纯 diff 不构成证据，这里只留诊断日志。
                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (status, text, headers),
                    threshold=0.1
                )
                if has_diff:
                    self.log_debug(
                        f"CRLF 参数 {param} 响应差异 {diff_ratio:.1%}，但无任何注入特征 "
                        f"→ 不产出（纯 diff 不是证据）"
                    )

            except Exception as e:  # noqa: BLE001
                self.log_debug(f"CRLF 检测异常 {param}: {e}")

        return None

    # ============================================================
    # 辅助方法
    # ============================================================

    async def _is_crlf_target(self, url: str, param: str, session) -> bool:
        """判断是否可能为 CRLF 注入目标"""
        # 检查参数名
        crlf_params = ['url', 'redirect', 'return', 'next', 'to', 'goto', 'header', 'location']
        if any(p in param.lower() for p in crlf_params):
            return True

        # 检查 URL 是否包含重定向相关关键词
        url_lower = url.lower()
        if any(p in url_lower for p in ['redirect', 'return', 'next', 'to', 'goto']):
            return True

        return True

    def _has_crlf_injection(self, headers: Dict, text: str, payload: str) -> bool:
        """检测是否有 CRLF 注入"""
        # 检查响应头
        for indicator in self.CRLF_INDICATORS:
            # 检查头
            for key, value in headers.items():
                if indicator in key or indicator in value:
                    return True

            # 检查响应体
            if indicator in text:
                return True

        # 检查 payload 中的 CRLF 序列是否在响应中
        crlf_sequences = ['\r', '\n', '\r\n']
        for seq in crlf_sequences:
            if seq in payload and seq in text:
                return True

        return False

    def _extract_crlf_evidence(self, headers: Dict, text: str) -> str:
        """提取 CRLF 注入证据"""
        # 检查头中的注入
        for key, value in headers.items():
            for indicator in self.CRLF_INDICATORS:
                if indicator in key or indicator in value:
                    return f'响应头包含注入内容: {key}: {value[:100]}'

        # 检查响应体
        for indicator in self.CRLF_INDICATORS:
            if indicator in text:
                idx = text.find(indicator)
                start = max(0, idx - 30)
                end = min(len(text), idx + len(indicator) + 30)
                return f'响应体包含注入内容: {text[start:end]}'

        return text[:200]

    def _find_injected_headers(self, headers: Dict) -> List[str]:
        """查找被注入的响应头"""
        injected = []
        for key, value in headers.items():
            for indicator in self.CRLF_INDICATORS:
                if indicator in key or indicator in value:
                    injected.append(f'{key}: {value[:50]}')
                    break
        return injected[:5]

    def _has_response_splitting(self, text: str) -> bool:
        """检测响应拆分"""
        splitting_indicators = [
            'HTTP/1.1 200 OK',
            'HTTP/1.0 200 OK',
            'HTTP/1.1 302 Found',
            'HTTP/1.0 302 Found',
            'Content-Length: 0',
            'Content-Type: text/html',
            '<html><body>',
        ]

        # 检查是否包含多个 HTTP 响应
        http_matches = re.findall(r'HTTP/\d\.\d \d{3}', text)
        if len(http_matches) >= 2:
            return True

        # 检查是否包含完整的响应头
        for indicator in splitting_indicators:
            if indicator in text:
                return True

        return False

    def _has_log_forgery(self, text: str) -> bool:
        """检测日志伪造"""
        log_patterns = [
            r'\[ERROR\]',
            r'\[WARNING\]',
            r'\[SECURITY\]',
            r'\[INFO\]',
            r'\[FATAL\]',
            r'\[DEBUG\]',
            r'\[TRACE\]',
            r'\[ALERT\]',
            r'\[CRITICAL\]',
        ]

        for pattern in log_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True

        return False

    # ============================================================
    # 编码绕过检测
    # ============================================================

    async def test_encoding_bypass(
        self,
        url: str,
        param: str,
        payload: str,
        parsed_query: str,
        session
    ) -> Optional[Dict]:
        """
        测试编码绕过

        使用不同的编码方式测试 CRLF 注入
        """
        encodings = [
            ('%0d%0a', 'URL编码'),
            ('%250d%250a', '双重URL编码'),
            ('%25250d%25250a', '三重URL编码'),
            ('\r\n', '原始CRLF'),
            ('\r', '原始CR'),
            ('\n', '原始LF'),
            ('%0D%0A', '大写URL编码'),
            ('%0a%0d', '反转CRLF'),
        ]

        for encoded, desc in encodings:
            # 替换 payload 中的 CRLF 为编码版本
            test_payload = payload.replace('%0d%0a', encoded)

            attack_url = build_attack_url(url, param, test_payload, parsed_query)

            try:
                resp = await async_get(attack_url, session=session, timeout=settings.timeout)

                if isinstance(resp, tuple):
                    headers = resp[2] if len(resp) > 2 else {}
                    text = resp[1]
                else:
                    headers = resp.headers
                    text = await resp.text()

                if self._has_crlf_injection(headers, text, test_payload):
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': test_payload,
                        'type': f'CRLF注入-编码绕过({desc})',
                        'severity': 'High',
                        'ai_verdict': '高',
                        'evidence': f'使用 {desc} 成功注入',
                        'recommendation': '对输入进行深度解码后过滤'
                    }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")

        return None


# ============================================================
# HPPEngine（HTTP 参数污染）
# ============================================================
class HPPEngine(BaseEngine):
    """HTTP Parameter Pollution（HPP）检测引擎

    检测策略（证据优先）：
    1. 向参数追加同名的第二个取值（携带唯一随机 marker），观察后端
       实际采用的是 last/first/拼接 中的哪一种语义；
    2. 仅当 marker 在响应中回显（或引发与基线显著不同的响应）才报告，
       并注明污染语义，误报率低。
    """

    name = "hpp"
    description = "HTTP 参数污染（HPP）检测引擎"

    priority_params = [
        "id", "user", "role", "page", "type", "action", "status",
        "query", "search", "q", "filter", "category", "sort", "dir",
        "amount", "qty", "quantity", "limit", "offset", "group",
    ]

    MARKER_PREFIX = "hppprobe"

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        if normal_resp is None or not isinstance(normal_resp, tuple) or len(normal_resp) < 2:
            try:
                resp = await async_get(url, session=session, timeout=5, no_retry=True)
                if isinstance(resp, tuple) and len(resp) >= 2:
                    normal_resp = (resp[0], resp[1] if resp[1] else "", resp[2] if len(resp) > 2 else {})
                else:
                    return None
            except Exception:  # noqa: BLE001
                return None

        marker = f"{self.MARKER_PREFIX}{secrets.token_hex(6)}"
        # 双值：同名参数出现两次，第二值携带 marker
        polluted_query = self._build_polluted_query(parsed_query, param, marker)
        attack_url = self._replace_query(url, polluted_query)

        try:
            resp = await async_get(attack_url, session=session, timeout=10, no_retry=True)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            self.log_debug(f"HPP 检测异常 {param}: {e}")
            return None

        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status, text = resp[0], resp[1] or ""

        reflected = marker in text
        if not reflected:
            if status == 0:
                # 2026-09-08: status==0 = 连接失败/请求未完成（反爬断连、抖动），
                # 不是 HTTP 响应差异。Audible 实测双值 200 内容与基线一致却因一次
                # 瞬时断连被报"200→0 差异 100%"误报。此类请求直接判无效，不参与判定。
                return None
            has_diff, diff_ratio = self.has_response_diff(normal_resp, (status, text, {}))
            if not (has_diff and (status != normal_resp[0] or diff_ratio > 0.35)):
                return None
            return self._build_finding(
                url, param, marker, status,
                semantic="unknown",
                evidence=f"注入同名双参数后响应变化（{normal_resp[0]}→{status}，差异 {diff_ratio:.1%}）但未回显 marker",
                confidence="medium",
            )

        semantic = self._detect_semantic(text, marker)
        return self._build_finding(
            url, param, marker, status,
            semantic=semantic,
            evidence=f"同名参数双值注入后，后端采用 {semantic} 语义，marker 被回显",
            confidence="high",
        )

    def _build_polluted_query(self, parsed_query: str, param: str, marker: str) -> str:
        """在原 query 基础上追加同名参数的第二取值。"""
        if parsed_query:
            return f"{parsed_query}&{param}={marker}"
        return f"{param}={marker}"

    def _replace_query(self, url: str, new_query: str) -> str:
        """用新 query 替换 URL 中原有 query（urlunparse 精确替换）。"""
        parsed = urlparse(url)
        return urlunparse(parsed._replace(query=new_query))

    def _detect_semantic(self, attack_text: str, marker: str) -> str:
        """推断后端对同名多值的解析语义。"""
        if marker not in attack_text:
            return "unknown"
        return "last（后值生效）"

    def _build_finding(
        self,
        url: str,
        param: str,
        marker: str,
        status: int,
        semantic: str,
        evidence: str,
        confidence: str,
    ) -> Dict:
        return {
            'url': url,
            'parameter': param,
            'payload': f"{param}=<原值>&{param}={marker}",
            'type': 'HPP（HTTP参数污染）',
            # 见 docs/records/incidents/2026-09-16-hpp-missing-severity.md —— 原实现漏了 severity ⇒ 报告里为空，且被验证分档判进最低档（Low/Info）从而静默跳过 HTTP 验证/exploit。
            'severity': 'Medium',
            'ai_verdict': '高（后端接受同名多值）' if confidence == 'high' else '中（响应异常）',
            'confidence': confidence,
            'evidence': evidence,
            'semantic': semantic,
            'description': (
                "后端接受同名参数的多个取值且未做规范化，攻击者可通过追加同名参数"
                "污染校验逻辑（绕过 WAF/校验/拼接查询）。"
            ),
            'remediation': "对同名参数做规范化（拒绝或合并），校验时使用规范化后的参数值",
        }


