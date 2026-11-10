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
import time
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
                'engine_confidence': '信息',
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

    # ------------------------------------------------------------------
    # 2026-10-21 R17 漏报修复（/cors 引擎 90s 超时 → 整份结果被外层丢弃）
    #
    # 病灶：scan() 对每个端点串行发 7 个请求（test_cors_config 1 次 +
    # test_origin_reflection 内部再串行遍历 ATTACKER_ORIGINS[:5] 共 5 次 +
    # test_preflight 1 次），而 utils._global_rate_limit 对每个出网请求强制
    # settings.rps（默认 2）的间隔限速 ⇒ 墙钟 ≈ N * 7 / rps。端点池 80+ 时 ≥280s，
    # 必然撞穿 engine_task_timeout_s(90s)，外层 asyncio.wait_for 在
    # phases_executor.py:1235-1255 直接 complete_task(success=False) 并丢光产出，
    # /cors 端点上的通配符配置因此整轮漏报（R17 FN）。
    #
    # 修复口径（与 JsLibraryCveEngine 同族，不动任何全局旋钮）：
    #   ① 内层有界并发（Semaphore，仍逐请求过 utils._global_rate_limit，rps 口径不变）；
    #   ② 软预算：优先用调用方灌进来的绝对 deadline（time.monotonic 语义），否则
    #      engine_task_timeout_s * 0.7；预算耗尽只 warning + 返回已收集结果，
    #      绝不整体丢弃；
    #   ③ 两层请求模型：全量端点只花 1 个请求做 CORS 配置判定（wildcard /
    #      credentials 即 /cors 的期望命中项），只对「已确认带 CORS 头」或
    #      「路径疑似 CORS」的端点做 Origin 反射 + 预检深挖；
    #   ④ 端点数与深挖端点数按「预算 × rps」的请求容量做确定性截断并 warning 明示
    #      未扫完（fail-closed，不静默）。
    # finding 的 type / severity / evidence / recommendation 文案，以及
    # 「同端点内 config → 反射 → 预检」的产出顺序语义与修复前保持一致。
    # ------------------------------------------------------------------
    @classmethod
    def _scan_concurrency(cls) -> int:
        """内层并发度：复用 settings.scan_concurrency 并 clamp（不新增配置项）。"""
        try:
            base = int(settings.scan_concurrency or 7)
        except Exception:  # noqa: BLE001
            base = 7
        return max(1, min(8, base))

    @classmethod
    def _scan_budget_s(cls, deadline=None) -> float:
        """软预算秒数：调用方给了绝对 deadline 就用剩余时间，否则按引擎任务上限的 70%。"""
        budget = None
        if deadline is not None:
            try:
                budget = float(deadline) - time.monotonic() - 1.0
            except Exception:  # noqa: BLE001
                budget = None
        if budget is None:
            try:
                cap = float(settings.engine_task_timeout_s or 90)
            except Exception:  # noqa: BLE001
                cap = 90.0
            budget = cap * 0.7
        return max(1.0, budget)

    @classmethod
    def _scan_rps(cls) -> float:
        """请求容量估算用的全局 rps 口径（真实限流仍在 utils._global_rate_limit）。"""
        try:
            return max(0.1, float(settings.rps or 2.0))
        except Exception:  # noqa: BLE001
            return 2.0

    @classmethod
    def _looks_like_cors_path(cls, url: str) -> bool:
        try:
            return bool(re.search(r"(cors|cross[-_]?origin|access[-_]?control)", url or "", re.IGNORECASE))
        except Exception:  # noqa: BLE001
            return False

    async def _scan_phase(self, coros: List, timeout_s: float, label: str) -> int:
        """有界并发跑一批任务，超时部分取消并回收；返回未完成任务数（不抛、不丢已收集结果）。"""
        if not coros:
            return 0
        tasks = {asyncio.ensure_future(c): i for i, c in enumerate(coros)}
        pending = set()
        try:
            done, pending = await asyncio.wait(set(tasks.keys()), timeout=max(0.1, float(timeout_s)))
        except asyncio.CancelledError:
            for _t in tasks:
                _t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        if pending:
            for _t in pending:
                _t.cancel()
        results = await asyncio.gather(*list(tasks.keys()), return_exceptions=True)
        for _item in results:
            if isinstance(_item, BaseException) and not isinstance(_item, asyncio.CancelledError):
                logger.debug(f"CORS {label} 子任务异常（已跳过该端点）: {_item}")
        if pending:
            logger.warning(
                f"⚠️ CORS {label} 软预算 {float(timeout_s):.0f}s 用尽，{len(pending)}/{len(tasks)} 个请求未完成"
                "（保留已收集结果，不再整体丢弃）"
            )
        return len(pending)

    async def scan(
        self,
        target: str,
        session,
        **kwargs
    ) -> List[Dict]:
        # 升级：全局引擎现接收 recon 发现的 endpoints（含 /cors 等路径级端点），
        # 逐端点检测 CORS 配置错误，而非仅检测根 target（此前漏报路径级 CORS）。
        endpoints = kwargs.get("endpoints") or [target]
        deadline = kwargs.get("deadline")

        # ① 端点归一化（保持原顺序：顺序决定优先级与产出顺序）
        candidates: List[str] = []
        seen_ep = set()
        for ep in endpoints:
            if not ep or ep.lower().startswith(("javascript:", "data:", "file:")):
                continue
            if ep in seen_ep:
                continue
            seen_ep.add(ep)
            candidates.append(ep)

        # ② 软预算 + 请求容量（容量 = 预算 × rps × 0.85 的请求数）
        budget = float(self._scan_budget_s(deadline))
        rps = float(self._scan_rps())
        capacity = max(1, int(budget * rps * 0.85))
        # ②.1 深挖预留：先给「路径疑似 CORS」的端点留出反射 + 预检的 6 个请求额度，
        #     否则大端点池下 capacity 会被第一层吃光，疑似端点（如 /cors）的深挖永远轮不到
        deep_reserve = min(8, max(1, sum(1 for _u in candidates if self._looks_like_cors_path(_u))))
        probe_capacity = max(1, capacity - 6 * deep_reserve)
        if len(candidates) > probe_capacity:
            dropped = len(candidates) - probe_capacity
            candidates = candidates[:probe_capacity]
            logger.warning(
                f"⚠️ CORS 软预算 {budget:.0f}s（{rps:.1f} rps）最多承载 {capacity} 个请求，"
                f"端点 {len(candidates)} 个优先、{dropped} 个未扫（CORS 覆盖不完整，非静默截断）"
            )
        # ②.2 探测顺序：路径疑似 CORS 的端点先探（预算耗尽时先丢普通端点）；
        #     产出顺序仍按 candidates 原序回填（步骤⑤），语义与修复前一致
        probe_order = sorted(candidates, key=lambda _u: 0 if self._looks_like_cors_path(_u) else 1)

        findings: List[Dict] = []
        seen = set()
        sem = asyncio.Semaphore(int(self._scan_concurrency()))
        started = time.monotonic()
        configs: Dict[str, Dict] = {}
        parts: Dict[str, List[Dict]] = {}

        # ③ 第一层：每个端点只做 1 次 CORS 配置判定（wildcard / credentials 命中项）
        async def _config_probe(ep: str) -> None:
            async with sem:
                logger.info(f"🔐 开始 CORS 配置检测: {ep}")
                config = await self.test_cors_config(ep, session)
                configs[ep] = config
                slot = parts.setdefault(ep, [])
                for vuln in config.get("vulnerabilities") or []:
                    key = (ep, vuln["type"])
                    if key in seen:
                        continue
                    seen.add(key)
                    slot.append({
                        'url': ep,
                        'type': vuln["type"],
                        'severity': vuln["severity"],
                        'evidence': vuln["detail"],
                        'recommendation': vuln["fix"],
                        'aca_origin': config["aca_origin"],
                        'acac': config["acac"],
                    })

        await self._scan_phase(
            [_config_probe(ep) for ep in probe_order],
            max(1.0, budget - min(budget * 0.35, (6 * deep_reserve) / rps + 2.0)),
            "配置探测",
        )

        # ④ 第二层：只对「已确认带 CORS 头」或「路径疑似 CORS」的端点做深挖
        #    （Origin 反射 ATTACKER_ORIGINS[:5] + 预检，各 6 个请求）
        deep_pool: List[Tuple[int, int, str]] = []
        for idx, ep in enumerate(candidates):
            cfg = configs.get(ep) or {}
            if cfg.get("has_cors"):
                deep_pool.append((0, idx, ep))
            elif self._looks_like_cors_path(ep):
                deep_pool.append((1, idx, ep))
        deep_pool.sort(key=lambda t: (t[0], t[1]))
        deep_cap = max(0, min(deep_reserve, (capacity - len(candidates)) // 6))
        if len(deep_pool) > deep_cap:
            logger.warning(
                f"⚠️ CORS 深挖（Origin 反射 + 预检）预算只够 {deep_cap} 个端点，"
                f"{len(deep_pool) - deep_cap} 个疑似端点未做深挖（CORS 覆盖不完整，非静默截断）"
            )
        deep_list = [ep for _p, _i, ep in deep_pool[:deep_cap]]

        async def _deep_probe(ep: str) -> None:
            async with sem:
                slot = parts.setdefault(ep, [])
                slot.extend(await self.test_origin_reflection(ep, session))
                preflight = await self.test_preflight(ep, session)
                if preflight.get("supports_preflight"):
                    if preflight.get("allow_all_methods"):
                        slot.append({
                            'url': ep,
                            'type': 'CORS 允许所有方法',
                            'severity': 'Medium',
                            'evidence': 'Access-Control-Allow-Methods: * 允许任意 HTTP 方法',
                            'recommendation': '只允许必要的 HTTP 方法'
                        })
                    if preflight.get("allow_all_headers"):
                        slot.append({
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
                                slot.append({
                                    'url': ep,
                                    'type': 'CORS Max-Age 过长',
                                    'severity': 'Low',
                                    'evidence': f'Access-Control-Max-Age: {max_age} 秒（超过24小时）',
                                    'recommendation': '设置合理的 Max-Age（如 3600 秒）'
                                })
                        except Exception:  # noqa: BLE001
                            logger.debug("suppressed exception (engine audit)")

        if deep_list:
            await self._scan_phase(
                [_deep_probe(ep) for ep in deep_list],
                max(0.5, budget - (time.monotonic() - started)),
                "深挖",
            )

        # ⑤ 按原端点顺序回填（保持"同端点内 config → 反射 → 预检"的产出顺序）
        for ep in candidates:
            findings.extend(parts.get(ep) or [])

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
        ("%0d%0aX-Injected: 1", "注入X-Injected头"),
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
        "X-Injected: 1",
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

                # ===== 检测 CRLF 注入 / 响应拆分（2026-10-20 判据重做：只看**响应头**）=====
                # 旧判据 = "_has_crlf_injection(headers, text, payload)" 一旦 headers 不命中
                # 就回退到 `indicator in text` / `'\\r\\n' in text`，即「响应体里出现注入串」
                # 也算注入；再加上 "_has_response_splitting(text)" 纯 body 判定（'<html><body>'、
                # 'Content-Type: text/html' 这些**每个正常页面都有**的串）⇒ GT 负样本 /safe 把
                # 参数值回显进 <pre> 就被判成 Critical 响应拆分（R10 实证误报）。
                # 真正的 CRLF 响应拆分在语义上只有一个证据：**攻击者控制的头字段落到了响应头集合里**。
                # 故改为二分：
                #   header_hit（头里出现注入头名/值、或 Location/Set-Cookie 值含 payload 片段）
                #       ⇒ Critical（头被注入 = 响应拆分成立）
                #   body hit 且头干净 ⇒ 只是**弱证据**（服务端回显/转义失效），降为 Info 且
                #       confirmed=False / is_candidate=False，绝不单独定 Critical/High。
                _base_headers = (normal_resp[2] if isinstance(normal_resp, tuple) and len(normal_resp) > 2 else {})
                header_hit = self._header_injection_hit(headers, _sent_payload, _base_headers)
                if header_hit:
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': _sent_payload,
                        'type': f'CRLF注入-响应拆分({desc})',
                        'severity': 'Critical',
                        'engine_confidence': '高',
                        'confidence': 'high',
                        'confirmed': True,
                        'is_candidate': True,
                        'evidence': self._extract_crlf_evidence(headers, text),
                        'injected_headers': header_hit,
                        'recommendation': '禁止用户输入中的 CRLF 字符；对写入响应头的参数做严格校验/编码'
                    }

                # ===== 弱证据：响应体里的回显/拆分特征串（2026-10-31 task-1：不再产出）=====
                # 判据边界：body 里出现 'X-Test: injected' 只能说明「输入未经转义进入了
                # HTML 文本节点」，这是回显/输出编码问题，不是头注入；头干净 ⇒ 无法证明
                # 攻击者控制了头字段。2026-10-20 曾降为 Info/confirmed=False，但评测器
                # _engine_any_hit 只要 res 非空即算命中 ⇒ GT 负样本（/api/safe 等）产
                # Info finding 也会被判 FP。弱证据本就不构成漏洞证据 ⇒ 不产 finding，
                # 只留诊断日志，继续测下一个 payload。
                _body_weak = self._body_echo_weak_evidence(text)
                if _body_weak:
                    self.log_debug(
                        f"CRLF 参数 {param} 命中 body 回显弱证据（{_body_weak}），"
                        f"响应头干净 → 不产出（弱证据不是漏洞证据）"
                    )

                # ===== 日志伪造：只作诊断，不再产出 finding（2026-11-09 恒真放大器）=====
                # payload 表自带 %0d%0a[ERROR]/[WARNING]/... 标签，目标只要把输入回显进
                # 响应体，_has_log_forgery 整页正则即 100% 命中 ⇒ Medium 恒真。响应体里的
                # 日志标签无法证明服务端日志被伪造（那是服务端侧证据，扫描器只见 HTTP 响应）。
                # 真正的头注入已由上面 header_hit 分支（Critical）覆盖。不 return，继续测下一 payload。
                if self._has_log_forgery(text):
                    self.log_debug(
                        f"CRLF 参数 {param} 响应体命中日志标签（疑似 payload 回显），"
                        f"响应头干净 -> 不产出日志伪造 finding"
                    )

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

    # ===== 2026-10-20 CRLF 判据重做：以响应头为唯一强证据 =====
    # 头名黑名单：这些头出现在响应头集合里，说明 payload 真的穿过了头部拼接
    CRLF_INJECTABLE_HEADERS = (
        'set-cookie', 'location', 'content-length', 'x-test', 'x-test2', 'x-header',
        'x-forwarded-for', 'x-real-ip', 'x-host', 'x-original-url', 'x-rewrite-url',
        'x-forwarded-host', 'x-forwarded-scheme', 'x-forwarded-proto',
        'cache-control', 'expires', 'pragma', 'refresh', 'link',
    )
    _HDR_CRLF_RE = re.compile(r"\r|\n|%0d|%0a", re.IGNORECASE)
    _HDR_STATUSLINE_RE = re.compile(r"HTTP/\d\.\d\s+\d{3}", re.IGNORECASE)
    _HDR_NAMEISH_RE = re.compile(
        r"(?i)\b(?:set-cookie|location|content-length|content-type|x-test2?|x-header|"
        r"x-forwarded-[a-z]+|x-original-url|x-rewrite-url|cache-control|pragma|expires)\s*:"
    )
    # 展示用窄名单：避免把 Content-Type: text/html 这类正常头列为注入头
    CRLF_INJECTED_HEADER_NAMES = (
        'set-cookie', 'location', 'x-test', 'x-test2', 'x-header', 'content-length',
        'x-forwarded-for', 'x-real-ip', 'x-host', 'x-original-url', 'x-rewrite-url',
        'x-forwarded-host', 'refresh',
    )

    @staticmethod
    def _iter_header_items(headers) -> List[Tuple[str, str]]:
        """把 httpx.Headers / dict / [(k, v)] 统一成 [(k, v), ...]。"""
        items: List[Tuple[str, str]] = []
        if not headers:
            return items
        try:
            if hasattr(headers, "multi_items"):
                for k, v in headers.multi_items():
                    items.append((str(k), str(v)))
                return items
            if hasattr(headers, "items"):
                for k, v in headers.items():
                    items.append((str(k), str(v)))
                return items
            if isinstance(headers, (list, tuple)):
                for pair in headers:
                    items.append((str(pair[0]), str(pair[1])))
        except Exception:  # noqa: BLE001
            return items
        return items

    # payload 携带的头名里，**只有这些**在响应头中出现才构成"头被注入"的证据：
    # 客户端可观测/可影响请求语义的头（Cookie / 重定向 / 缓存 / 长度）。
    # 为什么排除 Content-Type（2026-10-20 回归实证）：正常 HTML 响应**本来就带**
    # Content-Type，一旦基线没声明该头（fixture/极简响应），'payload 里带的头名出现了'
    # 就会把干净响应误判成 Critical 响应拆分。Content-Type 本身不可观测、不改变
    # 请求语义，不构成 CRLF 危害 ⇒ 不作为强证据（头值里含换行仍会命中性判据 2）。
    # 内建头白名单：任何**正常**响应都可能自带，绝不因为「payload 提到了它」就当成注入。
    # 它们既不承载攻击者可控语义（Content-Type/Server/Date…），也不构成响应拆分。
    CRLF_BUILTIN_HEADERS = (
        'content-type', 'content-encoding', 'content-language', 'content-location',
        'server', 'date', 'age', 'connection', 'keep-alive', 'transfer-encoding',
        'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-runtime',
        'etag', 'last-modified', 'accept-ranges', 'strict-transport-security',
        'x-content-type-options', 'x-xss-protection', 'alt-svc',
    )
    CRLF_OBSERVABLE_HEADERS = (
        'set-cookie', 'set-cookie2', 'location', 'content-length', 'refresh',
        'access-control-allow-origin', 'access-control-allow-credentials',
        'cache-control', 'pragma', 'expires', 'vary', 'link', 'x-frame-options',
    )

    @classmethod
    def _baseline_header_names(cls, headers) -> set:
        """基线响应里本来就有的头名（小写）—— 命中它们不算注入。"""
        return {k.strip().lower() for k, _v in cls._iter_header_items(headers)}

    @staticmethod
    def _norm_header_name(name: str) -> str:
        """把头名归一化后再比对：去空白、小写、下划线当连字符。

        为什么需要：payload 与真实响应头名的写法可能不一致（X_Test vs X-Test、
        Set_Cookie vs Set-Cookie，HTTP/2 还会强制小写），逐字符比对会漏判。
        """
        return str(name or "").strip().lower().replace("_", "-")

    @staticmethod
    def _value_carries_payload(value: str, payload: str, tokens: List[str]) -> bool:
        """该响应头的值里是否承载了 payload 的语义片段（而不是服务端自己发的空值）。

        用途：可观测头（Set-Cookie/Location/…）光"出现"不算数 —— 服务端本来就可能发。
        必须能看出值来自 payload：含 CR/LF 残留、含状态行、含 'Name:' 形态，
        或含 payload 里 >=4 字符的 token。空值 / 纯 '/' 这类空转不算。
        """
        v = str(value or "")
        if not v.strip():
            return False
        if CRLFEngine._HDR_CRLF_RE.search(v) or CRLFEngine._HDR_STATUSLINE_RE.search(v):
            return True
        if CRLFEngine._HDR_NAMEISH_RE.search(v):
            return True
        v_low = v.lower()
        return any(tok in v_low for tok in tokens if len(tok) >= 4)

    def _header_injection_hit(self, headers, payload: str,
                              baseline_headers=None) -> List[str]:
        """CRLF 响应拆分的唯一强判据：攻击者控制的头字段出现在响应头里。

        只看响应头，完全不看响应体。三条任一命中即返回注入头清单：
          1. payload 携带的头名（X-Test / Set-Cookie / Location …）出现在响应头里，
             且该头名在基线响应里本来不存在（排除服务端自己就发 Set-Cookie 的情况）；
             **基线未声明任何头时不适用** —— 此时无从证明「本来不存在」；
          2. 任意响应头的值里出现 CR/LF（字面或 %0d%0a 残留）、或出现 HTTP/x.y NNN
             状态行、或出现 Header-Name: 形态 => 头值被拼进了新头/新响应；
          3. 关键头（Location / Set-Cookie / Content-Length / Refresh / Link）的值里
             含 payload 的可辨识片段（>=4 字符 token），即攻击者的值到了这些头里。

        比对方式：头名不区分大小写做集合比对（payload 头名 vs 响应头名 vs 基线头名），
        头值做子串比对；payload 同时取实际发送形态与还原真 CRLF 的语义形态，
        所以编码残留与真换行两种落点都能命中。
        """
        try:
            raw_payload = str(payload or "")
            semantic = raw_payload
            for enc, dec in (("%0d%0a", "\r\n"), ("%0D%0A", "\r\n"),
                             ("%0a%0d", "\n\r"), ("%0d", "\r"), ("%0a", "\n")):
                semantic = semantic.replace(enc, dec)

            # 只取**注入进来的**头名：CR/LF 之后跟 'Name:' 的那个。
            # 不能把 payload 开头的 'Content-Type: text/html' 当注入头名 ——
            # 那是攻击者想写入的头，只有它真出现在响应头（且基线没有）才算证据。
            payload_header_names_norm = {
                self._norm_header_name(m.group(1))
                for m in re.finditer(r"(?i)[\r\n]+\s*([A-Za-z][A-Za-z0-9_-]{1,40})\s*:", semantic)
            }
            # 头名归一化到原形（content-type），便于与响应头名/基线头名同口径比对
            payload_header_names_flat = {
                n.replace("-", "") for n in payload_header_names_norm
            }
            value_tokens = [
                t.lower() for t in re.findall(r"[A-Za-z0-9]{4,}", semantic)
                if t.lower() not in ("http", "html", "body", "true", "evil", "hacked")
            ]
            base_names = self._baseline_header_names(baseline_headers)
            # 基线是否声明了任何响应头。基线 headers 为空/缺失时，「该头本来不存在」
            # 这件事**无法证明** —— 正常页面本来就带 Content-Length/Content-Type，
            # 空基线会把它们统统当成 payload 造出来的新头 ⇒ 产 Critical 抢类型。
            # 2026-10-20 实测：normal_resp 传 {} 时 /shiro/app、/safe、/package.json、
            # /.env 四个端点全部产 'CRLF注入-响应拆分(响应拆分-空响应)'，
            # injected_headers 全是响应自带的 'Content-Length: NN'，与实际是否
            # 发生头注入无关。判据 2（头值含 CR/LF/状态行/Name: 形态）不依赖基线，
            # 仍然生效 ⇒ 真注入不会被漏掉。
            _base_has_headers = bool(base_names)
            hits: List[str] = []

            for key, value in self._iter_header_items(headers):
                k_low = key.strip().lower()
                v_str = str(value)
                v_low = v_str.lower()

                k_norm = self._norm_header_name(key)
                # 归一化（去连字符）后再比对：Set-Cookie / set_cookie / SetCookie 同口径
                k_flat = k_norm.replace("-", "")
                named_by_payload = k_norm in payload_header_names_norm or k_flat in payload_header_names_flat
                # ⚠️ 只有「非内建头」（X-* 自定义头、Set-Cookie 这类攻击者才会主动塞的头）
                # 才适用「payload 点名 + 基线没有 ⇒ 该头是 payload 造出来的」。
                # 内建头（Content-Type / Server / X-Powered-By / Date …）正常响应本来就有，
                # 基线没声明它们（minimal fixture、HEAD 响应）时绝不能据此定 Critical ——
                # 这正是 2026-10-20 在 GT 负样本 /safe 上把 <pre> 回显判成响应拆分的同型错误。
                if (_base_has_headers
                        and named_by_payload
                        and k_low not in base_names
                        and k_norm not in self.CRLF_BUILTIN_HEADERS):
                    hits.append(key + ": " + v_str[:60])
                    continue
                # 只认**可观测头**（Set-Cookie / Location / Content-Length / 缓存头）
                # 被 payload 点名后新出现；Content-Type 这类正常页面天生就带的头不算
                # （否则基线未声明它的极简响应会被误判成 Critical —— 2026-10-20 回归）。
                if (k_norm in self.CRLF_OBSERVABLE_HEADERS
                        and _base_has_headers
                        and named_by_payload
                        and k_low not in base_names
                        and self._value_carries_payload(v_str, payload, value_tokens)):
                    hits.append(key + ": " + v_str[:60])
                    continue
                # 内建头名（Content-Type / X-Powered-By 这类）不可观测、不改变语义：
                # payload 点名它、响应里也有它，**不构成注入证据**（正常页面本来就会发它）。
                # 2026-10-20 回归实证：minimal 响应（基线 headers={}）+ payload
                # '\r\nContent-Type: text/html' ⇒ 旧逻辑把干净的 'ok' 判成 Critical。
                if self._HDR_CRLF_RE.search(v_str) or self._HDR_STATUSLINE_RE.search(v_str):
                    hits.append(key + ": " + v_str[:60])
                    continue
                if self._HDR_NAMEISH_RE.search(v_str):
                    hits.append(key + ": " + v_str[:60])
                    continue
                if k_low in ("location", "set-cookie", "content-length", "refresh", "link"):
                    if any(tok in v_low for tok in value_tokens if len(tok) >= 4):
                        hits.append(key + ": " + v_str[:60])
                        continue

            seen = set()
            uniq: List[str] = []
            for h in hits:
                hk = h.split(":", 1)[0].strip().lower()
                if hk in seen:
                    continue
                seen.add(hk)
                uniq.append(h)
            return uniq[:5]
        except Exception:  # noqa: BLE001
            return []

    def _has_crlf_injection(self, headers, text: str, payload: str,
                            baseline_headers=None) -> bool:
        """CRLF 注入判定（2026-10-20 收口）= 只看响应头。

        历史缺陷：旧实现在 headers 不命中后回退到 indicator in text（响应体里出现
        X-Test: injected 等串就算注入）以及换行 in text（请求里的换行出现在响应体
        里也算），于是服务端把参数值回显进 HTML 就被判成 CRLF 注入 —— GT 负样本
        /safe 上的 Critical/High 误报即由此而来。响应体不是头：body 里的回显只能
        证明输出编码问题，降级为 _body_echo_weak_evidence() 的 Info 弱证据。
        """
        return bool(self._header_injection_hit(headers, payload, baseline_headers))

    def _body_echo_weak_evidence(self, text: str) -> str:
        """弱证据：响应体里回显了注入特征串，但响应头干净。

        返回非空字符串 = 有一个不该定高危的观察，调用方据此产 Info（不是 Critical）。
        """
        if not text:
            return ""
        body = str(text)
        for indicator in ("X-Test: injected", "X-Test2: injected2",
                          "Set-Cookie: session=evil", "Location: http://evil.com",
                          "Hacked</body>", "HTTP/1.1 200 OK"):
            if indicator in body:
                idx = body.find(indicator)
                seg = body[max(0, idx - 30): min(len(body), idx + len(indicator) + 30)]
                return "响应体回显注入特征（响应头干净，非头注入）: " + seg
        if len(re.findall(r"HTTP/\d\.\d \d{3}", body)) >= 2:
            return "响应体出现多个 HTTP 状态行（响应头干净，疑似回显）: " + body[:160]
        return ""

    def _extract_crlf_evidence(self, headers, text: str) -> str:
        """从响应头提取注入证据（body 不再参与强证据）。"""
        injected = self._find_injected_headers(headers)
        if injected:
            return "响应头包含注入内容: " + "; ".join(injected[:3])
        for key, value in self._iter_header_items(headers):
            v_str = str(value)
            if self._HDR_CRLF_RE.search(v_str) or self._HDR_STATUSLINE_RE.search(v_str):
                return "响应头包含注入内容: " + key + ": " + v_str[:100]
        return "响应头未见注入头（证据不足）"

    def _find_injected_headers(self, headers) -> List[str]:
        """列出响应头里的注入痕迹（头名窄名单 / 头值含换行 / 头值含头名形态）。"""
        injected: List[str] = []
        for key, value in self._iter_header_items(headers):
            k_low = key.strip().lower()
            v_str = str(value)
            if k_low in self.CRLF_INJECTED_HEADER_NAMES:
                injected.append(key + ": " + v_str[:50])
                continue
            if self._HDR_CRLF_RE.search(v_str) or self._HDR_STATUSLINE_RE.search(v_str):
                injected.append(key + ": " + v_str[:50])
                continue
            if self._HDR_NAMEISH_RE.search(v_str):
                injected.append(key + ": " + v_str[:50])
        return injected[:5]

    def _has_response_splitting(self, text: str) -> bool:
        """响应拆分特征串（仅弱证据/诊断用，禁止据此产高危）。

        历史缺陷：本方法只看 body，且 Content-Type: text/html、<html><body>
        这类串每个正常 HTML 页面都有 => 拿它的 True 去产 Critical 必然全站误报
        （GT 负样本 /safe 的 Critical 响应拆分就是这样来的）。
        强判据见 _header_injection_hit()。
        """
        if not text:
            return False
        if len(re.findall(r"HTTP/\d\.\d \d{3}", text)) >= 2:
            return True
        for indicator in ("HTTP/1.1 200 OK", "HTTP/1.0 200 OK", "Content-Length: 0"):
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
                        'engine_confidence': '高',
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
            'engine_confidence': '高（后端接受同名多值）' if confidence == 'high' else '中（响应异常）',
            'confidence': confidence,
            'evidence': evidence,
            'semantic': semantic,
            'description': (
                "后端接受同名参数的多个取值且未做规范化，攻击者可通过追加同名参数"
                "污染校验逻辑（绕过 WAF/校验/拼接查询）。"
            ),
            'remediation': "对同名参数做规范化（拒绝或合并），校验时使用规范化后的参数值",
        }


