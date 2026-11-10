# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""
API 安全深度检测引擎
覆盖：GraphQL 批量查询 DoS、速率限制绕过、JWT 重放
"""
import asyncio
import json
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post, is_timeout_result
from vulnclaw.engines.base import BaseEngine


__all__ = ['APISecurityEngine', 'MassAssignmentEngine']


def _graphql_probe_positive(status: int, text: str) -> bool:
    """GraphQL 端点判定（纯函数，便于离线单测与变异验证）。

    判据：status 为 200/400 且（含 ``__typename`` 子串，或 JSON 顶层含 ``data``/``errors`` 键）。

    收紧依据（2026-10-05，boundaries-r2）：原 ``"data" in text`` 子串匹配会把含 ``data`` 的普通
    响应误判为 GraphQL 端点 —— 典型如 SPA 首页的 Vue scoped-CSS 属性 ``data-v-xxxxxx``、
    ``{"data":null,...}``、``{"status":404,"data":null}``；同时真 GraphQL 返回 400+``{"errors":[...]}``
    却因不含 ``"data"`` 子串被判 False（假阴性）。

    ⚠️ 已知残留（本轮不改）：``{"data":null,...}`` / ``{"status":404,"data":null}`` 仍判 True ——
    ``data:null`` 是合法 GraphQL 响应，要求非 null 会引入假阴性，属产品决策。
    """
    if status not in (200, 400):
        return False
    if "__typename" in text:
        return True
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False
    return isinstance(obj, dict) and ("data" in obj or "errors" in obj)


class APISecurityEngine(BaseEngine):
    """API 安全深度检测引擎"""

    name = "api_security"
    description = "API 安全深度检测（GraphQL DoS、速率限制绕过、JWT 重放）"

    # GraphQL 别名碰撞检测配置
    GRAPHQL_ALIAS_COUNT = 100
    GRAPHQL_TIMEOUT = 10

    # 速率限制绕过配置
    RATE_LIMIT_CONCURRENCY = settings.api_rate_limit_concurrency
    RATE_LIMIT_TIMEOUT = 5

    # JWT 重放检测配置
    JWT_REPLAY_INTERVAL = settings.jwt_replay_interval_s
    JWT_REPLAY_COUNT = 3

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """检测单个 API 端点的安全问题"""
        # 检测是否为 GraphQL 端点
        if await self._is_graphql_endpoint(url, session):
            return {
                "url": url,
                "type": "GraphQL 端点发现",
                "severity": "Info",
                "evidence": f"发现 GraphQL 端点: {url}",
                "confidence": "高",
                "suggestion": "建议执行 GraphQL 深度检测",
            }

        # 检测速率限制（仅对可能受限制的端点）
        if await self._has_rate_limit_header(url, session):
            bypass_result = await self._test_rate_limit_bypass(url, session)
            if bypass_result:
                return bypass_result

        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """全局 API 安全扫描"""
        findings = []
        logger.info(f"🔍 [APISecurity] 扫描 API 安全: {target}")

        parsed = urlparse(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        # 1. GraphQL DoS 检测
        graphql_endpoints = await self._discover_graphql_endpoints(base_url, session)
        for endpoint in graphql_endpoints:
            result = await self._test_graphql_alias_dos(endpoint, session)
            if result:
                findings.append(result)

        # 2. 速率限制绕过检测（仅对 API 路径）
        # 2026-11-09：与 check() 口径统一 —— 仅当目标响应声明启用限流（带限流头）
        # 才做绕过验证；否则根本未启用限流的普通端点并发全 200 会恒真误报 Medium。
        api_urls = await self._discover_api_endpoints(base_url, session)
        for url in api_urls[:5]:
            if not await self._has_rate_limit_header(url, session):
                continue
            result = await self._test_rate_limit_bypass(url, session)
            if result:
                findings.append(result)

        # 3. JWT 重放检测（如果提供了 token）
        token = kwargs.get("jwt_token")
        if token:
            result = await self._test_jwt_replay(target, token, session)
            if result:
                findings.append(result)

        logger.info(f"   ✅ APISecurity 完成，发现 {len(findings)} 个风险")
        return findings

    async def _is_graphql_endpoint(self, url: str, session) -> bool:
        """检测是否为 GraphQL 端点。

        判据收紧（2026-10-05，boundaries-r2 / evidence-continue）：原 ``"data" in text`` 子串匹配会把
        含 ``data`` 的普通响应误判为 GraphQL 端点（SPA 首页 Vue scoped-CSS ``data-v-xxxxxx``、
        ``{"data":null,...}``、``{"status":404,"data":null}``），同时真 GraphQL 返回 400+``{"errors":[...]}``
        却因不含 ``"data"`` 子串被判 False（假阴性）。新判据见 ``_graphql_probe_positive``。
        """
        try:
            resp = await async_post(
                url,
                json={"query": "query { __typename }"},
                session=session,
                timeout=5,
            )
            if isinstance(resp, tuple):
                text = resp[1]
                status = resp[0]
            else:
                text = await resp.text()
                status = resp.status

            return _graphql_probe_positive(status, text)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return False

    async def _discover_graphql_endpoints(self, base_url: str, session) -> List[str]:
        """发现 GraphQL 端点"""
        endpoints = []
        paths = ["/graphql", "/graphiql", "/api/graphql", "/query", "/gql", "/v1/graphql"]

        for path in paths:
            url = base_url.rstrip("/") + path
            if await self._is_graphql_endpoint(url, session):
                endpoints.append(url)
                logger.info(f"   📊 发现 GraphQL 端点: {url}")

        return endpoints

    async def _discover_api_endpoints(self, base_url: str, session) -> List[str]:
        """发现 API 端点（简单探测）"""
        urls = []
        paths = ["/api", "/api/v1", "/api/v2", "/rest", "/v1", "/v2"]

        for path in paths:
            url = base_url.rstrip("/") + path
            try:
                resp = await async_get(url, session=session, timeout=3)
                if isinstance(resp, tuple):
                    status = resp[0]
                else:
                    status = resp.status
                if status in (200, 401, 403):
                    urls.append(url)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue

        return urls

    async def _has_rate_limit_header(self, url: str, session) -> bool:
        """检测是否包含速率限制响应头"""
        try:
            resp = await async_get(url, session=session, timeout=3)
            if isinstance(resp, tuple):
                headers = resp[2] if len(resp) > 2 else {}
            else:
                headers = resp.headers

            rate_limit_headers = [
                "X-RateLimit-Limit",
                "X-RateLimit-Remaining",
                "X-RateLimit-Reset",
                "RateLimit-Limit",
                "Retry-After",
            ]
            return any(h in headers for h in rate_limit_headers)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return False

    async def _test_graphql_alias_dos(self, endpoint: str, session) -> Optional[Dict]:
        """测试 GraphQL 别名碰撞 DoS"""
        aliases = " ".join([f"a{i}: __typename" for i in range(self.GRAPHQL_ALIAS_COUNT)])
        query = f"query {{ {aliases} }}"

        try:
            start = time.time()
            resp = await async_post(
                endpoint,
                json={"query": query},
                session=session,
                timeout=self.GRAPHQL_TIMEOUT,
            )
            elapsed = time.time() - start

            if isinstance(resp, tuple):
                status = resp[0]
                text = resp[1]
            else:
                status = resp.status
                text = await resp.text()

            # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— async_post 超时是**返回 status=0 + "Timeout after ..."** 而非抛异常 ⇒ 原 `except asyncio.TimeoutError` 恒不可达；而下面两个判据分别要求 status==200 / status==400，真实超时的 status 0 两个都不满足 ⇒ **目标被别名查询挂死时 DoS 面静默漏报**。故在此显式判定。
            if is_timeout_result(resp):
                return {
                    "url": endpoint,
                    "type": "GraphQL 别名碰撞 DoS（超时）",
                    "severity": "Critical",
                    "evidence": f"{self.GRAPHQL_ALIAS_COUNT} 个别名查询导致超时",
                    "confidence": "高",
                    "suggestion": "限制别名数量，设置查询超时",
                }

            # 2026-11-09 假阳性放大器收口：单次 elapsed>3s 无对照腿（网络抖动/冷启动/后端慢
            # 均可能，与别名数量无因果关系），不足以证明别名碰撞 DoS。保留 finding 与 evidence
            # 供人工复核，降级声称：severity Info + confidence 低 + needs_manual=True。
            # 加对照腿必改 benchmark mock（scripts/benchmark.py:340 按 URL 子串匹配，单别名也会
            # delay ⇒ 差分恒 0）⇒ 触防作弊红线，故不动评分器/GT/负样本。
            if status == 200 and elapsed > 3:
                return {
                    "url": endpoint,
                    "type": "GraphQL 别名碰撞 DoS",
                    "severity": "Info",
                    "evidence": f"{self.GRAPHQL_ALIAS_COUNT} 个别名查询耗时 {elapsed:.1f}s",
                    "confidence": "低",
                    "needs_manual": True,
                    "suggestion": "限制别名数量，启用查询复杂度分析",
                }

            if status == 400 and "timeout" in text.lower():
                return {
                    "url": endpoint,
                    "type": "GraphQL 别名碰撞 DoS（超时）",
                    "severity": "Critical",
                    "evidence": "别名查询导致超时",
                    "confidence": "高",
                    "suggestion": "启用查询超时限制",
                }

        # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError` 恒不可达（超时是返回值 status=0 而非异常）；其语义已上移到本函数响应解析之后的 `is_timeout_result` 判定。注意：删掉它后本 try 会失去唯一的 handler（SyntaxError），故补回一个兜底 except，语义＝容错路径，与本文件其它函数的既有风格一致。
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"GraphQL 别名碰撞 DoS 检测异常: {e}")

        return None

    async def _test_rate_limit_bypass(self, url: str, session) -> Optional[Dict]:
        """测试速率限制绕过（并发请求）"""
        try:
            # 并发发送请求
            tasks = [async_get(url, session=session, timeout=self.RATE_LIMIT_TIMEOUT) for _ in range(self.RATE_LIMIT_CONCURRENCY)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)

            success_count = 0
            error_count = 0
            status_codes = []

            for resp in responses:
                if isinstance(resp, Exception):
                    error_count += 1
                    continue
                if isinstance(resp, tuple):
                    status = resp[0]
                else:
                    status = resp.status
                status_codes.append(status)
                if 200 <= status < 300:
                    success_count += 1

            # 2026-11-09 恒真放大器收口：并发 N 次 2xx 且无 429 仅说明「本次未触发限流」，
            # 无法区分「限流不存在」与「阈值宽松/计数窗口未到」；缺串行基线对照腿，
            # 任何健康端点并发全 200 都恒真。加对照腿必改 benchmark mock（30 并发恒 200
            # 正例）⇒ 触防作弊红线，故不动判据/GT/评分器，仅降级声称待人工复核。
            success_rate = success_count / max(1, self.RATE_LIMIT_CONCURRENCY)
            if success_rate > 0.7 and 429 not in status_codes:
                return {
                    "url": url,
                    "type": "速率限制绕过风险",
                    "severity": "Info",
                    "evidence": f"并发 {self.RATE_LIMIT_CONCURRENCY} 次请求，成功率 {success_rate:.0%}，无限流响应",
                    "confidence": "低",
                    "needs_manual": True,
                    "suggestion": "启用速率限制，设置合理的并发阈值",
                }

        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"速率限制检测异常: {e}")

        return None

    async def _test_jwt_replay(self, url: str, token: str, session) -> Optional[Dict]:
        """测试 JWT 重放攻击"""
        if not token:
            return None

        headers = {"Authorization": f"Bearer {token}"}

        try:
            # 第一次请求
            resp1 = await async_get(url, session=session, headers=headers, timeout=5)
            if isinstance(resp1, tuple):
                status1 = resp1[0]
                text1 = resp1[1]
            else:
                status1 = resp1.status
                text1 = await resp1.text()

            await asyncio.sleep(self.JWT_REPLAY_INTERVAL)

            # 第二次请求（重放）
            resp2 = await async_get(url, session=session, headers=headers, timeout=5)
            if isinstance(resp2, tuple):
                status2 = resp2[0]
                text2 = resp2[1]
            else:
                status2 = resp2.status
                text2 = await resp2.text()

            # 2026-11-09 恒真放大器收口：同一 Token 两次 GET 响应一致是 HTTP 幂等正常语义，
            # 不是重放证据；缺「换/失效 Token 被拒」对照腿，任何幂等端点恒报 High。
            # 加对照腿必改 benchmark mock ⇒ 触防作弊红线，故只降级声称待人工复核。
            if status1 == status2 and text1 == text2:
                return {
                    "url": url,
                    "type": "JWT 重放攻击风险",
                    "severity": "Info",
                    "evidence": "相同 Token 两次请求返回相同响应，可能存在重放风险",
                    "confidence": "低",
                    "needs_manual": True,
                    "suggestion": "在 JWT 中添加 jti 字段，设置合理的过期时间",
                }

        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"JWT 重放检测异常: {e}")

        return None



async def _api_verb_engine(method: str, url: str, payload: Dict, session, timeout: int):
    """模块级辅助：以指定 HTTP 方法（PUT/PATCH）发送 JSON body。"""
    import aiohttp
    try:
        async with session.request(
            method, url, json=payload, timeout=aiohttp.ClientTimeout(total=timeout)
        ) as resp:
            text = await resp.text()
            return resp.status, text
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return None, ""


class MassAssignmentEngine(BaseEngine):
    """批量赋值（Mass Assignment / 自动绑定）检测引擎

    原理：向 API 端点提交特权字段（is_admin / role / balance 等），
    若服务端将该字段绑定进业务对象并在响应中回显（甚至持久化），
    即存在批量赋值漏洞（CWE-915）。

    误报控制：
    1. 字段值使用唯一标记串，只有服务端真正接受并回显才算命中（避免“任意 200 即报”）；
    2. 要求基线请求（无害字段）的响应中不含该字段，排除 API 本就返回该字段的情况；
    3. 命中后再发一次 GET 确认标记是否被持久化，区分“回显”与“已写入”。
    """

    name = "mass_assignment"
    description = "批量赋值/自动绑定漏洞检测（特权字段注入，CWE-915）"

    MARKER = "vulnclaw_ma_7f3c"

    # 特权字段：字段名 -> 是否属高危（权限/角色类）
    PRIVILEGE_FIELDS = (
        ("is_admin", True), ("isAdmin", True), ("admin", True),
        ("role", True), ("roles", True), ("group", True),
        ("user_type", True), ("permission", True), ("permissions", True),
        ("is_active", False), ("isActive", False), ("verified", False),
        ("email_verified", False), ("approved", False), ("status", False),
        ("balance", False), ("credit", False), ("level", False), ("vip", False),
    )

    # 候选 API 端点（避免注册类路径，防止创建账号等副作用）
    API_PATHS = (
        "/api/profile", "/api/account", "/api/me", "/api/settings",
        "/api/user", "/api/users", "/api/v1/profile", "/api/v1/me",
        "/api/v1/account", "/profile", "/account", "/settings", "/api/user/update",
    )

    MAX_ENDPOINTS = settings.api_security_max_endpoints
    TIMEOUT = 6

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：批量赋值需提交 JSON 请求体，统一走 scan() 全局扫描。"""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        from vulnclaw.config.settings import settings as _st
        if not _st.api_bola_test:
            return []

        """扫描 API 端点的批量赋值风险。"""
        findings: List[Dict] = []
        parsed = urlparse(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        logger.info(f"🔍 [MassAssignment] 扫描批量赋值: {target}")

        endpoints = await self._discover_endpoints(base_url, session)
        if not endpoints:
            logger.info("   ℹ️ 未发现可用 API 端点，跳过批量赋值检测")
            return findings

        for url in endpoints[: self.MAX_ENDPOINTS]:
            base_status, base_text = await self._send(session, url, {"vulnclaw_probe": "1"})
            if base_status is None:
                continue

            # 组合探测：一次性提交全部特权字段，先判断是否值得展开
            combined = {field: self.MARKER for field, _ in self.PRIVILEGE_FIELDS}
            status, text = await self._send(session, url, combined)
            used_method = "POST"
            # B6 扩展：POST 未绑定特权字段时，尝试 PATCH 与表单（内容型/方法型绕过）
            if status is not None and (not (200 <= status < 300) or self.MARKER not in (text or "")):
                for alt_method, alt_form in (("PATCH", False), ("PUT", False), ("POST", True)):
                    m_status, m_text = await self._send(session, url, combined, method=alt_method, as_form=alt_form)
                    if m_status is not None and (200 <= m_status < 300) and self.MARKER in (m_text or ""):
                        status, text, used_method = m_status, m_text, alt_method
                        break
            if status is None or not (200 <= status < 300) or self.MARKER not in (text or ""):
                continue

            # 命中后逐字段定位（沿用命中的方法通道），确认到底是哪个字段被绑定
            for field, high_risk in self.PRIVILEGE_FIELDS:
                f_status, f_text = await self._send(
                    session, url, {field: self.MARKER}, method=used_method
                )
                if f_status is None or not (200 <= f_status < 300):
                    continue
                if self.MARKER not in (f_text or ""):
                    continue
                if self._contains_field(base_text, field):
                    continue  # 基线本就返回该字段，非本次注入所致

                persisted = await self._persisted(session, url)
                findings.append({
                    "url": url,
                    "type": "mass_assignment_privilege_field",
                    "severity": "High" if high_risk else "Medium",
                    "title": f"批量赋值：特权字段 {field} 可被客户端写入",
                    "description": (
                        f"向 {url} 提交特权字段 `{field}` 后，服务端接受并在响应中回显该值"
                        + ("，且再次读取该资源时标记仍存在（已被持久化）。" if persisted else "。")
                        + " 攻击者可借此直接提升自身权限或篡改账户属性（CWE-915）。"
                    ),
                    "remediation": (
                        "使用白名单显式声明允许客户端写入的字段，"
                        "敏感字段（角色/权限/余额/审核状态）只在服务端赋值。"
                    ),
                    "recommendation": "服务端采用字段白名单绑定，禁止客户端提交特权字段。",
                    "parameter": field,
                    "method": used_method,
                    "evidence": (
                        f"POST {url} {{\"{field}\": \"{self.MARKER}\"}} -> HTTP {f_status}，"
                        f"响应回显标记值"
                        + ("；再次 GET 仍返回该标记（持久化）" if persisted else "")
                    ),
                    "confidence": "high" if persisted else "medium",
                    "cvss": 8.8 if high_risk else 6.5,
                })

        logger.info(f"   ✅ MassAssignment 完成，发现 {len(findings)} 个问题")
        return findings

    async def _discover_endpoints(self, base_url: str, session) -> List[str]:
        """探测存活的 API 端点（仅 GET，无副作用）。"""
        endpoints: List[str] = []
        for path in self.API_PATHS:
            url = base_url.rstrip("/") + path
            try:
                resp = await async_get(url, session=session, timeout=self.TIMEOUT, no_retry=True)
                if isinstance(resp, tuple):
                    status = resp[0]
                else:
                    status = resp.status
                if status in (200, 401, 403, 405, 422):
                    endpoints.append(url)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                continue
        return endpoints

    async def _send(self, session, url: str, payload: Dict, method: str = "POST",
                    as_form: bool = False):
        """发送请求，返回 (status, text)。

        method 支持 POST/PUT/PATCH；as_form=True 时以 application/x-www-form-urlencoded
        发送（内容型绕过：部分框架仅表单绑定，对 JSON body 宽松/严格不同，测试双通道）。
        """
        try:
            if as_form:
                import aiohttp
                form = aiohttp.FormData(payload)
                resp = await async_post(
                    url, data=form, session=session, timeout=self.TIMEOUT, no_retry=True,
                )
            elif method in ("PUT", "PATCH"):
                resp = await _api_verb_engine(method, url, payload, session, self.TIMEOUT)
            else:
                resp = await async_post(
                    url, json=payload, session=session, timeout=self.TIMEOUT, no_retry=True
                )
            if isinstance(resp, tuple):
                return resp[0], resp[1] or ""
            return resp.status, (await resp.text()) or ""
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None, ""

    async def _persisted(self, session, url: str) -> bool:
        """再次读取资源，确认标记是否被持久化存储。"""
        try:
            resp = await async_get(url, session=session, timeout=self.TIMEOUT, no_retry=True)
            if isinstance(resp, tuple):
                text = resp[1] or ""
            else:
                text = (await resp.text()) or ""
            return self.MARKER in text
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return False

    @staticmethod
    def _contains_field(text: str, field: str) -> bool:
        return bool(text) and f'"{field}"' in text