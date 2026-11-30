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
import os
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post, is_timeout_result
from vulnclaw.engines.base import BaseEngine


__all__ = ['APISecurityEngine', 'MassAssignmentEngine', 'SchemaFuzzEngine']


def _graphql_probe_positive(status: int, text: str) -> bool:
    """GraphQL 端点判定（纯函数，便于离线单测与变异验证）。

    判据：status 为 200/400 且（含 ``__typename`` 子串，或 JSON 顶层含 ``data``/``errors`` 键）。

    收紧依据（2026-10-05，boundaries-r2）：原 ``"data" in text`` 子串匹配会把含 ``data`` 的普通
    响应误判为 GraphQL 端点 —— 典型如 SPA 首页的 Vue scoped-CSS 属性 ``data-v-xxxxxx``、
    ``{"data":null,...}``、``{"status":404,"data":null}``；同时真 GraphQL 返回 400+``{"errors":[...]}``
    却因不含 ``"data"`` 子串被判 False（假阴性）。

    ⚠️ 2026-11-16 残留已修复：裸 data:null 无 errors 判 False（有 errors 仍 True，无假阴性）：``{"data":null,...}`` / ``{"status":404,"data":null}`` 仍判 True ——
    ``data:null`` 是合法 GraphQL 响应，要求非 null 会引入假阴性，属产品决策。
    """
    if status not in (200, 400):
        return False
    if "__typename" in text:
        return True
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
        return False
    if not isinstance(obj, dict):
        return False
    if "errors" in obj:
        return True
    # 2026-11-16 residual fix: bare data:null without errors is not a
    # spec-compliant GraphQL response (spec: null data requires errors);
    # {"status":404,"data":null} decoys are rejected (no false negatives:
    # error responses keep True via the errors branch).
    return "data" in obj and obj["data"] is not None


_SECLISTS_API_MAX = 80  # 2026-11-25 SecLists 补充候选上限（探测预算界：80×3s 最坏 ≈ 240s）


class APISecurityEngine(BaseEngine):
    """API 安全深度检测引擎"""

    name = "api_security"
    description = "API 安全深度检测（GraphQL DoS、速率限制绕过、JWT 重放）"

    GRAPHQL_ALIAS_COUNT = 100
    GRAPHQL_TIMEOUT = 10

    RATE_LIMIT_CONCURRENCY = settings.api_rate_limit_concurrency
    RATE_LIMIT_TIMEOUT = 5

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
        if await self._is_graphql_endpoint(url, session):
            return {
                "url": url,
                "type": "GraphQL 端点发现",
                "severity": "Info",
                "evidence": f"发现 GraphQL 端点: {url}",
                "confidence": "高",
                "suggestion": "建议执行 GraphQL 深度检测",
            }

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

        graphql_endpoints = await self._discover_graphql_endpoints(base_url, session)
        for endpoint in graphql_endpoints:
            result = await self._test_graphql_alias_dos(endpoint, session)
            if result:
                findings.append(result)

        # Only bypass validation; otherwise, the normal endpoint with full 200 responses will always falsely report Medium.
        api_urls = await self._discover_api_endpoints(base_url, session)
        for url in api_urls[:5]:
            if not await self._has_rate_limit_header(url, session):
                continue
            result = await self._test_rate_limit_bypass(url, session)
            if result:
                findings.append(result)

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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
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
        # 2026-11-25 SecLists 接入（审计分册三 Top5-2）：api-endpoints.txt 作为候选
        # API 端点路径的**补充**（去重；上限 _SECLISTS_API_MAX 控制探测预算；
        # 文件缺失/为空/读取失败 → 维持原 6 条，不引入新崩溃）。注：arjun 的 -w 是
        # **参数名**字典，api-endpoints.txt 是端点路径字典，语义不同，不接入 arjun。
        _sec_file = os.path.join((settings.seclists_dir or "").strip(), "api-endpoints.txt")
        if _sec_file and os.path.isfile(_sec_file):
            try:
                with open(_sec_file, "r", encoding="utf-8", errors="ignore") as _fh:
                    _extra = [ln.strip().lstrip("/") for ln in _fh
                              if ln.strip() and not ln.lstrip().startswith("#")]
                _added = 0
                for _p in _extra:
                    if _p and ("/" + _p) not in paths and len(paths) < 6 + _SECLISTS_API_MAX:
                        paths.append("/" + _p)
                        _added += 1
                if _added:
                    logger.info(f"🌐 [APISecurity] SecLists api-endpoints 补充 {_added} 个候选路径")
            except OSError as _exc:
                logger.debug(f"[APISecurity] SecLists api-endpoints 读取失败（忽略）: {_exc}")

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
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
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

            # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— async_post timeout is **status=0 + "Timeout after ..."** not an exception ⇒ The original `except asyncio.TimeoutError` is never reached; the two criteria below require status==200 / status==400, but the actual timeout status 0 does not satisfy either ⇒ **Silent DoS leak report when the target is hung by alias query**. Hence, an explicit check is made here.
            if is_timeout_result(resp):
                return {
                    "url": endpoint,
                    "type": "GraphQL 别名碰撞 DoS（超时）",
                    "severity": "Critical",
                    "evidence": f"{self.GRAPHQL_ALIAS_COUNT} 个别名查询导致超时",
                    "confidence": "高",
                    "suggestion": "限制别名数量，设置查询超时",
                }

            # Both are possible, unrelated to the number of aliases, not sufficient to prove alias collision DoS. Retain finding and evidence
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

        # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— The original `except asyncio.TimeoutError` is never reached (timeout is status=0, not an exception); its semantics have been moved up to the `is_timeout_result` check after the response parsing of this function. Note: Removing it would make this try lose its unique handler (SyntaxError), so a fallback except is added with semantics = fault-tolerant path, consistent with the style of other functions in this file.
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            logger.debug(f"GraphQL 别名碰撞 DoS 检测异常: {e}")

        return None

    async def _test_rate_limit_bypass(self, url: str, session) -> Optional[Dict]:
        """测试速率限制绕过（并发请求）"""
        try:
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

        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            logger.debug(f"速率限制检测异常: {e}")

        return None

    async def _test_jwt_replay(self, url: str, token: str, session) -> Optional[Dict]:
        """测试 JWT 重放攻击"""
        if not token:
            return None

        headers = {"Authorization": f"Bearer {token}"}

        try:
            resp1 = await async_get(url, session=session, headers=headers, timeout=5)
            if isinstance(resp1, tuple):
                status1 = resp1[0]
                text1 = resp1[1]
            else:
                status1 = resp1.status
                text1 = await resp1.text()

            await asyncio.sleep(self.JWT_REPLAY_INTERVAL)

            resp2 = await async_get(url, session=session, headers=headers, timeout=5)
            if isinstance(resp2, tuple):
                status2 = resp2[0]
                text2 = resp2[1]
            else:
                status2 = resp2.status
                text2 = await resp2.text()

            # 2026-11-16 phantom-family fix: 2xx survival gate + non-empty body, mirroring the BOLA gate fix.
            if 200 <= status1 < 300 and status1 == status2 and text1 == text2 and bool(text1.strip()):
                return {
                    "url": url,
                    "type": "JWT 重放攻击风险",
                    "severity": "Info",
                    "evidence": "相同 Token 两次请求返回相同响应，可能存在重放风险",
                    "confidence": "低",
                    "needs_manual": True,
                    "suggestion": "在 JWT 中添加 jti 字段，设置合理的过期时间",
                }

        except Exception as e:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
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
    except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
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

    PRIVILEGE_FIELDS = (
        ("is_admin", True), ("isAdmin", True), ("admin", True),
        ("role", True), ("roles", True), ("group", True),
        ("user_type", True), ("permission", True), ("permissions", True),
        ("is_active", False), ("isActive", False), ("verified", False),
        ("email_verified", False), ("approved", False), ("status", False),
        ("balance", False), ("credit", False), ("level", False), ("vip", False),
    )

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

            combined = {field: self.MARKER for field, _ in self.PRIVILEGE_FIELDS}
            status, text = await self._send(session, url, combined)
            used_method = "POST"
            if status is not None and (not (200 <= status < 300) or self.MARKER not in (text or "")):
                for alt_method, alt_form in (("PATCH", False), ("PUT", False), ("POST", True)):
                    m_status, m_text = await self._send(session, url, combined, method=alt_method, as_form=alt_form)
                    if m_status is not None and (200 <= m_status < 300) and self.MARKER in (m_text or ""):
                        status, text, used_method = m_status, m_text, alt_method
                        break
            if status is None or not (200 <= status < 300) or self.MARKER not in (text or ""):
                continue

            for field, high_risk in self.PRIVILEGE_FIELDS:
                f_status, f_text = await self._send(
                    session, url, {field: self.MARKER}, method=used_method
                )
                if f_status is None or not (200 <= f_status < 300):
                    continue
                if self.MARKER not in (f_text or ""):
                    continue
                if self._contains_field(base_text, field):
                    continue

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
            except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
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
        except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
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
        except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
            return False

    @staticmethod
    def _contains_field(text: str, field: str) -> bool:
        return bool(text) and f'"{field}"' in text


# ============================================================
# SchemaFuzzEngine（契约驱动 fuzzing 最小闭环，2026-11-23 R-C3）
# 盘点清单「完全空白→闭环」第 3 条：能发现 OpenAPI/GraphQL 端点，但没有
# 「从 schema 生成用例」的 schema-driven fuzzing。本引擎闭环最小可用版：
# 文档发现 → POST 端点收集 → schema 生成用例（类型混淆/必填缺失/枚举外值）
# → 差分判定（只有 500 才报，4xx=正确校验绝不算——低误报铁律）
# ============================================================


def _looks_like_openapi_doc(status: int, text: str) -> bool:
    """OpenAPI/Swagger 文档判定（纯函数，离线可测）。

    判据：HTTP 200 + JSON dict + openapi/swagger 版本键 + **非空 paths dict**。
    paths 是必要条件——只认「真的列了端点清单」的文档，防止把含 openapi
    字样的普通 JSON（错误信息、健康检查体）误当契约。
    """
    if status != 200 or not text:
        return False
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001 - T15: fault-tolerant path
        return False
    if not isinstance(obj, dict):
        return False
    paths = obj.get("paths")
    if not isinstance(paths, dict) or not paths:
        return False
    return bool(str(obj.get("openapi") or obj.get("swagger") or "").strip())


def _schema_fuzz_severity(status: int, text: str) -> str:
    """契约篡改响应分级（纯函数，离线可测）。

    口径（低误报铁律）：
      · 4xx / 2xx / 非 500 ⇒ 空串（目标正确校验了契约，不是漏洞，绝不报）；
      · 500 且响应体带异常特征（traceback / 异常类型名 / 栈帧）⇒ High
        「异常泄露」——原始异常随响应泄露本身就是缺陷证据；
      · 裸 500 无特征 ⇒ Medium「未处理异常」（契约 fuzzing 直接把服务
        打进 500 本身就是缺陷证据，保守保留）；
    """
    if status != 500:
        return ""
    low = (text or "").lower()
    if not low:
        return "Medium"
    signs = ("traceback", "exception", "error:", "typeerror", "keyerror",
             "valueerror", "attributeerror", "nullpointerexception",
             "stack", "at org.", "at java.", "assertionerror", "indexerror")
    if any(s in low for s in signs):
        return "High"
    return "Medium"


class SchemaFuzzEngine(BaseEngine):
    """契约驱动模糊测试（2026-11-23，盘点「契约驱动测试 1 周」的首批闭环）。

    行为：origin 级 scan 型——发现 OpenAPI/Swagger 文档（/openapi.json /
    /v3/api-docs /swagger.json），从 paths 里挑 requestBody=application/json
    的 POST 端点，按 schema 生成至多 3 条篡改用例（类型混淆/必填缺失/枚举外值），
    先发 schema 合规基线（非 5xx 才继续），篡改后按 _schema_fuzz_severity 差分。

    预算纪律：文档探测至多 3 路径、端点至多 3 个、每端点用例至多 3 条、总请求至多 12。
    低噪纪律：每端点第一条实锤即 break，不继续打剩余用例。
    无契约文档 ⇒ 引擎闭嘴（不猜、不伪造 finding）。
    状态化序列（2026-11-24 #12 深度差口）：文档存在时追加依赖链阶段——REST

    资源层级（POST 建 → 捕 id → GET/PUT/DELETE 回放 → 清理）与 GraphQL

    mutation→id→query 链；无文档 ⇒ 原路径早退（本阶段不生效）。护栏与

    预算见类尾常量（MAX_CHAIN_DEPTH / MAX_STATEFUL_REQUESTS）。
    """

    name = "schema_fuzz"
    description = "契约驱动模糊测试（OpenAPI/Swagger schema 生成类型篡改/必填缺失/枚举外值用例，500/异常泄露差分判定）"

    async def check(self, url: str, param: str, normal_resp, parsed_query: str,
                    session, **kwargs) -> Optional[Dict]:
        # scan 型引擎：check 语义不适用（契约发现/用例生成/差分判定都在
        # scan(origin) 里一次性完成）。BaseEngine.check 是抽象方法 ⇒ 这里给
        # 显式 None 实现占位，绝不产出 finding。
        return None

    DOC_PATHS = ("/openapi.json", "/v3/api-docs", "/swagger.json")
    MAX_ENDPOINTS = 3
    MAX_CASES_PER_ENDPOINT = 3
    MAX_TOTAL_REQUESTS = 12
    FUZZ_TIMEOUT = 8

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        parsed = urlparse(target)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        doc = await self._fetch_schema_doc(origin, session)
        if not isinstance(doc, dict):
            return []
        endpoints = self._collect_post_endpoints(doc)
        used = 0
        for ep_path, base_body, cases in endpoints[: self.MAX_ENDPOINTS]:
            if used >= self.MAX_TOTAL_REQUESTS:
                break
            url = origin + ep_path
            # 基线：schema 合规请求；端点基线即 5xx/不可达 ⇒ 跳过（不给已坏端点加判）
            base_status, _ = await self._post_json(url, base_body, session)
            used += 1
            if base_status is None or base_status >= 500:
                continue
            for case_body, case_desc in cases:
                if used >= self.MAX_TOTAL_REQUESTS:
                    break
                status, text = await self._post_json(url, case_body, session)
                used += 1
                if status is None:
                    continue
                sev = _schema_fuzz_severity(status, text)
                if not sev:
                    continue
                findings.append({
                    "url": url,
                    "parameter": str(case_desc.get("field") or ""),
                    "payload": json.dumps(case_body, ensure_ascii=False)[:80],
                    "type": ("API契约异常泄露(SchemaFuzz)" if sev == "High"
                             else "API契约校验缺失(SchemaFuzz)"),
                    "severity": sev,
                    "confidence": "高" if sev == "High" else "中",
                    "engine_confidence": "高" if sev == "High" else "中",
                    "evidence": (
                        f"契约端点 {ep_path} 收到用例 [{case_desc.get('desc')}] 后返回 {status}；"
                        f"响应片段: {str(text or '')[:180]}"),
                    "status_code": status,
                    "recommendation": (
                        "在服务端按契约校验字段类型/枚举/必填，捕获并处理异常，"
                        "避免原始异常随响应泄露"),
                })
                break  # 该端点已实锤一条 ⇒ 不继续打剩余用例（低噪纪律）
        # ---- 状态化依赖链（2026-11-24 R-#12 深度差口）：REST 资源层级 + GraphQL 链 ----
        # 无文档已在上方 return [] 早退 ⇒ 旧路径原样保留；有文档才进入状态链阶段。
        chain_budget = {"used": 0}
        for chain in self._collect_resource_chains(doc)[: self.MAX_CHAINS]:
            if chain_budget["used"] >= self.MAX_STATEFUL_REQUESTS:
                break
            try:
                findings.extend(await self._execute_rest_chain(
                    chain, origin, session, chain_budget))
            except Exception:  # noqa: BLE001 - T15: 单链失败不打断主流程
                continue
        try:
            findings.extend(await self._execute_graphql_chain(
                origin, session, chain_budget))
        except Exception:  # noqa: BLE001 - T15: GraphQL 链失败不打断主流程
            pass
        return findings

    async def _fetch_schema_doc(self, origin: str, session) -> Optional[dict]:
        """依次探测 DOC_PATHS，返回首个通过 _looks_like_openapi_doc 的解析 JSON。"""
        for path in self.DOC_PATHS:
            try:
                resp = await async_get(origin + path, session=session,
                                       timeout=self.FUZZ_TIMEOUT, no_retry=True)
            except Exception:  # noqa: BLE001 - T15: 单点探测失败不打断
                continue
            if resp is None:
                continue
            status, text = resp[0], resp[1] or ""
            if _looks_like_openapi_doc(status, text):
                try:
                    return json.loads(text)
                except Exception:  # noqa: BLE001
                    continue
        return None

    @classmethod
    def _collect_post_endpoints(cls, doc: dict) -> List[tuple]:
        """从 paths 收集 (路径, 合规基线 body, [(篡改 body, 用例描述), ...]) 列表。"""
        out: List[tuple] = []
        paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
        for ep_path, item in paths.items():
            if not isinstance(ep_path, str) or not ep_path.startswith("/"):
                continue
            op = item.get("post") if isinstance(item, dict) else None
            if not isinstance(op, dict):
                continue
            schema = cls._request_json_schema(op)
            if schema is None:
                continue
            out.append((ep_path, cls._baseline_body(schema), cls._build_cases(schema)))
        return out

    @staticmethod
    def _request_json_schema(op: dict) -> Optional[dict]:
        """取 requestBody 的 application/json schema（没有 ⇒ None）。"""
        rb = op.get("requestBody")
        if not isinstance(rb, dict):
            return None
        content = rb.get("content")
        if not isinstance(content, dict):
            return None
        media = content.get("application/json")
        if not isinstance(media, dict):
            return None
        schema = media.get("schema")
        return schema if isinstance(schema, dict) else None

    @classmethod
    def _baseline_body(cls, schema: dict) -> dict:
        """schema 合规基线 body：required 字段按类型给默认值。"""
        body: dict = {}
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        for field in required:
            if not isinstance(field, str):
                continue
            spec = props.get(field) if isinstance(props.get(field), dict) else {}
            body[field] = cls._default_value(spec)
        return body

    @staticmethod
    def _default_value(spec: dict):
        """按字段 schema 给合规默认值（enum 用第一个合法值）。"""
        enum = spec.get("enum")
        if isinstance(enum, list) and enum:
            return enum[0]
        ftype = str(spec.get("type") or "string")
        if ftype == "integer":
            return 1
        if ftype == "number":
            return 1.0
        if ftype == "boolean":
            return True
        if ftype == "array":
            return []
        return "schema_fuzz_baseline"

    @classmethod
    def _build_cases(cls, schema: dict) -> List[tuple]:
        """按 schema 生成至多 MAX_CASES_PER_ENDPOINT 条篡改用例。

        顺序（把「正确校验」的负向验证放最前）：
          ① 类型混淆——string 字段发对象（目标若正确校验 ⇒ 4xx/200 不报）；
          ② 必填缺失——required 全删；
          ③ 枚举外值——enum 字段发非法值。
        """
        cases: List[tuple] = []
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        # ① 类型混淆：第一个 string 型字段发对象
        for field, spec in props.items():
            if isinstance(spec, dict) and str(spec.get("type") or "") == "string":
                body = cls._baseline_body(schema)
                body[field] = {"evil": 1}
                cases.append((body, {"field": field, "desc": f"类型混淆: {field}(string→object)"}))
                break
        # ② 必填缺失
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        if required:
            cases.append(({}, {"field": ",".join(str(r) for r in required),
                               "desc": "必填缺失: " + ",".join(str(r) for r in required)}))
        # ③ 枚举外值
        for field, spec in props.items():
            enum = spec.get("enum") if isinstance(spec, dict) else None
            if isinstance(enum, list) and enum:
                body = cls._baseline_body(schema)
                body[field] = "schema_fuzz_invalid_enum"
                cases.append((body, {"field": field, "desc": f"枚举外值: {field}={body[field]}"}))
                break
        return cases[: cls.MAX_CASES_PER_ENDPOINT]

    async def _post_json(self, url: str, body: dict, session) -> Tuple[Optional[int], str]:
        """发 JSON POST，返回 (status, text)；传输失败 ⇒ (None, 空串)。"""
        try:
            status, text, _hdr = await async_post(
                url, json=body, session=session,
                timeout=self.FUZZ_TIMEOUT, no_retry=True)
            return int(status), str(text or "")
        except Exception:  # noqa: BLE001 - T15: 单请求失败不打断主流程
            return None, ""

    # ============================================================
    # 状态化序列（2026-11-24，盘点清单 #12 深度差口：操作依赖排序/链式状态模糊）
    #
    # 依赖链：POST /users 建资源 → 响应捕获 id → GET/PUT/DELETE /users/{id}
    # 带上下文回放 → 清理。GraphQL 侧：内省 → create 类 mutation → 捕 id →
    # 用捕获 id 回放后续 query（只读优先）。
    #
    # 护栏：
    #   · 链深上限 MAX_CHAIN_DEPTH（按回放步计，不含 create 与清理 DELETE）；
    #   · 默认只读优先：GET 家族在前，PUT 居中，DELETE 只作清理殿后；
    #   · id 提取失败 ⇒ 跳过依赖 id 的回放步（不崩、不伪造 finding）；
    #   · 预算 MAX_STATEFUL_REQUESTS（REST 链与 GraphQL 链共享）。
    #
    # finding 沿用本引擎既有 schema（10 键），evidence 带 [stateful_chain] 标记。
    # ============================================================

    MAX_CHAIN_DEPTH = 5
    MAX_CHAINS = 3
    MAX_STATEFUL_REQUESTS = 12
    GQL_PATHS = ("/graphql", "/api/graphql", "/gql")
    _ID_KEYS = frozenset({"id", "uuid", "uid", "user_id", "resource_id", "item_id"})
    GQL_INTROSPECTION_QUERY = (
        "{ __schema {"
        " mutationType { fields { name"
        " args { name defaultValue type { kind name ofType { kind name } } }"
        " type { kind name ofType { kind name } } } }"
        " queryType { fields { name"
        " args { name defaultValue type { kind name ofType { kind name } } }"
        " type { kind name ofType { kind name } } } }"
        " } }"
    )

    @classmethod
    def _collect_resource_chains(cls, doc: dict) -> List[dict]:
        """解析 OpenAPI paths 识别资源层级（/users 与 /users/{id}）⇒ 依赖链。

        规则：
          · 集合路径：无 {} 占位且 POST 带 application/json schema ⇒ 可建资源；
          · 条目路径：集合/{param} 单占位且有 GET/PUT/DELETE ⇒ 可带上下文回放；
          · 子资源路径：集合/{param}/xxx 仅复用同一占位且有 GET ⇒ 只读附加步。
        """
        chains: List[dict] = []
        paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
        for col_path, col_item in paths.items():
            if (not isinstance(col_path, str) or not col_path.startswith("/")
                    or "{" in col_path):
                continue
            col_op = col_item.get("post") if isinstance(col_item, dict) else None
            if not isinstance(col_op, dict):
                continue
            create_schema = cls._request_json_schema(col_op)
            if create_schema is None:
                continue
            prefix = col_path.rstrip("/") + "/"
            item = None
            subresources: List[tuple] = []
            for p, it in paths.items():
                if not isinstance(p, str) or not p.startswith(prefix) or "{" not in p:
                    continue
                param = p[p.find("{") + 1:p.find("}")]
                if not param:
                    continue
                concrete = col_path.rstrip("/") + "/{" + param + "}"
                if p.rstrip("/") == concrete:
                    item = (p, param, it if isinstance(it, dict) else {})
                elif p.count("{") == 1 and isinstance(it, dict) \
                        and isinstance(it.get("get"), dict):
                    subresources.append((p, param))
            if item is None:
                continue
            item_path, item_param, item_ops = item
            put_op = item_ops.get("put")
            put_schema = (cls._request_json_schema(put_op)
                          if isinstance(put_op, dict) else None)
            chains.append({
                "collection": col_path,
                "create_body": cls._baseline_body(create_schema),
                "item_path": item_path,
                "item_param": item_param,
                "has_get": isinstance(item_ops.get("get"), dict),
                "put_body": cls._baseline_body(put_schema) if put_schema else None,
                "has_delete": isinstance(item_ops.get("delete"), dict),
                "subresources": subresources[: cls.MAX_CHAIN_DEPTH],
            })
        return chains

    @classmethod
    def _extract_resource_id(cls, text: str) -> Optional[str]:
        """从响应 JSON 提取资源 id（递归 ≤3 层，首个 id/uuid/uid 类标量键）。

        提取失败 ⇒ None——调用方跳过依赖 id 的步骤（护栏：不崩、不伪造）。
        """
        try:
            obj = json.loads(text)
        except Exception:  # noqa: BLE001 - T15: 非 JSON/空响应 ⇒ 提取失败路径
            return None
        return cls._find_id_value(obj, 0)

    @classmethod
    def _find_id_value(cls, obj, depth: int):
        """递归找 id：字典先查键名再下钻；列表取前 5 项；深度 >3 放弃。"""
        if depth > 3:
            return None
        if isinstance(obj, dict):
            for key, val in obj.items():
                if (isinstance(key, str) and key.lower() in cls._ID_KEYS
                        and isinstance(val, (str, int))
                        and not isinstance(val, bool)):
                    return str(val)
            for val in obj.values():
                found = cls._find_id_value(val, depth + 1)
                if found is not None:
                    return found
        elif isinstance(obj, list):
            for val in obj[:5]:
                found = cls._find_id_value(val, depth + 1)
                if found is not None:
                    return found
        return None

    @staticmethod
    def _chain_finding(url: str, step_desc: str, status: int, text: str,
                       chain_trace: str) -> Dict:
        """状态链 finding：沿用既有 10 键 schema，evidence 带 [stateful_chain] 标记。"""
        sev = _schema_fuzz_severity(status, text)
        return {
            "url": url,
            "parameter": "stateful_chain",
            "payload": step_desc[:80],
            "type": ("API状态链异常泄露(SchemaFuzz)" if sev == "High"
                     else "API状态链校验缺失(SchemaFuzz)"),
            "severity": sev,
            "confidence": "高" if sev == "High" else "中",
            "engine_confidence": "高" if sev == "High" else "中",
            "evidence": (
                f"[stateful_chain] 链路: {chain_trace}; 步骤 {step_desc} "
                f"返回 {status}; 响应片段: {str(text or '')[:180]}"),
            "status_code": status,
            "recommendation": (
                "链式状态回放暴露跨步骤校验缺失：服务端应按资源归属与状态一致性"
                "校验依赖路径参数（创建者绑定/资源存在性），并对链上异常统一兜底"),
        }

    async def _execute_rest_chain(self, chain: dict, origin: str, session,
                                  budget: dict) -> List[Dict]:
        """执行单条 REST 依赖链：POST 建 → 捕 id → 只读优先回放 → 清理。

        深度护栏：回放步（GET/PUT，不含 create 与清理 DELETE）≤ MAX_CHAIN_DEPTH；
        id 提取失败 ⇒ 全部依赖步跳过；低噪纪律：一条链至多实锤一条 finding。
        """
        chain_out: List[Dict] = []
        trace = [f"POST {chain['collection']}"]
        create_url = origin + chain["collection"]
        c_status, c_text = await self._post_json(
            create_url, chain["create_body"], session)
        budget["used"] += 1
        sev = _schema_fuzz_severity(c_status, c_text)
        if sev:
            chain_out.append(self._chain_finding(
                create_url, f"POST {chain['collection']}", c_status, c_text,
                " → ".join(trace)))
            return chain_out
        rid = self._extract_resource_id(c_text)
        if rid is None:
            # id 提取失败 ⇒ 依赖 id 的回放与清理全部跳过（护栏：不崩、不伪造）
            return chain_out
        item_url = origin + chain["item_path"].replace(
            "{" + chain["item_param"] + "}", rid)
        # 回放计划：默认只读优先——GET 条目 → GET 子资源 → PUT
        replay: List[tuple] = []
        if chain["has_get"]:
            replay.append(("GET", item_url, None))
        for sub_path, sub_param in chain["subresources"]:
            replay.append(("GET",
                           origin + sub_path.replace("{" + sub_param + "}", rid),
                           None))
        if chain["put_body"] is not None:
            replay.append(("PUT", item_url, chain["put_body"]))
        replay = replay[: self.MAX_CHAIN_DEPTH]
        replayed: List[str] = []
        for method, step_url, body in replay:
            if budget["used"] >= self.MAX_STATEFUL_REQUESTS:
                break
            try:
                if method == "GET":
                    status, text = await self._get_json(step_url, session)
                else:
                    status, text = await self._put_json(step_url, body, session)
            except Exception:  # noqa: BLE001 - T15: 单步失败跳过不打断
                continue
            budget["used"] += 1
            step_desc = f"{method} {step_url[len(origin):]}"
            replayed.append(step_desc)
            sev = _schema_fuzz_severity(status, text)
            if sev:
                chain_out.append(self._chain_finding(
                    step_url, step_desc, status, text,
                    " → ".join(trace + replayed)))
                break  # 低噪纪律：该链已实锤 ⇒ 不继续回放
        # 清理（卫生步骤，不计链深上限；预算内尽力而为）
        if chain["has_delete"] and budget["used"] < self.MAX_STATEFUL_REQUESTS:
            try:
                await self._delete_json(item_url, session)
                budget["used"] += 1
            except Exception:  # noqa: BLE001 - T15: 清理失败不影响主流程
                pass
        return chain_out

    async def _execute_graphql_chain(self, origin: str, session,
                                     budget: dict) -> List[Dict]:
        """GraphQL 状态链：内省 → create 类 mutation → 捕 id → 后续 query 回放。

        护栏与 REST 链一致：预算共享、只读优先（follow-up 先 query）、
        id 提取失败跳过后续步；探测/规划失败 ⇒ 静默返回（不崩、不伪造）。
        """
        chain_out: List[Dict] = []
        endpoint = None
        intro: Optional[dict] = None
        for path in self.GQL_PATHS:
            if budget["used"] >= self.MAX_STATEFUL_REQUESTS:
                return chain_out
            ep = origin + path
            status, text = await self._post_graphql(
                ep, self.GQL_INTROSPECTION_QUERY, session)
            budget["used"] += 1
            if status != 200 or not text:
                continue
            try:
                obj = json.loads(text)
            except Exception:  # noqa: BLE001 - T15: 容错路径
                continue
            if (isinstance(obj, dict)
                    and isinstance((obj.get("data") or {}).get("__schema"), dict)):
                endpoint, intro = ep, obj
                break
        if endpoint is None:
            return chain_out
        plan = self._plan_graphql_chain(intro)
        if not plan:
            return chain_out
        trace = [f"INTROSPECT {endpoint[len(origin):]}"]
        # ① mutation 建资源
        m_status, m_text = await self._post_graphql(
            endpoint, plan["mutation"], session)
        budget["used"] += 1
        m_step = f"mutation {plan['mutation_name']}"
        trace.append(m_step)
        sev = _schema_fuzz_severity(m_status, m_text)
        if sev:
            chain_out.append(self._chain_finding(
                endpoint, m_step, m_status, m_text, " → ".join(trace)))
            return chain_out
        rid = self._extract_resource_id(m_text)
        if rid is None:
            # id 提取失败 ⇒ 跳过后续步（护栏：不崩、不伪造）
            return chain_out
        # ② 只读优先：用捕获 id 回放后续 query（规划器无 query ⇒ 静默收尾）
        follow_up = plan.get("follow_up")
        if follow_up:
            f_status, f_text = await self._post_graphql(
                endpoint, follow_up.replace("__SF_ID__", rid), session)
            budget["used"] += 1
            f_name = follow_up.split("(")[0].lstrip("{ ").strip()
            f_step = f"query {f_name} [id={rid}]"
            trace.append(f_step)
            sev = _schema_fuzz_severity(f_status, f_text)
            if sev:
                chain_out.append(self._chain_finding(
                    endpoint, f_step, f_status, f_text, " → ".join(trace)))
        return chain_out

    async def _post_graphql(self, endpoint: str, query: str,
                            session) -> Tuple[Optional[int], str]:
        """发 GraphQL POST（json={"query":...}），返回 (status, text)；失败 ⇒ (None, "")。"""
        try:
            status, text, _hdr = await async_post(
                endpoint, json={"query": query}, session=session,
                timeout=self.FUZZ_TIMEOUT, no_retry=True)
            return int(status), str(text or "")
        except Exception:  # noqa: BLE001 - T15: 单请求失败不打断
            return None, ""

    async def _get_json(self, url: str, session) -> Tuple[Optional[int], str]:
        """GET（链回放只读步），返回 (status, text)；传输失败 ⇒ (None, "")。"""
        try:
            status, text, _hdr = await async_get(
                url, session=session, timeout=self.FUZZ_TIMEOUT, no_retry=True)
            return int(status), str(text or "")
        except Exception:  # noqa: BLE001 - T15: 单请求失败不打断
            return None, ""

    async def _put_json(self, url: str, body: dict, session) -> Tuple[Optional[int], str]:
        """PUT JSON（链回放变更步），返回 (status, text)；传输失败 ⇒ (None, "")。

        局部导入 async_put：增量严格限定在类内，不动模块级 import 行。
        """
        try:
            from vulnclaw.core.utils import async_put
            status, text, _hdr = await async_put(
                url, json=body, session=session,
                timeout=self.FUZZ_TIMEOUT, no_retry=True)
            return int(status), str(text or "")
        except Exception:  # noqa: BLE001 - T15: 单请求失败不打断
            return None, ""

    async def _delete_json(self, url: str, session) -> Tuple[Optional[int], str]:
        """DELETE（链清理步），返回 (status, text)；传输失败 ⇒ (None, "")。

        局部导入 async_delete：增量严格限定在类内，不动模块级 import 行。
        """
        try:
            from vulnclaw.core.utils import async_delete
            status, text, _hdr = await async_delete(
                url, session=session, timeout=self.FUZZ_TIMEOUT, no_retry=True)
            return int(status), str(text or "")
        except Exception:  # noqa: BLE001 - T15: 清理失败不打断
            return None, ""

    @classmethod
    def _plan_graphql_chain(cls, intro: Optional[dict]) -> Optional[dict]:
        """从内省结果规划 GraphQL 状态链（纯函数，离线可测）。

        选首个 create/add/insert/register 类 mutation；必填标量参数按类型给
        合规默认值（无法安全构造 ⇒ 换下一个）；返回对象类型与某 query 字段一致
        且该字段带 ID/Int/String 参数 ⇒ follow_up（只读优先）。
        规划失败 ⇒ None（调用方静默跳过，不伪造）。
        """
        try:
            schema = ((intro or {}).get("data") or {}).get("__schema") or {}
            mut_fields = ((schema.get("mutationType") or {}).get("fields")) or []
            qry_fields = ((schema.get("queryType") or {}).get("fields")) or []
        except Exception:  # noqa: BLE001 - T15: 容错路径
            return None

        def _type_name(t):
            """解析包装类型（NON_NULL/LIST）取叶子名，≤5 层。"""
            node = t if isinstance(t, dict) else None
            depth = 0
            while isinstance(node, dict) and depth < 5:
                name = node.get("name")
                if isinstance(name, str) and name:
                    return name
                node = node.get("ofType")
                depth += 1
            return None

        def _default_for(t):
            tn = _type_name(t)
            if tn == "Int":
                return 1
            if tn == "Float":
                return 1.0
            if tn == "Boolean":
                return True
            return "schema_fuzz"  # String/ID/其余标量按字符串处理

        def _literal(t, value):
            if _type_name(t) == "Int":
                return str(value)
            return json.dumps(value)

        def _build_args(field):
            parts: List[str] = []
            for a in (field.get("args") or []):
                if not isinstance(a, dict):
                    continue
                t = a.get("type")
                if a.get("defaultValue") is not None:
                    continue  # 有默认值 ⇒ 可省略
                if isinstance(t, dict) and t.get("kind") != "NON_NULL":
                    continue  # 可空 ⇒ 可省略
                tn = _type_name(t)
                if tn not in ("ID", "String", "Int", "Float", "Boolean"):
                    return None  # 非标量必填参数 ⇒ 本 mutation 无法安全构造
                parts.append(f"{a.get('name')}: {_literal(t, _default_for(t))}")
            return ", ".join(parts)

        def _id_arg(field):
            fallback = None
            for a in (field.get("args") or []):
                if not isinstance(a, dict):
                    continue
                tn = _type_name(a.get("type"))
                if tn == "ID":
                    return a
                if tn in ("Int", "String") and fallback is None:
                    fallback = a
            return fallback

        target = None
        for f in mut_fields:
            if not isinstance(f, dict):
                continue
            name = str(f.get("name") or "")
            if not any(k in name.lower()
                       for k in ("create", "add", "insert", "register")):
                continue
            args = _build_args(f)
            if args is not None:
                target = (name, args, _type_name(f.get("type")))
                break
        if target is None:
            return None
        m_name, m_args, ret_type = target
        mutation = f"mutation {{ {m_name}({m_args}) {{ id }} }}"
        follow_up = None
        if ret_type:
            for q in qry_fields:
                if not isinstance(q, dict) or _type_name(q.get("type")) != ret_type:
                    continue
                ia = _id_arg(q)
                if ia is None:
                    continue
                follow_up = (f'{{ {q.get("name")}({ia.get("name")}: '
                             f'"__SF_ID__") {{ id }} }}')
                break
        return {"mutation": mutation, "follow_up": follow_up,
                "mutation_name": m_name}
