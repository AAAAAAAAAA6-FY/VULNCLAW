# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/net_graphql_engines.py
"""net_graphql_engines —— 由 net_engines.py（net_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import re
import asyncio
import json
from vulnclaw.core.utils import (
    async_get, async_post, is_timeout_result,
)
from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple

from urllib.parse import urlencode as _urlencode


# ---------------------------------------------------------------------------
# Unified approach: This file retains only one implementation of the criterion _graphql_response_is_graphql, with the same semantics and
# —— Old criteria relied on the bare string 'data' in text to cover a batch of worlds, after tightening it must be explicitly retained.
# Otherwise, scans like graphql_http_batch_supported will be FN in the discovery phase.
# ---------------------------------------------------------------------------
def _graphql_response_is_graphql(status: int, text: str) -> bool:
    """GraphQL 探针应答判定（与 api_security_engines._graphql_probe_positive 对齐）。

    判据：status 为 200/400，且（含 __typename 子串，或整体可解析为 JSON 且
    顶层为 dict 含 data/errors 键，或顶层为 list 且任一元素为含 data/errors
    键的 dict —— HTTP JSON batch）。2026-11-16 残留修复：裸 data:null 无 errors 判 False；data:null 且有 errors 仍 True（合法 GraphQL
    响应，要求非 null 会引入假阴性，与 api_security 侧产品决策一致）。
    """
    if status not in (200, 400):
        return False
    if "__typename" in text:
        return True
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        return False
    def _elem_is_graphql(e):
        if not isinstance(e, dict):
            return False
        if "errors" in e:
            return True
        # 2026-11-16 residual fix (aligned with api_security side): bare
        # data:null without errors is rejected; errors keep True.
        return "data" in e and e["data"] is not None

    if isinstance(obj, dict):
        return _elem_is_graphql(obj)
    if isinstance(obj, list):
        return any(_elem_is_graphql(e) for e in obj)
    return False


class GraphQLEngine(BaseEngine):
    name = "graphql"
    description = "GraphQL 攻击检测引擎"

    # —— 模式C（2026-11-23 接线 graphql 批量/建议/面板族，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = (
        "graphql-alias-batching", "graphql-array-batching", "graphql-field-suggestion",
        "graphiql-exposure", "graphql-voyager", "apollo-sandbox-ui-exposed",
    )
    NUCLEI_REQUIRED_SLICES = ("http/misconfiguration",)
    _TOOL_BACKING_TYPES_BY_TEMPLATE = {
        "graphql-alias-batching": ("GraphQL 别名碰撞攻击",),
        "graphql-array-batching": ("GraphQL 请求级批量",),
        "graphql-field-suggestion": ("GraphQL 字段建议泄漏",),
        "graphiql-exposure": ("GraphQL 端点发现",),
        "graphql-voyager": ("GraphQL 端点发现",),
        "apollo-sandbox-ui-exposed": ("GraphQL 端点发现",),
    }

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_graphql(self, findings: List[Dict], target: str = '') -> List[Dict]:
        """给 GraphQL 限流面/发现行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-23 接线（inject-audit-r2 审计结论）：
        · alias/请求级批量 ← graphql-alias-batching / graphql-array-batching（info，面板线）；
        · 字段建议泄漏 ← graphql-field-suggestion（matcher "Did you mean" 与引擎同 token）；
        · 端点发现 ← graphiql-exposure / graphql-voyager / apollo-sandbox-ui-exposed（low，
          暴露事实背书，仿 dependency_manifest 先例）；
        · 模板恒打 /graphql、/api/graphql 固定路径，引擎端点是真实发现端点
          ⇒ 只能按 origin 级对齐，范围 same-origin；
        · 内省开启/递归查询/敏感字段/IDOR 行无同事实模板 ⇒ 如实不背书；
        · graphql-playground severity=unknown ⇒ 任何线都不可达，不接（防假覆盖）；
        · 只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not findings:
            return findings
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target,
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'GraphQL 工具背书查询失败: {e}')
            return findings
        if not _hits:
            return findings
        for _f in findings:
            if not isinstance(_f, dict) or not _f:
                continue
            _ftype = str(_f.get('type') or '')
            _forigin = self._tool_origin(str(_f.get('url') or ''))
            if not _ftype or not _forigin:
                continue
            for _h in _hits:
                _tid = str(_h.get('template_id') or '').strip()
                _prefixes = self._TOOL_BACKING_TYPES_BY_TEMPLATE.get(_tid)
                if not _prefixes or not any(_ftype.startswith(_p) for _p in _prefixes):
                    continue
                _h_url = str(_h.get('url') or '') or str(_h.get('parameter') or '')
                if self._tool_origin(_h_url) != _forigin:
                    continue
                _f['judged_by'] = 'tool:nuclei'
                _f['template_id'] = _tid
                _f['tool_severity'] = _h.get('severity')
                _f['tool_endorsement_scope'] = 'same-origin'
                _f['evidence'] = str(_f.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一事实（模板档位 {_h.get('severity')}，"
                    '同主机 GraphQL 面）'
                )
                break
        return findings

    GRAPHQL_PATHS = [
        "/graphql", "/graphiql", "/playground", "/gql",
        "/api/graphql", "/v1/graphql", "/v2/graphql",
        "/graphql/console", "/graphql/playground", "/api/graphql/console",
        "/query", "/api/query",
        "/graphql/explorer", "/explorer"
    ]

    INTROSPECTION_QUERIES = [
        'query { __schema { types { name } } }',
        'query { __schema { types { name fields { name type { name kind } } } } }',
        'query { __schema { mutationType { fields { name } } } }',
        'query { __schema { subscriptionType { fields { name } } } }',
        'query { __schema { queryType { fields { name type { name kind } } } } }',
        'query { __schema { types { name kind description fields { name type { name kind ofType { name kind } } } } } }',
    ]

    COMMON_FIELDS = [
        "id", "name", "email", "phone", "address", "age", "gender",
        "username", "firstName", "lastName", "title", "description",
        "content", "status", "role", "permission", "token",
        "refreshToken", "expiresAt", "isActive", "isAdmin",
        "createdAt", "updatedAt", "deletedAt", "version",
        "price", "quantity", "total", "subtotal", "tax",
        "currency", "locale", "timezone", "language",
        "profile", "avatar", "picture", "photo", "image",
        "url", "link", "slug", "path", "route",
        "type", "category", "tag", "label", "value",
        "count", "limit", "offset", "page", "size",
        "order", "sort", "filter", "search", "query",
    ]

    SENSITIVE_FIELD_KEYWORDS = [
        "password", "secret", "token", "key", "api_key",
        "credit", "card", "ssn", "social", "private",
        "internal", "admin", "root", "privilege",
        "permission", "access", "auth", "credential",
        "hash", "salt", "iv", "cipher", "encrypt",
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
        if await self._is_graphql_endpoint(url, session):
            return {
                'url': url,
                'type': 'GraphQL 端点发现',
                'engine_confidence': '信息',
                'evidence': f'发现 GraphQL 端点: {url}',
                'diff_ratio': 0.0,
                'is_endpoint': True
            }
        return None

    async def _is_graphql_endpoint(self, url: str, session) -> bool:

        try:
            resp = await async_post(
                url,
                json={"query": "query { __typename }"},
                session=session,
                timeout=5
            )
            if isinstance(resp, tuple):
                text = resp[1]
                status = resp[0]
            else:
                text = await resp.text()
                status = resp.status

            if _graphql_response_is_graphql(status, text):
                return True
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return False

    async def discover_endpoints(
        self,
        base_url: str,
        session
    ) -> List[str]:
        endpoints = []
        base = base_url.rstrip('/')

        # （phases_taskgen.py:3452-3460，`/graphql` → global_scan(target=_etarget)）。
        # ⇒ endpoints=[] ⇒ net_graphql_engines.py:789 `if not endpoints: return findings`
        #       discover_endpoints(BASE+/api/graphql) → []。
        # ② Otherwise, fallback to origin (scheme://host[:port]) and traverse GRAPHQL_PATHS again.
        try:
            if await self._is_graphql_endpoint(base, session):
                logger.info(f"🎯 发现 GraphQL 端点（target 自身）: {base}")
                return [base]
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

        # The target must not report GraphQL"). ① The line 8791 is already covered (the target itself is /api/graphql),
        # Therefore, only retain the narrow path "origin proves to be true", consistent with the original implementation in behavior.
        _parts = base.split('/')
        _origin = '/'.join(_parts[:3]) if len(_parts) >= 3 and base.startswith('http') else base
        if _origin and _origin != base:
            try:
                if await self._is_graphql_endpoint(_origin, session):
                    logger.info(f"🎯 发现 GraphQL 端点（origin）: {_origin}")
                    return [_origin]
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")

        for path in self.GRAPHQL_PATHS:
            test_url = base + path
            try:
                resp = await async_get(test_url, session=session, timeout=5)
                if isinstance(resp, tuple):
                    status = resp[0]
                    resp[1]
                else:
                    status = resp.status
                    await resp.text()

                if status in (200, 400, 405):
                    test_resp = await async_post(
                        test_url,
                        json={"query": "query { __typename }"},
                        session=session,
                        timeout=5
                    )
                    if isinstance(test_resp, tuple):
                        test_text = test_resp[1]
                        test_status = test_resp[0]
                    else:
                        test_text = await test_resp.text()
                        test_status = test_resp.status

                    if _graphql_response_is_graphql(test_status, test_text):
                        endpoints.append(test_url)
                        logger.info(f"🎯 发现 GraphQL 端点: {test_url}")
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")
        return endpoints

    def _introspection_queries(self) -> List[str]:
        """F: GraphQL 查询深度上限（settings.graphql_max_depth）。
        在原有查询基础上追加一个按上限深度展开的内省查询，避免无界深递归导致目标过载。"""
        from vulnclaw.config.settings import settings
        queries = list(self.INTROSPECTION_QUERIES)
        depth = int(settings.graphql_max_depth or 8)
        depth = max(1, min(depth, 12))
        layer = "type { name kind }"
        for _ in range(depth - 1):
            layer = f"type {{ name kind ofType {{ {layer} }} }}"
        queries.insert(0, f"query {{ __schema {{ types {{ name {layer} }} }} }}")
        return queries

    async def test_introspection(
        self,
        endpoint: str,
        session
    ) -> Dict:
        result = {
            "enabled": False,
            "schema": None,
            "type_count": 0,
            "field_count": 0,
            "query_fields": [],
            "mutation_fields": [],
            "subscription_fields": []
        }

        for query in self._introspection_queries():
            # poc_meta_lab /api/graphql，scripts/poc_meta_lab.py:299 `q = p.get("query")`）
            #  200 {"data":{"__schema":{"queryType":{"name":"Query"}}}}）。
            for _mk in self._introspection_responses(endpoint, query, session):
                try:
                    # The coroutine hasn't been created yet, so no "never awaited" warning will be left.
                    resp = await _mk()
                except Exception:  # noqa: BLE001 - T15: Single transmission failure must not interrupt the main process
                    logger.debug("suppressed exception (engine audit)")
                    continue

                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()

                if status == 200:
                    try:
                        data = json.loads(text)
                        if '__schema' in data.get('data', {}):
                            result["enabled"] = True
                            result["schema"] = data['data']['__schema']
                            types = data['data']['__schema'].get('types', [])
                            result["type_count"] = len(types)

                            query_type = data['data']['__schema'].get('queryType', {})
                            if query_type:
                                for t in types:
                                    if t.get('name') == query_type.get('name'):
                                        result["query_fields"] = [
                                            f.get('name') for f in t.get('fields', [])
                                            if f.get('name') and not f.get('name').startswith('__')
                                        ]
                                        result["field_count"] = len(result["query_fields"])
                                        break

                            mutation_type = data['data']['__schema'].get('mutationType', {})
                            if mutation_type:
                                for t in types:
                                    if t.get('name') == mutation_type.get('name'):
                                        result["mutation_fields"] = [
                                            f.get('name') for f in t.get('fields', [])
                                            if f.get('name') and not f.get('name').startswith('__')
                                        ]
                                        break

                            subscription_type = data['data']['__schema'].get('subscriptionType', {})
                            if subscription_type:
                                for t in types:
                                    if t.get('name') == subscription_type.get('name'):
                                        result["subscription_fields"] = [
                                            f.get('name') for f in t.get('fields', [])
                                            if f.get('name') and not f.get('name').startswith('__')
                                        ]
                                        break

                            logger.info(f"   📊 内省开启: {result['type_count']} 个类型, {result['field_count']} 个查询字段")
                            break
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        logger.debug("suppressed exception (engine audit)")
                if result["enabled"]:
                    break
        return result

    # 2026-10-31 fixer8791net: The complete introspection query required by the GraphQL specification (`__schema` must)
    _INTROSPECTION_PROBE_QUERY = (
        'query { __schema { queryType { name } mutationType { name } '
        'subscriptionType { name } types { name kind } } }'
    )

    def _introspection_responses(self, endpoint: str, query: str, session):
        """同一条内省 query 的两种传输：POST json → GET ?query=（依据见上方注释）。

        返回**零参协程工厂列表**（惰性构造），调用方逐个 `await _mk()`。用工厂而非
        裸协程对象的原因：命中即 `break` 时未取用的那个协程根本没被创建，不会留下
        `RuntimeWarning: coroutine ... was never awaited`（实测踩过）。
        GET 变体只在端点尚无 query 时拼 `?`，避免破坏已有 query-string。
        """
        out = [
            lambda: async_post(endpoint, json={"query": query}, session=session, timeout=10),
        ]
        try:
            sep = '&' if '?' in str(endpoint) else '?'
            out.append(lambda: async_get(
                f"{endpoint}{sep}{_urlencode({'query': query})}",
                session=session, timeout=10, no_dedup=True))
            if self._INTROSPECTION_PROBE_QUERY != query:
                out.append(lambda: async_get(
                    f"{endpoint}{sep}{_urlencode({'query': self._INTROSPECTION_PROBE_QUERY})}",
                    session=session, timeout=10, no_dedup=True))
        except Exception:  # noqa: BLE001 - If construction fails, only send POST, consistent with the behavior before the change
            logger.debug("suppressed exception (engine audit)")
        return out

    async def test_alias_collision(
        self,
        endpoint: str,
        session,
        alias_count: int = 100
    ) -> Optional[Dict]:
        aliases = " ".join([f"a{i}: __typename" for i in range(alias_count)])
        query = f"query {{ {aliases} }}"

        try:
            start_time = asyncio.get_running_loop().time()
            resp = await async_post(
                endpoint,
                json={"query": query},
                session=session,
                timeout=30
            )
            elapsed = asyncio.get_running_loop().time() - start_time

            if isinstance(resp, tuple):
                status = resp[0]
                text = resp[1]
            else:
                status = resp.status
                text = await resp.text()

            # Timeout judgment (2026-09-30): async_post timeout will return status=0 +
            # `except asyncio.TimeoutError` is always unreachable, and a real timeout with status=0 will let the following
            if is_timeout_result((status, text)):
                return {
                    'url': endpoint,
                    'type': 'GraphQL 别名碰撞攻击（超时）',
                    'severity': 'High',
                    'evidence': f'{alias_count} 个别名查询导致超时，存在 DoS 风险',
                    'recommendation': '限制别名数量，启用查询超时'
                }

            if status == 200:
                data = json.loads(text)
                if 'errors' in data:
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 别名碰撞攻击',
                        'severity': 'Medium',
                        'evidence': f'{alias_count} 个别名查询返回错误: {data.get("errors", [{}])[0].get("message", "")[:100]}',
                        'elapsed': elapsed,
                        'recommendation': '限制别名数量或使用查询复杂度分析'
                    }
                elif elapsed > 5:
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 别名碰撞攻击（性能问题）',
                        'severity': 'Low',
                        'evidence': f'{alias_count} 个别名查询耗时 {elapsed:.1f}s',
                        'elapsed': elapsed,
                        'recommendation': '启用查询复杂度限制'
                    }
        # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— The original `except asyncio.TimeoutError:` branch is always unreachable (async_post timeout is a **return value** rather than an exception, see `core/utils.is_timeout_result`); this semantics has been moved up to the `is_timeout_result` judgment at the beginning of this function, and dead code has been deleted to avoid misdirection.
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_alias_batching(
        self,
        endpoint: str,
        session,
        alias_count: int = 10
    ) -> Optional[Dict]:
        """alias 批量提取/限流绕过：单请求内用 N 个 alias 复用同一字段。
        若响应同时返回全部 alias 结果（未被限流/拒绝）→ 存在单请求批量绕过面，
        可绕过基于请求数的限流并放大单请求数据提取量。"""
        aliases = " ".join(f"a{i}: __typename" for i in range(alias_count))
        query = f"query {{ {aliases} }}"
        try:
            resp = await async_post(
                endpoint, json={"query": query}, session=session, timeout=15
            )
            if isinstance(resp, tuple):
                status, text = resp[0], resp[1] or ""
            else:
                status, text = resp.status, await resp.text()
            if status != 200 or not text:
                return None
            try:
                data = json.loads(text)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                return None
            if not isinstance(data, dict):
                return None
            d = data.get('data')
            if isinstance(d, dict):
                hit = [k for k in d.keys() if re.fullmatch(r"a\d+", str(k))]
                if len(hit) >= 5:
                    return {
                        'url': endpoint,
                        'type': 'GraphQL alias 批量(限流绕过面)',
                        'severity': 'Medium',
                        'engine_confidence': '中',
                        'confidence': 'high',
                        'evidence': (
                            f'GraphQL alias 批量(限流绕过面) — 单请求内 {len(hit)} 个 alias '
                            f'均被服务端执行并返回，可绕过基于请求数的限流/审计'
                        ),
                        'recommendation': '限制单请求 alias 数量或启用查询复杂度分析 + 基于 token 的限流',
                    }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_http_request_batch(
        self,
        endpoint: str,
        session
    ) -> Optional[Dict]:
        """HTTP 请求级批量(限流绕过面)：POST JSON 数组 [{q},{q},...]。
        若服务端接受并返回多元素 data → 支持批量 → 可绕过基于请求数的限流/审计。"""
        import json
        queries = [{"query": "query { __typename }"} for _ in range(3)]
        try:
            resp = await async_post(
                endpoint, json=queries, session=session, timeout=15
            )
            if isinstance(resp, tuple):
                status, text = resp[0], resp[1] or ""
            else:
                status, text = resp.status, await resp.text()
            if status != 200:
                return None
            try:
                data = json.loads(text)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                return None
            if (isinstance(data, list) and len(data) >= 2
                    and all(isinstance(x, dict) and 'data' in x for x in data)):
                return {
                    'url': endpoint,
                    'type': 'GraphQL 请求级批量(限流绕过面)',
                    'severity': 'Medium',
                    'engine_confidence': '中',
                    'confidence': 'high',
                    'evidence': f'GraphQL 请求级批量(限流绕过面) — POST JSON 数组 [{len(data)} 个查询] 全部被执行；响应：{text[:120]}',
                    'recommendation': '限制请求级批量或启用基于 token/复杂度的限流'
                }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_recursive_query(
        self,
        endpoint: str,
        session,
        depth: int = 10
    ) -> Optional[Dict]:
        recursive = "friends { name "
        for i in range(2, depth + 1):
            recursive += "friends { name "
        recursive += "} " * depth

        query = f"query {{ user(id: 1) {{ {recursive} }} }}"

        try:
            start_time = asyncio.get_running_loop().time()
            resp = await async_post(
                endpoint,
                json={"query": query},
                session=session,
                timeout=30
            )
            elapsed = asyncio.get_running_loop().time() - start_time

            if isinstance(resp, tuple):
                status = resp[0]
                text = resp[1]
            else:
                status = resp.status
                text = await resp.text()

            # Timeout determination (2026-09-30): Timeout is a return value, same as test_alias_collision
            if is_timeout_result((status, text)):
                return {
                    'url': endpoint,
                    'type': 'GraphQL 递归查询攻击（超时）',
                    'severity': 'High',
                    'evidence': f'{depth} 层递归查询导致超时，存在 DoS 风险',
                    'recommendation': '设置最大查询深度限制'
                }

            if status == 200:
                data = json.loads(text)
                if 'errors' in data:
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 递归查询攻击',
                        'severity': 'Medium',
                        'evidence': f'{depth} 层递归查询返回错误: {data.get("errors", [{}])[0].get("message", "")[:100]}',
                        'elapsed': elapsed,
                        'recommendation': '限制查询深度'
                    }
                elif 'user' in data.get('data', {}):
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 递归查询攻击（无深度限制）',
                        'severity': 'High',
                        'evidence': f'{depth} 层递归查询成功返回，耗时 {elapsed:.2f}s，存在 DoS 风险',
                        'elapsed': elapsed,
                        'recommendation': '设置最大查询深度限制'
                    }
                elif elapsed > 8:
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 递归查询攻击（性能问题）',
                        'severity': 'Medium',
                        'evidence': f'{depth} 层递归查询耗时 {elapsed:.1f}s',
                        'elapsed': elapsed,
                        'recommendation': '限制查询深度'
                    }
        # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md - The original `except asyncio.TimeoutError:` is always unreachable (timeout is a return value status=0), the semantics have been moved up to the `is_timeout_result` determination at the beginning of this function.
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_batch_field_extraction(
        self,
        endpoint: str,
        session,
        introspection_result: Dict = None
    ) -> Optional[Dict]:
        if introspection_result and introspection_result.get('enabled'):
            query_fields = introspection_result.get('query_fields', [])
            if query_fields:
                fields = [f for f in query_fields if f and not f.startswith('__')][:30]
                if len(fields) >= 5:
                    fields_str = " ".join(fields[:25])
                    query = f"query {{ {fields_str} }}"
                    logger.info(f"   📦 批量提取 {len(fields[:25])} 个字段: {fields[:5]}...")
                    return await self._send_batch_query(endpoint, query, session, fields)

        common_fields = self.COMMON_FIELDS[:25]
        fields_str = " ".join(common_fields)
        query = f"query {{ user(id: 1) {{ {fields_str} }} }}"
        return await self._send_batch_query(endpoint, query, session, common_fields)

    async def _send_batch_query(
        self,
        endpoint: str,
        query: str,
        session,
        fields: List[str]
    ) -> Optional[Dict]:
        try:
            resp = await async_post(
                endpoint,
                json={"query": query},
                session=session,
                timeout=15
            )

            if isinstance(resp, tuple):
                status = resp[0]
                text = resp[1]
            else:
                status = resp.status
                text = await resp.text()

            if status == 200:
                data = json.loads(text)
                if 'data' in data:
                    returned_count = len(data['data'])
                    if returned_count > 10:
                        return {
                            'url': endpoint,
                            'type': 'GraphQL 批量字段提取（数据过量）',
                            'severity': 'Medium',
                            'evidence': f'一次查询返回 {returned_count} 个字段，可能存在数据过度提取',
                            'fields': fields[:10],
                            'recommendation': '限制单次查询返回字段数量，使用查询复杂度分析'
                        }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_sensitive_field_extraction(
        self,
        endpoint: str,
        session,
        introspection_result: Dict = None
    ) -> Optional[Dict]:
        if not introspection_result or not introspection_result.get('enabled'):
            return None

        sensitive_fields = []
        types = introspection_result.get('schema', {}).get('types', [])

        for t in types:
            type_name = t.get('name', '').lower()
            if any(kw in type_name for kw in ['user', 'account', 'profile', 'admin', 'setting', 'config']):
                for field in t.get('fields', []):
                    field_name = field.get('name', '').lower()
                    if any(kw in field_name for kw in self.SENSITIVE_FIELD_KEYWORDS):
                        sensitive_fields.append(field.get('name'))

        if sensitive_fields:
            fields_str = " ".join(sensitive_fields[:15])
            query = f"query {{ user(id: 1) {{ {fields_str} }} }}"

            try:
                resp = await async_post(
                    endpoint,
                    json={"query": query},
                    session=session,
                    timeout=10
                )

                if isinstance(resp, tuple):
                    status = resp[0]
                    text = resp[1]
                else:
                    status = resp.status
                    text = await resp.text()

                if status == 200:
                    data = json.loads(text)
                    if 'data' in data:
                        user_data = data['data'].get('user', {})
                        returned_sensitive = [
                            k for k in user_data.keys()
                            if any(kw in k.lower() for kw in self.SENSITIVE_FIELD_KEYWORDS)
                        ]
                        if returned_sensitive:
                            return {
                                'url': endpoint,
                                'type': 'GraphQL 敏感字段泄露',
                                'severity': 'High',
                                'evidence': f'成功提取敏感字段: {", ".join(returned_sensitive[:5])}',
                                'fields': returned_sensitive,
                                'recommendation': '禁止查询敏感字段，使用权限控制'
                            }
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("suppressed exception (engine audit)")
        return None

    async def test_deep_nesting(
        self,
        endpoint: str,
        session,
        depth: int = 8
    ) -> Optional[Dict]:
        nesting = "user { "
        for i in range(depth):
            nesting += "profile { "
        nesting += "name "
        nesting += "} " * depth

        query = f"query {{ {nesting} }}"

        try:
            start_time = asyncio.get_running_loop().time()
            resp = await async_post(
                endpoint,
                json={"query": query},
                session=session,
                timeout=30
            )
            elapsed = asyncio.get_running_loop().time() - start_time

            # Timeout determination (2026-09-30): Timeout is a return value status=0, not an exception, originally
            if is_timeout_result(resp):
                return {
                    'url': endpoint,
                    'type': 'GraphQL 深度嵌套攻击（超时）',
                    'severity': 'High',
                    'evidence': f'{depth} 层嵌套查询导致超时，存在 DoS 风险',
                    'recommendation': '设置最大查询深度限制'
                }

            if elapsed > 10:
                return {
                    'url': endpoint,
                    'type': 'GraphQL 深度嵌套攻击（性能问题）',
                    'severity': 'Medium',
                    'evidence': f'{depth} 层嵌套查询耗时 {elapsed:.1f}s',
                    'elapsed': elapsed,
                    'recommendation': '设置最大查询深度限制'
                }
        # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md - The original `except asyncio.TimeoutError:` is always unreachable (timeout is a return value status=0), the semantics have been moved up to the `is_timeout_result(resp)` determination in this function.
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_suggestions_leak(
        self,
        endpoint: str,
        session,
    ) -> Optional[Dict]:
        """A5-2：字段建议泄漏（suggestions）——未知字段报错若回显 suggestions / Did you mean，
        可辅助攻击者枚举 Schema，属信息泄露。"""
        query = "query { nonexistentfieldzzz }"
        try:
            resp = await async_post(endpoint, json={"query": query}, session=session, timeout=10)
            if isinstance(resp, tuple):
                status, text = resp[0], resp[1]
            else:
                status, text = resp.status, await resp.text()
            if status != 200 or not isinstance(text, str):
                return None
            data = json.loads(text)
            for err in (data.get("errors") or []):
                suggestions = (err.get("extensions") or {}).get("suggestions")
                message = str(err.get("message", ""))
                if suggestions:
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 字段建议泄漏(suggestions)',
                        'severity': 'Low',
                        'engine_confidence': '中',
                        'confidence': 'medium',
                        'evidence': f'未知字段报错回显 suggestions: {suggestions[:5]} —— 可辅助枚举 Schema',
                        'recommendation': '关闭 GraphQL 错误中的字段建议（禁止回显 suggestions/Did you mean）',
                    }
                if 'did you mean' in message.lower():
                    return {
                        'url': endpoint,
                        'type': 'GraphQL 字段建议泄漏(suggestions)',
                        'severity': 'Low',
                        'engine_confidence': '中',
                        'confidence': 'low',
                        'evidence': f'未知字段报错包含字段建议提示: {message[:120]}',
                        'recommendation': '关闭 GraphQL 错误中的字段建议（禁止回显 suggestions/Did you mean）',
                    }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_mutation_idor(
        self,
        endpoint: str,
        session,
        introspection_result: Dict = None,
    ) -> Optional[Dict]:
        """A5-4：alias-based mutation 滥用面检测。仅当内省暴露 update/create/delete 类 mutation 字段时，
        尝试单次请求内用两个 alias 复用同一 mutation（不同标量参数，非破坏性——无效参数在执行前被校验拒绝），
        若两者均被返回且无错误，说明存在单请求批量变更/限流绕过面，需人工确认授权。"""
        if not introspection_result or not introspection_result.get('enabled'):
            return None
        mutation_fields = introspection_result.get('mutation_fields') or []
        target = next((f for f in mutation_fields
                       if any(k in f.lower() for k in ('update', 'create', 'delete', 'add', 'remove', 'set'))),
                      None)
        if not target:
            return None
        query = (
            "mutation {"
            f" a: {target}(dummy: 1) {{ __typename }}"
            f" b: {target}(dummy: 2) {{ __typename }}"
            " }"
        )
        try:
            resp = await async_post(endpoint, json={"query": query}, session=session, timeout=10)
            if isinstance(resp, tuple):
                status, text = resp[0], resp[1]
            else:
                status, text = resp.status, await resp.text()
            if status != 200 or not isinstance(text, str):
                return None
            data = json.loads(text)
            if 'errors' in data:
                return None
            mut = data.get('data', {}).get(target)
            if isinstance(mut, dict) and 'a' in mut and 'b' in mut:
                return {
                    'url': endpoint,
                    'type': 'GraphQL alias 批量变更(越权/限流绕过面)',
                    'severity': 'Low',
                    'engine_confidence': '中',
                    'confidence': 'low',
                    'evidence': f'单次请求内两个 alias 复用 mutation `{target}` 均被执行，存在批量操作/限流绕过面，需人工确认授权',
                    'recommendation': '对 mutation 做单请求操作数限制与逐操作授权校验',
                }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")
        return None

    async def test_without_introspection(
        self,
        endpoint: str,
        session,
    ) -> Optional[Dict]:
        """内省关闭时：基于常见字段名清单做字段猜解，探测可访问的隐藏字段。

        内省关闭(data-fetching 或 __schema 返回错误)时无法枚举 schema，攻击者仍可
        通过猜解 get/currentUser/user/me/admin/secret 等常见字段名探测暴露面。本方法
        复用猜解清单逐一构造最小查询，能成功且返回 data 即暴露可猜解字段。"""
        guess_fields = [
            "me", "user", "currentUser", "viewer", "admin", "users", "usersList",
            "account", "profile", "config", "settings", "debug", "secret",
            "token", "apiKey", "invite", "login", "register", "logout",
            "health", "version", "status", "info",
        ]
        probes = []
        for field in guess_fields:
            query = f"{{ {field} {{ __typename }} }}"
            try:
                resp = await async_post(endpoint, json={"query": query}, session=session, timeout=8)
                if isinstance(resp, tuple):
                    status, text = resp[0], resp[1]
                else:
                    status, text = resp.status, await resp.text()
                if status != 200 or not isinstance(text, str):
                    continue
                data = json.loads(text)
                node = (data.get("data") or {}).get(field)
                if isinstance(node, dict) and node.get("__typename"):
                    probes.append(field)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                continue
        if not probes:
            return None
        return {
            "url": endpoint,
            "type": "GraphQL 内省关闭-字段猜解暴露",
            "severity": "Medium",
            "engine_confidence": "中",
            "confidence": "medium",
            "evidence": "内省已关闭但通过常见字段名猜解命中可访问字段: " + ", ".join(sorted(probes)),
            "recommendation": "对 GraphQL 字段做白名单授权控制，避免暴露敏感查询字段",
            "guessed_fields": sorted(probes),
        }

    async def scan(
        self,
        target: str,
        session,
        **kwargs
    ) -> List[Dict]:
        findings = []

        endpoints = await self.discover_endpoints(target, session)

        if not endpoints:
            logger.info("ℹ️ 未发现 GraphQL 端点，跳过检测")
            return findings

        logger.info(f"🔍 发现 {len(endpoints)} 个 GraphQL 端点")

        for endpoint in endpoints:
            logger.info(f"📊 测试 GraphQL 端点: {endpoint}")

            introspection = await self.test_introspection(endpoint, session)

            if introspection.get('enabled'):
                findings.append({
                    'url': endpoint,
                    'type': 'GraphQL 内省开启',
                    'severity': 'Medium',
                    'evidence': f'内省查询返回 {introspection["type_count"]} 个类型, {introspection["field_count"]} 个查询字段',
                    'recommendation': '在生产环境禁用内省',
                    'introspection': introspection
                })

            result = await self.test_alias_collision(endpoint, session)
            if result:
                findings.append(result)

            result = await self.test_alias_batching(endpoint, session)
            if result:
                findings.append(result)

            result = await self.test_http_request_batch(endpoint, session)
            if result:
                findings.append(result)

            result = await self.test_recursive_query(endpoint, session)
            if result:
                findings.append(result)

            result = await self.test_batch_field_extraction(endpoint, session, introspection)
            if result:
                findings.append(result)

            if introspection.get('enabled'):
                result = await self.test_sensitive_field_extraction(endpoint, session, introspection)
                if result:
                    findings.append(result)

            result = await self.test_deep_nesting(endpoint, session)
            if result:
                findings.append(result)

            result = await self.test_suggestions_leak(endpoint, session)
            if result:
                findings.append(result)

            result = await self.test_mutation_idor(endpoint, session, introspection)
            if result:
                findings.append(result)

            if not introspection.get('enabled'):
                result = await self.test_without_introspection(endpoint, session)
                if result:
                    findings.append(result)

        logger.info(f"✅ GraphQL 扫描完成，发现 {len(findings)} 个问题")
        return self._apply_tool_backing_graphql(findings, target=str(target or ""))


