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

# 2026-10-31 fixer8791net（线2 根因②）：内省查询需要走 GET query-string 变体
# （见 test_introspection 内注释），这里需要 URL 编码。
from urllib.parse import urlencode as _urlencode


# ---------------------------------------------------------------------------
# 2026-11-09（GraphQL 端点判据副本统一）：本模块此前自带一份与
# api_security_engines._graphql_probe_positive 语义不一致的判据副本
# （裸 'data' in text / 'graphql' in text.lower() 子串 + 路径子串零请求判真）。
# 探针实证（_probe_gql_fix）：/search?q=query 与 /graph 在 HTML 404 响应下仍判 True。
# 统一修法：本文件只保留一份判据实现 _graphql_response_is_graphql，语义与
# api_security_engines._graphql_probe_positive 逐条对齐（status 200/400、
# __typename 子串、JSON 顶层 data/errors 键），并带两处有意差异（超集）：
#   ① JSON 数组（HTTP JSON batch）任一元素为含 data/errors 键的 dict 也判 True
#      —— 旧判据靠裸子串 'data' in text 恰好覆盖批量世界，收紧后必须显式保留，
#      否则 graphql_http_batch_supported 等 scan 正例在发现阶段即 FN；
#   ② 路径零请求判真收窄为「URL 路径段 == 候选端点名」精确匹配
#      （见 _is_graphql_endpoint 注释），不再接受参数区/子串碰撞。
# ---------------------------------------------------------------------------
def _graphql_response_is_graphql(status: int, text: str) -> bool:
    """GraphQL 探针应答判定（与 api_security_engines._graphql_probe_positive 对齐）。

    判据：status 为 200/400，且（含 __typename 子串，或整体可解析为 JSON 且
    顶层为 dict 含 data/errors 键，或顶层为 list 且任一元素为含 data/errors
    键的 dict —— HTTP JSON batch）。刻意保留 data:null 为 True（合法 GraphQL
    响应，要求非 null 会引入假阴性，与 api_security 侧产品决策一致）。
    """
    if status not in (200, 400):
        return False
    if "__typename" in text:
        return True
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False
    if isinstance(obj, dict):
        return "data" in obj or "errors" in obj
    if isinstance(obj, list):
        return any(isinstance(e, dict) and ("data" in e or "errors" in e) for e in obj)
    return False


class GraphQLEngine(BaseEngine):
    name = "graphql"
    description = "GraphQL 攻击检测引擎"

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
        # 2026-11-09 终态：路径一律不做零请求判真 —— 判真只来自真实 POST 探针
        # 的响应（status 200/400 且 __typename / JSON data|errors 键）。
        # 理由：路径名只回答「像不像 GraphQL 端点」，不回答「是不是」；
        # 恰好同名的普通页面（如某静态 /graph 页返回 JSON data 字段）会构成
        # 事实 FP 面，探针多花 1 次请求换 FP 清零是划算交易。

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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug("suppressed exception (engine audit)")
        return False

    async def discover_endpoints(
        self,
        base_url: str,
        session
    ) -> List[str]:
        endpoints = []
        base = base_url.rstrip('/')

        # 2026-10-31 fixer8791net（poc_meta_lab 8791 归因，线2 根因①）：
        # V100 的 global_scan 会把**子页 URL** 当 target 喂进来
        # （phases_taskgen.py:3452-3460，`/graphql` → global_scan(target=_etarget)）。
        # 而本方法原实现是 `base + path` 硬拼 ⇒ target=http://…/api/graphql 时探测的是
        # /api/graphql/graphql、/api/graphql/graphiql …（靶场实测全 404）
        # ⇒ endpoints=[] ⇒ net_graphql_engines.py:789 `if not endpoints: return findings`
        # ⇒ 复扫 graphql 在 /api/graphql 上 ran 但 findings=0（duration 仅 0.075s）。
        # 实测：discover_endpoints(BASE) → [BASE+/api/graphql]；
        #       discover_endpoints(BASE+/api/graphql) → []。
        # 修法（与 engines/leak_logic_engines.py:24-50 的 origin 兜底同构）：
        #   ① 先判「target 自身是不是 GraphQL 端点」（_is_graphql_endpoint，自带
        #      GRAPHQL_PATHS 子串短路 + __typename 探测），是就直接采纳；
        #   ② 否则回退到 origin（scheme://host[:port]）再遍历 GRAPHQL_PATHS。
        # 只增不删：原遍历逻辑与返回语义一字未改。
        try:
            if await self._is_graphql_endpoint(base, session):
                logger.info(f"🎯 发现 GraphQL 端点（target 自身）: {base}")
                return [base]
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug("suppressed exception (engine audit)")

        # ② origin 兜底（**只在 origin 自身确实是 GraphQL 端点时才采纳**）。
        # 刻意**不改** base：实测踩过 —— 无条件 `base = _origin` 会让任意子页
        # （如 http://host/safe）都在 origin 上找到 /graphql 并判定内省开启，
        # 直接打破 tests/test_engines_core.py:1809
        # `assert eng.scan(f"{lab_base}/safe") == []`（该断言守的就是"非 GraphQL
        # 目标不得报 GraphQL"）。① 已覆盖 8791 这条线（target 自身就是 /api/graphql），
        # 因此 ② 只保留"origin 自证为真"这条窄路径，行为与原实现一致地保守。
        _parts = base.split('/')
        _origin = '/'.join(_parts[:3]) if len(_parts) >= 3 and base.startswith('http') else base
        if _origin and _origin != base:
            try:
                if await self._is_graphql_endpoint(_origin, session):
                    logger.info(f"🎯 发现 GraphQL 端点（origin）: {_origin}")
                    return [_origin]
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            # 2026-10-31 fixer8791net（线2 根因②）：
            # 原实现**只**发 POST json={"query": ...}。但大量 GraphQL 端点（含
            # poc_meta_lab /api/graphql，scripts/poc_meta_lab.py:299 `q = p.get("query")`）
            # **只读 query-string 的 query 参数、不解析 JSON body** ⇒ POST 恒回
            # {"data":{}} ⇒ `__schema` 判据永不成立 ⇒ 内省开启检测整轮零命中
            # （实测：POST json → 200 {"data":{}}；GET ?query=<urlencoded> →
            #  200 {"data":{"__schema":{"queryType":{"name":"Query"}}}}）。
            # 修法：同一条 query 先试 POST，未命中再试 GET ?query=（GET 是 GraphQL
            # 规范里的标准传输方式，且只读端点不会因 GET 产生副作用）。
            for _mk in self._introspection_responses(endpoint, query, session):
                try:
                    # 用**零参协程工厂**而不是裸协程对象：命中即 break 时未取用的
                    # 那个协程根本还没被创建，不会留下 "never awaited" 警告。
                    resp = await _mk()
                except Exception:  # noqa: BLE001 - T15: 单个传输失败不得中断主流程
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
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        logger.debug("suppressed exception (engine audit)")
                if result["enabled"]:
                    break
        return result

    # 2026-10-31 fixer8791net：GraphQL 规范要求的**完整内省查询**（`__schema` 下必须
    # 带子选择集，裸 `query { __schema }` 是非法查询）。靶场 poc_meta_lab /api/graphql
    # （scripts/poc_meta_lab.py:299）只判 `"__schema" in q` ⇒ 用这个规范串既能过真实
    # GraphQL 服务、也能过只读 query-string 的简化靶点；`__typename` 同理。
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
            # 追加**规范完整内省串**的 GET 变体：既满足真实 GraphQL 服务的子选择集要求，
            # 也能命中「只判 __schema 子串」的简化靶点（见 _INTROSPECTION_PROBE_QUERY 注释）。
            if self._INTROSPECTION_PROBE_QUERY != query:
                out.append(lambda: async_get(
                    f"{endpoint}{sep}{_urlencode({'query': self._INTROSPECTION_PROBE_QUERY})}",
                    session=session, timeout=10, no_dedup=True))
        except Exception:  # noqa: BLE001 - 构造失败就只发 POST，行为与改前一致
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

            # 超时判定（2026-09-30）：async_post 超时会**返回** status=0 +
            # "[REQUEST-FAILED] Timeout after Ns" 而**不是抛异常** ⇒ 原先的
            # `except asyncio.TimeoutError` 恒不可达，且真实超时时 status=0 会让下面
            # 的 `if status == 200` 直接跳过 ⇒ 目标挂死时这条 High 级 DoS 面静默零发现。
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
        # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError:` 分支恒不可达（async_post 超时是**返回值**而非异常，见 `core/utils.is_timeout_result`）；该语义已上移到本函数开头的 `is_timeout_result` 判定，删除死代码避免误导。
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

            # 超时判定（2026-09-30）：同 test_alias_collision —— 超时是返回值
            # status=0 而非异常，原先靠 `except asyncio.TimeoutError` 恒不可达。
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
        # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError:` 恒不可达（超时是返回值 status=0），语义已上移到本函数开头的 `is_timeout_result` 判定。
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

            # 超时判定（2026-09-30）：超时是返回值 status=0 而非异常，原
            # `except asyncio.TimeoutError` 恒不可达。顺带删掉原先 `resp[0]` / `pass`
            # 这两行什么都不做的死代码。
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
        # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError:` 恒不可达（超时是返回值 status=0），语义已上移到本函数中的 `is_timeout_result(resp)` 判定。
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                # 无 data 键(内省关闭返回) 或 data 为 null 都不是可访问字段
                node = (data.get("data") or {}).get(field)
                if isinstance(node, dict) and node.get("__typename"):
                    probes.append(field)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        return findings


