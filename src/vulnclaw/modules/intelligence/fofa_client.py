# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# modules/intelligence/fofa_client.py
"""P0-4: FOFA 资产测绘情报补全（与 shodan_client 同构：降级 / 缓存 / 分级日志）。

接口：
    GET https://fofa.info/api/v1/search/all
        ?email=<邮箱>&key=<key>&qbase64=<base64查询语法>&size=100
        &fields=host,ip,port,title,domain

- 鉴权：``email`` + ``key``（``settings.fofa_email`` / ``settings.fofa_key``）；
- ``qbase64`` = base64(**查询语法**)，例如 ``domain="example.com"``；
- 返回体 ``results`` 为二维数组，元素顺序与 ``fields`` 一一对应。

安全/稳定性约束（与 ShodanClient 完全一致的降级口径）：
- 未配置凭据 → **干净跳过**：返回空 list + 一条明确的 SKIPPED info 日志，绝不抛异常；
- 401/403 → 记 warning 并在**本进程内**停用（``_disabled``），不再重试；
- 429 → 同上（配额耗尽）；
- 返回体形如 ``{"error": true, "errmsg": "..."}`` → 记日志后返回空 list，不抛；
- 出站统一走 ``core.utils.async_get``（继承代理 / 出站白名单策略）；
  ``settings.allowed_scope`` 非空时 ``async_get`` 会抛 ``ScopeGuardError``
  ⇒ 本模块 catch-all 兜住 —— 情报属**非关键路径**，任何异常只能降级。
"""

import base64
import json
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

FOFA_SEARCH_API = "https://fofa.info/api/v1/search/all"
# Request fields; order is the same as the elements in `results[]` (parsing depends on this order).
FOFA_FIELD_NAMES = ("host", "ip", "port", "title", "domain")
FOFA_FIELDS = ",".join(FOFA_FIELD_NAMES)
FOFA_PAGE_SIZE = 100


def encode_query(query: str) -> str:
    """查询语法 → ``qbase64``（base64 的是**语法**，不是关键字片段）。"""
    return base64.b64encode((query or "").strip().encode("utf-8")).decode("ascii")


def domain_query(domain: str) -> str:
    """构造域名测绘查询语法：``example.com`` → ``domain="example.com"``。"""
    dom = (domain or "").strip()
    return f'domain="{dom}"' if dom else ""


def _as_int(value: Any, default: int = 0) -> int:
    """宽松取整（FOFA 的 size/page 偶尔以字符串返回）。"""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


class FofaClient:
    """FOFA REST API 客户端（email + key 鉴权，单目标资产测绘）。"""

    def __init__(
        self,
        email: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        self.email = email or settings.fofa_email
        self.api_key = api_key or settings.fofa_key
        self.timeout = timeout or settings.intel_timeout
        self._cache: Dict[str, List[Dict[str, Any]]] = {}
        self._disabled = False
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        self._skip_logged = False

    @property
    def enabled(self) -> bool:
        """凭据齐备且未因鉴权失败/配额耗尽被停用。"""
        return bool(self.email and self.api_key) and not self._disabled

    def build_url(self, query: str, size: int = FOFA_PAGE_SIZE) -> str:
        """拼装搜索 URL（``qbase64`` 为 base64 后的查询语法）。"""
        return (
            f"{FOFA_SEARCH_API}?email={self.email}&key={self.api_key}"
            f"&qbase64={encode_query(query)}&size={size}&fields={FOFA_FIELDS}"
        )

    async def search(
        self, query: str, size: int = FOFA_PAGE_SIZE
    ) -> List[Dict[str, Any]]:
        """执行 FOFA 搜索，返回标准化资产列表；**任何失败都返回空 list**。"""
        if not self.email or not self.api_key:
            if not self._skip_logged:
                self._skip_logged = True
                logger.info(
                    "🌐 [FOFA] SKIPPED: 未配置 FOFA_EMAIL / FOFA_KEY（本项目无 FOFA "
                    "账号），跳过资产测绘"
                )
            return []
        if self._disabled:
            logger.debug("🌐 [FOFA] 本进程内已停用（凭据无效或配额耗尽），跳过查询")
            return []

        cache_key = f"{query}|{size}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        from vulnclaw.core.utils import async_get

        url = self.build_url(query, size)
        try:
            status, text, _ = await async_get(
                url, timeout=self.timeout, no_retry=True
            )
        except Exception as exc:  # noqa: BLE001
            # ScopeGuardError (allowed_scope non-empty) / Network exception / DNS failure, etc., all downgrade:
            logger.debug(f"🌐 [FOFA] 请求异常，降级跳过: {exc}")
            return []

        if status in (401, 403):
            logger.warning(
                f"🌐 [FOFA] 凭据无效或权限不足 (HTTP {status})，本进程内停用 FOFA 查询"
            )
            self._disabled = True
            return []
        if status == 429:
            logger.warning("🌐 [FOFA] 配额耗尽 (429)，本进程内停用 FOFA 查询")
            self._disabled = True
            return []
        if status != 200:
            logger.debug(f"🌐 [FOFA] 查询返回 HTTP {status}，跳过")
            return []

        try:
            raw = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            logger.debug("🌐 [FOFA] 返回体不是合法 JSON，跳过")
            return []
        if not isinstance(raw, dict):
            return []

        if raw.get("error"):
            logger.warning(f"🌐 [FOFA] API 报错: {raw.get('errmsg') or raw.get('message') or '未知错误'}")
            return []

        result = self._normalize(raw, query)
        self._cache[cache_key] = result["assets"]
        logger.info(
            f"🌐 [FOFA] 命中 {len(result['assets'])} 条资产"
            f"（总数 {result['total']}，端口 {len(result['ports'])} 个）"
        )
        return result["assets"]

    @staticmethod
    def _normalize(raw: Dict, query: str = "") -> Dict[str, Any]:
        """解析 ``results``（二维数组 / 对象数组皆可）并标准化。"""
        assets: List[Dict[str, Any]] = []
        for row in raw.get("results") or []:
            if isinstance(row, dict):
                item = {name: row.get(name, "") for name in FOFA_FIELD_NAMES}
            elif isinstance(row, (list, tuple)):
                item = {
                    name: (row[i] if i < len(row) else "")
                    for i, name in enumerate(FOFA_FIELD_NAMES)
                }
            else:
                continue
            item = {
                k: (str(v).strip() if v is not None else "")
                for k, v in item.items()
            }
            if not any(item.values()):
                continue
            assets.append(item)

        ports = sorted(
            {
                int(a["port"])
                for a in assets
                if a.get("port", "").isdigit()
            }
        )
        return {
            "provider": "fofa",
            "query": query or "",
            "total": _as_int(raw.get("size")),
            "page": _as_int(raw.get("page"), 1) or 1,
            "assets": assets,
            "hosts": sorted({a["host"] for a in assets if a["host"]}),
            "ips": sorted({a["ip"] for a in assets if a["ip"]}),
            "ports": ports,
            "titles": sorted({a["title"] for a in assets if a["title"]}),
        }


__all__ = [
    "FOFA_FIELDS",
    "FOFA_FIELD_NAMES",
    "FOFA_PAGE_SIZE",
    "FOFA_SEARCH_API",
    "FofaClient",
    "domain_query",
    "encode_query",
]
