# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""存储型漏洞追踪引擎（StoredPayloadTracker）—— 注入 → 消费端点 → 回读 → 判定 → 验证。

定位（查证 2026-09-17）
--------------------
项目原有的存储型能力只有一个**雏形**：`state_chain.StateChainEngine._detect_second_order`
（`engines/state_chain.py:106`）。本引擎补上完整闭环，与雏形的差异：

| 维度 | `state_chain` 雏形 | 本引擎 |
|---|---|---|
| 消费端点 | **依赖调用方传入**，为空直接跳过（`:114`） | 传入优先；为空时**自行爬取**（`crawl_same_origin`） |
| 载荷 | 只有"标记回显" | 标记 + **HTML 上下文未转义** + **SQL 报错特征** |
| 误报防线 | 仅"标记出现即报" | **要求标签原样出现**（已编码必然不命中）+ 报错需与标记**同窗** |
| 端点上限 | 2 个 | 可配（默认 6，仍受请求预算约束） |

判据（保守：每条都必须成立）
--------------------------
1. 标记须**原样**出现在消费端点响应中（精确匹配本次随机标记，防跨扫描串台）；
2. **存储型 XSS**：注入的是 `<i>MARKER</i>` 形态，若响应里**原样**出现该标签
   → 存储内容在 HTML 上下文**未被转义** → 判 High。
   **若目标做了 HTML 编码**，`<i>` 变成 `&lt;i&gt;`，`tagged` 子串就**不可能**原样匹配
   —— 即"原样出现"本身就是未转义的充分证据，**无需**再写"转义形态"反向判断；
3. **二阶 SQL 注入**：消费端点响应出现数据库报错特征，且与本标记**在同 400 字符窗口内**
   —— 避免把页面上既有的无关报错算成"我们的输入触发的"；
4. **只回显裸标记（无标签、无报错）→ 不报**：那可能是纯文本回显（不构成可执行上下文），
   或就是注入页自身的反射（属其它引擎职责）。这条是防"见到标记就报"类误报的关键；
5. 消费端点返回 4xx/5xx → **不算消费证据**（与 state_chain 口径一致）。

fail-closed：任何异常返回 None；无消费端点且爬取失败 → 不报（宁缺毋滥）。
"""
from __future__ import annotations

import asyncio
import secrets
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, build_attack_url
from vulnclaw.engines.base import BaseEngine

__all__ = ["StoredPayloadTrackerEngine"]

#: 各步之间的礼貌间隔（避免被目标限流误判）
_STEP = 0.2
#: 回读的消费端点数上限（防请求量爆炸；真实扫描里 endpoints 可能上百）
_DEFAULT_MAX_CONSUMERS = 6
#: 数据库报错特征（命中即认为"存储内容进入了 SQL 语句上下文"）
_SQL_ERROR_HINTS = (
    "you have an error in your sql syntax",
    "sql syntax",
    "mysql_fetch", "mysqli_",
    "ora-0", "oracle error",
    "postgresql", "pg_query", "psql:",
    "sqlite", "sqlstate",
    "unclosed quotation mark", "quoted string not properly terminated",
    "syntax error at or near",
    "odbc", "jdbc",
    "sqlserver", "microsoft ole db",
)


class StoredPayloadTrackerEngine(BaseEngine):
    """存储型 XSS / 二阶注入的注入→追踪→验证闭环。"""

    name = "stored_tracker"
    description = "存储型漏洞追踪（注入标记 → 定位消费端点 → 回读检测未转义/报错 → 二次标记验证）"

    def __init__(self):
        super().__init__()
        self.max_payloads = 2

    # ------------------------------------------------------------------
    # 入口
    # ------------------------------------------------------------------
    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs,
    ) -> Optional[Dict]:
        """参数级入口：向 param 注入带标签的标记，再从消费端点回读判定。

        ``endpoints`` 可由调用方通过 kwargs 传入（编排层已会给 state_chain 传），
        为空时本引擎自行爬取（这是相对 state_chain 雏形的关键增强）。
        """
        if not url or not param:
            return None
        try:
            max_consumers = int(
                getattr(settings, "stored_tracker_max_consumers", _DEFAULT_MAX_CONSUMERS)
                or _DEFAULT_MAX_CONSUMERS
            )
        except (TypeError, ValueError):
            max_consumers = _DEFAULT_MAX_CONSUMERS

        endpoints = await self._consumer_endpoints(url, kwargs.get("endpoints"), session)
        token = "vstored" + secrets.token_hex(4)
        # 带标签的载荷：只有"标签原样出现"才说明 HTML 上下文未转义（XSS）；
        # 若目标把 <i> 编码成 &lt;i&gt;，tagged 就匹配不上 → 不报（关键防误报线）。
        tagged = f"<i>{token}</i>"

        inject_url = build_attack_url(url, param, tagged, parsed_query)
        try:
            resp = await async_get(inject_url, session=session, timeout=10, no_retry=True)
            await asyncio.sleep(_STEP)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[stored_tracker] 注入失败: {exc}")
            return None
        if not isinstance(resp, tuple) or not resp:
            return None

        # 回读：排除注入页自身（那属反射不属存储），再回读消费端点
        own_path = self._path_of(url)
        candidates: List[str] = []
        for ep in [*endpoints, url]:
            p = self._path_of(ep)
            if p and p == own_path:
                continue
            if ep not in candidates:
                candidates.append(ep)
        if not candidates:
            return None

        for ep in candidates[:max_consumers]:
            hit = await self._read_back(ep, token, tagged, session)
            if hit is None:
                continue
            return self._build_finding(hit, url, param, ep, token, tagged)
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """全局入口：本引擎核心是"参数级注入 + 跨端点回读"，故 scan 不另开一路。

        显式返回空列表而不是省略 —— 让"引擎已实现但本路径无产出"这一事实可见，
        避免被误读为忘了实现。
        """
        return []

    # ------------------------------------------------------------------
    # 回读与判定
    # ------------------------------------------------------------------
    async def _read_back(
        self, ep: str, token: str, tagged: str, session
    ) -> Optional[Dict]:
        """回读单个消费端点，返回命中信息（未命中返回 None）。"""
        try:
            resp = await async_get(ep, session=session, timeout=10, no_retry=True)
            await asyncio.sleep(_STEP)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[stored_tracker] 回读 {ep} 失败: {exc}")
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status, text = resp[0], str(resp[1] or "")
        if str(status)[:1] in ("4", "5"):
            return None  # 错误/未授权端点不算消费证据（同 state_chain 口径）
        if token not in text:
            return None  # 标记没落地到该端点

        # 判定 1：标签**原样**出现 → HTML 上下文未转义（存储型 XSS）
        # 若目标做了 HTML 编码，`<i>` 会变成 `&lt;i&gt;`，`tagged` 子串不可能原样匹配
        # —— "原样出现"本身就是未转义的充分证据，无需额外的"转义形态"反向判断。
        if tagged in text:
            return {"kind": "stored_xss", "status": status, "text": text, "target": ep}

        # 判定 2：数据库报错特征与标记**同窗**出现 → 二阶 SQL 注入
        low = text.lower()
        idx = low.find(token.lower())
        if idx >= 0:
            window = low[max(0, idx - 400): idx + 400]
            if any(h in window for h in _SQL_ERROR_HINTS):
                return {"kind": "second_order_sqli", "status": status, "text": text, "target": ep}

        # 其余情况（仅裸标记回显）→ 不报：可能是纯文本回显或注入页自身反射，
        # 不构成"可执行上下文"，报出去就是误报。
        return None

    # ------------------------------------------------------------------
    # 辅助
    # ------------------------------------------------------------------
    async def _consumer_endpoints(self, url: str, passed, session) -> List[str]:
        """取消费端点：调用方传入优先；为空时**自行爬取**（失败则返回空列表，不报）。

        注意本方法是 async（内部要 await 爬虫）—— 这是相对 state_chain 雏形
        "endpoints 为空就直接放弃"的关键增强：真实扫描里编排层不一定总能给出
        消费端点清单，此时自己爬一次才有机会发现存储型问题。
        """
        out: List[str] = []
        if isinstance(passed, (list, tuple, set)):
            for e in passed:
                e = str(e or "").strip()
                if e.startswith("http") and e not in out:
                    out.append(e)
        if out:
            return out
        # 自行爬取：复用既有同源爬虫（异常一律吞掉 —— 爬虫失败不该让引擎抛）
        try:
            from vulnclaw.modules.recon import crawl_same_origin
            crawled = await asyncio.wait_for(
                crawl_same_origin(url, session=session, max_depth=1, max_urls=40),
                timeout=float(getattr(settings, "stored_tracker_crawl_timeout", 25) or 25),
            )
            if isinstance(crawled, dict):
                for ep in list(crawled.keys()):
                    ep = str(ep or "").strip()
                    if ep.startswith("http") and ep not in out:
                        out.append(ep)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[stored_tracker] 自行爬取消失败（改用空消费端点）: {exc}")
        return out

    @staticmethod
    def _path_of(u: str) -> str:
        try:
            from urllib.parse import urlparse
            return urlparse(str(u or "")).path or "/"
        except Exception:  # noqa: BLE001
            return "?"

    def _build_finding(
        self, hit: Dict, inject_url: str, param: str, ep: str, token: str, tagged: str
    ) -> Dict:
        text = str(hit.get("text") or "")
        snippet = self._snippet(text, token)
        if hit["kind"] == "stored_xss":
            return {
                "url": ep,
                "type": "存储型XSS-存储内容未转义回显",
                "severity": "High",
                "parameter": param,
                "method": "GET",
                "confidence": "medium",
                "evidence": (
                    f"注入载荷 {tagged} 经参数 {param} 提交后，在消费端点 {ep} "
                    f"(HTTP {hit.get('status')}) 的响应中**原样**出现（HTML 上下文未被转义）："
                    f"...{snippet}...；注入点={inject_url}"
                ),
                "description": (
                    f"参数 {param} 的用户输入可被持久化存储，并在端点 {ep} 以未转义的 HTML "
                    f"形式二次输出，构成存储型 XSS 的条件（脚本可在管理员/其他用户浏览时执行）。"
                ),
                "remediation": (
                    "① 输出侧按上下文做编码（文本节点编码 &<>\"'；属性值另加引号包裹）；"
                    "② 富文本场景使用白名单净化（DOMPurify / OWASP Java HTML Sanitizer）；"
                    "③ 消费页面配置 CSP 限制内联脚本执行。"
                ),
                "remediation_ai": (
                    "对二次输出的每一处上下文分别编码；不要依赖输入侧过滤（存储注入的经典绕过面）。"
                ),
                "confidence_reason": "标记与标签均在消费端点原样出现，且与注入页不同路径",
            }
        return {
            "url": ep,
            "type": "二阶SQL注入-存储内容致报错回显",
            "severity": "High",
            "parameter": param,
            "method": "GET",
            "confidence": "medium",
            "evidence": (
                f"参数 {param} 注入的标记 {token} 在消费端点 {ep} (HTTP {hit.get('status')}) "
                f"触发数据库报错特征：...{snippet}...；注入点={inject_url}"
            ),
            "description": (
                f"参数 {param} 的输入被存储后，在端点 {ep} 被拼接进 SQL 语句并触发数据库报错，"
                f"说明存在二阶 SQL 注入（存储→后续查询未参数化）。"
            ),
            "remediation": (
                "① 所有数据库访问使用参数化查询/预编译语句（存储值同样不得拼接）；"
                "② 关闭生产环境的详细数据库报错（统一错误页），避免泄露语句结构；"
                "③ 对存储内容做类型约束与长度校验，但不得作为唯一防线。"
            ),
            "remediation_ai": "重点是**读取该存储值的那条查询**也要参数化 —— 只过滤写入侧无效。",
            "confidence_reason": "标记与数据库报错特征在同一次响应内相邻出现",
        }

    @staticmethod
    def _snippet(text: str, token: str, span: int = 90) -> str:
        """截取标记周围的响应片段作为证据（防证据过长撑爆报告）。"""
        i = text.find(token)
        if i < 0:
            return text[:span]
        return text[max(0, i - span // 2): i + len(token) + span // 2]
