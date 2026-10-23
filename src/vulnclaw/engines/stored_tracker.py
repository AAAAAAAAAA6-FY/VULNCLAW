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
5. 消费端点返回 4xx → **不算消费证据**；5xx 只在**二阶 SQL 注入**这条口径下算证据
   （存储内容打破后续查询时，消费端恰恰以错误页/500 响应，这是该类漏洞的典型形态），
   存储型 XSS 口径仍只认 2xx。2026-10-21 起生效，依据见 `_read_back`。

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
#: scan() 路径最多做多少组「注入 + 回读」闭环（每组最坏 1 + max_consumers 个请求）。
#: 显式压低是为了守住请求预算 —— scan() 没有任务级 URL 上下文，必须自带上限。
_SCAN_MAX_PAIRS = 4
#: 消费端点自派生的通用只读路径后缀（行业惯例，非任何具体靶场路径）。
#: 只在「传入清单 + 同源爬取都拿不到消费端点」时兜底，且仍需正文出现原样标记才报。
_READ_PATH_SUFFIXES = ("list", "all", "view", "show", "detail", "search", "index")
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
                settings.stored_tracker_max_consumers
                or _DEFAULT_MAX_CONSUMERS
            )
        except (TypeError, ValueError):
            max_consumers = _DEFAULT_MAX_CONSUMERS

        endpoints = await self._consumer_endpoints(url, kwargs.get("endpoints"), session)
        token = "vstored" + secrets.token_hex(4)
        # 带标签的载荷：只有"标签原样出现"才说明 HTML 上下文未转义（XSS）；
        # 若目标把 <i> 编码成 &lt;i&gt;，tagged 就匹配不上 → 不报（关键防误报线）。
        tagged = f"<i>{token}</i>"
        # 2026-10-21：载荷尾部追加一个引号（`<i>MARKER</i>'--`）。存储值若在后续
        # 查询里被字符串拼接，**缺引号就拼不出语法错误** —— 二阶 SQL 注入的典型成因
        # 正是「写入侧没过滤 + 消费侧拼接」，所以探针必须能自己打破那个引号上下文。
        # 这是纯词法增量：`tagged` 子串仍原样嵌在载荷里，XSS 判定不受影响。
        probe = f"{tagged}'--"

        inject_url = build_attack_url(url, param, probe, parsed_query)
        try:
            # no_dedup=True：存储型判定的**证据**必须是对目标端的一次全新观测。
            # core/utils.py:2701-2708 的去重层对「方法+URL+体+头」完全相同的请求会
            # **回放首次响应**（而非标记跳过），于是同一端点的第二轮注入/回读拿到的是
            # 上一轮的旧正文 => 标记「不落地」，真实存在漏洞也判不出来。该旁路正是
            # core/utils.py:2695-2700 注释里写明的证据路径用途。
            resp = await async_get(
                inject_url, session=session, timeout=10,
                no_retry=True, no_dedup=True,
            )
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
        """全局入口：对**带 query 的端点**跑参数级注入 + 跨端点回读。

        2026-10-21：此前本方法无条件 `return []`。而编排层判断一个引擎要不要走
        check()-only 兜底，用的判据是「除 BaseEngine 外没有类覆写 scan」
        （phases_executor.py:2504-2509）—— 本引擎**覆写了** scan 却恒返回空，
        于是兜底也被屏蔽，目标级路径上等于从未被真正跑过（结构性零产出）。

        参数来源**只认调用方显式给出的**，两种形态：
          ① dict 形态端点 `{"url": ..., "params": [...]}`（端点池的权威形态，
             见 core/utils.py:4712 merge_endpoints）；
          ② 仍带 query 的端点 URL —— query 本身就是参数声明。
        两者都拿不到时返回 []：**绝不猜参数名**（同编排层铁律，
        phases_executor.py:2325-2326「无 query 参数的端点直接跳过」）。

        请求预算：最多 _SCAN_MAX_PAIRS 组闭环，每组 1 次注入 + ≤ max_consumers 次回读，
        且 check() 复用本次已取到的消费端点（不再重复爬取）。
        """
        findings: List[Dict] = []
        seen: set = set()
        pairs = self._writer_pairs(kwargs)
        # 2026-10-21：调用方给的 endpoints 就是**写入端池本身**（编排层全局池）。
        # 原样把它当消费端清单传下去 = 拿写入面当回读面：派生出来的兄弟只读路径
        # 一个都轮不到，max_consumers 全被写入面吃光 -> 恒 0 命中（实测三种 kwargs
        # 形态 requests=4/7/14 而 findings=0）。
        # 现在消费端 = 本写入端派生的只读候选在前 + 调用方清单里**非写入端**的条目在后；
        # 两者都空时传空清单，check() 会退回它自己的派生 + 同源爬取。
        passed = [
            str(e).strip()
            for e in (kwargs.get("endpoints") or [])
            if isinstance(e, str) and e.strip().startswith("http")
        ]
        writer_paths = {self._path_of(u) for u, _p, _q in pairs}
        pools: Dict[str, List[str]] = {}
        probed = 0
        for u, param, pq in pairs:
            # 预算卡的是**探测组数**而不是命中数：命中数由目标决定，探测组数
            # 才是请求量的真正上界（每组最坏 1 次注入 + max_consumers 次回读）。
            # 之前卡命中数 => 一个都没命中的目标会把端点池逐个探完，
            # 请求量随端点池规模线性膨胀（实测 20 个写入端 = 140 个请求）。
            if probed >= _SCAN_MAX_PAIRS:
                break
            key = (self._path_of(u), param)
            if key in seen:
                continue
            seen.add(key)
            probed += 1
            pool_key = self._path_of(u)
            pool = pools.get(pool_key)
            if pool is None:
                pool = list(
                    dict.fromkeys(
                        [
                            *self._derived_read_urls(u),
                            *[e for e in passed if self._path_of(e) not in writer_paths],
                        ]
                    )
                )
                pools[pool_key] = pool
            try:
                hit = await self.check(
                    u, param, (0, "", {}), pq, session, endpoints=pool
                )
            except Exception as exc:  # noqa: BLE001 - 单端点失败不拖垮整轮
                logger.debug(f"[stored_tracker] scan 探测 {u} 失败: {exc}")
                continue
            if hit:
                hit.setdefault("engine", self.name)
                findings.append(hit)
        logger.debug(f"StoredPayloadTrackerEngine.scan: {len(findings)} findings")
        return findings

    @staticmethod
    def _writer_pairs(kwargs: Dict) -> List[Tuple[str, str, str]]:
        """从 kwargs 里抽「可注入的 (url, param, 原始 query)」对。

        只接受两种显式形态（dict 端点池 / 带 query 的 URL），**不由路径猜参数名**。
        """
        out: List[Tuple[str, str, str]] = []
        raw = kwargs.get("probe_pairs") or kwargs.get("pairs") or kwargs.get("endpoints") or []
        if not isinstance(raw, (list, tuple, set)):
            return out
        for item in raw:
            params: List[str] = []
            if isinstance(item, dict):
                url = str(item.get("url") or "").strip()
                _p = item.get("params")
                if isinstance(_p, (list, tuple, set)):
                    params = [str(x) for x in _p if isinstance(x, str) and x]
            else:
                url = str(item or "").strip()
            if not url.startswith("http"):
                continue
            pq = url.split("?", 1)[1] if "?" in url else ""
            if not params and pq:
                try:
                    from urllib.parse import parse_qsl

                    params = [k for k, _v in parse_qsl(pq, keep_blank_values=True) if k]
                except Exception:  # noqa: BLE001
                    params = []
            for param in params:
                out.append((url.split("?", 1)[0], param, pq))
        return out

    # ------------------------------------------------------------------
    # 回读与判定
    # ------------------------------------------------------------------
    async def _read_back(
        self, ep: str, token: str, tagged: str, session
    ) -> Optional[Dict]:
        """回读单个消费端点，返回命中信息（未命中返回 None）。"""
        try:
            # no_dedup=True：回读必须是**这一次**的新鲜观测（理由同注入处）。
            resp = await async_get(
                ep, session=session, timeout=10, no_retry=True, no_dedup=True,
            )
            await asyncio.sleep(_STEP)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[stored_tracker] 回读 {ep} 失败: {exc}")
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status, text = resp[0], str(resp[1] or "")
        if str(status)[:1] == "4":
            return None  # 4xx 未授权/不存在 -> 不是消费面
        is_error_page = str(status)[:1] == "5"
        if token not in text:
            return None  # 标记没落地到该端点

        # 判定 1：标签**原样**出现 → HTML 上下文未转义（存储型 XSS）
        # 若目标做了 HTML 编码，`<i>` 会变成 `&lt;i&gt;`，`tagged` 子串不可能原样匹配
        # —— "原样出现"本身就是未转义的充分证据，无需额外的"转义形态"反向判断。
        if tagged in text and not is_error_page:
            return {"kind": "stored_xss", "status": status, "text": text, "target": ep}
        # 5xx 页面里出现原样标签，多半是错误页把输入反射进模板了（自证不足），
        # 因此**存储型 XSS 只认 2xx**；5xx 仅继续走下面的 DB 报错判定。

        # 判定 2：数据库报错特征与标记出现在**同一个响应**里 → 二阶 SQL 注入。
        #   - 2xx/3xx 仍走 ±400 同窗：保持「报错就在我们这个输入旁边」的原口径，
        #     页面别处一句无关报错不算我们的证据（tests/test_stored_tracker.py 的
        #     test_unrelated_sql_error_far_from_marker_not_reported 就是这条防线）。
        #   - 5xx 错误页改扫整篇：消费端把存储值拼进查询再抛错时，报错句在开头、
        #     被拼进去的值在末尾（形如 SQLite error: ... WHERE body='<存储值>'
        #     near syntax error），中间隔着整段回显，固定窗口永远够不着。
        #     而「本次随机标记出现在这个 5xx 正文里」本身已经证明存储值流到了
        #     消费端，放宽窗口没有引入新的模糊性。
        low = text.lower()
        idx = low.find(token.lower())
        if idx >= 0:
            window = low if is_error_page else low[max(0, idx - 400): idx + 400]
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
        # 派生优先于爬取（2026-10-21）：写入端**自己的兄弟路径**正是存储型回显面
        # 最常见的形态；而爬取同源首页回来的多是导航/写入类链接，命中率低，却会
        # 先把 max_consumers 的回读预算吃光 -> 真正的消费端排在第 7 位以后，
        # 永远轮不到。顺序只影响「看不看得见」，不影响「判不判得准」。
        derived = self._derived_read_urls(url)
        for e in derived:
            if e not in out:
                out.append(e)
        # 自行爬取（异常一律吞掉 —— 爬虫失败不该让引擎抛）：排在派生之后，
        # 作为覆盖非常规命名的补充来源。
        try:
            from vulnclaw.modules.recon import crawl_same_origin
            crawled = await asyncio.wait_for(
                crawl_same_origin(url, session=session, max_depth=1, max_urls=40),
                timeout=float(settings.stored_tracker_crawl_timeout or 25),
            )
            if isinstance(crawled, dict):
                for ep in list(crawled.keys()):
                    ep = str(ep or "").strip()
                    if ep.startswith("http") and ep not in out:
                        out.append(ep)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[stored_tracker] 自行爬取消失败: {exc}")
        return out

    @staticmethod
    def _derived_read_urls(url: str) -> List[str]:
        """由写入端 URL 派生同源「可能回显存储内容」的只读路径（通用惯例，非任何具体路径）。

        例：写入端 /guestbook?msg=... -> 候选 /guestbook/list、/guestbook/all …
        排除写入端自身路径，数量硬上限 _DEFAULT_MAX_CONSUMERS。
        """
        try:
            from urllib.parse import urlparse

            parts = urlparse(str(url or ""))
            base_path = (parts.path or "/").split("?")[0].rstrip("/")
            if not base_path:
                return []
            root = "%s://%s" % (parts.scheme, parts.netloc)
        except Exception:  # noqa: BLE001
            return []
        out: List[str] = []
        for suffix in _READ_PATH_SUFFIXES:
            cand = f"{root}{base_path}/{suffix}"
            if cand not in out:
                out.append(cand)
            if len(out) >= _DEFAULT_MAX_CONSUMERS:
                break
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
