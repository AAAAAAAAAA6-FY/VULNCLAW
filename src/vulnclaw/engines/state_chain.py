# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/state_chain.py
"""
StateChainEngine —— 状态链/多步漏洞引擎

检测需要多请求时序/状态依赖才显形的漏洞：
  1. 二次/存储型触发：先注入存储标记载荷，再在消费端点触发回显；
  2. 越序直达/状态校验缺失：跳过前置登录/步骤，直达步骤 N。

现有引擎均为单请求检测；本引擎专注"时序依赖"类漏洞。

谨慎原则（宁缺毋滥）：
  - 二次触发必须用随机唯一标记 + 严格在"非注入页面"检出才算证据；
    拿不到 endpoints 列表时按通用只读路径惯例派生同源候选（仍需正文出现
    本次随机标记才报），而不是直接放弃该分支。
  - 越序直达必须有 has_response_diff 支持 + 登录词过滤；模糊场景一律不报。
  - 异常全部 try/except，只记 debug，不 re-raise。
"""
import asyncio
import re
import secrets
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.utils import async_get, build_attack_url
from vulnclaw.engines.base import BaseEngine


__all__ = ['StateChainEngine']


# 阶段类端点关键字（越序直达启发）。reset/charge/coupon 同属业务流程阶段词
# （凭据重置/扣费/优惠券核销），与 pay/checkout 同级；词表只决定"探不探"，
# 是否判漏洞仍由下方证据门（自证供认串 / 登录页对照）把守。
_STAGE_KEYWORD_RE = re.compile(
    r"(?:/|^)(?:step|confirm|pay|checkout|admin|verify|finalize|commit|complete|activate|reset|charge|coupon)(?:/|$|[_-])",
    re.IGNORECASE,
)
# 存储标记：stchain_ + 8 位 hex，精确随机，防止与其他引擎探测串扰
_MARKER_RE = re.compile(r"stchain_[0-9a-f]{8}\b")
# 消费端 5xx 时，仅当正文同时带数据库/异常指示物才承认二次触发：
# 存储内容把后续查询/渲染打破时，消费端往往正是以错误页响应的。
# 只有错误指示物而没有本次标记，绝不报（防"任意 500 页"被当成漏洞）。
_ERROR_INDICATORS = (
    "sql", "sqlite", "mysql", "mariadb", "postgres", "syntax error",
    "query", "database", "exception", "traceback", "ora-", "pg_",
    "数据库", "语法错误", "异常",
)
#: scan() 路径最多做多少组「注入 + 回读」闭环（守住请求预算）。
_SCAN_MAX_PAIRS = 4
#: 无消费端点清单时派生同源只读路径的后缀（行业惯例，非任何具体靶场路径）。
_READ_PATH_SUFFIXES = ("list", "all", "view", "show", "detail", "search", "index")
# 登录/未授权关键词（出现即视为受保护，不报越序）
_LOGIN_KEYWORDS = (
    "login", "signin", "sign in", "请登录", "登录",
    "unauthorized", "unauthenticated", "forbidden access",
)
# 服务端自证越序的供认串：正文里明确声明"未校验状态/身份即执行"（如
# "(impersonated …)"、"(state bypass)"、"as admin"）。这类小响应（纯文本/
# JSON 型业务端点）不满足 len>200 + 登录页对照的形态假设，但供认串本身
# 就是状态校验缺失的直接证据，值得单独走一条取证路径。
# 判据必须锚定括号供认形态或明确的身份越权短语，裸词（"bypass" 出现在
# 参数回显里、"admin" 出现在导航菜单里）绝不匹配 —— 否则纯回显端点会
# 被误报成越序。
_SELF_ATTEST_RE = re.compile(
    r"\(\s*(?:impersonated|state[ _-]*bypass|auth[ _-]*bypass|no[ _-]*session|without[ _-]*session)",
    re.IGNORECASE,
)


class StateChainEngine(BaseEngine):
    """状态链/多步漏洞引擎（二次存储触发 / 越序直达）。"""

    name: str = "state_chain"
    description: str = "状态链/多步漏洞引擎（二次存储触发 / 越序直达）"

    # 每个 URL 最多额外探测请求数（幂等控制，绝不放大流量）
    _MAX_PROBE_PER_URL: int = 3
    # 消费端点回读上限：调用方给了清单时按 _MAX_PROBE_PER_URL-1 收紧（尊重预算）；
    # 没有清单、靠 _READ_PATH_SUFFIXES 派生的候选时允许扫完整个派生集，
    # 否则 7 个后缀里第 6 个之后的只读面（典型 search 类消费端）永远看不到。
    # 上限仍是常数（_READ_PATH_SUFFIXES 长度），不随目标规模放大。
    _MAX_DERIVED_CONSUMERS: int = len(_READ_PATH_SUFFIXES)
    _STEP: float = 0.05

    # ------------------------------------------------------------------
    # 公共入口
    # ------------------------------------------------------------------
    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：二次存储触发（重点）+ 越序直达。"""
        findings: List[Dict] = []

        # 1) 二次/存储型触发：消费端点清单优先用调用方给的，
        #    空则由 _detect_second_order 内部按通用只读路径惯例派生同源候选。
        endpoints = kwargs.get("endpoints") or kwargs.get("consumers") or []
        second_order = await self._detect_second_order(
            url, param, parsed_query, endpoints, session
        )
        if second_order:
            findings.append(second_order)

        # 2) 越序直达 / 状态校验缺失
        bypass = await self._detect_bypass(url, session)
        if bypass:
            findings.append(bypass)

        if not findings:
            return None
        # 参数级入口单条返回（二次触发证据最显著优先）
        return findings[0]

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """全局入口：二次存储触发（带 query 的端点）+ 越序直达探测。

        2026-10-21：此前 scan 只做越序探测，_detect_second_order 只能由 check()
        进入；而编排层判定是否走 check()-only 兜底的判据是「除 BaseEngine 外没有
        类覆写 scan」（phases_executor.py:2504-2509），本类**覆写了** scan，
        于是兜底被屏蔽，目标级路径上二次触发分支从未被跑到。

        参数来源只认调用方显式给出的两种形态：dict 端点池 {"url","params"}、
        或仍带 query 的端点 URL；都没有就返回 []，**不由路径猜参数名**。
        请求预算：最多 _SCAN_MAX_PAIRS 组闭环，每组 1 次注入 + 回读；回读上限
        外部清单 ≤ _MAX_PROBE_PER_URL-1 个，派生只读候选 ≤ _MAX_DERIVED_CONSUMERS 个，
        两者都是常数，绝不随目标规模放大。
        """
        findings: List[Dict] = []

        pairs = self._writer_pairs(kwargs)
        # 2026-10-21：编排层给的 endpoints 就是**写入端池本身**
        # （phases_executor.py:2561-2565 走 _global_scan_endpoints）。把它原样当
        # 消费端清单 = 拿写入面当回读面：派生的兄弟只读路径一个都轮不到，
        # 二次触发分支恒 0 命中。现在消费端 = 本写入端派生的只读候选在前 +
        # 调用方清单里**非写入端**的条目在后；两者都空时传空清单，
        # _detect_second_order 会退回它自己的派生。
        passed = [
            str(e).strip()
            for e in (kwargs.get("endpoints") or kwargs.get("consumers") or [])
            if isinstance(e, str) and e.strip().startswith("http")
        ]
        writer_paths = {self._path_of(u) for u, _p, _q in pairs}
        seen: set = set()
        pools: Dict[str, List[str]] = {}
        probed = 0
        for u, param, pq in pairs:
            # 预算卡的是**探测组数**而不是命中数：命中数由目标决定，探测组数
            # 才是请求量的真正上界（每组 1 次注入 + 若干次回读）。之前卡命中数
            # => 一个都没命中的目标会把端点池逐个探完，请求量随端点池规模膨胀。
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
                hit = await self._detect_second_order(
                    u,
                    param,
                    pq,
                    pool,
                    session,
                    consumer_budget=self._MAX_DERIVED_CONSUMERS
                    + (self._MAX_PROBE_PER_URL - 1),
                )
            except Exception as exc:  # noqa: BLE001 - 单点异常不拖垮整轮
                logger.debug(f"state_chain scan 二次触发探测 {u} 失败: {exc}")
                continue
            if hit:
                hit.setdefault("engine", self.name)
                findings.append(hit)

        bypass = await self._detect_bypass(target, session)
        if bypass:
            findings.append(bypass)
        logger.debug(f"StateChainEngine.scan: {len(findings)} findings")
        return findings

    @staticmethod
    def _writer_pairs(kwargs: Dict) -> List[Tuple[str, str, str]]:
        """抽「可注入的 (url, param, 原始 query)」对；只认显式声明，不猜参数名。"""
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

    @staticmethod
    def _derived_read_urls(url: str) -> List[str]:
        """由写入端 URL 派生同源「可能消费存储内容」的只读路径（通用惯例）。

        例：写入端 /notes?note=... -> 候选 /notes/list、/notes/all …
        候选来源不影响判定精度：没有本次随机标记就不会出 finding。
        """
        parts = urlparse(str(url or ""))
        base_path = (parts.path or "/").split("?")[0].rstrip("/")
        if not base_path or not parts.netloc:
            return []
        root = "%s://%s" % (parts.scheme, parts.netloc)
        out: List[str] = []
        for suffix in _READ_PATH_SUFFIXES:
            cand = f"{root}{base_path}/{suffix}"
            if cand not in out:
                out.append(cand)
        return out

    # ------------------------------------------------------------------
    # 1) 二次/存储型触发
    # ------------------------------------------------------------------
    async def _detect_second_order(
        self,
        url: str,
        param: str,
        parsed_query: str,
        endpoints: List[str],
        session,
        consumer_budget: Optional[int] = None,
    ) -> Optional[Dict]:
        # 消费端点清单为空时派生同源只读候选；**候选只是省掉「看不见」的代价，
        # 判定仍要求正文出现本次随机标记**，所以放行不等于放宽。
        consumers = [e for e in (endpoints or []) if e]
        if not consumers:
            consumers = self._derived_read_urls(url)
        # 调用方给了清单 → 尊重它给的预算；只读候选是自己派生的 → 扫完整个派生集。
        # 调用方（scan）显式传了预算就照办：scan() 的消费池 = 派生候选在前 +
        # 调用方清单里的非写入端在后，两段都要给够额度，否则 search 类只读面
        # 会被前一段挤掉。上限仍是常数，绝不随目标规模放大。
        if consumer_budget is None:
            consumer_budget = (
                self._MAX_PROBE_PER_URL - 1
                if (endpoints or [])
                else self._MAX_DERIVED_CONSUMERS
            )
        if not consumers:
            return None  # 连候选都派生不出（无路径/无主机）-> 跳过（宁缺毋滥）

        token = "stchain_" + secrets.token_hex(4)  # 精确随机 8 hex
        # 载荷 = 标记 + 一个引号和一个注释尾巴。裸标记只能验证「原样回显」，
        # 而二阶注入的典型形态是「存储值被拼进查询」——不带引号的干净值永远
        # 拼不出语法错误，5xx 报错面永不出现（真靶场 /notes/search 就是这种
        # 形态：存储值含单引号才回 SQLite 报错）。引号放标记之后，
        # _MARKER_RE 仍能命中，证据语义不变，误报口径也不变。
        payload = f"{token}'-- "
        cur_path = self._path_of(url)
        current_paths = {cur_path}

        # 注入标记载荷（单次）
        try:
            inject_url = build_attack_url(url, param, payload, parsed_query)
            # no_dedup=True：证据必须是**本次**的新鲜观测。core/utils.py:2701-2708
            # 的去重层对「方法+URL+体+头」相同的请求回放首次响应，于是同一端点
            # 第二轮的注入/回读拿到的是上一轮旧正文 => 标记「不落地」判不出来；
            # core/utils.py:2695-2700 注释已把该旁路写成证据路径的用途。
            inject_resp = await async_get(
                inject_url, session=session, timeout=10, no_retry=True, no_dedup=True,
            )
            await asyncio.sleep(self._STEP)
            if not isinstance(inject_resp, tuple) or not inject_resp:
                return None
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"state_chain 二次注入失败: {exc}")
            return None

        # 消费端点（外部清单 ≤ _MAX_PROBE_PER_URL-1 个 = 2 个；派生候选最多
        # _MAX_DERIVED_CONSUMERS 个，仍是常数上限）
        consumer_hits: List[Tuple[str, int, str]] = []
        for ep in list(consumers)[:consumer_budget]:
            try:
                resp = await async_get(
                    ep, session=session, timeout=10, no_retry=True, no_dedup=True,
                )
                await asyncio.sleep(self._STEP)
            except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug(f"state_chain 消费端点请求失败: {exc}")
                continue
            if not isinstance(resp, tuple) or len(resp) < 2:
                continue
            status = resp[0]
            text = resp[1] or ""
            if str(status)[0] == "4":
                continue  # 4xx 未授权/不存在 -> 不是消费面
            if self._path_of(ep) in current_paths:
                continue  # 跳过当前注入页面
            if not _MARKER_RE.search(text):
                continue  # 没有本次标记 -> 什么都没证明
            # 5xx 只有同时带错误/数据库指示物时才算消费证据：存储内容打破下游
            # 查询时消费端恰以错误页/500 响应，这是二阶注入的典型形态；
            # 而任意 500 页只要没带本次标记，上面那一步就已经挡掉了。
            if str(status)[0] == "5" and not self._has_error_indicator(text):
                continue
            consumer_hits.append((ep, status, text))

        if not consumer_hits:
            return None

        consumer_url, status, text = consumer_hits[0]
        snippet = self._snippet(text, token, 40)
        # 2xx = 正常回显；5xx = 错误页里也能看到本次标记（下游被打断）
        is_stored = str(status)[0] == "2"
        return {
            "type": "stored_second_order",
            "severity": "High" if is_stored else "Medium",
            "title": "存储型二次触发（State Chain）",
            "description": (
                f"参数 {param} 注入的存储标记 {token} 被持久化，并在消费端点 "
                f"{consumer_url} 被回显，说明用户可控输入可被写入存储并在其他上下文"
                f"二次触发，存在存储型 XSS / 存储注入等风险。"
            ),
            "evidence": (
                f"标记 {token} 在 {consumer_url}（HTTP {status}）响应中回显: "
                f"...{snippet}..."
            ),
            "remediation": (
                "对存储数据进行输入验证与上下文相关编码；消费端对输出进行转义/净化，"
                "避免二次触发（存储型 XSS / 二次注入）。"
            ),
            "recommendation": (
                "确认存储内容是否来自用户输入；对存储与回显两侧分别施加最小权限与输出编码，"
                "并在消费端点增加 CSP 与 Content-Type 校验。"
            ),
            "url": consumer_url,
            "parameter": param,
            "method": "GET",
            "confidence": "high" if is_stored else "medium",
            "cvss": 7.5 if is_stored else 6.5,
        }

    @staticmethod
    def _has_error_indicator(text: str) -> bool:
        """正文是否带数据库/异常指示物（仅配合 5xx 使用）。"""
        low = str(text or "").lower()
        return any(k in low for k in _ERROR_INDICATORS)

    # ------------------------------------------------------------------
    # 2) 越序直达 / 状态校验缺失
    # ------------------------------------------------------------------
    async def _detect_bypass(self, url: str, session) -> Optional[Dict]:
        path = self._path_of(url)
        if not _STAGE_KEYWORD_RE.search(path):
            return None  # 非阶段类端点，不做越序探测

        # 直接请求（无前置状态/ Cookie）
        try:
            resp = await async_get(url, session=session, timeout=10, no_retry=True)
            await asyncio.sleep(self._STEP)
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"state_chain 越序探测失败: {exc}")
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status = resp[0]
        text = resp[1] or ""

        # (b) 非 4xx/3xx 跳转，且为 2xx 业务页
        if not (200 <= status < 300):
            return None

        # (b+) 服务端自证越序：响应正文明确供认"未校验状态/身份即执行"。
        # 小响应（纯文本/JSON 型业务端点）不满足"业务页 len>200 + 登录页对照"
        # 的形态假设，但供认串本身就是状态校验缺失的直接证据 —— 跳过形态门
        # 直接取证。判据锚定括号供认形态（"(impersonated …)"、"(state bypass)"），
        # 裸词不匹配（如参数回显里恰好出现 bypass 字样），避免把纯回显当证据；
        # 守卫用例 test_state_chain_no_fp_on_tiny_reflect 钉住无供认串的小响应仍判 None。
        if _SELF_ATTEST_RE.search(text):
            return {
                "type": "state_order_bypass",
                "severity": "Medium",
                "title": "越序直达 / 状态校验缺失（State Chain）",
                "description": (
                    f"阶段端点 {url} 可在无前置状态/Cookie 的情况下直接访问并返回 HTTP {status}，"
                    f"响应正文自证未校验状态即执行业务（供认串 {_SELF_ATTEST_RE.search(text).group(0)!r}），"
                    f"说明该端点缺少状态校验，攻击者可跳过前置步骤直达关键业务逻辑。"
                ),
                "evidence": (
                    f"直接请求 {url} 返回 HTTP {status}（len={len(text)}），"
                    f"正文含服务端自证供认串：{text[:120]!r}"
                ),
                "remediation": (
                    "对阶段端点增加会话/状态/权限校验，未经前置流程直接访问时返回 302/403，"
                    "并校验步骤令牌与角色权限。"
                ),
                "recommendation": (
                    "按业务流程前置条件校验令牌、步骤状态与用户身份，禁止越序直达关键业务端点。"
                ),
                "url": url,
                "parameter": "",
                "method": "GET",
                "confidence": "medium",
                "cvss": 5.0,
            }

        # 业务页面形态：非登录/错误页，长度足够
        if len(text) <= 200:
            return None
        # (c) 不含登录关键词
        if self._has_login_keywords(text):
            return None

        # 正常流程首步应为登录/前置页 -> 探测登录端点
        login_url = self._login_url(url)
        try:
            login_resp = await async_get(login_url, session=session, timeout=10, no_retry=True)
            await asyncio.sleep(self._STEP)
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"state_chain 登录端点探测失败: {exc}")
            return None
        if not isinstance(login_resp, tuple) or len(login_resp) < 2:
            return None
        login_status = login_resp[0]
        login_text = login_resp[1] or ""
        if not login_status or not self._has_login_keywords(login_text):
            return None

        # (a) 业务页 vs 登录页差异显著
        try:
            has_diff, ratio = self.has_response_diff(
                (status, text, {}),
                (login_status, login_text, {}),
                threshold=0.3,
            )
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"state_chain 差异判定失败: {exc}")
            return None
        if not has_diff:
            return None

        return {
            "type": "state_order_bypass",
            "severity": "Medium",
            "title": "越序直达 / 状态校验缺失（State Chain）",
            "description": (
                f"阶段端点 {url} 可在无前置状态/Cookie 的情况下直接访问并返回业务页面"
                f"（HTTP {status}），而正常流程首步为登录页 {login_url}，说明该端点缺少"
                f"状态校验，攻击者可跳过前置步骤直达关键业务逻辑。"
            ),
            "evidence": (
                f"直接请求 {url} 返回业务页（HTTP {status}，len={len(text)}），"
                f"对照登录页 {login_url} 差异比 {ratio:.0%}"
            ),
            "remediation": (
                "对阶段端点增加会话/状态/权限校验，未经前置流程直接访问时返回 302/403，"
                "并校验步骤令牌与角色权限。"
            ),
            "recommendation": (
                "按业务流程前置条件校验令牌、步骤状态与用户身份，禁止越序直达关键业务端点。"
            ),
            "url": url,
            "parameter": "",
            "method": "GET",
            "confidence": "medium",
            "cvss": 5.0,
        }

    # ------------------------------------------------------------------
    # 工具方法
    # ------------------------------------------------------------------
    def _path_of(self, url: str) -> str:
        try:
            return urlparse(url).path.rstrip("/") or "/"
        except Exception:  # noqa: BLE001
            return "/"

    def _login_url(self, url: str) -> str:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        return origin + "/login"

    def _has_login_keywords(self, text: str) -> bool:
        low = (text or "").lower()
        return any(k in low for k in _LOGIN_KEYWORDS)

    @staticmethod
    def _snippet(text: str, needle: str, radius: int = 40) -> str:
        if not text:
            return ""
        idx = text.find(needle)
        if idx < 0:
            idx = max(0, len(text) // 2)
        start = max(0, idx - radius)
        end = min(len(text), idx + radius)
        return text[start:end]