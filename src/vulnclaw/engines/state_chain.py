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
  - 越序直达必须**服务端真的执行了终态业务动作**（业务提交证据）才算命中；
    "业务正常的前置校验失败"（403/409/请先完成支付/invalid state/已发货终态）与
    "2xx 但只有 ack 没有提交证据"都一律不报。登录页对照差异只保留给 HTML 业务页，
    且必须先通过前置条件/拒绝判定；JSON 响应不再走该启发式。
    （历史缺陷：只要 2xx + 与登录页差异 >30% 就报 Medium，且只做 GET、不看业务语义。）
  - 异常全部 try/except，只记 debug，不 re-raise。
"""
import asyncio
import re
import secrets
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.utils import async_get, async_post, build_attack_url
from vulnclaw.engines.base import BaseEngine, is_transport_sentinel


__all__ = ['StateChainEngine']


_MARKER_RE = re.compile(r"stchain_[0-9a-f]{8}\b")
_ERROR_INDICATORS = (
    "sql", "sqlite", "mysql", "mariadb", "postgres", "syntax error",
    "query", "database", "exception", "traceback", "ora-", "pg_",
    "数据库", "语法错误", "异常",
)
_SCAN_MAX_PAIRS = 4
_READ_PATH_SUFFIXES = ("list", "all", "view", "show", "detail", "search", "index")
_LOGIN_KEYWORDS = (
    "login", "signin", "sign in", "请登录", "登录",
    "unauthorized", "unauthenticated", "forbidden access",
)
# Criteria must be anchored to recognized forms or explicit identity phrases, bare words ("bypass" appearing
# In parameter echo, "admin" in navigation menu) do not match - otherwise pure echo endpoints would
_SELF_ATTEST_RE = re.compile(
    r"\(\s*(?:impersonated|state[ _-]*bypass|auth[ _-]*bypass|no[ _-]*session|without[ _-]*session)",
    re.IGNORECASE,
)

# ---- 阶段响应裁决（2026-11-19）：区分"业务正常的前置校验失败"与"真的越序执行" ----
# 终态/资金类阶段：一旦被越序执行即产生不可逆业务后果 ⇒ High；其余阶段页 ⇒ Medium。
_HIGH_RISK_STAGE_RE = re.compile(
    r"(?:^|/)(?:pay|payment|charge|ship|shipping|deliver|delivery|withdraw|payout|"
    r"refund|transfer|settle|settlement|finalize|commit|approve|release)(?:/|$|[_.-])",
    re.IGNORECASE,
)
_STAGE_KEYWORD_RE = re.compile(
    r"(?:/|^)(?:step|confirm|pay|payment|checkout|ship|shipping|deliver|withdraw|"
    r"payout|refund|transfer|settle|admin|verify|finalize|commit|complete|activate|"
    r"reset|charge|coupon)(?:/|$|[_-])",
    re.IGNORECASE,
)
# 前置条件 / 状态拒绝：这些是**正确实现**的表征，出现即不得报绕过。
_PRECONDITION_RES = (
    re.compile(r"请\s*先\s*(?:完成|进行|通过)?\s*(?:登录|下单|支付|验证|认证|绑定|签署)"),
    re.compile(r"前置(?:步骤|条件|流程|校验)"),
    re.compile(r"未(?:完成)?(?:支付|下单|登录|验证)"),
    re.compile(r"(?:订单|资源|对象|记录)(?:不存在|未找到)"),
    re.compile(r"状态(?:不允许|不合法|非法|校验失败|异常)"),
    re.compile(r"(?:无法|禁止|不能|不允许)(?:发货|提现|支付|退款|下单)"),
    re.compile(r"已(?:发货|支付|提现|完成|处理|领取|关闭)"),
    re.compile(r"重复(?:提交|请求)"),
    re.compile(r"\brequired_step\b"),
)
_PRECONDITION_EN_RE = re.compile(
    r"(?:precondition|previous\s+step|prior\s+step|step\s*\d+\s*required|"
    r"invalid\s+(?:state|transition|status)|order\s+not\s+found|resource\s+not\s+found|"
    r"already\s+(?:shipped|paid|processed|completed|withdrawn)|not\s+(?:yet\s+)?paid|"
    r"missing\s+(?:order|step|token)|illegal\s+state|out\s+of\s+order|"
    r"\"replayed\"\s*:\s*true|\"idempotent\"\s*:\s*true)",
    re.IGNORECASE,
)
# 业务提交证据：服务端**执行了阶段动作**的结构化/明确表征（不是"页面看起来像"）。
_COMMIT_RES = (
    re.compile(
        r'"\s*?(?:success|ok|shipped|paid|withdrawn|completed|settled)\s*"?\s*:\s*'
        r'(?:true|1|"(?:true|ok|success|shipped|paid|withdrawn|completed|settled|done)")',
        re.IGNORECASE,
    ),
    re.compile(
        r'"\s*?(?:status|state)\s*"?\s*:\s*"'
        r'(?:shipped|paid|withdrawn|completed|settled|refunded|done|success|ok)"',
        re.IGNORECASE,
    ),
    re.compile(
        r'"\s*?(?:shipment_id|trade_no|transaction_id|payout_id|receipt_id|delivery_no)'
        r'\s*"?\s*:\s*"[^"]{3,}"',
        re.IGNORECASE,
    ),
    re.compile(r"发货成功|提现成功|支付成功|退款成功|执行成功|操作成功"),
)
_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_STAGE_ID_RE = re.compile(
    r"(?:shipment_id|order_id|order_no|trade_no|transaction_id|payout_id|receipt_id|delivery_no)"
    r"\"?\s*[:=]\s*\"?([A-Za-z0-9_-]{3,})",
    re.IGNORECASE,
)


class StateChainEngine(BaseEngine):
    """状态链/多步漏洞引擎（二次存储触发 / 越序直达）。"""

    name: str = "state_chain"
    description: str = "状态链/多步漏洞引擎（二次存储触发 / 越序直达）"

    _MAX_PROBE_PER_URL: int = 3
    # Otherwise, the read-only surface after the 6th suffix in the 7 suffixes (typical search consumer end) can never be seen.
    _MAX_DERIVED_CONSUMERS: int = len(_READ_PATH_SUFFIXES)
    _STEP: float = 0.05

    # ------------------------------------------------------------------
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

        endpoints = kwargs.get("endpoints") or kwargs.get("consumers") or []
        second_order = await self._detect_second_order(
            url, param, parsed_query, endpoints, session
        )
        if second_order:
            findings.append(second_order)

        bypass = await self._detect_bypass(
            url,
            session,
            method=kwargs.get("method") or "GET",
            json_body=kwargs.get("json") or kwargs.get("json_body"),
            data=kwargs.get("data"),
            headers=kwargs.get("headers"),
        )
        if bypass:
            findings.append(bypass)

        if not findings:
            return None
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
            except Exception as exc:  # noqa: BLE001 - Single-point exceptions do not bring down the entire round
                logger.debug(f"state_chain scan 二次触发探测 {u} 失败: {exc}")
                continue
            if hit:
                hit.setdefault("engine", self.name)
                findings.append(hit)

        bypass = await self._detect_bypass(
            target,
            session,
            method=kwargs.get("method") or "GET",
            json_body=kwargs.get("json") or kwargs.get("json_body"),
            data=kwargs.get("data"),
            headers=kwargs.get("headers"),
        )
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
        consumers = [e for e in (endpoints or []) if e]
        if not consumers:
            consumers = self._derived_read_urls(url)
        # Non-writable ends in the caller list are at the end, both segments must have enough quota, otherwise the search read-only surface
        if consumer_budget is None:
            consumer_budget = (
                self._MAX_PROBE_PER_URL - 1
                if (endpoints or [])
                else self._MAX_DERIVED_CONSUMERS
            )
        if not consumers:
            return None

        token = "stchain_" + secrets.token_hex(4)
        # Cannot compile syntax error, 5xx error surface never appears (true target field /notes/search is like this
        # Form: Only SQLite reports an error if the stored value contains a single quote. Quotation marks are placed after the tag,
        payload = f"{token}'-- "
        cur_path = self._path_of(url)
        current_paths = {cur_path}

        try:
            inject_url = build_attack_url(url, param, payload, parsed_query)
            # no_dedup=True: Evidence must be a**new observation** this time. core/utils.py:2701-2708
            inject_resp = await async_get(
                inject_url, session=session, timeout=10, no_retry=True, no_dedup=True,
            )
            await asyncio.sleep(self._STEP)
            if not isinstance(inject_resp, tuple) or not inject_resp:
                return None
        except Exception as exc:  # noqa: BLE001 - tolerant path, single point exception must not interrupt the main process
            logger.debug(f"state_chain 二次注入失败: {exc}")
            return None

        consumer_hits: List[Tuple[str, int, str]] = []
        for ep in list(consumers)[:consumer_budget]:
            try:
                resp = await async_get(
                    ep, session=session, timeout=10, no_retry=True, no_dedup=True,
                )
                await asyncio.sleep(self._STEP)
            except Exception as exc:  # noqa: BLE001 - tolerant path, single point exception must not interrupt the main process
                logger.debug(f"state_chain 消费端点请求失败: {exc}")
                continue
            if not isinstance(resp, tuple) or len(resp) < 2:
                continue
            status = resp[0]
            text = resp[1] or ""
            if str(status)[0] == "4":
                continue
            if self._path_of(ep) in current_paths:
                continue
            if not _MARKER_RE.search(text):
                continue
            if str(status)[0] == "5" and not self._has_error_indicator(text):
                continue
            consumer_hits.append((ep, status, text))

        if not consumer_hits:
            return None

        consumer_url, status, text = consumer_hits[0]
        snippet = self._snippet(text, token, 40)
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
    # 状态机跳过（越序直达）
    # ------------------------------------------------------------------
    async def detect_state_skip(
        self,
        url: str,
        session=None,
        method: str = "GET",
        data=None,
        json_body=None,
        headers=None,
        **kwargs
    ) -> Optional[Dict]:
        """公开入口：状态机跳过（越序直达）判定，返回 finding 或 None（fail-closed）。

        判定链：
          1. 只对阶段端点（step/pay/ship/withdraw/finalize…）探测，其它路径不入口；
          2. 请求必须带**真实方法/表单体**——状态跳过多发生在 POST 业务动作上，
             只发 GET 会拿到 405/空壳并把"没发对请求"记成"没有漏洞"（历史漏报）；
          3. 响应先做阶段裁决，而不是"响应不同就报"：
               denied(3xx/4xx)          → 服务端正确拒绝，不报；
               server_error(5xx)        → 不可裁决，不报；
               precondition(前置校验失败)→ **业务正常行为**，不报；
               committed(业务提交证据)   → 命中（终态/资金类阶段 High，其余 Medium）；
               inconclusive(2xx 无提交证据) → 仅允许"服务端自证"与
                                            "HTML 业务页 vs 登录页"两条历史通道，
                                            JSON 响应不再走启发式。
        """
        try:
            hit = await self._detect_bypass(
                url,
                session,
                method=method,
                json_body=json_body,
                data=data,
                headers=headers,
            )
        except Exception as exc:  # noqa: BLE001 - 单点异常不得打断调用方
            logger.debug(f"state_chain 状态跳过判定失败: {exc}")
            return None
        if hit:
            hit.setdefault("engine", self.name)
        return hit

    async def _detect_bypass(
        self,
        url: str,
        session,
        method: str = "GET",
        json_body=None,
        data=None,
        headers=None,
    ) -> Optional[Dict]:
        path = self._path_of(url)
        if not _STAGE_KEYWORD_RE.search(path):
            return None

        probed = await self._stage_probe(url, session, method, json_body, data, headers)
        if probed is None:
            return None
        status, text = probed
        if is_transport_sentinel(status, text):
            return None

        verdict = self._classify_stage_response(status, text)
        if verdict == "committed":
            return self._build_skip_finding(url, status, text, method)
        if verdict != "inconclusive":
            # denied / precondition / server_error 都是**正确实现**或不可裁决，一律不报
            logger.debug(f"state_chain {url} 阶段裁决={verdict}，不产出")
            return None

        # 通道 1 · 服务端自证越序：正文自述 impersonated / state bypass…（强证据，与长度无关；
        # test_state_chain_no_fp_on_tiny_reflect 钉住"无供认串的小响应仍判 None"）
        attest = _SELF_ATTEST_RE.search(text)
        if attest:
            return self._build_self_attest_finding(url, status, text, method, attest.group(0))

        # 通道 2 · HTML 业务页 vs 登录页差异。JSON 响应**不再**参与该启发式：
        # 历史事故：2xx 的 JSON 软错误信封（code/message）长度 >200、与登录页差异大 ⇒ 直接误报。
        if self._looks_json(text):
            return None
        if len(text) <= 200:
            return None
        if self._has_login_keywords(text):
            return None

        login_url = self._login_url(url)
        try:
            login_resp = await async_get(login_url, session=session, timeout=10, no_retry=True)
            await asyncio.sleep(self._STEP)
        except Exception as exc:  # noqa: BLE001 - tolerant path, single point exception must not interrupt the main process
            logger.debug(f"state_chain 登录端点探测失败: {exc}")
            return None
        if not isinstance(login_resp, tuple) or len(login_resp) < 2:
            return None
        login_status = login_resp[0]
        login_text = login_resp[1] or ""
        if not login_status or not self._has_login_keywords(login_text):
            return None

        try:
            has_diff, ratio = self.has_response_diff(
                (status, text, {}),
                (login_status, login_text, {}),
                threshold=0.3,
            )
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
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
            "method": str(method or "GET").upper(),
            "confidence": "medium",
            "cvss": 5.0,
            "state_skip_channel": "html_login_diff",
        }

    # ------------------------------------------------------------------
    # 阶段裁决 / 探测原语
    # ------------------------------------------------------------------
    async def _stage_probe(
        self,
        url: str,
        session,
        method: str = "GET",
        json_body=None,
        data=None,
        headers=None,
    ) -> Optional[Tuple[int, str]]:
        """按真实方法发一次阶段请求，返回 (status:int, text:str)；失败返回 None。"""
        verb = str(method or "GET").upper()
        try:
            if verb == "GET":
                resp = await async_get(
                    url, session=session, headers=headers, timeout=10,
                    no_retry=True, no_dedup=True,
                )
            else:
                resp = await async_post(
                    url, data=data, json=json_body, session=session, headers=headers,
                    timeout=10, no_retry=True, no_dedup=True,
                )
            await asyncio.sleep(self._STEP)
        except Exception as exc:  # noqa: BLE001 - 容错路径：单点异常不得打断主流程
            logger.debug(f"state_chain 越序探测失败: {exc}")
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        try:
            st = int(resp[0] or 0)
        except (TypeError, ValueError):
            return None
        return st, str(resp[1] or "")

    def _classify_stage_response(self, status: int, text: str) -> str:
        """阶段响应裁决：denied / server_error / precondition / committed / inconclusive。

        顺序有意义：precondition 必须在 committed 之前判——"已发货/请先完成支付"
        这类正文常常同时含成功词，先判提交会把**正确的拒绝**读成**绕过**。
        """
        body = text or ""
        if status <= 0:
            return "denied"
        if 200 <= status < 300:
            if self._has_precondition_block(body):
                return "precondition"
            if self._has_commit_evidence(body):
                return "committed"
            return "inconclusive"
        if status >= 500:
            return "server_error"
        # 3xx（跳登录/跳首步）与 4xx（401/403/409/422 拒绝）= 前置校验生效
        return "denied"

    @staticmethod
    def _decode_escapes(text: str) -> str:
        """还原 JSON 的 \\uXXXX 转义（框架默认 ensure_ascii 时中文否定词不可见）。"""
        body = str(text or "")
        if "\\u" not in body:
            return body
        try:
            return _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), body)
        except Exception:  # noqa: BLE001 - 解码失败按原文处理
            return body

    @classmethod
    def _has_precondition_block(cls, text: str) -> bool:
        body = cls._decode_escapes(text)
        if not body:
            return False
        if any(r.search(body) for r in _PRECONDITION_RES):
            return True
        return bool(_PRECONDITION_EN_RE.search(body))

    @classmethod
    def _has_commit_evidence(cls, text: str) -> bool:
        # 结构化键值是 ASCII，但中文成功短语可能以 \uXXXX 转义出现 ⇒ 同样反转义
        body = cls._decode_escapes(text)
        if not body:
            return False
        return any(r.search(body) for r in _COMMIT_RES)

    @staticmethod
    def _commit_marker(text: str) -> str:
        """返回首个命中的业务提交证据原文（用于 evidence 可读化）。"""
        body = str(text or "")
        for rx in _COMMIT_RES:
            m = rx.search(body)
            if m:
                return m.group(0)
        return ""

    @staticmethod
    def _stage_ids(text: str) -> List[str]:
        """从响应中提取业务标识（发货单/订单/交易号），用于证明动作真的执行过。"""
        ids = [m.group(1) for m in _STAGE_ID_RE.finditer(str(text or ""))]
        return list(dict.fromkeys(ids))

    @staticmethod
    def _looks_json(text: str) -> bool:
        head = str(text or "").lstrip()[:1]
        return head in ("{", "[")

    def _build_skip_finding(
        self, url: str, status: int, text: str, method: str = "GET"
    ) -> Dict:
        """状态机跳过（已确认执行终态动作）的 finding。"""
        high = bool(_HIGH_RISK_STAGE_RE.search(self._path_of(url)))
        ids = self._stage_ids(text)
        marker = self._commit_marker(text)
        snippet = self._snippet(text, marker, 60) if marker else text[:120]
        return {
            "type": "state_order_bypass",
            "severity": "High" if high else "Medium",
            "title": "状态机跳过 / 越序直达（State Chain）",
            "description": (
                f"未完成前置步骤（无会话状态/未支付/未确认）直接 {str(method).upper()} "
                f"{url} 即返回 HTTP {status}，响应出现业务提交证据 {marker!r}"
                + (f"，并产出业务标识 {', '.join(ids[:3])}" if ids else "")
                + "，且不含任何前置条件/状态拒绝标记（409、请先完成支付、invalid state 等）。"
                  "说明服务端在执行该阶段业务动作前未校验前置状态，攻击者可跳过流程直达终态动作。"
            ),
            "evidence": (
                f"直接 {str(method).upper()} {url} → HTTP {status}（len={len(text)}）；"
                f"业务提交证据 {marker!r}"
                + (f"；业务标识 {ids[:3]}" if ids else "")
                + f"；响应片段: ...{snippet}...；前置条件拒绝标记: 无"
            ),
            "remediation": (
                "服务端维护流程状态机：执行终态动作前断言前置状态（如订单必须已支付）、"
                "校验一次性步骤令牌与属主权限；不满足时返回 409/403 并保持状态不变。"
            ),
            "recommendation": (
                "把状态流转写成条件更新（UPDATE ... WHERE stage=<期望前置状态>），"
                "并让每一步的令牌单次有效；对越序请求记录审计并告警。"
            ),
            "url": url,
            "parameter": "",
            "method": str(method or "GET").upper(),
            "confidence": "high" if high else "medium",
            "cvss": 8.1 if high else 6.5,
            "state_skip_channel": "commit_executed",
            "stage_risk": "high" if high else "medium",
            "biz_identifiers": ids[:5],
        }

    def _build_self_attest_finding(
        self, url: str, status: int, text: str, method: str, attest: str
    ) -> Dict:
        """服务端自证越序（正文自述未校验状态即执行业务）。"""
        return {
            "type": "state_order_bypass",
            "severity": "Medium",
            "title": "越序直达 / 状态校验缺失（State Chain）",
            "description": (
                f"阶段端点 {url} 可在无前置状态/Cookie 的情况下直接访问并返回 HTTP {status}，"
                f"响应正文自证未校验状态即执行业务（供认串 {attest!r}），"
                f"说明该端点缺少状态校验，攻击者可跳过前置步骤直达关键业务逻辑。"
            ),
            "evidence": (
                f"直接 {str(method or 'GET').upper()} {url} 返回 HTTP {status}（len={len(text)}），"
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
            "method": str(method or "GET").upper(),
            "confidence": "medium",
            "cvss": 5.0,
            "state_skip_channel": "self_attest",
        }

    # ------------------------------------------------------------------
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