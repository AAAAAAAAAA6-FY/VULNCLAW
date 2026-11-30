# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""多步序列 / 并发竞态漏洞引擎。

覆盖两类"单请求引擎看不见"的复杂漏洞：
  1) 并发竞态（race condition）：非幂等业务动作（领券/下单/提现/扣减）并发 N 次，
     本应只成功 1 次；若业务 oracle 判出 >=2 次成功 → 竞态（重复发放/超发）。
     强证据：多次成功且响应中出现 >=2 个不同业务标识（订单号/券码/交易号）。
  2) 多步序列（sequence chain）：按步骤依次请求，步骤间用正则提取变量注入后续
     步骤（{{var}} 占位），末步用业务 oracle 判定——支撑"取 token 后改密"这类
     跨步骤业务链。

设计对齐 DualSessionOracleEngine：不进通用参数级调度池（check 恒 None），
由编排产线按预算调用；fail-closed（oracle 无法裁决/请求异常/5xx/429 不产出）。
"""
import asyncio
import re
import secrets
from typing import Any, Callable, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post
from vulnclaw.engines.base import BaseEngine, enrich_finding


__all__ = ["SequenceChainEngine", "default_biz_oracle", "extract_biz_identifiers"]


# ---- 业务成功/失败判据（2026-11-19 重写）-------------------------------
# 历史缺陷：成功信号是**裸子串**匹配（"ok" 命中 "cookie"/"booking"，"订单" 命中
# "订单不存在"），于是"业务正常的前置校验失败"被读成"业务成功" ⇒ 序列链误报。
# 现在：失败/前置/幂等拒绝**先行**（negation wins），成功只认结构化表征 ——
#   JSON 键值(success/ok=true) · 状态枚举(status=shipped/paid/…) · 业务标识键
#   · 中文明确成功短语。纯文本 "ok" 不再算数（fail-closed）。
_SUCCESS_JSON_RE = re.compile(
    r'"\s*?(?:success|ok)\s*"?\s*:\s*(?:true|1)\b', re.IGNORECASE
)
_SUCCESS_STATUS_RE = re.compile(
    r'"\s*?(?:status|state|result)\s*"?\s*:\s*"?'
    r'(?:success|ok|done|paid|shipped|completed|created|withdrawn|settled|refunded)"?',
    re.IGNORECASE,
)
_SUCCESS_CODE_RE = re.compile(r'"\s*code\s*"?\s*:\s*"?0"?\b', re.IGNORECASE)
_SUCCESS_ID_RE = re.compile(
    r'"\s*?(?:order_id|order_no|trade_no|shipment_id|transaction_id|coupon_code)'
    r'\s*"?\s*:\s*"?[A-Za-z0-9_-]{4,}',
    re.IGNORECASE,
)
_SUCCESS_ZH_RE = re.compile(
    r"领取成功|下单成功|提交成功|支付成功|发货成功|提现成功|操作成功|执行成功|重置成功"
)
# 失败/前置条件/幂等拒绝：出现即否定"业务成功"（先于成功信号判定）
_BLOCK_RES = (
    re.compile(r"已领取|已发货|已支付|已提现|已处理|已存在|已关闭"),
    re.compile(r"重复|请先|前置(?:步骤|条件)"),
    re.compile(r"不存在|未找到|未支付|未完成|未登录"),
    re.compile(r"失败|拒绝|限流|无效"),
    re.compile(r"\b(?:fail|failed|failing)\b", re.IGNORECASE),
    re.compile(r"\berror\b", re.IGNORECASE),
    re.compile(
        r"\b(?:invalid|denied|forbidden|conflict|duplicate|already|replayed|idempotent)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\btoo many\b", re.IGNORECASE),
)


_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _decode_escapes(text: Any) -> str:
    """把 JSON 里的 \\uXXXX 转义还原成字符，再做词表判定。

    事故背景：aiohttp / 多数 Java·Python 框架默认 ensure_ascii，中文错误信息
    以 "\\u8ba2\\u5355\\u4e0d\\u5b58\\u5728" 出现；只做字面匹配会漏掉
    "订单不存在" 这类关键否定词，从而把业务失败读成业务成功。
    """
    body = str(text or "")
    if "\\u" not in body:
        return body
    try:
        return _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), body)
    except Exception:  # noqa: BLE001 - 解码失败按原文处理，不影响判定链
        return body


def _is_blocked(text: Any) -> bool:
    """正文是否含失败/前置条件/幂等拒绝标记（否定业务成功）。"""
    body = _decode_escapes(text)
    if not body:
        return False
    return any(rx.search(body) for rx in _BLOCK_RES)


def _has_success_signal(text: Any) -> bool:
    """正文是否含**结构化**业务成功表征（不含裸 'ok' 子串）。"""
    body = _decode_escapes(text)
    if not body:
        return False
    if _SUCCESS_JSON_RE.search(body):
        return True
    if _SUCCESS_STATUS_RE.search(body):
        return True
    if _SUCCESS_CODE_RE.search(body):
        return True
    if _SUCCESS_ID_RE.search(body):
        return True
    return bool(_SUCCESS_ZH_RE.search(body))

_ID_RE = re.compile(
    r"(?:order[_-]?id|order[_-]?no|orderid|trade[_-]?no|coupon[_-]?code|code|id)"
    r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_-]{6,})",
    re.IGNORECASE,
)


def default_biz_oracle(status: int, text: str) -> bool:
    """默认业务 oracle：2xx 且**结构化**成功表征，且不含失败/前置条件标记。

    判定顺序（negation wins）：
      1. 非 2xx / 空正文                       → False；
      2. 含失败、前置条件、幂等拒绝标记        → False（"业务正常的前置校验失败"不是成功）；
      3. 含结构化成功表征（JSON 键值 / 状态枚举 / 业务标识 / 中文成功短语）→ True；
      4. 其余（含纯文本 "ok"、"订单" 这类裸子串）→ False（fail-closed）。
    """
    try:
        st = int(status or 0)
    except (TypeError, ValueError):
        return False
    if not (200 <= st < 300):
        return False
    body = str(text or "")
    if not body.strip():
        return False
    if _is_blocked(body):
        return False
    return _has_success_signal(body)


def extract_biz_identifiers(text: str) -> List[str]:
    """从响应中提取业务资源标识（订单号/券码/交易号），用于竞态强证据。"""
    if not text:
        return []
    return list(dict.fromkeys(_ID_RE.findall(text)))


class SequenceChainEngine(BaseEngine):
    """多步序列 / 并发竞态漏洞引擎 v1.0。"""

    name = "sequence_chain"
    description = "多步序列 / 并发竞态漏洞引擎 v1.0（不进通用调度池，编排按预算调用）"

    _MAX_STEPS = 5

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
        return None

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def detect_race(
        self,
        url: str,
        session=None,
        method: str = "POST",
        data: Any = None,
        json_body: Any = None,
        concurrency: Optional[int] = None,
        oracle: Optional[Callable[[int, str], bool]] = None,
        requester: Optional[Callable[..., Any]] = None,
        **opts
    ) -> Optional[Dict]:
        """对单个业务端点做并发竞态探测。返回 finding 或 None（fail-closed）。"""
        if not settings.sequence_chain_enabled:
            return None
        if not str(url or "").startswith(("http://", "https://")):
            return None

        method = str(method or "POST").upper()
        if method == "GET" and not opts.get("allow_get"):
            return None

        conc = int(concurrency or settings.sequence_race_concurrency or 8)
        conc = max(2, min(conc, 20))
        oracle = oracle or default_biz_oracle
        req = requester or (async_post if method != "GET" else async_get)

        pre = await self._preflight(req, url, session, method, data, json_body, oracle, **opts)
        if pre is not True:
            return None

        try:
            results = await asyncio.gather(
                *[self._fire(req, url, session, method, data, json_body, **opts)
                  for _ in range(conc)],
                return_exceptions=True,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"sequence_chain 竞态请求失败: {exc}")
            return None

        successes: List[Tuple[int, str]] = []
        oracle_errors = 0
        for r in results:
            if isinstance(r, Exception) or not isinstance(r, tuple) or len(r) < 2:
                continue
            status, text = r[0], r[1] or ""
            try:
                st = int(status or 0)
            except (TypeError, ValueError):
                continue
            if st in (0, 429) or st >= 500:
                continue  # Connection failure, throttling, or server error does not count as business success
            try:
                if oracle(st, text):
                    successes.append((st, text))
            except Exception as exc:  # noqa: BLE001
                # See docs/records/incidents/2026-09-18-oracle-exception-swallowed.md - Oracle exceptions cannot be silently swallowed: This response is skipped ⇒ Success count <2 ⇒ Real race condition reported as 'no race' (real bug disguised as FN). It is still not counted as successful (to avoid false positives), but a warning trace must be left and counted reported.
                oracle_errors += 1
                logger.warning(
                    f"sequence_chain: oracle 判定异常（该响应未计入成功数）: "
                    f"{type(exc).__name__}: {exc}"
                )
                continue

        if len(successes) < 2:
            return None

        identifiers: List[str] = []
        for _st, text in successes:
            identifiers.extend(extract_biz_identifiers(text))
        uniq = list(dict.fromkeys(identifiers))
        strong = len(uniq) >= 2

        finding = {
            "url": url,
            "type": "race_condition",
            "severity": "High" if strong else "Medium",
            "title": "并发竞态：非幂等业务动作被重复成功执行",
            "description": (
                f"对 {url} 并发 {conc} 次 {method} 请求，其中 {len(successes)} 次被业务"
                f"判定为成功（幂等实现下本应仅 1 次）。"
                + (f"响应中出现 {len(uniq)} 个不同的业务标识（订单号/券码等），"
                   f"说明资源被重复发放或超发。" if strong else
                   "存在重复提交/重复扣减风险，建议人工复核服务端幂等实现。")
            ),
            "evidence": (
                f"并发 {conc} 次 → {len(successes)} 次业务成功"
                f"（状态码 {sorted({s for s, _ in successes})}）"
                + (f"；业务标识样本: {uniq[:3]}" if uniq else "")
                # Exception judgment must be written into evidence: Otherwise, 'Oracle is down leading to fewer success counts' would be
                + (f"；⚠️ {oracle_errors} 个响应因判定异常未能裁决" if oracle_errors else "")
            ),
            "remediation": (
                "对非幂等写操作加幂等键（Idempotency-Key）/ 分布式锁 / 数据库唯一约束，"
                "服务端按业务唯一键去重后再执行。"
            ),
            "recommendation": (
                "数据库层加唯一索引 + 乐观锁；接口层校验幂等键；"
                "对发放/扣减类动作改为事务内条件更新，避免并发重复生效。"
            ),
            "parameter": "",
            "method": "race_condition",
            "confidence": "high" if strong else "medium",
            "cvss": 7.5 if strong else 6.5,
            "race_concurrency": conc,
            "race_success_count": len(successes),
            "race_identifiers": uniq[:5],
        }
        return enrich_finding(finding, method=method)

    async def _preflight(
        self,
        req: Callable[..., Any],
        url: str,
        session,
        method: str,
        data: Any,
        json_body: Any,
        oracle: Callable[[int, str], bool],
        **opts
    ) -> Optional[bool]:
        """串行预检：判断是否值得进入并发。

        Returns:
            True  -> 可进入并发（串行两次都成功，疑似无基础防重）
            False -> 已有基础防重（第二次被拒/未成功），无竞态，**不并发**
            None  -> 端点不可用或单次即失败，fail-closed 不并发
        """
        try:
            first = await self._fire(req, url, session, method, data, json_body, **opts)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"sequence_chain 预检1失败: {exc}")
            return None
        if not isinstance(first, tuple) or len(first) < 2:
            return None
        try:
            f_st = int(first[0] or 0)
        except (TypeError, ValueError):
            return None
        if f_st in (0, 429) or f_st >= 500:
            return None
        try:
            if not oracle(f_st, first[1] or ""):
                return None
        except Exception as exc:  # noqa: BLE001
            # Oracle's own thrown exception = **undecidable**, cannot be confused with 'judged as no' (otherwise Oracle has
            # Anti-false reporting), but the exception must be printed to avoid 'engine is broken' being read as 'target has no race'.
            logger.warning(
                f"sequence_chain: 预检1 oracle 判定异常，放弃并发: "
                f"{type(exc).__name__}: {exc}"
            )
            return None

        try:
            second = await self._fire(req, url, session, method, data, json_body, **opts)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"sequence_chain 预检2失败: {exc}")
            return None
        if not isinstance(second, tuple) or len(second) < 2:
            return None
        try:
            s_st = int(second[0] or 0)
        except (TypeError, ValueError):
            return None
        ok = s_st not in (0, 429) and s_st < 500
        if ok:
            try:
                ok = bool(oracle(s_st, second[1] or ""))
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    f"sequence_chain: 预检2 oracle 判定异常（不可裁决，不并发）: "
                    f"{type(exc).__name__}: {exc}"
                )
                return None
        if not ok:
            return False
        return True

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def run_sequence(
        self,
        steps: List[Dict],
        session=None,
        oracle: Optional[Callable[[int, str], bool]] = None,
        variables: Optional[Dict[str, str]] = None,
        requester: Optional[Callable[..., Any]] = None,
        **opts
    ) -> Optional[Dict]:
        """按步骤执行业务链，步骤间提取变量注入后续步骤；末步由 oracle 裁决。"""
        if not settings.sequence_chain_enabled:
            return None
        if not steps:
            return None
        max_steps = int(settings.sequence_max_steps or self._MAX_STEPS)
        steps = list(steps)[:max_steps]
        oracle = oracle or default_biz_oracle

        ctx: Dict[str, str] = dict(variables or {})
        last_status, last_text, last_url = 0, "", ""

        for idx, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                return None
            url = self._render(str(step.get("url") or ""), ctx)
            if not url.startswith(("http://", "https://")):
                return None
            method = str(step.get("method") or "GET").upper()
            data = self._render_obj(step.get("data"), ctx)
            json_body = self._render_obj(step.get("json"), ctx)
            req = requester or (async_post if method != "GET" else async_get)

            try:
                resp = await self._fire(req, url, session, method, data, json_body, **opts)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"sequence_chain 步骤 {idx} 请求失败: {exc}")
                return None
            if not isinstance(resp, tuple) or len(resp) < 2:
                return None

            last_status, last_text, last_url = resp[0], resp[1] or "", url

            # Variable extraction: Regular expression named group is preferred group(1), otherwise whole match
            for var, pattern in (step.get("extract") or {}).items():
                try:
                    m = re.search(str(pattern), last_text)
                except re.error:
                    continue
                if m:
                    ctx[str(var)] = m.group(1) if m.groups() else m.group(0)

        if not last_url:
            return None
        try:
            st = int(last_status or 0)
        except (TypeError, ValueError):
            return None
        if st in (0, 429) or st >= 500:
            return None
        # 前置条件/幂等拒绝标记优先于业务成功信号：否则"业务正常的前置校验失败"
        # （200 + code=403 / 订单不存在）会被判成"序列可达"（历史误报形态）。
        if _is_blocked(last_text):
            return None
        try:
            if not oracle(st, last_text):
                return None
        except Exception:  # noqa: BLE001
            return None

        finding = {
            "url": last_url,
            "type": "sequence_chain",
            "severity": "Medium",
            "title": "多步序列业务链可达（Sequence Chain）",
            "description": (
                f"按 {len(steps)} 步业务链依次请求可达末步并满足业务成功判据（HTTP {st}），"
                f"说明该流程缺少跨步骤的状态/令牌/权限校验，攻击者可按序重放关键业务动作"
                f"（如取 token 后改密、加购后改价下单）。"
            ),
            "evidence": (
                f"序列 {len(steps)} 步执行完成，末步 {last_url}（HTTP {st}）命中业务成功信号；"
                f"链上变量: {sorted(ctx)}"
            ),
            "remediation": (
                "对关键业务链增加跨步骤校验：步骤令牌（一次性 nonce）、前置状态断言、"
                "角色与属主校验，并对敏感动作做频率限制与审计。"
            ),
            "recommendation": (
                "服务端维护流程状态机，禁止跳过/重放前置步骤；"
                "一次性令牌用完即失效，关键动作记录审计日志。"
            ),
            "parameter": "",
            "method": "sequence_chain",
            "confidence": "medium",
            "cvss": 6.5,
            "sequence_steps": len(steps),
            "sequence_variables": dict(ctx),
        }
        return enrich_finding(finding, method="GET")

    # ------------------------------------------------------------------
    # 序列重放（幂等键失效 ⇒ 重复业务动作）
    # ------------------------------------------------------------------
    async def detect_replay(
        self,
        url: str,
        session=None,
        method: str = "POST",
        data: Any = None,
        json_body: Any = None,
        headers: Any = None,
        idempotency_key: Optional[str] = None,
        key_field: str = "idempotency_key",
        key_header: str = "Idempotency-Key",
        oracle: Optional[Callable[[int, str], bool]] = None,
        requester: Optional[Callable[..., Any]] = None,
        repeat: int = 2,
        **opts
    ) -> Optional[Dict]:
        """同一幂等键重复提交，判定服务端是否**真的**幂等。返回 finding 或 None。

        与 detect_race 的分工：竞态靠并发争抢；重放靠**顺序重复**同一幂等键——
        幂等实现下第 2 次必须不产生新副作用，否则就是"重复发货/重复提现"。

        证据规则（强证据优先，其余一律 fail-closed）：
          1. 第 1 次必须被业务判定成功（否则链路不成立）；
          2. 第 2 次必须同为 2xx 且业务成功，且**不含**失败/前置/幂等拒绝标记
             （409 conflict / already_shipped / "replayed": true 都不算重放）；
          3. 第 2 次必须产出**新的业务标识**（新发货单/订单/交易号）——
             同一标识 = 幂等回放；拿不到标识 = 不可裁决，不报。
        """
        if not settings.sequence_chain_enabled:
            return None
        if not str(url or "").startswith(("http://", "https://")):
            return None

        method = str(method or "POST").upper()
        if method == "GET" and not opts.get("allow_get"):
            return None
        oracle = oracle or default_biz_oracle
        req = requester or (async_post if method != "GET" else async_get)
        attempts = max(2, min(int(repeat or 2), 4))

        key = str(idempotency_key or ("idem_" + secrets.token_hex(8)))
        body = json_body
        if isinstance(body, dict) and key_field and key_field not in body:
            body = dict(body)
            body[key_field] = key
        hdrs: Dict[str, str] = dict(headers or {})
        if key_header:
            hdrs.setdefault(key_header, key)

        responses: List[Tuple[int, str]] = []
        for _ in range(attempts):
            try:
                resp = await self._fire(
                    req, url, session, method, data, body, headers=hdrs, **opts
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"sequence_chain 重放请求失败: {exc}")
                return None
            if not isinstance(resp, tuple) or len(resp) < 2:
                return None
            try:
                st = int(resp[0] or 0)
            except (TypeError, ValueError):
                return None
            responses.append((st, str(resp[1] or "")))

        first_st, first_text = responses[0]
        if first_st in (0, 429) or first_st >= 500:
            return None
        if not self._oracle_ok(oracle, first_st, first_text):
            return None

        last_st, last_text = responses[-1]
        if last_st in (0, 429) or last_st >= 500:
            return None
        if 400 <= last_st < 500:
            logger.debug(f"sequence_chain 重复提交被拒（HTTP {last_st}）⇒ 幂等生效")
            return None
        if _is_blocked(last_text):
            logger.debug("sequence_chain 重复提交响应含幂等/前置拒绝标记 ⇒ 不判重放")
            return None
        if not self._oracle_ok(oracle, last_st, last_text):
            return None

        first_ids = extract_biz_identifiers(first_text)
        last_ids = extract_biz_identifiers(last_text)
        new_ids = [i for i in last_ids if i not in first_ids]
        if not new_ids:
            # 同一业务标识 = 幂等回放；没有标识 = 不可裁决 —— 都不构成重放证据
            logger.debug("sequence_chain 重复提交未产生新业务标识 ⇒ 不判重放")
            return None

        finding = {
            "url": url,
            "type": "sequence_replay",
            "severity": "High",
            "title": "序列重放：幂等键失效导致重复业务动作",
            "description": (
                f"对 {url} 使用**同一幂等键** {key} 重复提交 {attempts} 次 {method} 请求："
                f"第 1 次（HTTP {first_st}）与第 {attempts} 次（HTTP {last_st}）均被业务判定"
                f"成功，并在后续响应中出现新的业务标识 {new_ids[:3]}，说明服务端未按幂等键"
                f"去重，同一个业务动作被重复执行（典型危害：重复发货/重复提现/重复扣减）。"
            ),
            "evidence": (
                f"同一 Idempotency-Key={key} 重复 {attempts} 次 {method} {url}；"
                f"状态码 {[st for st, _ in responses]}；"
                f"首次业务标识 {first_ids[:3] or '∅'} → 后续新增 {new_ids[:3]}"
                f"（同一动作被重复执行 {len(new_ids)} 次）"
            ),
            "remediation": (
                "以幂等键（Idempotency-Key）+ 业务唯一键做服务端去重：首次请求写入"
                "（键 → 结果）记录，重复请求直接返回原结果且不产生新副作用；"
                "数据库层面加唯一约束保证幂等。"
            ),
            "recommendation": (
                "把幂等键与业务唯一键落库并在事务内抢占；重复请求返回 200 + 原结果"
                "（或 409 conflict），且禁止再次调用发放/扣减逻辑。"
            ),
            "parameter": "",
            "method": method,
            "confidence": "high",
            "cvss": 8.1,
            "replay_idempotency_key": key,
            "replay_attempts": attempts,
            "replay_statuses": [st for st, _ in responses],
            "replay_new_identifiers": new_ids[:5],
        }
        return enrich_finding(finding, method=method)

    @staticmethod
    def _oracle_ok(oracle: Callable[[int, str], bool], status: int, text: str) -> bool:
        """oracle 裁决；异常一律视为**不可裁决**（fail-closed）并留痕。"""
        try:
            return bool(oracle(status, text))
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                f"sequence_chain: oracle 判定异常（按不可裁决处理）: "
                f"{type(exc).__name__}: {exc}"
            )
            return False

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def _fire(
        self,
        req: Callable[..., Any],
        url: str,
        session,
        method: str,
        data: Any = None,
        json_body: Any = None,
        headers: Any = None,
        **opts
    ):
        """统一发请求：屏蔽 GET/写方法在 async_get/async_post 上的签名差异。

        headers 用于承载幂等键（Idempotency-Key）；重放探测必须带同一键，
        否则"两次都被接受"只证明接口开放，不证明幂等失效。
        """
        timeout = opts.get("timeout", 10)
        if method == "GET":
            return await req(
                url, session=session, headers=headers, timeout=timeout, no_retry=True
            )
        return await req(
            url, data=data, json=json_body, session=session, headers=headers,
            timeout=timeout, no_retry=True
        )

    @staticmethod
    def _render(tpl: str, ctx: Dict[str, str]) -> str:
        if not tpl or "{{" not in tpl:
            return tpl
        out = tpl
        for k, v in ctx.items():
            out = out.replace("{{" + str(k) + "}}", str(v))
        return out

    def _render_obj(self, obj: Any, ctx: Dict[str, str]) -> Any:
        if isinstance(obj, dict):
            return {k: self._render(str(v), ctx) for k, v in obj.items()}
        if isinstance(obj, str):
            return self._render(obj, ctx)
        return obj
