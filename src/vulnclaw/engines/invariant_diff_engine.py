# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""B2 L3 差分不变量引擎（InvariantDiffEngine）。

对"动作语义端点"跑四组不变量检查器（绑定/金额守恒/一次性/状态跳跃），
成对请求差分，violation → finding。角色差分由现 dual_session 线承接（不重复基建）。

信号 traceability（聚合引擎红线）：每条 finding 携带
{family: "invariant_diff", kind: <检查器名>, marker: <差分标记>} 与人类可读证据链。

Safety（红线）：
- 只读 GET 探测，不重复提交真实业务副作用（状态检查用 ok=1 幂等变体，无退款/扣减）
- 所有异常 fail-closed 返回 None，绝不影响主扫描
- 产出一律 engine_confidence="待验证"（ai_verdict 是 AI 独占字段，引擎不写），走 verify/AI 复核与终稿收敛门，防误报
"""
from __future__ import annotations

import asyncio
import json
import random
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from typing import Any, Dict, List, Optional

from vulnclaw.core.cvss import cvss_v31_base
from vulnclaw.core.logger import logger
from vulnclaw.core.param_semantics import extract_response_signature

_KIND_HINTS: Dict[str, str] = {
    "binding": r"(?:reset|forgot|activate|confirm|verify|recover|找回|重置|激活|验证)",
    "amount": r"(?:charge|balance|recharge|topup|transfer|withdraw|amount|price|wallet|充值|余额|提现|转账|金额)",
    "once": r"(?:coupon|claim|redeem|voucher|reward|领取|兑换|优惠券|红包)",
    "state": r"(?:pay|ship|complete|finish|checkout|settle|支付|发货|结账|完成)",
}
ACTION_HINTS = re.compile("|".join(_KIND_HINTS.values()), re.I)
# Reject words: A hit in the response is considered 'server rejected the request', not a violation of invariants.
# 2026-11-19: 补齐"没有这个码/已过期"这类**拒绝语义** —— 缺了 not found/unknown 时，
# 一条"未知券码 ⇒ 200 {"error": "coupon not found"}"的正确答案会被判成"重复核销成功"。
_REJECT_WORDS = re.compile(
    r"(?:negative|reject|invalid|illegal|forbidden|denied|used|redeemed|claimed|already|"
    r"fail|required|not_allowed|not\s+found|no\s+such|unknown|does\s+not\s+exist|"
    r"expired|cannot|can\s+not|"
    r"非法|拒绝|已使用|已领取|失败|无权|无效|不存在|找不到|无此|过期|未找到)", re.I)
# 业务成功语义：**必须词边界**。旧实现用无边界匹配，"token"/"cookie"/"blocked" 里的 "ok"
# 会被当成"支付成功"，于是一个只读端点（返回 {"token": ...}）就被判成状态机越级。
_OK_WORDS = re.compile(
    r"(?<![A-Za-z])(?:ok|success|paid|shipped|done|completed)(?![A-Za-z])"
    r"|成功|支付|完成", re.I)

_SEV = {"High": 3, "Medium": 2, "Low": 1}

#: 结构化响应里表示"一次性凭据已被消耗"的字段名（采纳闸用）。
_CONSUME_KEYS = (
    "redeemed", "used", "consumed", "claimed", "applied", "redeem_count",
    "used_count", "usage_count", "consumed_count", "times_used",
)
_FAIL_STATUS = frozenset(("error", "failed", "fail", "rejected", "denied", "invalid"))


def _is_2xx(status: Any) -> bool:
    """只有 2xx 才算"服务端接受了请求"。

    旧实现写的是 `s < 400`：于是 302 跳登录（正确的拒绝）、以及传输层失败哨兵
    （async_get 返回 0 / _get 兜底返回 -1）全部被当成"接受" —— 前者制造 FP，
    后者把"没拿到响应"直接升级成"漏洞"。
    """
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        return False
    return 200 <= code < 300


def _struct_rejects(status: Any, body: str) -> bool:
    """HTTP 200 + 结构化失败信封（success=false / error 非空 / status=error）＝ 拒绝。

    只看状态码会把"错误被包成 200"的**正确拒绝**判成漏洞。
    """
    text = str(body or "")
    try:
        sig = extract_response_signature(int(status or 0), text, {})
    except Exception:  # noqa: BLE001 - 签名提取失败按"判不了"处理，不产生证据
        return False
    if sig.success_indicator is False:
        return True
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001 - 非 JSON ⇒ 交给拒绝词判定
        return False
    if not isinstance(obj, dict):
        return False
    low = {str(k).lower(): v for k, v in obj.items()}
    if low.get("ok") is False:
        return True
    status_word = low.get("status")
    if isinstance(status_word, str) and status_word.strip().lower() in _FAIL_STATUS:
        return True
    for key in ("error", "error_code", "errno"):
        val = low.get(key)
        if val not in (None, "", 0, False, [], {}):
            return True
    return False


def _json_body(body: str) -> Any:
    try:
        return json.loads(str(body or ""))
    except Exception:  # noqa: BLE001 - 非 JSON ⇒ None（调用方降级）
        return None


def _json_has_number(obj: Any, target: float, depth: int = 4) -> bool:
    if depth < 0 or obj is None:
        return False
    if isinstance(obj, bool):
        return False
    if isinstance(obj, (int, float)):
        return abs(float(obj) - float(target)) <= max(1e-9, abs(float(target)) * 1e-12)
    if isinstance(obj, dict):
        return any(_json_has_number(v, target, depth - 1) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_json_has_number(v, target, depth - 1) for v in list(obj)[:20])
    return False


def _echoes_value(body: str, value: Any) -> bool:
    """响应是否**采纳**了该值（数值走 JSON 等值，字符串走词边界精确匹配）。"""
    raw = str(value if value is not None else "").strip()
    text = str(body or "")
    if not raw or not text:
        return False
    obj = _json_body(text)
    try:
        fv = float(raw)
    except (TypeError, ValueError):
        fv = None
    if obj is not None and fv is not None and _json_has_number(obj, fv):
        return True
    return re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(raw), text, re.I) is not None


def consume_marker(body: str) -> str:
    """结构化响应里"一次性凭据已被消耗"的语义字段名；没有则返回空串。

    只读查询端点同样会对同一请求连续返回成功，但它**没有任何消耗证据**
    （redeem_count=0 / 没有 redeemed 字段）—— 这类响应不构成一次性不变量违反。
    """
    obj = _json_body(str(body or ""))
    if not isinstance(obj, dict):
        return ""
    low = {str(k).lower(): v for k, v in obj.items()}
    for key in _CONSUME_KEYS:
        if key not in low:
            continue
        val = low[key]
        if isinstance(val, bool) and val:
            return key
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 1:
            return key
        if isinstance(val, str) and val.strip().lower() in ("true", "yes", "used", "redeemed"):
            return key
    return ""


def _set_param(url: str, name: str, value: str) -> str:
    u = urlparse(url)
    qs = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k != name]
    qs.append((name, value))
    return urlunparse(u._replace(query=urlencode(qs, doseq=True)))


def _pick_param(rest: List[tuple], pattern: str) -> Optional[str]:
    return next((k for k, _ in rest if re.search(pattern, k, re.I)), None)


class InvariantDiffEngine:
    """L3 差分不变量引擎：对单个动作语义端点做多组不变量检查。"""

    kind_map = {kind: re.compile(pat, re.I) for kind, pat in _KIND_HINTS.items()}

    def __init__(self, timeout: int = 10):
        self._timeout = timeout

    async def _get(self, url: str) -> tuple:
        # 2026-11-16 pool convergence (audit #1): per-request session replaced by
        # the shared scan lane; timeout stays request-level.
        from vulnclaw.core.utils import get_shared_session as _gss, async_get as _aget
        try:
            session = await _gss()
            # 2026-11-19: 差分腿**必须真的发两次**。旧的 `no_retry=True` 没带
            # `no_dedup`，"同一码连发两次"里的第二条会被请求去重拦成
            # "[REQUEST-DEDUPLICATED]"（status 0）⇒ 一次性/绑定类判定永远拿不到第二次观测。
            status, body, _ = await _aget(url, session=session, timeout=self._timeout,
                                          no_retry=True, no_dedup=True)
            return int(status), (body or "")[:2000]
        except asyncio.TimeoutError:
            return 0, ""
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[INVARIANT] get {url} failed: {e}")
            return -1, ""

    @staticmethod
    def _kind_of(url: str) -> List[str]:
        p = url.split("?")[0]
        return [k for k, pat in InvariantDiffEngine.kind_map.items() if pat.search(p)]

    # -- Checker: Binding invariants (token must be bound to the owner)
    async def _binding_check(self, url: str) -> Optional[dict]:
        rest = [(k, v) for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True) if v]
        token_p = _pick_param(rest, r"token|code|^t$")
        ident_p = _pick_param(rest, r"user|uid|email|account|username")
        if not token_p or not ident_p or len(rest) < 2:
            return None
        token_val = next(v for k, v in rest if k == token_p)
        ident_val = next(v for k, v in rest if k == ident_p)
        swapped = ident_val + "_x" if not str(ident_val).endswith(("_a", "_b", "_c")) else f"{ident_val}_alt"
        s1, b1 = await self._get(url)
        if not _is_2xx(s1):
            return None
        s2, b2 = await self._get(_set_param(_set_param(url, token_p, token_val), ident_p, swapped))
        if not _is_2xx(s2) or _REJECT_WORDS.search(b2 or "") or _struct_rejects(s2, b2):
            return None
        # 采纳闸（结构化响应）：被替换的身份必须真的被服务端采纳（回显在新响应里）。
        # 否则"换身份后仍然 200"只是"同一请求又成功了一次"：可能是该参数压根不参与业务
        # （属主只由 token 决定），这不构成凭据未绑定属主的证据。
        if _json_body(b2) is not None and not _echoes_value(b2, swapped):
            return None
        return {
            "kind": "binding",
            "marker": f"200_swap_identity_{s2}",
            "severity": "High",
            "evidence": (
                f"同一凭据/令牌 {token_p}={token_val} 仅替换身份参数 {ident_p}={swapped} "
                f"仍返回 {s2}（原 {ident_p}={ident_val} → {s1}），且新身份被响应采纳，"
                f"凭据未绑定属主，存在越权重置/激活他人账号风险"
            ),
        }

    async def _amount_check(self, url: str) -> Optional[dict]:
        rest = [(k, v) for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True) if v]
        amt_p = _pick_param(rest, r"amt|amount|price|money|value")
        if not amt_p:
            return None
        sn, bn = await self._get(_set_param(url, amt_p, "-1"))
        sp, bp = await self._get(_set_param(url, amt_p, "1"))
        if not (_is_2xx(sn) and _is_2xx(sp)):
            return None
        if _REJECT_WORDS.search(bn or "") or _struct_rejects(sn, bn):
            return None
        # 采纳闸：响应必须真的用上了 -1。服务端若把客户端金额换回自己的目录价，
        # 响应里不会出现 -1 —— 那是**正确的**实现，不是"负价下单"。
        if not _echoes_value(bn, "-1"):
            return None
        return {
            "kind": "amount",
            "marker": "negative_value_accepted",
            "severity": "High",
            "evidence": (
                f"金额参数 {amt_p}=-1 返回 {sn}（对照 {amt_p}=1 → {sp}），负值金额被采纳并回显，"
                f"存在资金守恒破坏（负价下单/余额扣成负数）风险"
            ),
        }

    # -- Checker: One-time (same code cannot be picked up repeatedly)
    async def _once_check(self, url: str) -> Optional[dict]:
        rest = [(k, v) for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True) if v]
        code_p = _pick_param(rest, r"code|coupon|voucher|promo|reward")
        if not code_p:
            return None
        cv = f"INV-{random.randint(10**8, 10**9)}"
        s1, b1 = await self._get(_set_param(url, code_p, cv))
        s2, b2 = await self._get(_set_param(url, code_p, cv))
        if not (_is_2xx(s1) and _is_2xx(s2)):
            return None
        if _REJECT_WORDS.search(b2 or "") or _struct_rejects(s1, b1) or _struct_rejects(s2, b2):
            return None
        # 采纳闸（结构化响应）：必须看到"这个码被消耗了"。只读校验端点对同一请求
        # 连续返回成功是正常行为（redeem_count=0），不能当成重复核销。
        if _json_body(b1) is not None or _json_body(b2) is not None:
            if not (consume_marker(b1) or consume_marker(b2)):
                return None
        marker_key = consume_marker(b1) or consume_marker(b2)
        return {
            "kind": "once",
            "marker": "repeat_redeem_ok",
            "severity": "Medium",
            "evidence": (
                f"同一兑换码/优惠码 {code_p}={cv} 连续两次请求均成功（{s1} / {s2}），"
                f"消耗证据 {marker_key or '（纯文本语义）'} 显示该码被重复核销，"
                f"未被判定为已领取，存在重复领取/幂等缺失风险"
            ),
        }

    async def _state_skip_check(self, url: str) -> Optional[dict]:
        s0, b0 = await self._get(url)
        s1, b1 = await self._get(_set_param(url, "ok", "1"))
        if not _is_2xx(s1) or _REJECT_WORDS.search(b1 or "") or _struct_rejects(s1, b1):
            return None
        # 采纳闸（结构化响应）：ok=1 与基线响应**逐字一致** ⇒ 该参数没有参与业务，
        # "还是成功"只是这个端点本来就会成功，不能归因于"跳过前置校验"。
        if _json_body(b1) is not None and _is_2xx(s0) and str(b1).strip() == str(b0).strip():
            return None
        if _OK_WORDS.search(b1 or ""):
            return {
                "kind": "state",
                "marker": "skip_step_ok",
                "severity": "Medium",
                "evidence": (
                    f"直接携带 ok=1 调用即返回 {s1}（裸请求 → {s0}）且含业务成功语义，"
                    f"存在状态机前置校验缺失（跳过支付/验证直达终态）风险"
                ),
            }
        return None

    async def diagnose(self, url: str) -> Optional[Dict]:
        """对单个端点跑命中的检查器，聚合为 finding；任何失败 fail-closed None。"""
        kinds = self._kind_of(url)
        if not kinds:
            logger.debug(f"[INVARIANT] 端点无动作语义，跳过: {url}")
            return None
        checks = {
            "binding": self._binding_check,
            "amount": self._amount_check,
            "once": self._once_check,
            "state": self._state_skip_check,
        }
        results: List[dict] = []
        for kind in kinds:
            fn = checks.get(kind)
            if not fn:
                continue
            try:
                r = await fn(url)
            except Exception as e:  # noqa: BLE001
                logger.debug(f"[INVARIANT] {kind} check on {url} failed: {e}")
                continue
            if r:
                r["url"] = url
                results.append(r)
        if not results:
            return None
        return self._build_finding(url, results)

    def _build_finding(self, url: str, results: List[dict]) -> Dict:
        top = max(results, key=lambda r: _SEV.get(r["severity"], 1))
        kinds = ",".join(r["kind"] for r in results)
        desc = "；".join(r["evidence"] for r in results)
        cvss_vector = self._cvss(top["severity"], kinds)
        return {
            "url": url,
            "type": "业务逻辑不变量违反（差分证实）",
            "severity": top["severity"],
            "title": f"业务逻辑不变量违反：{kinds}（{top['marker']}）",
            "description": desc,
            "evidence": desc + f" [family=invariant_diff, kinds={kinds}]",
            "evidence_trace": [
                {"family": "invariant_diff", "kind": r["kind"], "marker": r["marker"]} for r in results
            ],
            "engine_confidence": "待验证",
            "confidence": "medium",
            "method": "invariant_diff",
            "cvss": cvss_vector,
            "cvss_score": cvss_v31_base(cvss_vector)[0],
            "remediation": "服务端对关键业务动作强制校验不变量（凭据属主绑定/金额非负/幂等键/状态机前置条件）",
            "recommendation": "按资源属主与流程前置条件做强校验；关键动作加幂等键；资金类动作拒绝负数",
        }

    @staticmethod
    def _cvss(severity: str, kinds: str) -> str:
        if severity == "High":
            return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        return "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"


__all__ = ["ACTION_HINTS", "InvariantDiffEngine", "consume_marker"]