# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/input_business_engines.py
"""input_business_engines —— 由 input_engines.py（input_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import asyncio
import json
import os
import re
import time  # 2026-11-16: monotonic deadline checks for lossless early-exit
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post, build_attack_url
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Set, Tuple


PAYMENT_AMOUNT_PARAMS = [
    "amount", "price", "total", "cost", "fee", "money", "amt", "value",
    "subtotal", "discount", "tip", "deposit", "tax", "shipping", "handling",
    "grand_total", "balance", "credit", "withdraw", "transfer"
]


PAYMENT_QTY_PARAMS = ["quantity", "qty", "count", "num", "units", "items", "stock", "inventory"]


ROLE_PARAMS = ["role", "level", "group", "permission", "privilege", "access", "type", "user_type",
               "is_admin", "admin", "is_staff", "is_manager", "is_superuser", "user_group", "member_type"]


STATUS_PARAMS = ["status", "state", "order_status", "payment_status", "is_paid", "is_verified", "is_approved"]


ORDER_PARAMS = ["order_id", "orderid", "order", "invoice", "invoice_id", "payment_id", "transaction_id", "ref_id"]


COUPON_PARAMS = ["coupon", "voucher", "promo", "promo_code", "discount_code", "gift_card", "redeem_code", "code"]


BATCH_PARAMS = ["ids", "items", "selected", "checked", "batch", "bulk", "multiple", "all", "list"]


BUSINESS_KEYWORDS = [
    "/pay", "/payment", "/order", "/orders", "/checkout", "/cart", "/invoice",
    "/transaction", "/charge", "/purchase", "/withdraw", "/transfer",
    "/apply", "/redeem", "/claim", "/bonus", "/reward", "/discount", "/coupon",
    "/subscribe", "/subscription", "/renew", "/cancel", "/refund", "/deposit",
    "/balance", "/credit", "/wallet", "/profile", "/account", "/settings",
    "/api/v1", "/api/v2", "/api/v3"
]


def _build_cloud_metadata():
    """P1-5：云厂商 IMDS 端点从统一权威清单按厂商派生，消除三处硬编码不一致。

    返回 {厂商: [url,...]}，与旧结构（dict[厂商, List[url]]）兼容，business_logic 引擎
    遍历 .items() 消费时无需改动。
    """
    from vulnclaw.core.utils import CLOUD_METADATA_ENDPOINTS
    buckets = {"aws": [], "gcp": [], "azure": [], "aliyun": [], "tencent": [], "openstack": []}
    for url, _label in CLOUD_METADATA_ENDPOINTS:
        u = url.lower()
        if "metadata.google.internal" in u:
            buckets["gcp"].append(url)
        elif "100.100.100.200" in u:
            buckets["aliyun"].append(url)
        elif "openstack" in u:
            buckets["openstack"].append(url)
        elif "/metadata/instance" in u and "169.254.169.254" in u:
            buckets["azure"].append(url)
        elif "metadata/v1/" in u and "169.254.169.254" in u:
            buckets["tencent"].append(url)
        elif "169.254.169.254" in u:
            buckets["aws"].append(url)
        else:
            buckets.setdefault("other", []).append(url)
    return {k: v for k, v in buckets.items() if v}


CLOUD_METADATA = _build_cloud_metadata()


RACE_KEYWORDS = ["order", "checkout", "purchase", "buy", "claim", "redeem", "withdraw", "transfer", "apply", "submit", "create", "update", "delete", "cancel", "refund", "lottery", "draw", "raffle", "giveaway", "bonus", "reward", "cashback", "discount"]


BUSINESS_FLOW_STAGES = {
    "登录/认证": ["/login", "/signin", "/signup", "/register", "/auth", "/oauth", "/forgot"],
    "浏览/选品": ["/product", "/catalog", "/search", "/list", "/browse", "/cart"],
    "结算/下单": ["/checkout", "/order", "/confirm", "/submit", "/purchase", "/place-order"],
    "支付": ["/pay", "/payment", "/charge", "/invoice", "/transaction"],
    "成功/完成": ["/success", "/complete", "/thank", "/done", "/confirmed", "/result"],
    "订单管理": ["/my-order", "/myorder", "/order-history", "/track", "/orders"],
    "账户/敏感": ["/profile", "/account", "/settings", "/admin", "/user", "/balance", "/wallet"],
    "优惠/营销": ["/coupon", "/promo", "/discount", "/voucher", "/reward", "/points"],
}


class BusinessLogicEngine(BaseEngine):
    """业务逻辑漏洞检测引擎 V3.0 - 终极整合版

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 覆盖支付金额/数量、角色、状态、订单、优惠券等业务参数篡改检测，以及端点发现与 API 流程顺序逻辑；可启用 AI 辅助业务逻辑分析（ENABLE_BUSINESS_AI_ANALYSIS）。
    - cannot_detect: 需多用户会话/登录态协同的复杂竞争条件与重放链条覆盖有限；后端不校验导致的等价于常规越权的场景需业务上下文判断；无法枚举的私有业务接口会漏。
    - 前置条件: 请求参数能通过业务参数识别门禁；存在可观测的响应差异/状态流转；AI 辅助分析需对应开关开启（否则仅基础规则）。
    """

    name = "business_logic"
    description = "业务逻辑漏洞检测引擎 V3.0（终极整合版）"

    priority_params = (
        PAYMENT_AMOUNT_PARAMS + PAYMENT_QTY_PARAMS + ROLE_PARAMS
        + STATUS_PARAMS + ORDER_PARAMS + COUPON_PARAMS + BATCH_PARAMS
    )

    def __init__(self):
        super().__init__()
        self._discovered_endpoints: Set[str] = set()
        self._api_flow_cache: Dict[str, List[str]] = {}
        self._context_store: Dict[str, str] = {}
        self._param_explorer_results: Set[str] = set()
        self._enable_ai_analysis = os.getenv("ENABLE_BUSINESS_AI_ANALYSIS", "true").lower() == "true"

    # ============================================================
    # ============================================================

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """检测单个参数的业务逻辑漏洞"""
        # 2026-11-16 lossless early-exit: honor the orchestration deadline so
        # remaining probes are skipped once expired while already-confirmed
        # findings are returned (never discarded by the bundle wait_for kill).
        # NOTE: this check() is a chain of sequential branches, not a for-loop,
        # so the EL-engine "break" is realized as a guard on each probe call.
        _deadline = kwargs.get('deadline')

        def _budget_open() -> bool:
            return _deadline is None or time.monotonic() < float(_deadline)

        if not await self._is_business_param(url, param):
            return None

        param_lower = param.lower()
        findings = []

        if _budget_open() and any(p in param_lower for p in PAYMENT_AMOUNT_PARAMS):
            result = await self._check_payment_amount(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open() and any(p in param_lower for p in ROLE_PARAMS):
            result = await self._check_role_bypass(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open() and any(p in param_lower for p in STATUS_PARAMS):
            result = await self._check_status_manipulation(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open() and any(p in param_lower for p in ORDER_PARAMS):
            result = await self._check_order_enumeration(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open() and any(p in param_lower for p in COUPON_PARAMS):
            result = await self._check_coupon_abuse(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open() and any(p in param_lower for p in BATCH_PARAMS):
            result = await self._check_batch_operation(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open() and any(p in param_lower for p in PAYMENT_QTY_PARAMS):
            result = await self._check_qty_overflow(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if _budget_open():
            result = await self._check_param_pollution(url, param, normal_resp, parsed_query, session)
            if result:
                findings.append(result)

        if findings:
            findings.sort(key=lambda x: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(x.get("severity", "Low"), 4))
            return findings[0]

        return None

    # ============================================================
    # ============================================================

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """全局扫描：参数检测 + 流程绕过 + 竞态条件 + 云检测"""
        findings = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        timeout = settings.timeout

        logger.info(f"🔐 [BusinessLogic V3] 终极业务逻辑扫描: {target}")

        qs = parse_qs(parsed.query)
        if qs:
            try:
                normal_resp = await async_get(target, session=session, timeout=timeout)
            except Exception:  # noqa: BLE001 - Baseline GET failure must not interrupt parameter probing, continue with 200 empty response
                normal_resp = (200, "", {})
            for param in qs.keys():
                result = await self.check(
                    url=target,
                    param=param,
                    normal_resp=normal_resp,
                    parsed_query=parsed.query,
                    session=session
                )
                if result:
                    findings.append(result)

        else:
            findings.extend(await self._scan_client_side_amount(target, session))

        flow_results = await self._scan_flow_bypass(base, session)
        findings.extend(flow_results)

        if any(kw in target.lower() for kw in RACE_KEYWORDS):
            race_results = await self._scan_race_conditions(target, session)
            findings.extend(race_results)

        cloud_results = await self._scan_cloud_vulns(target, session)
        findings.extend(cloud_results)

        state_results = await self._scan_state_machine(target, session)
        findings.extend(state_results)

        explorer_results = await self._param_explorer(target, session)
        if explorer_results:
            findings.extend(explorer_results)

        if self._get_ai_enabled(kwargs):
            ai_results = await self._ai_flow_analysis(base, session, **kwargs)
            if ai_results:
                findings.extend(ai_results)

        logger.info(f"   ✅ BusinessLogic V3 完成，发现 {len(findings)} 个问题")
        return findings

    # ============================================================
    # ============================================================

    # Payload is inherently not a false positive; this is also why this method does not reuse diff_ratio similarity criteria
    AMOUNT_TAMPER_PAYLOADS = (
        ("0", "零"),
        ("-1", "负数"),
        ("0.01", "极小值"),
        ("999999999", "极大值"),
    )

    async def _scan_client_side_amount(self, target: str, session) -> List[Dict]:
        """观测式金额篡改：从响应里读回金额字段名，再验证服务端是否采信篡改值。"""
        findings: List[Dict] = []
        timeout = settings.timeout
        try:
            status, text, _hdr = await async_get(
                target, session=session, timeout=timeout, no_dedup=True)
        except Exception:  # noqa: BLE001 - Target unreachable results in no conclusion for the test leg, cannot be used to determine no vulnerabilities
            return findings
        if status <= 0 or not text:
            return findings
        try:
            obj = json.loads(text)
        except Exception:  # noqa: BLE001 - Non-JSON response does not constitute evidence of client amount tampering
            return findings
        if not isinstance(obj, dict):
            return findings

        for key, val in obj.items():
            _lk = str(key).strip().lower()
            if _lk not in PAYMENT_AMOUNT_PARAMS and _lk not in PAYMENT_QTY_PARAMS:
                continue
            if isinstance(val, (dict, list)):
                continue
            original = str(val).strip()
            if not original or not re.fullmatch(r'-?\d+(?:\.\d+)?', original):
                continue
            for payload, desc in self.AMOUNT_TAMPER_PAYLOADS:
                if payload == original:
                    continue
                attack = build_attack_url(target, key, payload)
                try:
                    st2, txt2, _h2 = await async_get(
                        attack, session=session, timeout=timeout, no_dedup=True)
                except Exception:  # noqa: BLE001 - Failure in single parameter detection only skips that parameter, does not affect others
                    continue
                if st2 != 200 or not txt2:
                    continue
                try:
                    obj2 = json.loads(txt2)
                except Exception:  # noqa: BLE001
                    continue
                if not isinstance(obj2, dict):
                    continue
                if str(obj2.get(key, "")).strip() != payload:
                    continue
                findings.append({
                    'url': attack,
                    'parameter': key,
                    'value': original,
                    'mutated_value': payload,
                    'type': '业务逻辑-客户端金额采信（服务端未重算）',
                    'severity': 'Critical',
                    'engine_confidence': '疑似真实漏洞',
                    'confidence': 'medium',
                    'evidence': (
                        f'金额篡改证实：提交 {key}={payload}（{desc}，服务端基线 {key}={original}）'
                        f'后响应原样回显 {key}={payload}，疑似服务端直接采信客户端提交的金额/数量，'
                        f'未按商品单价与数量重算'
                    ),
                    'recommendation': '金额一律以服务端商品价格×数量重算；禁止信任客户端提交的 price/total/qty',
                    'method': 'client_side_amount',
                })
                break
        return findings

    async def _check_payment_amount(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value:
            return None
        normal_text = self._get_normal_text(normal_resp)
        timeout = settings.timeout

        payloads = [
            ("-1", "负数"), ("-9999", "负极大"), ("0", "零"), ("999999999", "极大值"),
            ("0.001", "极小精度"), ("1.000000001", "精度溢出"), ("1e9", "科学计数法"),
            ("1.5", "小数"), ("-0.01", "负小数"), ("null", "null"), ("undefined", "undefined"),
            ("Infinity", "无穷大"), ("NaN", "非数字"), ("true", "布尔"), ("1%2e00", "编码绕过"),
            ("1' OR '1'='1", "SQL混合"), ("<script>alert(1)</script>", "XSS混合")
        ]

        for payload, desc in payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200 and text.strip().startswith('{'):
                    try:
                        _obj2 = json.loads(text)
                        if isinstance(_obj2, dict) and any(
                            str(v).strip() == payload for v in _obj2.values() if isinstance(v, (int, float))
                        ):
                            return {
                                'url': url, 'parameter': param, 'payload': payload,
                                'type': f'业务逻辑-支付金额篡改-JSON回显({desc})',
                                'severity': 'Critical', 'engine_confidence': '高',
                                'confidence': 'high',
                                'evidence': f'金额参数 {param} 篡改为 {payload}（{desc}），响应 JSON 原样回显该值 ⇒ 服务端直接采信客户端金额，未重算',
                                'method': 'amount_tamper_json_echo',
                            }
                    except Exception:  # noqa: BLE001 - 非 JSON 响应走旧通道
                        pass
                if status == 200 and len(text) > 100:
                    amount_keywords = ['total', 'price', 'amount', 'balance', '$', '¥', '€']
                    if any(kw in text.lower() for kw in amount_keywords):
                        diff_ratio = abs(len(text) - len(normal_text)) / max(1, len(normal_text))
                        if diff_ratio > 0.15:
                            import re
                            if re.search(r'\d+\.?\d*', text):
                                return {
                                    'url': url, 'parameter': param, 'payload': payload,
                                    'type': f'业务逻辑-支付金额篡改({desc})',
                                    'severity': 'Critical', 'engine_confidence': '高',
                                    'evidence': f'金额参数 {param} 篡改为 {payload}，响应含金额信息',
                                    'method': 'amount_tamper'
                                }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_role_bypass(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value or original_value.lower() in ("admin", "root", "superadmin"):
            return None
        normal_text = self._get_normal_text(normal_resp)
        timeout = settings.timeout

        payloads = [
            ("admin", "管理员"), ("root", "root"), ("superadmin", "超级管理员"),
            ("1", "数字1"), ("true", "布尔"), ("[admin]", "数组"), ('{"role":"admin"}', "JSON"),
            ("Admin", "大小写"), ("ADMIN", "全大写"), ("staff", "员工"), ("manager", "经理")
        ]
        admin_indicators = ["dashboard", "admin", "manage", "permission", "users", "config", "system"]

        for payload, desc in payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200:
                    admin_score = sum(1 for ind in admin_indicators if ind in text.lower())
                    if admin_score >= 2:
                        abs(len(text) - len(normal_text)) / max(1, len(normal_text))
                        return {
                            'url': url, 'parameter': param, 'payload': payload,
                            'type': f'业务逻辑-权限提升({desc})',
                            'severity': 'Critical', 'engine_confidence': '高',
                            'evidence': f'角色参数改为 {payload}，出现 {admin_score} 个管理特征',
                            'method': 'role_bypass'
                        }
                    if '"is_admin": true' in text or '"admin": true' in text:
                        return {
                            'url': url, 'parameter': param, 'payload': payload,
                            'type': f'业务逻辑-权限提升(JSON){desc}',
                            'severity': 'Critical', 'engine_confidence': '高',
                            'evidence': f'响应返回管理员权限字段: {text[:200]}',
                            'method': 'role_bypass_json'
                        }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_status_manipulation(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value:
            return None
        timeout = settings.timeout
        payloads = [
            ("paid", "已支付"), ("completed", "已完成"), ("approved", "已批准"),
            ("confirmed", "已确认"), ("active", "已激活"), ("verified", "已验证"),
            ("1", "数字1"), ("true", "布尔")
        ]
        for payload, desc in payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200:
                    if any(kw in text.lower() for kw in ["success", "updated", "saved"]):
                        if payload in text or payload.lower() in text.lower():
                            _ib_normal_text = self._get_normal_text(normal_resp) or ""
                            if _ib_normal_text and (payload in _ib_normal_text or payload.lower() in _ib_normal_text.lower()):
                                continue
                            _ib_headers = resp[2] if isinstance(resp, tuple) and len(resp) >= 3 else None
                            try:
                                from vulnclaw.core.response_origin import classify_origin as _ib_origin_fn
                                _ib_origin = _ib_origin_fn(status, text, _ib_headers)
                                _ib_edge = _ib_origin.source in ("edge", "generic_error")
                            except ImportError as _wire_err:
                                logger.error(f"❌ response_origin 接线错误（不得静默降级）: {_wire_err}")
                                _ib_edge = False
                            except Exception as _run_err:
                                logger.debug(f"suppressed exception (response_origin 运行时异常，保守放行): {_run_err}")
                                _ib_edge = False
                            _ib_sev, _ib_ec = 'High', '高'
                            _ib_type = f'业务逻辑-状态篡改({desc})'
                            _ib_evidence = f'状态参数 {param} 从 {original_value} 改为 {payload}'
                            if _ib_edge:
                                _ib_sev, _ib_ec = 'Info', '低'
                                _ib_type = f'业务逻辑-状态篡改({desc})（边缘页回显，待人工确认）'
                                _ib_evidence += f'（response_origin={_ib_origin.source}：命中词来自边缘/错误页回显，不能证明业务状态被篡改，需人工复核）'
                            return {
                                'url': url, 'parameter': param, 'payload': payload,
                                'type': _ib_type,
                                'severity': _ib_sev, 'engine_confidence': _ib_ec,
                                'evidence': _ib_evidence,
                                'method': 'status_manipulation'
                            }
            except ImportError as _wire_fail:
                # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
                logger.error(f"❌ response_origin 接线错误（不得静默降级）: {_wire_fail}")
                continue
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_order_enumeration(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value:
            return None
        normal_text = self._get_normal_text(normal_resp)
        timeout = settings.timeout

        mutations = []
        if original_value.isdigit():
            num = int(original_value)
            for offset in [1, 2, 3, 5, 10, 100]:
                if num > offset:
                    mutations.append(str(num - offset))
                mutations.append(str(num + offset))
            mutations.extend(["0", "1", "999999", "000001"])
        if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', original_value, re.I):
            import uuid
            mutations.extend([str(uuid.uuid4()), "00000000-0000-0000-0000-000000000000"])
        if re.match(r'^[A-Za-z0-9+/=]+$', original_value) and len(original_value) >= 16:
            mutations.append(original_value[:-1] + 'A')
            mutations.append(original_value + 'A')

        mutations = list(dict.fromkeys(mutations))[:15]
        if original_value in mutations:
            mutations.remove(original_value)

        for mutated in mutations:
            attack_url = build_attack_url(url, param, mutated, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200 and len(text) > 50:
                    order_keywords = ["order", "invoice", "payment", "transaction", "customer", "email"]
                    if any(kw in text.lower() for kw in order_keywords):
                        if text != normal_text and len(text) > len(normal_text) * 0.5:
                            return {
                                'url': url, 'parameter': param, 'payload': mutated,
                                'type': '业务逻辑-订单枚举(IDOR)',
                                'severity': 'High', 'engine_confidence': '高',
                                'evidence': f'订单ID {param} 从 {original_value} 改为 {mutated}，返回不同订单信息',
                                'method': 'order_enumeration'
                            }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_coupon_abuse(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value:
            return None
        timeout = settings.timeout
        payloads = [
            ("TEST", "测试"), ("DISCOUNT", "通用"), ("FREE", "免费"), ("0", "0元"),
            ("-100", "负100%"), ("999999", "极大"), ("*", "通配符"), ("admin", "管理员券")
        ]
        for payload, desc in payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200:
                    if any(kw in text.lower() for kw in ["applied", "valid", "success", "discount"]):
                        import re
                        if re.search(r'\d+\.?\d*', text):
                            return {
                                'url': url, 'parameter': param, 'payload': payload,
                                'type': f'业务逻辑-优惠券滥用({desc})',
                                'severity': 'High', 'engine_confidence': '高',
                                'evidence': f'优惠券 {param}={payload} 被接受，响应含折扣信息',
                                'method': 'coupon_abuse'
                            }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_batch_operation(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value:
            return None
        timeout = settings.timeout
        payloads = [
            ("all", "全部"), ("*", "通配符"), ("1,2,3,4,5", "批量ID"),
            ("1;2;3", "分号分隔"), ("[\"1\",\"2\"]", "JSON数组"), ("1", "单ID")
        ]
        for payload, desc in payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200:
                    if any(kw in text.lower() for kw in ["deleted", "updated", "success", "processed"]):
                        if len(text) > 50:
                            return {
                                'url': url, 'parameter': param, 'payload': payload,
                                'type': f'业务逻辑-批量操作越权({desc})',
                                'severity': 'High', 'engine_confidence': '高',
                                'evidence': f'批量操作参数 {param}={payload} 被接受',
                                'method': 'batch_bypass'
                            }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_qty_overflow(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        original_value = self._get_param_value(url, param, parsed_query)
        if not original_value:
            return None
        timeout = settings.timeout
        payloads = [("-1", "负数"), ("999999", "极大值"), ("0.5", "小数"), ("-0.5", "负小数")]
        for payload, desc in payloads:
            attack_url = build_attack_url(url, param, payload, parsed_query)
            try:
                resp = await async_get(attack_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200 and text.strip().startswith('{'):
                    try:
                        _obj2 = json.loads(text)
                        if isinstance(_obj2, dict) and any(
                            str(v).strip() == payload for v in _obj2.values() if isinstance(v, (int, float))
                        ):
                            return {
                                'url': url, 'parameter': param, 'payload': payload,
                                'type': f'业务逻辑-数量溢出-JSON回显({desc})',
                                'severity': 'High', 'engine_confidence': '高',
                                'confidence': 'high',
                                'evidence': f'数量参数 {param} 篡改为 {payload}（{desc}），响应 JSON 原样回显该值 ⇒ 服务端采信客户端数量',
                                'method': 'qty_overflow_json_echo',
                            }
                    except Exception:  # noqa: BLE001 - 非 JSON 响应走旧通道
                        pass
                if status == 200 and len(text) > 100:
                    if "error" not in text.lower():
                        return {
                            'url': url, 'parameter': param, 'payload': payload,
                            'type': f'业务逻辑-数量溢出({desc})',
                            'severity': 'High', 'engine_confidence': '高',
                            'evidence': f'数量参数 {param} 改为 {payload}，服务器接受',
                            'method': 'qty_overflow'
                        }
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")
        return None

    async def _check_param_pollution(self, url, param, normal_resp, parsed_query, session) -> Optional[Dict]:
        timeout = settings.timeout
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if param not in qs:
            return None
        test_qs = qs.copy()
        test_qs[param] = [qs[param][0], 'pollution_test']
        new_query = urlencode(test_qs, doseq=True)
        attack_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        try:
            resp = await async_get(attack_url, session=session, timeout=timeout)
            status, text = self._parse_response(resp)
            if status == 200 and 'pollution_test' in text:
                return {
                    'url': url, 'parameter': param,
                    'type': '业务逻辑-参数污染',
                    'severity': 'Medium', 'engine_confidence': '中',
                    'evidence': f'参数 {param} 被重复添加，两个值都被处理',
                    'method': 'param_pollution'
                }
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")
        return None

    async def _scan_flow_bypass(self, base_url: str, session) -> List[Dict]:
        findings = []
        timeout = settings.timeout

        success_paths = ["/payment/success", "/checkout/success", "/order/complete", "/success", "/thank-you", "/confirmed"]
        for path in success_paths:
            test_url = base_url + path
            try:
                resp = await async_get(test_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200:
                    success_keywords = ["success", "thank", "complete", "confirmed", "order", "payment"]
                    if any(kw in text.lower() for kw in success_keywords):
                        if "login" not in text.lower() and "sign in" not in text.lower():
                            findings.append({
                                'url': test_url,
                                'type': '业务逻辑-流程绕过(成功页)',
                                'severity': 'Critical',
                                'engine_confidence': '高',
                                'evidence': f'无需前置流程即可访问 {path}，包含成功标志',
                                'method': 'flow_bypass'
                            })
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")

        two_fa_indicators = ["/login", "/auth", "/signin", "/2fa", "/mfa", "/verify", "/security", "/settings/security"]
        has_two_fa = False
        for indicator in two_fa_indicators:
            try:
                resp = await async_get(base_url + indicator, session=session, timeout=timeout)
                if resp and resp.status == 200:
                    has_two_fa = True
                    break
            except Exception:  # noqa: BLE001 (2026-09-18 Narrowed from bare except)
                continue
        
        if not has_two_fa:
            return findings

        protected_pages = ["/dashboard", "/profile", "/settings", "/admin"]
        for pp in protected_pages:
            test_url = base_url + pp
            try:
                resp = await async_get(test_url, session=session, timeout=timeout)
                status, text = self._parse_response(resp)
                if status == 200:
                    from vulnclaw.core.detectors.spa_detector import SpaFingerprintDetector
                    spa_detector = SpaFingerprintDetector(session)
                    await spa_detector.detect(test_url)
                    if spa_detector.get_spa_status():
                        continue
                    
                    exclude_keywords = ["navigation", "template", "layout", "footer", "header", "menu", "sidebar"]
                    if any(kw in text.lower() for kw in exclude_keywords):
                        continue
                    
                    sensitive = ["email", "phone", "balance", "order", "account", "profile", "settings"]
                    if any(kw in text.lower() for kw in sensitive):
                        findings.append({
                            'url': test_url,
                            'type': '业务逻辑-2FA绕过',
                            'severity': 'Medium',
                            'engine_confidence': '中',
                            'evidence': f'检测到2FA迹象，匿名访问{pp}页面包含敏感信息，需人工复核',
                            'method': '2fa_bypass',
                            'recommendation': '确认该页面是否需要2FA验证，检查用户权限控制'
                        })
            except Exception as e:  # noqa: BLE001
                logger.debug(f"2FA检测异常: {e}")
                continue
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")

        return findings

    async def _scan_race_conditions(self, target: str, session) -> List[Dict]:
        findings = []
        timeout = settings.timeout
        concurrency = 10

        if "order" in target.lower() or "purchase" in target.lower():
            product_id = self._extract_product_id(target) or "1"
            json_data = {"product_id": product_id, "quantity": 1}
            tasks = [async_post(target, json=json_data, session=session, timeout=timeout) for _ in range(concurrency)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            success = sum(1 for r in responses if not isinstance(r, Exception) and self._parse_response(r)[0] == 200)

            #
            #
            #
            # ① **Must exclude edge/standard error pages** (shared fact layer) — reverse proxy as a fallback 200 page is
            # ② **Must have inventory semantic evidence**: Response must contain inventory-related fields (stock/inventory/quantity/
            # inventory/available), otherwise it cannot be proven that this is an inventory interface rather than any order interface;
            # ③ **Must exceed inventory limit**: Success count > parsed inventory quantity (or inventory goes negative),
            # (SOURCE_EDGE etc. not exported) ⇒ Must retrieve values from the tuple, otherwise ImportError
            from vulnclaw.core.response_origin import SOURCES, classify_origin

            _APPLICATION, _EDGE, _GENERIC_ERROR, _UNKNOWN = SOURCES

            _edge_blocked = False
            for _r in responses:
                if isinstance(_r, Exception):
                    continue
                try:
                    _st, _txt = self._parse_response(_r)
                except Exception:  # noqa: BLE001 - Parse failure treated as no evidence
                    continue
                _origin = classify_origin(_st, _txt, None)
                if _origin.source in (_EDGE, _GENERIC_ERROR):
                    _edge_blocked = True
                    break
            if _edge_blocked:
                self.log_debug(
                    "竞态条件判据跳过：并发响应中有边缘/通用错误页（200 兜底页会 100% 误命中）"
                )
                return findings

            if success >= 2:
                _stock_values: List[int] = []
                _stock_keywords = ("stock", "库存", "quantity", "inventory",
                                   "available", "remaining", "left")
                for _r in responses:
                    if isinstance(_r, Exception):
                        continue
                    try:
                        _st, _txt = self._parse_response(_r)
                    except Exception:  # noqa: BLE001
                        continue
                    if not isinstance(_txt, str):
                        continue
                    _low = _txt.lower()
                    if not any(k in _low for k in _stock_keywords):
                        continue
                    import re as _re
                    for _m in _re.finditer(
                        r'(?:stock|库存|quantity|inventory|available|remaining|left)'
                        r'["\']?\s*[:=]\s*["\']?(-?\d+)', _low
                    ):
                        try:
                            _stock_values.append(int(_m.group(1)))
                        except (TypeError, ValueError):
                            continue

                _has_stock_semantics = bool(_stock_values)
                _oversold = _has_stock_semantics and (
                    min(_stock_values) < 0 or success > max(_stock_values)
                )
                if _has_stock_semantics and _oversold:
                    findings.append({
                        'url': target,
                        'type': '业务逻辑-竞态条件(库存超卖)',
                        'severity': 'Critical',
                        'engine_confidence': '高',
                        'confirmed': True,
                        'evidence': (
                            f'并发 {concurrency} 次下单成功 {success} 次，'
                            f'响应中出现库存字段（最小库存 {min(_stock_values)}）'
                            f'⇒ 成功次数与库存状态矛盾，疑似超卖'
                        ),
                        'method': 'stock_race'
                    })
                else:
                    # Why retain instead of discarding directly: It is indeed a phenomenon worth a human look
                    self.log_debug(
                        f"并发下单成功 {success} 次，但{'无库存语义证据' if not _has_stock_semantics else '未超过库存上限'}"
                        "⇒ 不作为超卖结论（原实现此处会误报 Critical）"
                    )

        if "coupon" in target.lower() or "redeem" in target.lower():
            json_data = {"coupon_code": "TEST"}
            tasks = [async_post(target, json=json_data, session=session, timeout=timeout) for _ in range(concurrency)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            success = sum(1 for r in responses if not isinstance(r, Exception) and "success" in self._parse_response(r)[1].lower())
            if success >= 2:
                # ② Coupon semantic evidence: Successful response must contain coupon verification semantics, not just recognize bare "success"
                # "coupon applied" appears in the consumed historical records), zero rejection constitutes evidence.
                from vulnclaw.core.response_origin import SOURCES, classify_origin

                _APPLICATION, _EDGE, _GENERIC_ERROR, _UNKNOWN = SOURCES
                _parsed: List[tuple] = []
                for _r in responses:
                    if isinstance(_r, Exception):
                        continue
                    try:
                        _parsed.append(self._parse_response(_r))
                    except Exception:  # noqa: BLE001 - Parse failure treated as no evidence
                        continue

                _coupon_edge = any(
                    classify_origin(_st, _txt, None).source in (_EDGE, _GENERIC_ERROR)
                    for _st, _txt in _parsed
                )
                if _coupon_edge:
                    self.log_debug(
                        "优惠券竞态判据跳过：并发响应中有边缘/通用错误页"
                        "（200 兜底页回显 success 会 100% 误命中）"
                    )
                    return findings

                _coupon_kw = ("coupon", "voucher", "promo", "discount", "redeem",
                              "applied", "优惠券", "优惠", "折扣", "核销", "兑换")
                _ok_hits = [
                    (_st, _txt) for _st, _txt in _parsed
                    if _st == 200 and isinstance(_txt, str)
                    and any(k in _txt.lower() for k in _coupon_kw)
                ]

                _reject_kw = ("already", "used", "redeemed", "claimed",
                              "已使用", "已核销", "已领取", "失效")
                _has_reject = any(
                    isinstance(_txt, str)
                    and any(k in _txt.lower() for k in _reject_kw)
                    for _, _txt in _parsed
                )

                if len(_ok_hits) >= 2 and not _has_reject:
                    findings.append({
                        'url': target,
                        'type': '业务逻辑-竞态条件(优惠券重复使用)',
                        'severity': 'High',
                        'engine_confidence': '高',
                        'confirmed': True,
                        'evidence': (
                            f'并发 {concurrency} 次使用同一优惠券，'
                            f'{len(_ok_hits)} 次响应含优惠券核销语义且无重复使用拒绝'
                            f'⇒ 疑似优惠券重复使用'
                        ),
                        'method': 'coupon_race'
                    })
                else:
                    self.log_debug(
                        f"并发核销成功 {success} 次，但"
                        f"{'存在重复使用拒绝响应' if _has_reject else '无券语义证据'}"
                        " ⇒ 不作为优惠券重复使用结论"
                    )

        return findings

    async def _scan_cloud_vulns(self, target: str, session) -> List[Dict]:
        findings = []
        parsed = urlparse(target)
        qs = parse_qs(parsed.query)
        ssrf_params = ["url", "path", "redirect", "callback", "target", "dest", "source", "file", "load", "fetch"]

        for param in qs.keys():
            if param in ssrf_params:
                for cloud, endpoints in CLOUD_METADATA.items():
                    for endpoint in endpoints:
                        test_url = f"{target}&{param}={endpoint}" if '?' in target else f"{target}?{param}={endpoint}"
                        try:
                            resp = await async_get(test_url, session=session, timeout=5)
                            status, text = self._parse_response(resp)
                            if status == 200 and len(text) > 50:
                                if "ami-id" in text or "instance-id" in text or "security-credentials" in text:
                                    findings.append({
                                        'url': target,
                                        'parameter': param,
                                        'payload': endpoint,
                                        'type': f'云元数据泄露-{cloud}',
                                        'severity': 'Critical',
                                        'engine_confidence': '高',
                                        'evidence': f'通过 SSRF 访问 {cloud} 元数据，返回 {len(text)} 字节',
                                        'method': 'cloud_metadata'
                                    })
                                    break
                        except Exception:  # noqa: BLE001
                            logger.debug("suppressed exception (engine audit)")

        try:
            resp = await async_get(target, session=session, timeout=10)
            text = self._get_response_text(resp)
            s3_pattern = r'([a-zA-Z0-9\-_]+)\.s3\.([a-zA-Z0-9\-]+)\.amazonaws\.com'
            matches = re.findall(s3_pattern, text, re.I)
            for match in matches:
                bucket = match[0]
                list_url = f"https://{bucket}.s3.amazonaws.com/"
                try:
                    list_resp = await async_get(list_url, session=session, timeout=5)
                    list_text = self._get_response_text(list_resp)
                    if "ListBucketResult" in list_text or "Key" in list_text:
                        findings.append({
                            'url': list_url,
                            'type': 'S3存储桶公开',
                            'severity': 'Critical',
                            'engine_confidence': '高',
                            'evidence': f'S3 存储桶 {bucket} 可公开列出',
                            'method': 's3_public'
                        })
                except Exception:  # noqa: BLE001
                    logger.debug("suppressed exception (engine audit)")
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return findings

    async def _scan_state_machine(self, target: str, session) -> List[Dict]:
        findings = []
        parsed = urlparse(target)
        qs = parse_qs(parsed.query)

        for param in qs.keys():
            if param in STATUS_PARAMS:
                original_value = qs[param][0]
                for state in ["paid", "completed", "approved", "verified", "shipped"]:
                    if state == original_value.lower():
                        continue
                    test_url = build_attack_url(target, param, state, parsed.query)
                    try:
                        resp = await async_get(test_url, session=session, timeout=5)
                        status, text = self._parse_response(resp)
                        if status == 200 and (state in text.lower() or "success" in text.lower()):
                            findings.append({
                                'url': target,
                                'parameter': param,
                                'payload': state,
                                'type': f'状态机绕过-{state}',
                                'severity': 'Critical',
                                'engine_confidence': '高',
                                'evidence': f'从 {original_value} 直接跳转到 {state}，成功修改',
                                'method': 'state_bypass'
                            })
                    except Exception:  # noqa: BLE001
                        logger.debug("suppressed exception (engine audit)")
        return findings

    async def _param_explorer(self, target: str, session) -> List[Dict]:
        findings = []
        try:
            resp = await async_get(target, session=session, timeout=10)
            text = self._get_response_text(resp)

            input_params = re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', text, re.I)
            json_keys = re.findall(r'"([a-zA-Z_][a-zA-Z0-9_]*)"\s*:', text)
            all_params = set(input_params + json_keys)

            js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', text, re.I)
            for js_url in js_urls[:3]:
                full_url = js_url if js_url.startswith('http') else urljoin(target, js_url)
                try:
                    js_resp = await async_get(full_url, session=session, timeout=5)
                    js_text = self._get_response_text(js_resp)
                    js_params = re.findall(r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']\s*:', js_text)
                    all_params.update(js_params)
                except Exception:  # noqa: BLE001
                    logger.debug("suppressed exception (engine audit)")

            discovered = [p for p in all_params if len(p) > 1 and not p.startswith('_')]
            if discovered:
                self._param_explorer_results.update(discovered)
                findings.append({
                    'url': target,
                    'type': '参数探索发现',
                    'severity': 'Info',
                    'engine_confidence': '信息',
                    'evidence': f'发现隐藏参数: {", ".join(list(discovered)[:10])}',
                    'method': 'param_explorer'
                })
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")
        return findings

    # ============================================================
    # ============================================================

    async def _is_business_param(self, url: str, param: str) -> bool:
        param_lower = param.lower()
        all_business = PAYMENT_AMOUNT_PARAMS + PAYMENT_QTY_PARAMS + ROLE_PARAMS + STATUS_PARAMS + ORDER_PARAMS + COUPON_PARAMS + BATCH_PARAMS
        if param_lower in all_business:
            return True
        if any(kw in url.lower() for kw in BUSINESS_KEYWORDS):
            return True
        return False

    def _get_param_value(self, url: str, param: str, parsed_query: str) -> Optional[str]:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if not qs and parsed_query:
            qs = parse_qs(parsed_query)
        if param in qs and qs[param]:
            return qs[param][0]
        return None

    def _parse_response(self, resp):
        if isinstance(resp, tuple):
            return resp[0], resp[1] if resp[1] else ""
        from vulnclaw.core.utils import sync_resp_text
        return resp.status, sync_resp_text(resp)

    def _get_normal_text(self, normal_resp):
        if isinstance(normal_resp, tuple):
            return normal_resp[1] if len(normal_resp) > 1 else ""
        from vulnclaw.core.utils import sync_resp_text
        return sync_resp_text(normal_resp)

    def _get_response_text(self, resp):
        if isinstance(resp, tuple):
            return resp[1] if len(resp) > 1 else ""
        from vulnclaw.core.utils import sync_resp_text
        return sync_resp_text(resp)

    def _extract_product_id(self, url: str) -> Optional[str]:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        for p in ["product_id", "product", "id", "sku"]:
            if p in qs and qs[p]:
                return qs[p][0]
        return None

    # ============================================================
    # ============================================================

    def _get_ai_enabled(self, kwargs: Dict = None) -> bool:
        """AI 业务逻辑分析开关（默认开启；kwargs['enable_ai'] 可覆盖）"""
        if kwargs is not None and "enable_ai" in kwargs:
            return bool(kwargs.get("enable_ai"))
        return self._enable_ai_analysis

    def _collect_api_sequence(self, context) -> List[Dict]:
        """从扫描上下文中提取 API 调用序列（去重 + 截断，供 AI 流程分析）"""
        sequence: List[Dict] = []
        seen: Set[str] = set()

        def _add(url, source, status=None, role="", params=None, text="", headers=None):
            if not url or not isinstance(url, str):
                return
            if not url.startswith(("http://", "https://")):
                return
            key = f"{source}:{url}"
            if key in seen:
                return
            seen.add(key)
            sequence.append({
                "url": url[:300],
                "source": source,
                "status": status,
                "role": role or "",
                "params": params or {},
                "text_len": len(text or ""),
                "headers": headers or {},
            })

        if context is None:
            return sequence

        for api in getattr(context, "discovered_apis", []) or []:
            if isinstance(api, str):
                _add(api, "recon_api")
            elif isinstance(api, dict):
                _add(str(api.get("url", "")), "recon_api", status=api.get("status"))
            else:
                _add(str(api), "recon_api")

        for ep in getattr(context, "interesting_endpoints", set()) or set():
            _add(str(ep), "interesting")

        url_graph = getattr(context, "url_graph", {}) or {}
        for src, links in url_graph.items():
            if not isinstance(links, set):
                continue
            for link in list(links)[:20]:
                _add(str(link), "link")

        responses = getattr(context, "responses", {}) or {}
        for url, resp in responses.items():
            if not isinstance(resp, dict):
                continue
            try:
                params = parse_qs(urlparse(str(url)).query) or {}
            except Exception:  # noqa: BLE001
                params = {}
            _add(str(url), "response",
                 status=resp.get("status"),
                 role=resp.get("role", ""),
                 params=params,
                 text=str(resp.get("text", ""))[:5000],
                 headers=resp.get("headers") or {})

        return sequence[:60]

    def _classify_business_stage(self, url: str, path: str) -> str:
        """将 URL 归类到业务流程阶段"""
        lower = f"{path} {url}".lower()
        for stage, keywords in BUSINESS_FLOW_STAGES.items():
            if any(kw in lower for kw in keywords):
                return stage
        return "其他"

    def _extract_state_fields(self, url: str, params: Dict) -> List[str]:
        """提取 URL 中的状态变更字段"""
        fields = []
        for name, values in (params or {}).items():
            if not name:
                continue
            name_lower = name.lower()
            if any(kw in name_lower for kw in STATUS_PARAMS + ["step", "stage", "phase"]):
                value = values[0] if isinstance(values, (list, tuple)) and values else values
                fields.append(f"{name}={value}")
        try:
            for seg in urlparse(url).path.split("/"):
                if seg.lower() in STATUS_PARAMS or seg.lower() in ("paid", "completed", "success", "pending", "verified"):
                    fields.append(seg)
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")
        return list(dict.fromkeys(fields))[:10]

    def _build_flow_graph(self, api_seq: List[Dict]) -> Dict:
        """构建业务流程图：步骤序列 + 阶段汇总 + 状态变更"""
        steps = []
        for item in api_seq:
            url = item.get("url", "")
            try:
                parsed = urlparse(url)
            except Exception:  # noqa: BLE001
                continue
            stage = self._classify_business_stage(url, parsed.path)
            state_fields = self._extract_state_fields(url, item.get("params"))
            steps.append({
                "url": url[:300],
                "path": parsed.path[:200],
                "stage": stage,
                "status": item.get("status"),
                "role": item.get("role") or "",
                "state_fields": state_fields,
            })

        # Sorted by business phase, highlighting the process sequence
        stage_order = {name: i for i, name in enumerate(BUSINESS_FLOW_STAGES)}
        steps.sort(key=lambda s: (stage_order.get(s["stage"], 99), s["path"]))

        stage_summary = {}
        for s in steps:
            stage_summary[s["stage"]] = stage_summary.get(s["stage"], 0) + 1

        return {
            "steps": steps[:40],
            "stage_summary": dict(sorted(stage_summary.items(), key=lambda x: stage_order.get(x[0], 99))),
            "total_endpoints": len(api_seq),
        }

    async def _ai_analyze_flow(self, flow: Dict, base_url: str) -> Optional[Dict]:
        """调用 LLM 识别异常业务流程（跳过支付、流程绕过、状态跳变、批量越权等）"""
        steps = flow.get("steps") or []
        if not steps:
            return None
        try:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
        except Exception as e:  # noqa: BLE001
            logger.debug(f"🤖 AI 业务逻辑分析不可用: {e}")
            return None

        steps_text = json.dumps(steps, ensure_ascii=False, indent=1)
        stage_summary = json.dumps(flow.get("stage_summary", {}), ensure_ascii=False)

        # T12: Close to the registry (bizflow.anomaly), retain word by word, only change the reference; fallback to embedded original text on failure.
        from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

        prompt = _rof(
            "bizflow.anomaly",
            "你是资深应用安全专家，负责分析目标网站的业务流程是否存在逻辑漏洞。\n"
            "\n"
            "目标站点: {base_url}\n"
            "\n"
            "侦察到的 API/页面调用序列（可能不完整，可能包含不同角色的请求）:\n"
            "{steps_text}\n"
            "\n"
            "业务阶段分布: {stage_summary}\n"
            "\n"
            "请分析该业务流程是否存在以下异常：\n"
            "1. 跳过支付/免支付（如未经过 /payment 却可直接访问 /success，或订单状态直接变为 paid）\n"
            "2. 流程绕过（关键校验步骤缺失，可直接访问后续页面）\n"
            "3. 状态跳变（订单状态从初始状态直接跳到 paid/completed，无中间校验）\n"
            "4. 批量操作越权（一个请求可影响多个用户/资源的批量操作）\n"
            "5. 权限缺失（低权限角色访问高权限端点）\n"
            "6. 积分/余额篡改（amount/balance/points 等参数可由客户端指定）\n"
            "\n"
            "判断原则：\n"
            "- 仅凭序列本身无法确认的，保持审慎，confidence 给\"低\"\n"
            "- 序列中明显缺少支付步骤却存在成功页/完成状态标识的，属于高风险\n"
            "- 输出必须为 JSON，不要输出其他内容\n"
            "\n"
            "输出 JSON 格式：\n"
            "{\n"
            "  \"is_anomaly\": true/false,\n"
            "  \"anomaly_type\": \"跳过支付/流程绕过/状态跳变/批量操作越权/权限缺失/金额篡改/无\",\n"
            "  \"severity\": \"Critical/High/Medium/Low\",\n"
            "  \"confidence\": \"高/中/低\",\n"
            "  \"evidence\": \"分析依据（100字以内）\",\n"
            "  \"affected_endpoints\": [\"url1\", \"url2\"],\n"
            "  \"business_impact\": \"业务影响说明（50字以内）\",\n"
            "  \"recommendation\": \"修复建议（50字以内）\"\n"
            "}",
            base_url=base_url,
            steps_text=steps_text,
            stage_summary=stage_summary,
        )
        try:
            result = await client.ask(
                prompt,
                system="只输出 JSON，不要解释。",
                temperature=0.1,
                wrap_data=True
            )
            from vulnclaw.core.utils import clean_ai_json
            cleaned = clean_ai_json(result)
            json_match = re.search(r"\{.*\}", cleaned, re.DOTALL)
            if json_match:
                parsed = json.loads(json_match.group())
                if isinstance(parsed, dict) and parsed.get("is_anomaly") is True:
                    return parsed
        except Exception as e:  # noqa: BLE001
            logger.debug(f"🤖 AI 业务流程图分析失败: {e}")
        return None

    async def _ai_flow_analysis(self, base_url: str, session, **kwargs) -> List[Dict]:
        """AI 业务流程分析主入口：收集序列 → 构建流程图 → LLM 识别异常 → 生成详细报告"""
        findings = []
        context = kwargs.get("context")
        if context is None:
            try:
                from vulnclaw.core.context import get_scan_context
                context = get_scan_context()
            except Exception:  # noqa: BLE001
                context = None

        api_seq = self._collect_api_sequence(context)
        if not api_seq:
            logger.debug("🤖 [BusinessLogic AI] 上下文无可用 API 序列，跳过流程分析")
            return findings

        flow = self._build_flow_graph(api_seq)
        logger.info(f"🤖 [BusinessLogic AI] 收集 {len(api_seq)} 个 API 端点，"
                    f"构建 {len(flow['steps'])} 个流程步骤")

        ai_result = await self._ai_analyze_flow(flow, base_url)
        if not ai_result:
            return findings

        finding = {
            'url': base_url,
            'type': f'业务逻辑-AI流程异常({ai_result.get("anomaly_type", "未知")})',
            'severity': ai_result.get('severity', 'Medium'),
            'engine_confidence': ai_result.get('confidence', '中'),
            'evidence': ai_result.get('evidence', 'AI 分析未提供依据'),
            'method': 'ai_flow_analysis',
            'ai_report': {
                'anomaly_type': ai_result.get('anomaly_type'),
                'confidence': ai_result.get('confidence', '中'),
                'business_impact': ai_result.get('business_impact', ''),
                'recommendation': ai_result.get('recommendation', ''),
                'affected_endpoints': ai_result.get('affected_endpoints', []),
                'stage_summary': flow.get('stage_summary', {}),
                'flow_steps': flow.get('steps', [])[:10],
            }
        }
        logger.info(f"   🤖 AI 业务逻辑异常: {finding['type']} [{finding['severity']}] "
                    f"{ai_result.get('evidence', '')}")
        findings.append(finding)
        return findings


