# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""B 方案: 双会话差分水平越权 oracle 引擎。

判据（fail-closed）：对候选 IDOR 端点用"身份 B（第二账号/匿名）"与"身份 A（登录态）"
并发差分同一请求。B 未授权拿到私有资源 → 水平越权实锤；B 被拦 → 安全；
A/B 同构且无私有数据 → 公开资源/SPA 壳排除。机器无法裁决一律不产出。

本引擎不进通用参数级调度池（global_engines / engine_priority），
仅在 extras 编排产线（phases_taskgen._run_idor_dual_session_line）按预算调用。
"""
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from vulnclaw.core.biz_oracle.diff_oracle import dual_session_probe, oracle_verdict, single_side_probe
from vulnclaw.core.biz_oracle.identity_matrix import IdentityMatrix
from vulnclaw.core.cvss import cvss_v31_base
from vulnclaw.core.logger import logger  # noqa: F401
from vulnclaw.core.settings import settings
from vulnclaw.engines.auth_engines import IDOREngine
from vulnclaw.engines.base import BaseEngine, enrich_finding

_SINGLE_SIDE_PRIVATE_KEYS = frozenset({
    "email", "phone", "id_card", "jwt", "aws_key", "uuid",
})
_SINGLE_SIDE_PUBLIC_EMAIL_LOCAL = frozenset({
    "support", "info", "contact", "noreply", "no-reply", "donotreply",
    "help", "sales", "webmaster", "postmaster", "abuse", "privacy",
    "hello", "team", "feedback", "enquiries", "inquiries", "service",
    "services", "office", "marketing", "press", "media", "security",
    "legal", "hr", "jobs", "careers", "billing", "invoice", "orders",
    "notifications", "notification", "mail", "email",
})


def _single_side_qualified_markers(marks) -> Dict:
    """收窄单侧证明的私有标记：白名单 + 剔除通用联系邮箱。

    不新造标记表（仍复用 diff_oracle._private_markers 的输出），只做公开性
    过滤；过滤后为空 ⇒ 调用方 fail-closed 返回 None，公开壳绝不转正。
    """
    out: Dict = {}
    for key, val in (marks or {}).items():
        if key not in _SINGLE_SIDE_PRIVATE_KEYS:
            continue
        if key == "email":
            local = str(val).lower().rpartition("@")[0]
            if local in _SINGLE_SIDE_PUBLIC_EMAIL_LOCAL:
                continue
        out[key] = val
    return out


class DualSessionOracleEngine(BaseEngine):
    """双会话差分水平越权 oracle v1.0。"""

    name = "idor_dual_session"
    description = "双会话差分水平越权 oracle v1.0"

    def __init__(self, spa_detector=None):
        super().__init__(spa_detector=spa_detector)
        self._idor = IDOREngine()

    def is_id_candidate(self, param: str, value: str) -> bool:
        if self._idor._is_id_value(value or ""):
            return True
        return any(p == str(param or "").lower() for p in self._idor.ID_PARAMS)

    @staticmethod
    def _replace_param(url: str, param: str, value: str) -> str:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        qs[param] = [value]
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                           parsed.params, urlencode(qs, doseq=True), parsed.fragment))

    async def _single_side_unauthorized(
        self,
        endpoint: str,
        param: str,
        id_b: str,
        identities: IdentityMatrix,
        id_a: Optional[str] = None,
    ) -> Optional[Dict]:
        """身份 B（匿名或第二账号）存在但无主登录态时，对候选端点做单侧未授权证明。

        判据（fail-closed，与双身份差分同一标记表 diff_oracle._private_markers）：
          1) endpoint 是绝对 URL 且参数是 ID 候选；
          2) B 侧请求成功且正文命中私有标记（email/uuid/ak/…）；
          3) 公开壳（无任何私有标记）一律返回 None——绝不把公开资源算成漏洞。
        """
        # Now guaranteed by can_single_side_probe to ensure anonymous session availability - otherwise, candidates on one side will be completely blocked by id_b=None.
        _single_side_ok = (not id_a) and bool(getattr(identities, "can_single_side_probe", False))
        if not (id_b or _single_side_ok) or not str(endpoint or "").startswith(("http://", "https://")):
            return None
        if not self.is_id_candidate(param, ""):
            return None
        # An anonymous hit on a private marker ⇒ direct evidence of unauthorized access; not hit/blocked/network failure ⇒ fail-closed None.
        sig = await single_side_probe(endpoint, identities, timeout=10)
        if not sig.get("ok"):
            return None
        marks = _single_side_qualified_markers(sig.get("b_private"))
        if not marks:
            return None
        anon = bool(getattr(identities, "anon", False))
        b_status = sig.get("status")
        mark_names = ", ".join(sorted(marks))
        finding = {
            "url": endpoint,
            "parameter": param,
            "value": None,
            "mutated_value": None,
            "type": "IDOR/BOLA-未授权访问（匿名可读，单侧证明）",
            "engine_confidence": "待人工验证", "manual_review": True,
            "severity": "High",
            "title": "未授权访问：无需登录即可读取含私有标记的资源",
            "description": (
                f"匿名（未登录）请求 {endpoint} 返回 {b_status}，正文命中私有标记 {mark_names}；"
                f"未授权访问型 IDOR——匿名可读敏感资源本身即完整证据。"
                f"无双身份差分（无主登录态），此结论为单侧直接证据，非差分推断。"
            ),
            "evidence": (
                f"单侧证明：匿名会话（oracle_anon，无 Cookie/Authorization）对 {param or '该端点'} 的请求"
                f"（状态 {b_status}）命中私有标记 {mark_names}；标记表=diff_oracle._private_markers"
                f"（与双身份差分同一套判据）；无双身份差分（无主登录态）。"
                f"[差分锚点] matched_param={param or 'uid'}; role_flip=匿名会话->{b_status} 命中私有标记 vs 属主会话->200"
            ),
            "matched_param": (param or "uid"),
            "role_flip": f"匿名会话->{b_status} 命中私有标记 vs 属主会话->200（越权读取）",
            "remediation": "服务端对该端点强制鉴权与资源属主校验，禁止匿名可见",
            "recommendation": "关闭匿名读敏感资源路径；如需公开，确保响应不含私有数据",
            "verification_method": "single_side_unauthorized_probe",
            "single_side_probe": {
                "mode": "unauthorized_anonymous",
                "status": b_status,
                "markers": marks,
                "blocked": bool(sig.get("blocked")),
            },
        }
        _cvss_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        finding["cvss"] = _cvss_vec
        try:
            finding["cvss_score"] = cvss_v31_base(_cvss_vec)[0]
        except Exception:  # noqa: BLE001 - Score failure does not block finding
            pass
        logger.info(f"🔓 [单侧证明] {endpoint} 私有标记 {mark_names}（匿名={anon}）→ 未授权访问")
        return finding

    async def check(self, url, param, normal_resp=None, parsed_query="", session=None, **kwargs):
        """通用参数级管线入口：本引擎只跑差分线（diagnose），此处一律 fail-closed 不产出。"""
        return None

    async def diagnose(
        self,
        endpoint: str,
        param: str,
        own_value: str,
        identities: IdentityMatrix,
        session_mgr=None,
        **opts,
    ) -> Optional[Dict]:
        """对单个候选端点做完整差分诊断。返回 finding 或 None（fail-closed）。"""
        id_a = identities.identity_a
        id_b = identities.identity_b

        if not id_a or not id_b:
            # Produce only on hit, otherwise fail-closed returns None - do not guess, do not count public resources as vulnerabilities.
            return await self._single_side_unauthorized(endpoint, param, id_b, identities, id_a=id_a)

        if not self.is_id_candidate(param, own_value):
            return None
        if not str(endpoint or "").startswith(("http://", "https://")):
            return None

        shell_sim = float(settings.idor_shell_sim_threshold or 0.85)

        base_sig = await dual_session_probe(
            self._replace_param(endpoint, param, own_value), "GET", id_a, id_b, identities, timeout=10)
        if oracle_verdict(base_sig, shell_sim) != "horizontal_leak":
            # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
            return None

        leak_sigs: List[tuple] = []
        budget = int(settings.idor_victim_mutations or 6)
        for mv in self._idor._generate_id_mutations(own_value)[:budget]:
            if not mv or mv == own_value:
                continue
            s = await dual_session_probe(
                self._replace_param(endpoint, param, mv), "GET", id_a, id_b, identities, timeout=10)
            if oracle_verdict(s, shell_sim) == "horizontal_leak":
                leak_sigs.append((mv, s))

        proof_val, proof_sig = own_value, base_sig
        for mvv, s in leak_sigs:
            if s.get("b_private") and not proof_sig.get("b_private"):
                proof_val, proof_sig = mvv, s

        anon = bool(getattr(identities, "anon", False))
        b_private = proof_sig.get("b_private") or {}
        leak_url = self._replace_param(endpoint, param, proof_val)
        diff = dict(proof_sig)
        diff["anon"] = anon

        cvss_vector = ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if anon
                       else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")

        finding = {
            "url": leak_url,
            "parameter": param,
            "value": own_value,
            "mutated_value": proof_val if proof_val != own_value else None,
            "type": "IDOR/BOLA-水平越权（双会话差分证实）",
            "engine_confidence": "待人工验证", "manual_review": True,
            "severity": "High" if b_private else "Medium",
            "title": "水平越权：另一个身份未授权访问属主敏感资源",
            "description": (
                f"身份B（{'匿名' if anon else '第二账号'}）请求 {leak_url} 返回 {proof_sig.get('b_status')}，"
                f"命中私有标记 {', '.join(sorted(b_private)) if b_private else '（仅内容差分，需复核）'}；"
                f"身份A 对自属值 {own_value} 的同类请求为 {proof_sig.get('a_status')}。"
                f"body_sim={proof_sig.get('body_sim')}，判定为未授权访问他人资源（水平越权/BOLA）。"
            ),
            "evidence": (
                f"双会话差分证实：身份B（{'匿名' if anon else '第二账号'}，状态 {proof_sig.get('b_status')}）"
                f"访问 {param}={proof_val} 命中私有标记 "
                f"{', '.join(sorted(b_private)) if b_private else '（仅内容差分，需复核）'}；"
                f"身份A（状态 {proof_sig.get('a_status')}）自属值 {own_value}。body_sim={proof_sig.get('body_sim')}"
                f"[差分锚点] matched_param={param}; role_flip=身份B({proof_sig.get('b_status')})->他人资源 vs 身份A({proof_sig.get('a_status')})->自属资源"
            ),
            "remediation": "服务端按资源属主对每个对象做 ACL/属主断言，禁止仅依赖前端隐藏或不可枚举性",
            "recommendation": "对 id 类参数做属主校验；改用不可预测对象引用（UUId/带签名的引用）；记录两次身份的访问审计",
            "engine_confidence": "待验证",
            "confidence": "high" if b_private else "medium",
            "cvss": cvss_vector,
            "cvss_score": cvss_v31_base(cvss_vector)[0],
            "method": "idor_dual_session",
            "anonymity": "anonymous" if anon else "second_account",
            "oracle_diff": diff,
        }
        return enrich_finding(finding, method="GET")


__all__ = ["DualSessionOracleEngine"]
