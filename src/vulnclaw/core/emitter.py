# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""引擎 finding 发射瓶颈点（T1 治理收口，2026-11-02）。

设计来源
--------
* 治理计划：``docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md`` T1 节
  （发射瓶颈点 + 契约表 + AST 守卫）。
* 事故档案：``docs/records/incidents/2026-11-01-host-header-engine-cdn-error-page-false-positive.md``
  （HostHeaderEngine 把 CDN 错误页回显判成 High——高危 finding 必须过
  来源闸门；本模块的 response_context.origin 闸门是该教训的机制化）。

职责边界
--------
* **唯一发射入口**：引擎产生 finding draft 后必须经 :meth:`emit` 入账，
  引擎内禁止直接 ``findings.append(dict)``（AST 守卫
  ``tests/test_engine_emitter_guard.py`` 强制）。
* 纯函数、零网络、零 LLM——闸门判定只依赖 draft、契约表与
  response_context 三个内存对象。
* severity 归一**委托唯一入口**
  :func:`vulnclaw.core.vulnspec.loader.canonical_severity`（Title 五档；
  未识别返回字符串 ``"UNKNOWN"``，本模块把它视为最低档并附 reason）。
  loader 缺失时退化到本地等价实现（独立部署防御，行为契约一致）。

规则链（按序执行）
------------------
1. type 无契约 → ``REJECTED``（reason="unregistered_type"）。
2. severity 归一后超过契约 ``max_severity`` → ``DOWNGRADED`` 到
   max_severity（reason="exceeds_contract_max"）。
3. response_context 提供 ``origin`` 且非 "application"，而归一后 severity
   ∈ {Critical, High} → 降一档（Critical→High→Medium，reason=
   "non_application_origin"；11-01 事故教训的机制化）。
4. 契约 ``required_evidence_keys`` 缺失 → 按契约 ``on_missing``
   （REJECT 或 DOWNGRADE 到 Low，reason="missing_evidence"）。

全部通过 → ``PASS``（finding 原样入账，severity 已归一）。
DOWNGRADED / REJECTED / MISSING_EVIDENCE 均带结构化 reason，供日志与
后续统计；UNKNOWN 档位会附 ``unknown_severity`` 说明。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Literal, Optional, Tuple

logger = logging.getLogger(__name__)

__all__ = [
    "FindingContract",
    "EmitResult",
    "CONTRACTS",
    "emit",
    "SEVERITY_RANK",
]

# ---------------------------------------------------------------- severity

SEVERITY_LEVELS: Tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Info")

SEVERITY_RANK: Dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
    "UNKNOWN": 4,
}

# note archived during the English-only comment cleanup; the original Chinese text is kept in the archive
SEVERITY_RANK_DOC = SEVERITY_LEVELS


def _fallback_canonical_severity(value: object) -> str:
    """loader.py 缺失时的等价回退实现（行为契约与 loader 一致）。

    键 = ``str(value or "").strip().upper()``；未识别返回 "UNKNOWN"。
    """
    try:
        key = str(value or "").strip().upper()
    except Exception:  # noqa: BLE001 - Normalization never throws exceptions
        return "UNKNOWN"
    canon = {
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
        "INFO": "Info",
        "INFORMATIONAL": "Info",
        "NONE": "Info",
        "UNKNOWN": "Info",
        "MODERATE": "Medium",
        "严重": "Critical",
        "高": "High",
        "中": "Medium",
        "低": "Low",
        "信息": "Info",
    }
    return canon.get(key, "UNKNOWN")


try:
    from vulnclaw.core.vulnspec.loader import canonical_severity as _canonical_severity
except ImportError:  # pragma: no cover - Independent deployment degradation
    _canonical_severity = _fallback_canonical_severity


# ---------------------------------------------------------------- contract


@dataclass(frozen=True)
class FindingContract:
    """单个 finding type 的发射契约。

    Attributes:
        type: finding type 字面量（引擎 draft 里的 ``type`` 键）。
        max_severity: 该 type 允许的最高档（标准五档 Title 形态）。
            draft 归一后 rank 超过它 ⇒ 降档到 max_severity。
        required_evidence_keys: draft 必须携带的证据键；缺省为空（不校验）。
        forbidden_if: 预留字段（本批未启用，保持空 tuple）。
        on_missing: 证据缺失时的处置——"REJECT" 或 "DOWNGRADE"
            （降档到 Low）。
    """

    type: str
    max_severity: str
    required_evidence_keys: Tuple[str, ...] = ()
    forbidden_if: Tuple[str, ...] = ()
    on_missing: str = "REJECT"


@dataclass
class EmitResult:
    """一次发射的判定结果。

    Attributes:
        status: PASS / DOWNGRADED / REJECTED / MISSING_EVIDENCE。
        reason: 结构化原因码（供日志与统计）；PASS 时为 ""。
        finding: 入账 finding（REJECTED 时为 None；其余为处理后的 dict）。
    """

    status: Literal["PASS", "DOWNGRADED", "REJECTED", "MISSING_EVIDENCE"]
    reason: str
    finding: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------- registry

def _c(t: str, sev: str, ev: Tuple[str, ...] = ("evidence",), missing: str = "REJECT") -> FindingContract:
    """CONTRACTS 条目紧凑构造器：默认要求 evidence 键、缺证据 REJECT。"""
    return FindingContract(
        type=t,
        max_severity=sev,
        required_evidence_keys=ev,
        on_missing=missing,
    )


def _build_contracts() -> Dict[str, FindingContract]:
    """按 http_engines.py 迁移涉及的 type 字面量逐条注册契约。

    max_severity 取引擎 draft 的 severity 字面量（契约 = 允许最高档，
    与现状对齐 ⇒ 迁移零行为增量）。闸门④ required_evidence_keys
    统一 ("evidence",)（勘察确认 20 个发射点 draft 全带 evidence）。
    """
    contracts: Dict[str, FindingContract] = {}

    def add(t: str, sev: str) -> None:
        contracts[t] = _c(t, sev)

    sh_missing = {
        "Strict-Transport-Security": ("High", True),
        "Content-Security-Policy": ("High", True),
        "X-Frame-Options": ("Medium", True),
        "X-Content-Type-Options": ("Medium", True),
        "Referrer-Policy": ("Medium", True),
        "Permissions-Policy": ("Low", True),  # Required=False, the contract is still registered (insurance)
        "X-XSS-Protection": ("Low", False),
        "Cache-Control": ("Medium", False),
        "Pragma": ("Low", False),
    }
    for header, (sev, _req) in sh_missing.items():
        add(f"缺少安全头: {header}", sev)
        add(f"建议添加安全头: {header}", "Low")

    # 2026-11-17: form-post chain contracts (stable type strings; the probe
    # kind lives in evidence, never in the type -- dynamic types break the gate)
    add("表单POST注入-疑似", "Medium")
    add("登录/注册SQL注入-疑似(行为差异)", "High")
    add("存储型XSS(表单POST回写)", "High")
    add("认证绕过(表单SQL注入)", "High")
    add("X-Content-Type-Options 配置错误", "Medium")
    add("Referrer-Policy 配置弱", "Low")
    add("Cache-Control 缺乏缓存控制", "Medium")

    add("HSTS 缺乏 max-age", "High")
    add("HSTS max-age 过短", "Medium")
    add("HSTS 缺乏 includeSubDomains", "Low")

    add("CSP 缺乏 default-src", "High")
    add("CSP 允许 unsafe-inline", "Medium")
    add("CSP 允许 unsafe-eval", "Medium")
    add("CSP default-src 过于宽泛", "Medium")

    add("X-Frame-Options 配置无效", "Medium")

    add("Cookie 缺乏 Secure 标志", "Medium")
    add("Cookie 缺乏 HttpOnly 标志", "Medium")
    add("Cookie 缺乏 SameSite 标志", "Low")
    add("服务器版本泄露", "Low")
    add("X-Powered-By 头泄露技术栈", "Low")
    for label in ("HTML 注释", "数据库用户名", "数据库密码", "API Key"):
        add(f"响应体包含敏感信息: {label}", "Medium")

    # ---- SecurityHeadersEngine: Comprehensive score (severity dynamic variable, contract takes the highest actual level) ----
    add("Security Headers 综合评分", "High")

    # ---- HostHeaderEngine ----
    add("Host 头反射", "High")
    add("Host 头注入-反射", "High")
    add("Host 头注入-重定向劫持", "High")
    add("Host 头缓存投毒（潜在）", "Medium")
    add("Host 头注入-密码重置劫持", "Critical")
    add("虚拟主机发现", "Info")

    # ---- OpenRedirectEngine ----
    for payload in ("//evil.com", "https://evil.com", "http://evil.com"):
        add(f"开放重定向(全局-{payload})", "Medium")

    _cp_headers = [
        "X-Forwarded-Host", "X-Forwarded-For", "X-Original-URL",
        "X-Rewrite-URL", "X-HTTP-Method-Override", "X-Forwarded-Scheme",
        "X-Real-IP", "X-Host", "X-Cache-Key", "X-Originating-IP",
        "X-Client-IP", "X-Forwarded-Proto",
    ]
    for h in _cp_headers:
        add(f"缓存投毒-头反射({h})", "High")
        add(f"缓存投毒-响应差异({h})", "Info")

    add("缓存策略未配置", "Low")
    add("缓存投毒风险（Cache-Control: public）", "Medium")
    add("缓存投毒风险（允许缓存）", "Medium")
    add("缓存键包含 Host（潜在缓存投毒）", "Low")
    add("缓存欺骗(Web Cache Deception)", "High")
    add("缓存键污染-参数反射(normal)", "Medium")
    add("缓存键污染-参数反射(evil)", "Medium")
    add("缓存键污染-可缓存参数", "High")

    # ---- R10: stored_param_chain / second_order_injection 迁移入闸 ----
    add("StoredXSS(GET-param chain)", "High")
    add("SQL二次注入(存储型)", "High")
    add("Second-order injection (stored quote breaks readback query)", "High")

    # ---- R16ax(2026-12-23): ua_gate_engine 迁移入闸（UA / Referer 门禁差异）----
    # 两族 draft 的 severity 均为 Medium、evidence 非空；契约与现状对齐（零行为增量）。
    add("UA 门禁差异", "Medium")
    add("Referer 门禁差异", "Medium")

    return contracts


# Type → Contract registry (the **sole authoritative** one emitted by the engine).
CONTRACTS: Dict[str, FindingContract] = _build_contracts()


# ---------------------------------------------------------------- emit


def emit(
    engine: str,
    draft: Dict[str, Any],
    response_context: Optional[Dict[str, Any]] = None,
) -> EmitResult:
    """引擎 finding 发射的唯一入口（纯函数，零网络零 LLM）。

    Args:
        engine: 引擎名（仅用于日志/统计标注，不参与判定）。
        draft: 引擎构造的 finding 草稿（dict，至少含 ``type`` / ``severity``）。
        response_context: 可选响应来源上下文（如 ``{"origin": "edge"}``）；
            提供 ``origin`` 且非 "application" 时触发闸门③。

    Returns:
        EmitResult：status / reason / finding。
    """
    if not isinstance(draft, dict):
        return EmitResult(status="REJECTED", reason="unregistered_type", finding=None)

    ftype = draft.get("type")
    if not isinstance(ftype, str) or not ftype:
        return EmitResult(status="REJECTED", reason="unregistered_type", finding=None)

    contract = CONTRACTS.get(ftype)
    if contract is None:
        # Gate ①: All unregistered types are rejected (preventing drift, preventing spelling drift, preventing 'bypassing the contract')
        return EmitResult(status="REJECTED", reason="unregistered_type", finding=None)

    finding = dict(draft)

    reasons: list[str] = []
    status: Literal["PASS", "DOWNGRADED", "REJECTED", "MISSING_EVIDENCE"] = "PASS"

    raw_sev = finding.get("severity")
    canon = _canonical_severity(raw_sev)
    unknown_note = ""
    if canon == "UNKNOWN":
        unknown_note = "unknown_severity"
        canon = "Info"

    max_rank = SEVERITY_RANK.get(contract.max_severity, 4)
    if SEVERITY_RANK[canon] < max_rank:
        canon = contract.max_severity
        reasons.append("exceeds_contract_max")
        if status == "PASS":
            status = "DOWNGRADED"

    finding["severity"] = canon
    if unknown_note:
        reasons.append(unknown_note)

    # ---- Gate ③: High-risk demotion from non-application sources (mechanized 11-01 incident mechanism) ----
    origin = None
    if isinstance(response_context, dict):
        origin = response_context.get("origin")
    if (
        origin is not None
        and origin != "application"
        and finding["severity"] in ("Critical", "High")
    ):
        idx = SEVERITY_RANK[finding["severity"]]
        finding["severity"] = SEVERITY_LEVELS[min(idx + 1, len(SEVERITY_LEVELS) - 1)]
        reasons.append("non_application_origin")
        if status == "PASS":
            status = "DOWNGRADED"

    missing = [k for k in contract.required_evidence_keys if not finding.get(k)]
    if missing:
        if str(contract.on_missing).upper() == "DOWNGRADE":
            finding["severity"] = "Low"
            reasons.append("missing_evidence")
            status = "MISSING_EVIDENCE"
        else:
            return EmitResult(
                status="REJECTED",
                reason="missing_evidence",
                finding=None,
            )

    if not reasons:
        return EmitResult(status="PASS", reason="", finding=finding)

    # Structured reason: reason codes are connected by pipeline, ensuring logs/statistics can be grep
    # (PASS but with unknown_severity also retains reason)
    return EmitResult(status=status, reason="|".join(reasons), finding=finding)
