# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/models.py
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Dependency direction: `finding_schema` does not import models (verified, no cyclic risk).
from vulnclaw.core.finding_schema import _EVIDENCE_TEXT_KEYS  # noqa: F401

try:
    from pydantic import BaseModel, HttpUrl  # noqa: F401 (Availability probe)
except ImportError:
    from pydantic import BaseModel


class WebAsset(BaseModel):
    url: str  # Changed to `str` to avoid URL parsing failure
    status: int = 0
    title: str = ""
    content_type: str = ""
    content_length: int = 0
    technologies: List[str] = []
    ip: Optional[str] = None


class VulnerabilityStrict(BaseModel):
    target: str
    type: str
    risk: str
    url: str
    detail: str = ""
    payload: str = ""
    evidence: str = ""
    confidence: float = 0.0
    ai_analysis: str = ""
    cve_ids: List[str] = []
    cvss_score: float = 0.0


class ScanContextModel(BaseModel):
    domain: str
    subdomains: List[str] = []
    alive_assets: List[WebAsset] = []
    open_ports: List[int] = []
    tech_stack: Dict[str, List[str]] = {}
    has_cookie: bool = False
    scan_mode: str = "deep"


@dataclass
class Vulnerability:
    target: str
    type: str
    risk: str
    url: str
    detail: str = ""
    payload: str = ""
    evidence: str = ""
    confidence: float = 0.0
    ai_analysis: str = ""
    ai_recommendation: str = ""
    cve_ids: List[str] = field(default_factory=list)
    cvss_score: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self):
        result = {}
        for k, v in self.__dict__.items():
            if not k.startswith("_"):
                if isinstance(v, datetime):
                    result[k] = v.isoformat()
                elif isinstance(v, (list, dict)):
                    result[k] = v
                else:
                    result[k] = v
        return result


# ============================================================
#         verified / reproduced / oob_success）
# ============================================================
#
# `vulnclaw.core.finding_schema` single true source import** (see import section at the top of the file, including why it is necessary)
_VERIFY_SIGNAL_KEYS = (
    "exploited", "exploit_verified",
    "cross_confirmed", "cross_tool_confirmed", "probe_confirmed",
    "oob_confirmed", "oob_callback", "collaborator_callback",
    "technical_confirmed", "browser_verified",
)
_REPRO_SIGNAL_KEYS = (
    "exploited", "exploit_verified", "exploit_reproduced",
    "revalidated", "probe_confirmed",
    # :1087-1089 / :1577、web_file_engines:311、input_content_engines:372、
    # `sql_error_phrases` is a list (error phrases hit is considered as reproduction evidence).
    "lfi_verified", "ab_verified", "reflection_verified",
    "digit_skeleton_verified", "time_verified", "context_verified",
    "calc_verified", "upload_verified", "deser_confirmed",
    "rce_confirmed", "browser_verified", "sql_error_phrases",
)

#: Must be word-for-word identical (consistency assertion in tests/test_evidence_schema_consistency.py).
#: oob_dns / oob_ssrf / oob_http) must not be deemed as confirmed OOB (see)
#: docs/records/incidents/2026-09-20-oob-pending-not-verified.md）。
_OOB_CONFIRMED_METHODS: Tuple[str, ...] = (
    "oob_callback", "oob_engine_confirmed", "collaborator_callback",
)


def _evidence_text(f: dict) -> str:
    """取 finding 的响应证据原文（多个字段通配，返回首个非空文本）。"""
    for k in _EVIDENCE_TEXT_KEYS:
        v = f.get(k)
        if isinstance(v, (list, dict)):
            v = str(v)
        if str(v or "").strip():
            return str(v)
    return ""


def apply_evidence_schema(f: dict) -> dict:
    """把引擎/验证层的异构证据信号归一为五档规范布尔字段（就地改写）。

    字段语义（全报告格式共用，勿在别处自行重新定义）：
      rule_hit          规则命中：本地规则/引擎特征规则确认；
      response_evidence 响应证据：evidence/proof/response_preview 等存在非空文本；
      verified          验证成功：验证层背书（exploited/cross/oob/probe/规则/
                                   verdict=confirm|likely/ai_verdict=真实漏洞）；
      reproduced        复现成功：独立重打或 OOB 回调实锤（exploited/exploit_*
                                   /revalidated/probe_confirmed/blind_repro=confirmed）；
      oob_success       带外回调成功：collaborator/OOB 通道实锤。
    """
    rule_hit = bool(f.get("rule_hit")) or "local_rule" in str(
        f.get("verification_method") or ""
    )
    oob_success = bool(
        f.get("oob_confirmed")
        or f.get("oob_callback")
        or f.get("collaborator_callback")
        or str(f.get("verification_method") or "") in _OOB_CONFIRMED_METHODS
    )
    _oe = f.get("oob_evidence")
    if isinstance(_oe, dict) and (str(_oe.get("ts") or "").strip() or str(_oe.get("detail") or "").strip()):
        oob_success = True
    verified = bool(
        oob_success
        or rule_hit
        or any(f.get(k) for k in _VERIFY_SIGNAL_KEYS)
        or str(f.get("blind_repro")) == "confirmed"
        or str(f.get("verdict")) in ("confirm", "likely")
        or "真实漏洞" in str(f.get("ai_verdict") or "")
    )
    reproduced = bool(
        oob_success
        or any(f.get(k) for k in _REPRO_SIGNAL_KEYS)
        or str(f.get("blind_repro")) == "confirmed"
    )
    # (Recheck proof that the target has no callback, it is a false positive). Semantics: Pending confirmation = evidence not yet in place, no downstream derivation is allowed
    _oob_pending = bool(f.get("oob_pending") or f.get("oob_waiting"))
    if _oob_pending and not oob_success:
        verified = False
        reproduced = False
        # An injected-but-unconfirmed blind probe is a REVIEW TASK, never a finding.
        # Live 2026-11-17 evidence: 6 x "SSRF-OOB盲打待确认" landed as Medium in a
        # finished report with zero Interactsh callbacks, drowning the 1 real High.
        # The verdict keeps the late-confirmation path alive (orchestrator
        # _confirm_oob_pending still finds it by oob_pending) while the report
        # renders it under 待人工复核 instead of 漏洞.
        # Force the verdict regardless of what the producer wrote: a row that
        # advertises itself as suspicious is still unconfirmed, and the report must
        # render it under 待人工复核 instead of 漏洞.
        f["verdict"] = "pending_review"
        f["needs_manual"] = True
    # In the absence of any native signals, it must not be topped as verified by AI verbiage**: The cause is the pure diff branch output of the CRLF engine
    _type = str(f.get("type") or "")
    _suspicious = ("疑似" in _type) or ("suspected" in _type.lower())
    _native_signal = bool(
        oob_success or rule_hit
        or any(f.get(k) for k in _VERIFY_SIGNAL_KEYS)
        or any(f.get(k) for k in _REPRO_SIGNAL_KEYS)
        or str(f.get("blind_repro")) == "confirmed"
    )
    if _suspicious and not _native_signal:
        verified = False
        reproduced = False
    f["response_evidence"] = bool(_evidence_text(f))
    if not f.get("rule_hit"):
        f["rule_hit"] = rule_hit
    f["verified"] = bool(verified)
    f["reproduced"] = bool(reproduced)
    f["oob_success"] = bool(oob_success)
    return f


__all__ = [
    'WebAsset',
    'VulnerabilityStrict',
    'ScanContextModel',
    'Vulnerability',
    'apply_evidence_schema',
]
