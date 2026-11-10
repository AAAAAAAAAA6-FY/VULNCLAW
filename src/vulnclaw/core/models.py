# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/models.py
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# 2026-10-05：**证据文本键改为从 finding_schema 单一真源导入**（铁律12：同一语义 ≥2 套
#   实现 ⇒ 只修第一处＝假闭环）。此前本模块自带一份 6 键元组，而 finding_schema.py:164
#   是 7 键（多 "response"）⇒ 仅带 `response=` 的 finding（如 core/interop.py:394
#   `UnifiedFinding.response: str` 经 :453 导出、modules/vuln_scanner/verify_ai.py:245
#   的响应文本）在两套口径下判定相反：schema 认定有响应证据，本模块认定无。
#   依赖方向：finding_schema 不 import models（已核，无循环风险）。
#   放在导入区而非常量定义处：E402（import 不在顶部）会被 ruff 拦。
from vulnclaw.core.finding_schema import _EVIDENCE_TEXT_KEYS  # noqa: F401

try:
    from pydantic import BaseModel, HttpUrl  # noqa: F401  (可用性探测)
except ImportError:
    from pydantic import BaseModel


class WebAsset(BaseModel):
    url: str  # 改为 str 避免 URL 解析失败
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
# G 组: finding 证据五档规范（rule_hit / response_evidence /
#         verified / reproduced / oob_success）
# ============================================================
# 所有报告格式（HTML / Markdown / SARIF / 网关 SARIF）与统计
# （benchmark / dataset_metrics）统一消费这里产出的布尔语义，
# 避免各处各自解读 `exploit_verified` 等异构引擎字段导致口径漂移。
#
# 注：`_EVIDENCE_TEXT_KEYS` 已不在此处定义 —— 2026-10-05 起**从
# `vulnclaw.core.finding_schema` 单一真源导入**（见文件顶部导入区，含为何必须
# 单一真源而非两边各补一个 `response` 键的完整理由）。
# 验证/复现落锤信号（引擎与验证层异构字段的规范映射）
_VERIFY_SIGNAL_KEYS = (
    "exploited", "exploit_verified",
    "cross_confirmed", "cross_tool_confirmed", "probe_confirmed",
    "oob_confirmed", "oob_callback", "collaborator_callback",
    "technical_confirmed", "browser_verified",
)
_REPRO_SIGNAL_KEYS = (
    "exploited", "exploit_verified", "exploit_reproduced",
    "revalidated", "probe_confirmed",
    # 2026-11-05（复现率 0% 翻案·桥2）：引擎自证键——引擎在 mock/实弹里
    # 用差分/时间/上下文/上传/反序列化等判据自证的布尔键（web_injection_engines
    # :1087-1089 / :1577、web_file_engines:311、input_content_engines:372、
    # deserialization:338）此前不在复现信号里 ⇒ benchmark/生产链路恒 0%。
    # sql_error_phrases 是 list（报错短语命中即视为复现证据）。
    "lfi_verified", "ab_verified", "reflection_verified",
    "digit_skeleton_verified", "time_verified", "context_verified",
    "calc_verified", "upload_verified", "deser_confirmed",
    "rce_confirmed", "browser_verified", "sql_error_phrases",
)

#: OOB 实锤 verification_method 白名单（**精确匹配**）。与 core.finding_schema._OOB_CONFIRMED_METHODS
#: 必须逐字一致（一致性断言见 tests/test_evidence_schema_consistency.py）。
#: 否定/待定措辞（oob_no_callback / oob_pending / oob_timeout / oob_none / oob_waiting /
#: oob_dns / oob_ssrf / oob_http）不得被判成 OOB 实锤（见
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
    # 见 docs/records/incidents/2026-09-20-oob-pending-not-verified.md —— **OOB 待确认**
    # （已注入、未回调）绝不等于"已验证/已复现"：起因是一条
    # `oob_pending=True / oob_success=False / confidence=low` 的 SSRF 盲打 finding，
    # 因下游把 `verdict` 写成 confirm、`ai_verdict` 写成"真实漏洞"被判成 verified=True
    # （复核证明目标零回调，是误报）。语义：待确认 = 证据尚未到位，任何下游派生都不得
    # 把它升级为验证/复现成功。
    _oob_pending = bool(f.get("oob_pending") or f.get("oob_waiting"))
    if _oob_pending and not oob_success:
        verified = False
        reproduced = False
    # 见 docs/records/incidents/2026-09-20-oob-pending-not-verified.md —— **"疑似"型 finding
    # 在无任何原生信号时不得被 AI 措辞顶成 verified**：起因是 CRLF 引擎的纯 diff 分支产出
    # `CRLF注入-疑似(基础CRLF)`（diff_ratio 0.986 —— 加个怪参数后整页都变了，与被测漏洞
    # 无关），verify 阶段却写成 ai_verdict=真实漏洞 / verdict=confirm ⇒ verified=True 混进
    # "已验证"口径（人工复核为误报）。语义：疑似 = 证据不足；措辞不能替代原生信号。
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
    # rule_hit 已是引擎/网关的字符串命中介质（如 local_rule:sql_error）时保原值，
    # 仅缺失时写入规范布尔——truthiness 语义一致且不丢可读信息。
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
