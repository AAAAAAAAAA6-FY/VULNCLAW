# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""独立裁决工作台（Independent Adjudication Workbench）。

存在理由（两个顶级复核模型给出的**同一处**缺口）
------------------------------------------------
Astra 原话：
    "Commission **independent adjudication** of all high-consequence cases, the five
     confirmations, and a stratified sample of the remainder. **Measure reviewer
     agreement, confirmed unique issues, unsupported severity assignments, and the
     causes of indeterminacy.** This step is **falsified as a useful evaluation
     foundation if reviewers cannot reconstruct cases from the recorded evidence.**"
Opus 原话：
    "Report precision and **resolution coverage** together... A low false-positive rate
     achieved by leaving everything unresolved does not qualify."

⇒ 本模块把这两句话变成**可运行的三件事**：

  1. build_evidence_package —— 把一条 finding 摊成**自解释证据包**：复核者**不查原始
     报告**就能重建 case，同时如实列出 missing（缺哪些重建要素）。这正是 Astra 的
     falsifier：**若 reviewer 无法据记录的证据重建 case，本步作废**。故本模块的第一
     价值不是"再判一次"，而是**暴露证据缺口**。
  2. record_adjudication / adjudication_report —— 记录**人工/独立复核者**的裁决并聚合出
     Astra 要的四个量（reviewer agreement、confirmed unique issues、unsupported
     severity、indeterminacy 原因）+ Opus 要的 resolution coverage。
  3. cases_needing_adjudication —— 待裁决清单：**全部 high-consequence** + 按
     severity x verdict **分层抽样**的余量（低危/信息级**必须**入样，否则 precision 的
     分母只覆盖高危，抽样偏差会把指标做成自证）。

三条设计红线（违反即失去工具价值）
----------------------------------
1. **本模块绝不产出裁决**。ADJUDICATION_VERDICTS 里刻意**没有** auto_* 一类的机器结论；
   模块内**不存在任何**"按规则猜一个 verdict"的代码路径。裁决只能由 record_adjudication
   从**人/独立复核者**写入，且 reviewer **强制非空**——无署名的裁决无法计算一致性，
   等同噪声。
2. **只搬运、不推断**。证据包只从 finding 的**已记录字段**取值：绝不解析 URL 去补
   parameter、绝不从 payload 猜 PoC、绝不把相似文本当 baseline comparison。
   因此 missing 反映的是**记录的真实缺口**，而不是本模块补全后的假象。
   （唯一例外：结构化字段 dict/list 会被序列化成文本搬运，因为那是**已记录**内容；
   布尔型如 response_evidence=True **不算**证据文本，只算一个标志位。）
3. **全 fail-open**。三个公开函数吞掉一切异常并返回部分结果（空包 / 空报告 / 空清单）：
   复核链路的异常绝不允许打断扫描主流程，也不允许让"聚合失败"看起来像"没有裁决"。
   record_adjudication 只在**业务校验失败**（无署名 / 非法 verdict / 空 case_id）时返回
   {"ok": False, ...}，其余异常一律记为 internal_error 并返回 ok: False。

落地形态：**append-only JSONL**（默认 _runtime_cache/audit/adjudications.jsonl）。
同一 case_id 被多个 reviewer 各判一次时**全部保留**（绝不覆盖）——不保留全部就算不出
agreement；覆盖写就等于把分歧抹平。
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vulnclaw.core.finding_schema import (
    EXECUTION_DEPTH_STATIC,
    normalize_execution_depth,
)
from vulnclaw.paths import RUNTIME_DIR

__all__ = [
    "ADJUDICATION_VERDICTS",
    "RECONSTRUCTABILITY_FIELDS",
    "CRITICAL_RECONSTRUCTABILITY_FIELDS",
    "DEFAULT_ADJUDICATIONS_PATH",
    "SOURCE_ORIGINS",
    "SOURCE_ORIGIN_INTERNAL",
    "SOURCE_ORIGIN_EXTERNAL",
    "EXTERNAL_AGENT_PROVENANCE_KEY",
    "EXTERNAL_FIELD_MAP",
    # Execute deep access control (evidence hardness; deliberately **not** in RECONSTRUCTABILITY_FIELDS)
    "EXECUTION_DEPTH_GATE_SEVERITY_MIN",
    "WEAK_EXECUTION_DEPTHS",
    "DOWNGRADED_VERDICT_LABEL",
    "build_evidence_package",
    "record_adjudication",
    "adjudication_report",
    "cases_needing_adjudication",
    "resolve_source_origin",
    "split_by_source_origin",
    "import_external_finding",
]

# ============================================================
# ============================================================

#: Enumerated decision conclusion. Deliberately **without** auto_***: Machines must not replace independent reviewers' conclusions.
ADJUDICATION_VERDICTS: Tuple[str, ...] = (
    "confirmed",
    "rejected",
    "indeterminate",
    "insufficient_evidence",
)

#:
#:
#:
#: Unauthorized access is fundamentally a comparison: A single request "returning data" does not prove unauthorized access, it must be proven with both.
#:
RECONSTRUCTABILITY_FIELDS: Tuple[str, ...] = (
    "url",
    "type",
    "parameter",
    "payload_or_poc",
    "observed_evidence",
    "baseline_comparison",
    "reproduce_command",
    "reflection_location",
    "cross_identity_evidence",
)

CRITICAL_RECONSTRUCTABILITY_FIELDS: Tuple[str, ...] = (
    "url",
    "type",
    "observed_evidence",
)

# ============================================================
# Execute deep access control (execution_depth gate) - 'Evidence complete' ≠ 'Evidence hard'
# ============================================================
#: The minimum severity of access control: Triggered by Medium and above (Low/Info is unaffected, to avoid noise).
EXECUTION_DEPTH_GATE_SEVERITY_MIN = "Medium"

WEAK_EXECUTION_DEPTHS: Tuple[str, ...] = (EXECUTION_DEPTH_STATIC, "mock")

#: Mark after access control downgrade. **Not** a member of ADJUDICATION_VERDICTS - the original of the reviewer.
DOWNGRADED_VERDICT_LABEL = "suspected"

_WHY_DOWNGRADED_TEMPLATE = (
    "证据未在实际执行层取得（execution_depth={depth}，severity={severity}）："
    "该结论的证据只来自{weak_desc}，未在隔离沙箱或真实目标上实际执行取得，故 Medium 及以上降级为 suspected"
)
_WEAK_DESC = {
    EXECUTION_DEPTH_STATIC: "纯静态/模板匹配（无任何执行痕迹）",
    "mock": "替身/离线推演（非真实执行）",
}


def _resolve_execution_depth(
    execution_depth: Any = None,
    finding: Optional[Dict[str, Any]] = None,
) -> str:
    """取 execution_depth：显式参数优先，其次 finding 字段，再缺省一律 static。

    fail-safe：**没记录就按最弱处理**（绝不因缺记录而抬高结论）。
    """
    raw = execution_depth
    if raw is None and isinstance(finding, dict):
        raw = finding.get("execution_depth")
    return normalize_execution_depth(raw)


def _execution_depth_gate(verdict: Any, severity: Any, execution_depth: Any) -> dict:
    """Med+ 且证据硬度 ∈ {static, mock} ⇒ 降级为 suspected。

    只返回**降级标记 + 理由**，绝不改写 reviewer 原始 verdict（模块红线①）。
    Low/Info 不触发（避免把低危条目全染成 suspected 而成噪音）。
    """
    depth = normalize_execution_depth(execution_depth)
    sev = _norm_severity(severity)
    vd_text = str(verdict or "")
    med_plus = (
        _severity_rank(sev) >= _severity_rank(EXECUTION_DEPTH_GATE_SEVERITY_MIN)
    )
    downgrade = bool(med_plus and depth in WEAK_EXECUTION_DEPTHS)
    if not downgrade:
        return {
            "downgraded": False,
            "execution_depth": depth,
            "why_downgraded": "",
            "downgraded_from": vd_text,
            "effective_verdict": vd_text,
        }
    return {
        "downgraded": True,
        "execution_depth": depth,
        "why_downgraded": _WHY_DOWNGRADED_TEMPLATE.format(
            depth=depth,
            severity=sev,
            weak_desc=_WEAK_DESC.get(depth, _WEAK_DESC[EXECUTION_DEPTH_STATIC]),
        ),
        "downgraded_from": vd_text,
        "effective_verdict": DOWNGRADED_VERDICT_LABEL,
    }

#:
#:
#:
#: SSTI (template injection is also 'rendered echo'). Reverse exclusion: SQLi proves itself through error reporting and boolean difference.
_FIELD_APPLICABILITY: Dict[str, Tuple[str, ...]] = {
    "reflection_location": (
        "xss", "cross site scripting", "跨站脚本", "跨站", "反射型", "反射",
        "open redirect", "redirect", "重定向",
        "crlf", "response splitting", "响应拆分", "header injection", "响应头注入",
        "html injection", "html注入", "html 注入", "template injection", "ssti",
    ),
    "cross_identity_evidence": (
        "idor", "bola", "bfla", "越权", "水平越权", "垂直越权",
        "authz", "authorization", "access control", "访问控制",
        "unauthorized", "未授权",
    ),
    "parameter": (
        "sql", "nosql", "ldap", "inject", "注入", "ssti", "模板注入",
        "xss", "reflected", "反射", "dom",
        "redirect", "重定向", "ssrf", "xxe", "lfi", "rfi", "文件读取", "文件包含",
        "路径遍历", "目录遍历", "traversal", "upload", "上传", "rce", "command",
        # Unauthorized access/object level: REST path object ID is also a 'parameter' (review replay must know which ID to change).
        "idor", "bola", "越权", "object level",
        "sms", "短信", "otp", "验证码", "captcha", "password reset", "密码重置",
        "parameter",
    ),
}

_FIELD_INAPPLICABILITY: Dict[str, Tuple[str, ...]] = {
    "parameter": (
        "安全头", "security headers", "综合评分", "strict transport", "hsts",
        "content security policy", "x-frame", "content-type-options",
        "referrer-policy", "permissions-policy", "x-xss-protection",
        "cache-control", "pragma", "明文传输", "缺少 hsts",
        "缓存策略", "cacheable", "缓存欺骗", "缓存键包含",
        "clickjacking", "frameable", "cors", "跨域", "max-age",
        "信息泄露", "日志文件", "配置文件", "环境变量泄露", "敏感信息泄露",
        "源码", "source code", "email addresses", "js miner", "subdomains",
        "hidden http", "content type", "referer-dependent",
        "cross-domain", "cross-domain script",
        "cookie manipulation",
        "cross-origin resource sharing",
        "graphql endpoint", "端点发现", "endpoint discovered", "endpoint found",
        "websocket", "spf", "dnssec", "dns_", "重绑定", "rebinding", "tls", "ssl",
        "cookie 标志", "cookie security", "cookie 属性",
    ),
}

DEFAULT_ADJUDICATIONS_PATH: Path = RUNTIME_DIR / "audit" / "adjudications.jsonl"

# ============================================================
# ============================================================
# WHY this layer is necessary (otherwise CP / ECR indicators are polluted by external output):
# ⇒ The output party is the **attribute** of the finding, it must be readable and groupable in the evidence package for indicators to be calculated by group.
#
# · external —— Output from external agents (must include provenance key, see below);
# Default is internal, not external: all calling points (reporting line / metric script /
# historical findings) do not have tags. Changing to default external would misjudge historical data.
SOURCE_ORIGIN_INTERNAL = "internal"
SOURCE_ORIGIN_EXTERNAL = "external_agent"
SOURCE_ORIGINS: Tuple[str, ...] = (SOURCE_ORIGIN_INTERNAL, SOURCE_ORIGIN_EXTERNAL)

EXTERNAL_AGENT_PROVENANCE_KEY = "external_agent_provenance"

#: Relationship with _FIELD_ALIASES: This is 'how the external world calls it', that is 'how we call it historically'.
#: It will not be treated as a historical alias of our own semantics (see import_external_finding's staged two-part style).
#:
#:
EXTERNAL_FIELD_MAP: Dict[str, Tuple[str, ...]] = {
    "url": ("url", "target", "target_url", "host", "endpoint", "affected_url", "location"),
    "type": ("vuln_type", "vulnerability_type", "vulnerability", "type",
             "finding_type", "issue_type", "check", "rule"),
    "parameter": ("parameter", "param", "params", "injection_point", "input", "argument"),
    "payload_or_poc": ("payload", "poc", "proof_of_concept", "exploit", "request",
                       "http_request", "attack_vector"),
    "observed_evidence": ("evidence", "observed", "observation", "response",
                          "response_body", "response_snippet", "output", "details",
                          "evidence_text", "observed_evidence"),
    "baseline_comparison": ("baseline", "baseline_comparison", "control", "comparison",
                            "diff", "expected_vs_actual"),
    "reproduce_command": ("reproduce", "reproduce_command", "curl", "curl_command",
                          "replay", "reproduction", "steps_to_reproduce"),
    "severity": ("severity", "risk", "severity_level", "cvss_severity"),
    "confidence": ("confidence", "confidence_score", "score", "likelihood"),
    "agent_name": ("agent", "agent_name", "source_agent", "tool", "tool_name", "model"),
    "aux_text": ("title", "name", "category", "claim", "description", "summary",
                 "impact", "detail", "rationale"),
}

#: The importer does NOT mark as external —— otherwise any external JSON could be polluted by forged declarations.
_EXTERNAL_ORIGIN_DECLARATION_KEYS: Tuple[str, ...] = ("source_origin", "producer", "origin")

_SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}
_SEVERITY_CANON: Dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

# Field alias table: Only transfers recorded fields, no inference. (Order is priority)
_FIELD_ALIASES: Dict[str, Tuple[str, ...]] = {
    "url": ("url", "target_url", "target", "endpoint", "uri", "host", "location"),
    "type": ("type", "vuln_type", "vulnerability_type", "name", "title", "category", "check", "rule"),
    "parameter": ("parameter", "param", "parameters", "args", "argument", "injection_point", "query_param", "point"),
    "payload_or_poc": ("payload_or_poc", "payload", "payloads", "poc", "poc_file", "poc_path", "poc_sha256", "exploit", "reproduction"),
    "observed_evidence": ("observed_evidence", "evidence", "evidence_text", "response_snippet",
                          "evidence_chain", "response_body", "raw"),
    "baseline_comparison": ("baseline_comparison", "baseline", "baseline_response", "baseline_evidence",
                            "comparison", "diff", "delta", "control_comparison"),
    "reproduce_command": ("reproduce_command", "reproduce_cmd", "repro_cmd", "reproduction_command",
                          "curl_command", "replay_command"),
}

_NESTED_URL_PATHS: Tuple[Tuple[str, str], ...] = (
    ("reproduction", "url"),
    ("reproduction", "request_url"),
    ("chain_info", "url"),
    ("context", "url"),
)

_MISSING_TOP_N = 10


# ============================================================
# ============================================================

def _as_text(value: Any) -> str:
    """把**已记录**的值搬成文本。空 / 布尔 / 无法序列化的对象 ⇒ ""（视为缺失）。

    布尔**刻意不转文本**：response_evidence=True 是"报告宣称有响应证据"的标志位，
    不是证据本身；把它当证据会直接污染 Astra 的 falsifier 判定。
    """
    try:
        if value is None or isinstance(value, bool):
            return ""
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, (list, tuple)):
            parts = [_as_text(v) for v in value]
            return "\n".join(p for p in parts if p)
        if isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        return str(value).strip()
    except Exception:  # noqa: BLE001 - T15: Transfer layer exceptions must not be uploaded
        return ""


def _norm_severity(value: Any) -> str:
    try:
        key = str(value or "").strip().lower()
        return _SEVERITY_CANON.get(key, "Info")
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        return "Info"


def _severity_rank(value: Any) -> int:
    try:
        return _SEVERITY_RANK.get(_norm_severity(value).lower(), 0)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        return 0


def _norm_verdict(value: Any) -> str:
    try:
        return str(value or "").strip().lower()
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        return ""


def _case_id_for(finding: Dict[str, Any]) -> str:
    """稳定 case_id：优先用已记录的显式 id，否则由 (url|target|type|parameter) 摘要派生。

    稳定性是硬要求：两个 reviewer 拿到**同一条** finding 必须算出**同一个** case_id，
    否则 agreement 永远算成"每案各一人"。
    """
    for key in ("case_id", "finding_id", "finding_uid", "id"):
        val = finding.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
            return str(val).strip()
    seed = "|".join(_as_text(finding.get(k)) for k in ("url", "target", "type", "parameter"))
    return "case_" + hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:16]


def _resolve_field(finding: Dict[str, Any], field: str,
                    staged_keys: Optional[Dict[str, Any]] = None) -> str:
    """按别名表取**已记录**的值。

    staged_keys（2026-10-18，外部 agent 入站桥专用）：当调用方传入本参数时，
    **只读这一份 dict**，完全不走内部 _FIELD_ALIASES / 嵌套回填。

    WHY 需要它（两段式归一，而不是给外部字段直接灌进 _FIELD_ALIASES）：
      外部 agent 的 JSON 字段名与外部世界同名（"evidence" / "title" / "command"），
      而 _FIELD_ALIASES 里的同名键是**我方历史报告**的语义。若把外部键直接并进别名表，
      一条外部产出里随手写的 "title" 就会被当成本方 finding 的 type、"command" 会被
      当成 reproduce_command —— 外部产出由此**冒充**内部字段，污染 source 标记之外的
      一切统计（且没有任何地方能看出它是外部的）。
      ⇒ 外部键先在 EXTERNAL_FIELD_MAP 下归一成 canonical 名（见 import_external_finding），
      再以 staged_keys 进入本函数：外部语义与我方语义**永不共用同一个键名空间**。
    """
    source: Dict[str, Any] = staged_keys if isinstance(staged_keys, dict) else finding
    aliases = ((field,) if isinstance(staged_keys, dict) else _FIELD_ALIASES.get(field, (field,)))
    for alias in aliases:
        if alias in source:
            text = _as_text(source.get(alias))
            if text:
                return text
    if field == "url" and not isinstance(staged_keys, dict):
        for outer, inner in _NESTED_URL_PATHS:
            sub = finding.get(outer)
            if isinstance(sub, dict) and sub.get(inner):
                text = _as_text(sub.get(inner))
                if text:
                    return text
    return ""


def _applicable_reconstructability_fields(type_text: Any) -> List[str]:
    """按检测类型给出**适用**的重建字段 —— `missing` 只在这些字段上计算。

    为什么需要它：missing 的用途是"告诉采集侧该补什么"。把反射型 / 越权型的专属
    字段无条件算进每一条 finding 的 missing，等于让所有 SQLi / RCE / 信息泄露永久
    挂着两个永远补不上的缺口（它们**不该有**那两项），真信号被噪音淹没。

    规则（依据见 _FIELD_APPLICABILITY 的注释，本函数只做机械匹配、**不推断**任何值）：
      · type_text 为空（类型未知；含非 dict 输入、type 缺失/为空）⇒ **fail-open**：
        返回全部 RECONSTRUCTABILITY_FIELDS，绝不因为"判不出类型"就少报缺口；
      · 否则：本表没有的字段（通用项）恒适用；表里的字段仅在 type_text
        命中其关键词时适用（命中 = 从宽口径，宁可多报不误以为是齐备）。
      · **黑名单优先**（2026-10-18，_FIELD_INAPPLICABILITY）：类型名**字面命中**
        白名单关键词、但语义明确无该字段语义的（如 "建议添加安全头:
        X-XSS-Protection" 字面含 "xss"、实为响应头缺失），先被黑名单排除 ——
        白名单管"谁该有"，黑名单管"字面像但确实不该有"。
      · 判定只吃 evidence 里**已记录**的 type 文本，绝不从别的字段反推类型。

    注：判定输入就是证据包自己报出的 `evidence["type"]`（同一别名解析口径），所以
    复核者看到的 type 与"为什么这项没进 missing"永远自洽。可 monkeypatch
    `_FIELD_APPLICABILITY` 做反证（表清空 ⇒ 退化为旧的"无条件全量"行为）。
    """
    try:
        if not type_text:
            return list(RECONSTRUCTABILITY_FIELDS)
        low = str(type_text).lower()
        out: List[str] = []
        for field in RECONSTRUCTABILITY_FIELDS:
            inapplicable = _FIELD_INAPPLICABILITY.get(field)
            if inapplicable and any(k in low for k in inapplicable):
                continue
            keywords = _FIELD_APPLICABILITY.get(field)
            if not keywords:
                out.append(field)
            elif any(k in low for k in keywords):
                out.append(field)
        return out
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        return list(RECONSTRUCTABILITY_FIELDS)


def resolve_source_origin(finding: Any) -> str:
    """读 finding 上的**产出方标记**：external_agent / internal。绝不启发式推断。

    唯一判据是 provenance 键（EXTERNAL_AGENT_PROVENANCE_KEY）里 self-described 的
    origin 字段。没有该键 ⇒ internal（我方引擎产出的默认档）。

    WHY 不能靠 source / engine 文本猜：
      CP / ECR 的分组是**统计口径**。若按 "source" 字符串做子串匹配（"agent" in source），
      一条我方引擎的 source="react_agent" / "remote_agent"（真实存在，见
      ai/dispatcher.py:1414/1474）会被误判成外部产出 —— 我方 AI Agent 的产出被
      踢出内部指标，分母凭空少一块。故只认**显式写入的 provenance**。
    """
    try:
        if not isinstance(finding, dict):
            return SOURCE_ORIGIN_INTERNAL
        prov = finding.get(EXTERNAL_AGENT_PROVENANCE_KEY)
        if isinstance(prov, dict):
            origin = str(prov.get("source_origin") or "").strip().lower()
            if origin == SOURCE_ORIGIN_EXTERNAL:
                return SOURCE_ORIGIN_EXTERNAL
        return SOURCE_ORIGIN_INTERNAL
    except Exception:  # noqa: BLE001 - Mark read failure → Most conservative internal file (never misjudge in reverse)
        return SOURCE_ORIGIN_INTERNAL


def split_by_source_origin(findings: Sequence[Any]) -> Dict[str, List[Dict[str, Any]]]:
    """按产出方把 finding 分成三组：internal / external_agent / unknown。

    用途（**这是 CP / ECR 不被污染的唯一机制**）：指标脚本必须**分组**算，
    而不是把外部产出并进同一个分母。本函数只是分组器，**不改任何 finding**、
    也不重算证据包 —— 可重建性仍由 build_evidence_package 权威给出。

    - unknown 组 = 输入里**不是 dict** 的元素（伪造/坏数据）。刻意单列而不是并进
      internal：把无法解析的东西算成我方产出，等于让垃圾数据进入我方分母。
    - fail-open：任何异常返回**已分组的部分**（最坏为空三组），绝不抛。
    """
    out: Dict[str, List[Dict[str, Any]]] = {
        SOURCE_ORIGIN_INTERNAL: [],
        SOURCE_ORIGIN_EXTERNAL: [],
        "unknown": [],
    }
    try:
        for item in (findings or []):
            if not isinstance(item, dict):
                out["unknown"].append(item)  # type: ignore[arg-type]
                continue
            out[resolve_source_origin(item)].append(item)
        return out
    except Exception:  # noqa: BLE001 - Fault-tolerant path, single point exception must not interrupt main process
        return out


def _target_path(path: Any) -> Path:
    if path is None:
        return Path(DEFAULT_ADJUDICATIONS_PATH)
    return Path(path)


def _iter_records(path: Path) -> Tuple[List[Dict[str, Any]], int]:
    """读 JSONL：坏行**跳过并计数**，绝不抛（聚合口径必须可见"读不了几行"）。"""
    records: List[Dict[str, Any]] = []
    malformed = 0
    if not path.exists():
        return records, malformed
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001 - Bad line skipped, does not interrupt aggregation
                malformed += 1
                continue
            if isinstance(obj, dict) and obj.get("case_id"):
                records.append(obj)
            else:
                malformed += 1
    return records, malformed


# ============================================================
# ============================================================

def build_evidence_package(finding: dict, *, staged_keys: Optional[Dict[str, Any]] = None) -> dict:
    """把一条 finding 展开成**自解释**的证据包（供复核者不查原始报告就能重建 case）。

    返回 {"case_id","claim","evidence":{...},"missing":[...],"reconstructable":bool}
    （另附 context / why_not_reconstructable / applicable_fields / source_origin /
    external_agent_provenance 五个**附加**视图，不改动上述契约键）。

    staged_keys（2026-10-18，外部 agent 入站桥）：给出**已归一**的外部字段 dict 时，
    重建字段只从它取值（不走 _FIELD_ALIASES，理由见 _resolve_field）。cas_id（url/type/
    parameter）、severity、source 仍从 finding 读 —— 因为入站桥构造的 finding 里这些
    本来就是**我方 canonical 键**，不存在冒充问题。

    - missing 列出**该类型适用**的重建字段里缺失/为空（或值为布尔标志位）的项：
      6 项通用项恒适用；parameter 只对**参数型**检测类型适用（白名单 + 黑名单，
      见 _FIELD_APPLICABILITY / _FIELD_INAPPLICABILITY：安全头、信息泄露、
      点击劫持等本就无请求参数语义的类型不再被挂缺口）；reflection_location /
      cross_identity_evidence 只对**反射型 / 越权型** finding 适用 —— 一条 SQLi
      finding 缺这两项**不是**缺口，把它们算进 missing 只会让采集侧永远看到补不上
      的缺口、把真信号淹掉。type 未知/缺失/为空 ⇒ fail-open，照旧全列（判不出类型
      时绝不少报缺口）。
      applicable_fields 如实给出本次判定的适用集，供复核者核对 missing 的口径。
    - reconstructable = **关键项齐全**（url + type + observed_evidence）。
      其余项缺失（含两项类型专属项）不否定可重建性，只体现在 missing 里供采集侧修。
    - fail-open：任何异常都退回"未知包"（reconstructable=False 且 missing 全列），
      **绝不**因为异常而报"可重建"。
    """
    empty = {
        "case_id": "",
        "claim": "",
        "evidence": {f: "" for f in RECONSTRUCTABILITY_FIELDS},
        "context": {},
        "missing": list(RECONSTRUCTABILITY_FIELDS),
        "why_not_reconstructable": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
        "reconstructable": False,
        "expected_fields": list(RECONSTRUCTABILITY_FIELDS),
        "critical_fields": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
        "applicable_fields": list(RECONSTRUCTABILITY_FIELDS),
    }
    try:
        src = finding if isinstance(finding, dict) else {}
        _staged = staged_keys if isinstance(staged_keys, dict) else None
        evidence = {f: _resolve_field(src, f, _staged) for f in RECONSTRUCTABILITY_FIELDS}
        applicable = _applicable_reconstructability_fields(evidence.get("type") or "")
        missing = [f for f in applicable if not evidence.get(f)]
        why = [f for f in CRITICAL_RECONSTRUCTABILITY_FIELDS if not evidence.get(f)]
        sev = _norm_severity(src.get("severity"))
        claim_bits = [evidence["type"] or "(type?)", "in", evidence["url"] or "(url?)"]
        if evidence["parameter"]:
            claim_bits.append("param=" + evidence["parameter"])
        claim = " ".join(claim_bits) + " [severity=" + sev + "]"
        if evidence["payload_or_poc"]:
            claim += " payload=" + evidence["payload_or_poc"][:120]
        return {
            "case_id": _case_id_for(src),
            "claim": claim,
            "evidence": evidence,
            "context": {
                "severity": sev,
                "source": _as_text(src.get("source")) or _as_text(src.get("engine")),
                "engine_verdict": _as_text(src.get("verdict")) or _as_text(src.get("engine_confidence")),
                # Only transfer flag text, **not** as a premise for conclusion (review reminder, not judgment)
                "recorded_flags": {k: src.get(k) for k in (
                    "rule_hit", "verified", "reproduced", "oob_success",
                    "cross_confirmed", "response_evidence", "confidence") if k in src},
            },
            "missing": missing,
            "why_not_reconstructable": why,
            "reconstructable": not why,
            "expected_fields": list(RECONSTRUCTABILITY_FIELDS),
            "critical_fields": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
            "applicable_fields": list(applicable),
            "source_origin": resolve_source_origin(src),
            "external_agent_provenance": (
                dict(src.get(EXTERNAL_AGENT_PROVENANCE_KEY))
                if isinstance(src.get(EXTERNAL_AGENT_PROVENANCE_KEY), dict) else None
            ),
        }
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        empty_with_origin = dict(empty)
        # Exception path must also truthfully mark the producer: External output must not be returned to internal due to exception
        # That is equivalent to washing external data into internal data upon the occurrence of an exception). Mark depends only on recorded keys, not on inference.
        try:
            empty_with_origin["source_origin"] = resolve_source_origin(
                finding if isinstance(finding, dict) else {})
            empty_with_origin["external_agent_provenance"] = None
        except Exception:  # noqa: BLE001 - Bottom line: Return to the most conservative internal file if even the mark cannot be calculated
            empty_with_origin["source_origin"] = SOURCE_ORIGIN_INTERNAL
            empty_with_origin["external_agent_provenance"] = None
        return empty_with_origin


# ============================================================
# ============================================================

def record_adjudication(case_id, verdict, *, reviewer="", note="", unsupported_severity=False,
                        missing_fields: Optional[Sequence[str]] = None, path=None,
                        severity=None, execution_depth=None,
                        finding: Optional[Dict[str, Any]] = None) -> dict:
    """追加一条裁决记录（append-only JSONL，默认 _runtime_cache/audit/adjudications.jsonl）。

    校验（业务性拒绝，返回 {"ok": False, "reason": ...}）：
      - case_id 非空；
      - verdict 必须在 ADJUDICATION_VERDICTS 内；
      - reviewer **非空**（强制署名 —— 无署名裁决无法计算一致性，属噪声）。

    语义：**绝不覆盖既有记录**；同 case_id 多次裁决**全部保留**（用于算 agreement）。
    missing_fields 可选：记录该案被判 insufficient_evidence 时缺哪些字段，是
    adjudication_report() 里"缺失字段 Top N"的输入（不传则该案不进 Top N）。

    执行深度门禁（可选入参，向后兼容 —— 不传 severity ⇒ 按 Info 处理 ⇒ 不触发）：
      - severity：该案严重度；execution_depth：证据取得层 static/mock/container/live；
        finding：可选，直接从中读取 severity / execution_depth。
        execution_depth 缺省依次读 finding 字段、再缺省按 static（fail-safe）。
    门禁命中（Med+ 且 depth ∈ {static, mock}）时**不改写 verdict**，只在记录里追加
    effective_verdict="suspected" 与 why_downgraded 理由。
    """
    try:
        cid = str(case_id or "").strip()
        if not cid:
            return {"ok": False, "reason": "case_id_required"}
        vd = str(verdict or "").strip()
        if vd not in ADJUDICATION_VERDICTS:
            return {"ok": False, "reason": "invalid_verdict",
                    "allowed": list(ADJUDICATION_VERDICTS), "got": vd}
        rev = str(reviewer or "").strip()
        if not rev:
            return {"ok": False, "reason": "reviewer_required"}
        missing: List[str] = []
        if missing_fields:
            try:
                missing = [str(x).strip() for x in list(missing_fields) if str(x).strip()]
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
                missing = []
        sev_val = severity
        if sev_val is None and isinstance(finding, dict):
            sev_val = finding.get("severity")
        depth_val = _resolve_execution_depth(execution_depth, finding)
        gate = _execution_depth_gate(vd, sev_val, depth_val)
        record = {
            "ts": time.time(),
            "case_id": cid,
            "verdict": vd,
            "reviewer": rev,
            "note": str(note or ""),
            "unsupported_severity": bool(unsupported_severity),
            "missing_fields": missing,
            # Execute depth access control product (verdict unchanged, only add downgrade mark and reason)
            "severity": _norm_severity(sev_val),
            "execution_depth": depth_val,
            "effective_verdict": gate["effective_verdict"],
            "downgraded": gate["downgraded"],
            "why_downgraded": gate["why_downgraded"],
            "module": "adjudication",
        }
        target = _target_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return {"ok": True, "record": record, "path": str(target), "append_only": True}
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        return {"ok": False, "reason": "internal_error", "detail": str(exc)}


# ============================================================
# ============================================================

def adjudication_report(path=None) -> dict:
    """聚合视图（供评估用）。fail-open：读不到就返回**空但结构完整**的报告。

    关键口径（写死在此，避免下游各自解读）：
      - per_verdict：全部记录的 verdict 计数（四条枚举恒存在，缺失记 0）。
      - reviewer_agreement：**按 case 分组，先取每个 reviewer 的"最新一次"裁决**；
        该 case 有 **>=2 个不同 reviewer** 才构成一组：组内 verdict 全同 ⇒ 一致。
        同一人重复裁决**不计**（那是自我重复，不是跨人一致）。
      - confirmed_unique_issues：**至少一条** confirmed 记录的**唯一** case 数。
      - unsupported_severity_count：标记 unsupported_severity 的**记录**条数。
      - insufficient_evidence_count：verdict=insufficient_evidence 的记录条数；
        insufficient_evidence_missing_top：这些记录里 missing_fields 的 Top-N 频次
        —— **这就是"证据采集要修哪里"的答案**。
      - resolution_coverage = (已解决 case 数) / (有裁决的 case 数)，单 case 取**最新**
        verdict，属于 {confirmed, rejected} 记已解决。（Opus 的指标：不给分母、靠"全判
        indeterminate"换低误报率 ⇒ coverage 掉下来。）
    """
    report: Dict[str, Any] = {
        "ok": True,
        "path": str(_target_path(path)),
        "exists": False,
        "records": 0,
        "malformed_lines": 0,
        "cases": 0,
        "reviewers": 0,
        "per_verdict": {v: 0 for v in ADJUDICATION_VERDICTS},
        "reviewer_agreement": {
            "cases_with_multiple_reviewers": 0,
            "consistent": 0,
            "inconsistent": 0,
            "agreement_rate": None,
            "disagreements": [],
        },
        "confirmed_unique_issues": 0,
        "unsupported_severity_count": 0,
        "insufficient_evidence_count": 0,
        "insufficient_evidence_missing_top": [],
        "resolved_cases": 0,
        "unresolved_cases": 0,
        "resolution_coverage": None,
        "case_verdicts": {},
    }
    try:
        target = _target_path(path)
        report["path"] = str(target)
        report["exists"] = target.exists()
        records, malformed = _iter_records(target)
        report["records"] = len(records)
        report["malformed_lines"] = malformed
        if not records:
            return report

        per_verdict = report["per_verdict"]
        reviewers = set()
        latest: Dict[str, Dict[str, Any]] = {}
        confirmed_cases = set()
        unsupported = 0
        insufficient = 0
        missing_counter: Dict[str, int] = {}

        for rec in records:
            cid = str(rec.get("case_id") or "").strip()
            vd = str(rec.get("verdict") or "").strip()
            rev = str(rec.get("reviewer") or "").strip()
            if vd in per_verdict:
                per_verdict[vd] += 1
            if rev:
                reviewers.add(rev)
            if vd == "confirmed":
                confirmed_cases.add(cid)
            if rec.get("unsupported_severity"):
                unsupported += 1
            if vd == "insufficient_evidence":
                insufficient += 1
                for fld in (rec.get("missing_fields") or []):
                    key = str(fld).strip()
                    if key:
                        missing_counter[key] = missing_counter.get(key, 0) + 1
            latest[cid] = rec

        report["cases"] = len(latest)
        report["reviewers"] = len(reviewers)
        report["confirmed_unique_issues"] = len(confirmed_cases)
        report["unsupported_severity_count"] = unsupported
        report["insufficient_evidence_count"] = insufficient
        report["insufficient_evidence_missing_top"] = [
            {"field": k, "count": v}
            for k, v in sorted(missing_counter.items(), key=lambda kv: (-kv[1], kv[0]))[:_MISSING_TOP_N]
        ]

        # Last entry for each case and reviewer (file order = append order)
        by_case_reviewer: Dict[str, Dict[str, str]] = {}
        for rec in records:
            cid = str(rec.get("case_id") or "").strip()
            rev = str(rec.get("reviewer") or "").strip() or "(anonymous)"
            by_case_reviewer.setdefault(cid, {})[rev] = str(rec.get("verdict") or "").strip()

        multi = 0
        consistent = 0
        inconsistent = 0
        disagreements: List[Dict[str, Any]] = []
        for cid in sorted(by_case_reviewer):
            votes = by_case_reviewer[cid]
            if len(votes) < 2:
                continue
            multi += 1
            if len(set(votes.values())) == 1:
                consistent += 1
            else:
                inconsistent += 1
                disagreements.append({"case_id": cid, "votes": dict(sorted(votes.items()))})
        rate = (consistent / multi) if multi else None
        report["reviewer_agreement"] = {
            "cases_with_multiple_reviewers": multi,
            "consistent": consistent,
            "inconsistent": inconsistent,
            "agreement_rate": rate,
            "disagreements": disagreements,
        }

        resolved = sum(1 for rec in latest.values()
                       if str(rec.get("verdict") or "").strip() in ("confirmed", "rejected"))
        report["resolved_cases"] = resolved
        report["unresolved_cases"] = len(latest) - resolved
        report["resolution_coverage"] = (resolved / len(latest)) if latest else None
        report["case_verdicts"] = {cid: str(rec.get("verdict") or "").strip()
                                   for cid, rec in sorted(latest.items())}
        return report
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
        report["ok"] = False
        report["error"] = str(exc)
        return report


# ============================================================
# ============================================================

def cases_needing_adjudication(cases: list, *, high_consequence_min_severity="Medium",
                               sample_per_stratum=5) -> list:
    """给出待裁决清单：**全部 high-consequence** + **分层抽样**（按 severity x verdict）。

    - high-consequence：severity_rank >= rank(high_consequence_min_severity)，**全部**入列；
    - 余量按 (severity, engine verdict) 分层，每层**最多** sample_per_stratum 条
      （不足则全取），按 case_id 排序 ⇒ **同一输入必得同一清单**（可复现）。
      低危 / 信息级**必须**作为独立层入样（Astra 明确要求；只抽高危＝抽样偏差，
      会把 precision 做成"只看好案子"的自证）。
    - 每条附 reconstructable / missing（直接复用 build_evidence_package），复核者开工前
      即可看到"哪些 case 的证据本来就重建不了"。missing 已按检测类型适用收窄：
      反射型 / 越权型的专属字段不会挂在无关类型（如 SQLi）的 case 上；
      parameter 也不会挂在无参数语义的类型（安全头 / 信息泄露等）。
    - fail-open：任何异常返回**已收集到的部分**（最坏为空表）。
    """
    out: List[Dict[str, Any]] = []
    try:
        rows: List[Dict[str, Any]] = []
        for item in (cases or []):
            if not isinstance(item, dict):
                continue
            try:
                pkg = build_evidence_package(item)
                sev = _norm_severity(item.get("severity"))
                rows.append({
                    "case_id": pkg["case_id"],
                    "severity": sev,
                    "severity_rank": _severity_rank(sev),
                    "verdict": _norm_verdict(item.get("verdict") or item.get("engine_confidence")),
                    "type": pkg["evidence"]["type"],
                    "url": pkg["evidence"]["url"],
                    "reconstructable": pkg["reconstructable"],
                    "missing": pkg["missing"],
                })
            except Exception:  # noqa: BLE001 Skip bad input for each entry, must not interrupt the entire table
                continue

        threshold = _severity_rank(high_consequence_min_severity)
        high: List[Dict[str, Any]] = []
        rest: List[Dict[str, Any]] = []
        for row in rows:
            (high if row["severity_rank"] >= threshold else rest).append(row)

        for row in sorted(high, key=lambda r: (-r["severity_rank"], r["case_id"])):
            out.append({**row, "reason": "high_consequence",
                        "stratum": row["severity"] + "|" + (row["verdict"] or "unjudged")})

        strata: Dict[str, List[Dict[str, Any]]] = {}
        for row in rest:
            strata.setdefault(row["severity"] + "|" + (row["verdict"] or "unjudged"), []).append(row)
        try:
            cap = max(0, int(sample_per_stratum))
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            cap = 5
        for key in sorted(strata):
            for row in sorted(strata[key], key=lambda r: r["case_id"])[:cap]:
                out.append({**row, "reason": "stratified_sample", "stratum": key})
        return out
    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        return out

# ============================================================
# ============================================================
# Contract-level connection (Phase 1, no code-level fork):
#
#
#
# (2) **Must mark**: Output finding with source="external_agent" and provenance key, evidence package
#
# **Do not** go through _FIELD_ALIASES. Otherwise, "title"/"command" casually written in external JSON
# will be treated as our side's, and the type/reproduce_command (external output pretending to be internal field)
#
# of historical findings, which cannot be distinguished later.

_ENVELOPE_KEYS: Tuple[str, ...] = (
    "findings", "vulnerabilities", "results", "issues", "report", "data", "output",
)

_EXTERNAL_SCALAR_FIELDS: Tuple[str, ...] = ("url", "type", "parameter", "severity")


def _external_pick_index(raw: Dict[str, Any]) -> Dict[str, str]:
    """给外部 finding 建"小写归一 → 原始键名"索引（只归一键名，不动值）。"""
    return {str(k).strip().lower(): str(k) for k in raw.keys()}


def _external_normalize(raw: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, str],
                                                     List[str], List[str]]:
    """把一条外部 finding 归一成 {canonical: 已记录值}。

    返回 (staged, malformed_fields, unmapped_keys, used_original_keys)：
      · staged             —— canonical 名 → **原样搬运**的值（未改一个字节）；
      · malformed_fields   —— {field: reason}：字段在，但形态无法如实搬运（标量位置上给了
                              dict/list/bool、值是空串…）。这些**不会**被补成别的东西；
      · unmapped_keys      —— 归一表里没有的外部键名（如实记下，不静默丢弃）；
      · used_original_keys —— 被采用的外部原始键名（审计用：谁被当真了）。
    """
    staged: Dict[str, Any] = {}
    malformed: Dict[str, str] = {}
    used: List[str] = []
    index = _external_pick_index(raw)

    for field, aliases in EXTERNAL_FIELD_MAP.items():
        for alias in aliases:
            orig = index.get(alias.lower())
            if orig is None:
                continue
            value = raw.get(orig)
            if value is None or (isinstance(value, str) and not value.strip()):
                continue
            if field in _EXTERNAL_SCALAR_FIELDS:
                if isinstance(value, bool) or isinstance(value, (dict, list, tuple)):
                    malformed[field] = (
                        "scalar_slot_got_" + type(value).__name__
                        + "（不猜测从容器里取哪个值）")
                    continue
                if not isinstance(value, (str, int, float)):
                    malformed[field] = "scalar_slot_got_" + type(value).__name__
                    continue
                staged[field] = value
            else:
                if isinstance(value, bool):
                    malformed[field] = "boolean_is_a_flag_not_evidence（布尔不算证据文本）"
                    continue
                staged[field] = value
            used.append(orig)
            break

    mapped = {a.lower() for aliases in EXTERNAL_FIELD_MAP.values() for a in aliases}
    unmapped = [orig for low, orig in index.items()
                if low not in mapped and low not in _EXTERNAL_ORIGIN_DECLARATION_KEYS
                and low not in _ENVELOPE_KEYS]
    return staged, malformed, unmapped, used


def _external_select_records(payload: Any) -> Tuple[List[Any], str]:
    """从外部 payload 里取出**记录列表**，返回 (records, shape)。

    只认"结构上明确"的容器：list，或带 _ENVELOPE_KEYS 之一的 dict。
    **不**做"到处搜 dict 当 finding"的推断 —— 那会把 agent 的元数据也当漏洞导进来。
    """
    try:
        if isinstance(payload, list):
            return list(payload), "list"
        if isinstance(payload, dict):
            for key in _ENVELOPE_KEYS:
                env = payload.get(key)
                if isinstance(env, list):
                    return list(env), "envelope:" + key
                if isinstance(env, dict):
                    return [env], "envelope:" + key
            return [payload], "single_object"
        return [], "unsupported_payload_type"
    except Exception:  # noqa: BLE001 Because 'input is broken' and 'input was never there' must be distinguished: the former is an integration defect
        return [], "payload_read_error"


def _external_case_identity(staged: Dict[str, Any]) -> Dict[str, str]:
    """构造外部产出的 case_id —— 只含 canonical 键，且**绝不与内部 case 撞号**。

    WHY 要独立命名空间：同一处漏洞被外部 agent 也报一次时，两条是**两个独立 case**
    （一条 internal、一条 external_agent），复核者要能分别裁决。若 case_id 相同，
    adjudications.jsonl 里两边的裁决会混进同一个 case 的 agreement 统计 ——
    外部产出于是间接改写了内部 case 的裁决记录。
    ⇒ case_id = "case_ext_" + sha256(agent|url|type|parameter)[:16]
       （agent 参与摘要：两个不同外部 agent 报同一点，也是两个 case。）
    参数不足时仍产出稳定 id（空串参与摘要），**不**回落到内部 case_ 前缀。
    """
    url = staged.get("url")
    typ = staged.get("type")
    param = staged.get("parameter")
    agent = staged.get("agent_name")
    seed = "|".join(_as_text(v) for v in (agent, url, typ, param))
    return {"case_id": "case_ext_" + hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:16]}


def _import_one(raw: Any, *, agent_default: str = "", index: int = 0) -> Dict[str, Any]:
    """导入**单条**外部产出（内部实现；公开入口见 import_external_finding）。"""
    base: Dict[str, Any] = {
        "ok": True,
        "rejected": False,
        "reject_reason": "",
        "case_id": "",
        "claim": "",
        "reconstructable": False,
        "missing": list(RECONSTRUCTABILITY_FIELDS),
        "why_not_reconstructable": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
        "applicable_fields": list(RECONSTRUCTABILITY_FIELDS),
        "source_origin": SOURCE_ORIGIN_EXTERNAL,
        "external_agent_provenance": None,
        "evidence": {f: "" for f in RECONSTRUCTABILITY_FIELDS},
        "context": {},
        "accepted_fields": [],
        "absent_fields": list(RECONSTRUCTABILITY_FIELDS),
        "malformed_fields": {},
        "unmapped_keys": [],
        "used_original_keys": [],
        "aux_text": "",
        "input_sha256": "",
        "record_index": index,
    }
    try:
        if not isinstance(raw, dict):
            base.update({
                "ok": False,
                "rejected": True,
                "reject_reason": "not_an_object:" + type(raw).__name__,
                "source_origin": "unknown",
            })
            return base
        try:
            base["input_sha256"] = hashlib.sha256(
                json.dumps(raw, ensure_ascii=False, sort_keys=True,
                           default=str).encode("utf-8", "replace")).hexdigest()
        except Exception:  # noqa: BLE001 and the latter is a collection gap.
            base["input_sha256"] = ""

        staged, malformed, unmapped, used = _external_normalize(raw)
        base["malformed_fields"] = malformed
        base["unmapped_keys"] = unmapped
        base["used_original_keys"] = used
        base["accepted_fields"] = [f for f in RECONSTRUCTABILITY_FIELDS if f in staged]
        base["absent_fields"] = [f for f in RECONSTRUCTABILITY_FIELDS if f not in staged]

        declared = ""
        low_index = _external_pick_index(raw)
        for key in _EXTERNAL_ORIGIN_DECLARATION_KEYS:
            orig = low_index.get(key.lower())
            if orig is not None:
                declared = _as_text(raw.get(orig))[:80]
                if declared:
                    break

        # note archived during the English-only comment cleanup; the original Chinese text is kept in the archive
        aux = staged.get("aux_text")

        finding: Dict[str, Any] = {
            "url": staged.get("url", ""),
            "type": staged.get("type", ""),
            "parameter": staged.get("parameter", ""),
            "severity": staged.get("severity", ""),
            "confidence": staged.get("confidence", ""),
            "source": SOURCE_ORIGIN_EXTERNAL,
        }
        finding.update(_external_case_identity(staged))
        finding[EXTERNAL_AGENT_PROVENANCE_KEY] = {
            "source_origin": SOURCE_ORIGIN_EXTERNAL,
            "agent": _as_text(staged.get("agent_name")) or str(agent_default or ""),
            "declared_origin": declared,
            "imported_at": time.time(),
            "input_sha256": base["input_sha256"],
            "importer": "adjudication.import_external_finding",
            "field_map_version": 1,
            "malformed_fields": sorted(malformed),
            "unmapped_keys": unmapped,
            "record_index": index,
        }

        #
        #
        canonical_finding: Dict[str, Any] = {
            "case_id": finding["case_id"],
            "url": staged.get("url", ""),
            "type": staged.get("type", ""),
            "parameter": staged.get("parameter", ""),
            "severity": staged.get("severity", ""),
            "confidence": staged.get("confidence", ""),
            "source": SOURCE_ORIGIN_EXTERNAL,
            EXTERNAL_AGENT_PROVENANCE_KEY: finding[EXTERNAL_AGENT_PROVENANCE_KEY],
        }
        for _f in RECONSTRUCTABILITY_FIELDS:
            if _f in staged:
                canonical_finding[_f] = staged[_f]

        pkg = build_evidence_package(finding, staged_keys=staged)
        base["finding"] = canonical_finding
        base.update({
            "case_id": pkg.get("case_id", ""),
            "claim": pkg.get("claim", ""),
            "reconstructable": bool(pkg.get("reconstructable")),
            "missing": list(pkg.get("missing") or []),
            "why_not_reconstructable": list(pkg.get("why_not_reconstructable") or []),
            "evidence": dict(pkg.get("evidence") or {}),
            "context": dict(pkg.get("context") or {}),
            "applicable_fields": list(pkg.get("applicable_fields") or []),
            "source_origin": pkg.get("source_origin", SOURCE_ORIGIN_EXTERNAL),
            "external_agent_provenance": pkg.get("external_agent_provenance"),
            "aux_text": _as_text(aux),
        })
        return base
    except Exception as exc:  # noqa: BLE001 - Summary failure does not affect judgment
        base.update({"ok": False, "reconstructable": False,
                     "reject_reason": "internal_error:" + str(exc)})
        return base


def import_external_finding(payload, *, agent_default: str = "",
                           strict: bool = False) -> Dict[str, Any]:
    """**外部 agent 产出导入器**（入站桥的公开入口）。

    payload：外部 agent 的原始产出 —— dict / list / JSON 字符串 / UTF-8 bytes 均可。
    agent_default：产出来源名字（写进 provenance；单条 payload 里有 agent 字段则优先用它）。
    strict：True 时只要有一条被拒（rejected）就令 ok=False（批量场景做硬门禁用）。

    返回（**键恒存在**，坏输入也不会缺键）：
      {"ok", "source_origin", "count", "accepted", "rejected_count", "payload_shape",
       "items": [ 单条结果 … ], "summary": {...}}

    单条结果 = _import_one 的结构，要点：
      · reconstructable —— 与内部 finding **同一套** build_evidence_package 判据
        （不另立标准，否则"可重建"会出现两套答案）；
      · missing / why_not_reconstructable —— 如实缺口，**只报不补**；
      · source_origin = "external_agent" + external_agent_provenance：裁决层与统计据此
        分组，CP / ECR 的分母不并外部产出；
      · malformed_fields / unmapped_keys —— 被丢弃/未映射的输入，与"本来就没有"分开报。

    注意（残余风险，已知且**故意不修**）：本函数无法识破"内容自相矛盾"的伪造产出
    —— 证据包判的是**可重建性**（有没有 url/type/evidence 去重建 case），不是**真实性**。
    一条编得很圆的假证据照样 reconstructable=True。拦它靠复核裁决
    （record_adjudication，reviewer 强制非空）与 source_origin 分组，不是导入器。
    """
    out: Dict[str, Any] = {
        "ok": True,
        "source_origin": SOURCE_ORIGIN_EXTERNAL,
        "count": 0,
        "accepted": 0,
        "rejected_count": 0,
        "payload_shape": "",
        "items": [],
        "summary": {
            "reconstructable": 0,
            "not_reconstructable": 0,
            "missing_top": [],
            "malformed_records": 0,
            "unmapped_key_count": 0,
        },
    }
    try:
        data = payload
        if isinstance(data, (bytes, bytearray)):
            data = bytes(data).decode("utf-8", "replace")
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:  # noqa: BLE001 ⇒ It cannot make any reconstructed field 'from missing to having a value' (see EXTERNAL_FIELD_MAP comments).
                out["payload_shape"] = "unparsable_string"
                out["rejected_count"] = 1
                out["ok"] = not strict
                out["items"] = [{
                    "ok": False, "rejected": True, "reject_reason": "payload_not_json",
                    "reconstructable": False, "source_origin": "unknown",
                    "case_id": "", "claim": "",
                    "missing": list(RECONSTRUCTABILITY_FIELDS),
                    "why_not_reconstructable": list(CRITICAL_RECONSTRUCTABILITY_FIELDS),
                    "applicable_fields": list(RECONSTRUCTABILITY_FIELDS),
                    "external_agent_provenance": None,
                    "evidence": {f: "" for f in RECONSTRUCTABILITY_FIELDS},
                    "context": {}, "accepted_fields": [],
                    "absent_fields": list(RECONSTRUCTABILITY_FIELDS),
                    "malformed_fields": {}, "unmapped_keys": [],
                    "used_original_keys": [], "aux_text": "", "input_sha256": "",
                    "record_index": 0,
                }]
                return out

        records, shape = _external_select_records(data)
        out["payload_shape"] = shape
        items: List[Dict[str, Any]] = []
        missing_counter: Dict[str, int] = {}
        for i, raw in enumerate(records):
            item = _import_one(raw, agent_default=agent_default, index=i)
            items.append(item)
            if item.get("rejected"):
                out["rejected_count"] += 1
                continue
            out["accepted"] += 1
            if item.get("reconstructable"):
                out["summary"]["reconstructable"] += 1
            else:
                out["summary"]["not_reconstructable"] += 1
            for k in (item.get("missing") or []):
                missing_counter[k] = missing_counter.get(k, 0) + 1
            if item.get("malformed_fields"):
                out["summary"]["malformed_records"] += 1
            out["summary"]["unmapped_key_count"] += len(item.get("unmapped_keys") or [])

        out["count"] = len(records)
        out["items"] = items
        out["summary"]["missing_top"] = [
            {"field": k, "count": v}
            for k, v in sorted(missing_counter.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        if strict and out["rejected_count"]:
            out["ok"] = False
        return out
    except Exception as exc:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        out["ok"] = False
        out["error"] = str(exc)
        return out

