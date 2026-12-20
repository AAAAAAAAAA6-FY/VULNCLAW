# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""确定性确认状态机 —— R17a（2026-12-20）。

问题（真实报告实测，2422 条 finding）：
  verdict 分布全是 suspicious / pending_review / likely —— **零 confirm**。
  `_classify_finding_verdict` 把 confirm 系在 `ai_verdict == "真实漏洞"` 上，
  而 AI 降级时写的正是「待人工复核（引擎证据充分，LLM未确认）」⇒ 硬证据
  （time_based + 7.9s 延迟 + 差分锚点）永远无法升级为 confirm。

本模块是**纯函数层**：零 IO、零网络、零 settings 读取，只吃 finding dict。
四条硬约束（写进守卫）：
  1. 家族 hard 证据 → confirm，**AI 反对也不降级**（只记 ai_dissent=True）；
  2. AI 说确认但零 check → 不得 confirm（ai_only=True，落 suspicious）；
  3. 未知家族 fail-closed → 最多 suspicious；
  4. advisory（安全头/版本泄露/cookie 标志/缓存/DNS 邮件/未命 KEV 组件 CVE）
     不算漏洞确认，单独分区。

字段适配（唯一认识旧字段名的地方，来自真实报告 2422 条 finding 的字段统计）：
  verified / reproduced / oob_success / cross_confirmed / exploited → hard 系；
  echo_feature / has_response_diff / diff_ratio / time_based / method=time_based → diff 系；
  confidence 档位 + ai_verdict 只作 weak 系辅助，永不单独构成 confirm。
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

LEVELS = ("none", "weak", "differential", "hard")
VERDICTS = ("confirm", "likely", "suspicious", "rejected")

# 家族 → 判定规则（any-of 组）：命中 hard 组任一 → confirm；仅 diff → likely；仅 weak → suspicious。
# 未知家族不在表里 ⇒ fail-closed（最多 suspicious）。
FAMILY_RULES: Dict[str, Dict[str, Tuple[Dict[str, bool], ...]]] = {
    "sqli": {
        "hard": (
            {"new_sql_error": True},
            {"ab_verified": True, "reverse_verified": True, "benign_control_clean": True},
            {"time_ab_verified": True},
            {"exploited": True},
        ),
        "diff": ({"ab_verified": True}, {"diff_signal": True, "payload_intact": True}),
    },
    "nosql": {
        "hard": ({"new_sql_error": True}, {"exploited": True}),
        "diff": ({"diff_signal": True},),
    },
    "cmdi": {
        "hard": ({"cmd_output_evidence": True}, {"oob_callback": True}, {"time_ab_verified": True}),
        "diff": ({"diff_signal": True},),
    },
    "xss": {
        "hard": ({"browser_verified": True}, {"stored_readback_verified": True},
                 {"reflection_in_exec_context": True, "payload_intact": True}),
        "diff": ({"echo_feature": True},),
    },
    "ssrf": {
        "hard": ({"oob_callback": True}, {"metadata_evidence": True}, {"internal_service_evidence": True}),
        "diff": ({"diff_signal": True},),
    },
    "lfi": {
        "hard": ({"file_content_signature": True}, {"exploited": True}),
        "diff": ({"diff_signal": True},),
    },
    "upload": {
        "hard": ({"artifact_executed": True}, {"exploited": True}),
        "diff": ({"upload_accepted": True},),
    },
    "deser": {
        "hard": ({"deser_confirmed": True}, {"oob_callback": True}, {"exploited": True}),
        "diff": ({"diff_signal": True},),
    },
    "jwt": {
        "hard": ({"forged_token_accepted": True}, {"exploited": True}),
        "diff": ({"diff_signal": True},),
    },
    "auth_bypass": {
        "hard": ({"auth_bypass": True}, {"cross_identity_diff": True}, {"exploited": True}),
        "diff": ({"login_state_diff": True},),
    },
    "idor": {
        "hard": ({"cross_identity_diff": True}, {"unauthorized_access": True}),
        "diff": ({"single_session_anomaly": True},),
    },
    "ssti": {
        "hard": ({"eval_result_evidence": True}, {"cmd_output_evidence": True}),
        "diff": ({"math_echo": True},),
    },
    "xxe": {
        "hard": ({"oob_callback": True}, {"file_disclosure": True}),
        "diff": (),
    },
    "open_redirect": {
        "hard": ({"redirect_external_verified": True},),
        "diff": ({"location_diff": True},),
    },
    "info_leak": {
        "hard": ({"sensitive_content_signature": True},),
        "diff": (),
    },
    "source_code_leak": {
        "hard": ({"sensitive_content_signature": True},),
        "diff": (),
    },
    "directory_listing": {
        "hard": ({"sensitive_content_signature": True},),
        "diff": (),
    },
}

# 家族名归一：finding.type 是中文长串（"SQL注入-时间盲注(MySQL时间盲注(双引号闭合))"），
# 用有序表按子串匹配；顺序即优先级（更具体的在前）。
_FAMILY_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("directory_listing", ("目录列表", "directory listing", "index of")),
    ("source_code_leak", ("源码/版本控制泄露", "git 泄露", "source code")),
    ("sqli_truncation", ("sql截断", "sql 截断", "sqli truncation")),
    # cmdi 必须在 sqli 之前：sqli 的"注入-时间盲注"子串会把"命令注入-时间盲注"误吃
    ("cmdi", ("命令注入", "cmd执行", "cmdi")),
    ("sqli", ("sql注入", "sql 注入", "sqli", "注入-时间盲注", "注入-布尔盲注", "表单post注入")),
    ("nosql", ("nosql", "mongo")),
    ("xss", ("xss", "跨站脚本")),
    ("ssrf", ("ssrf", "服务端请求伪造")),
    ("lfi", ("文件包含", "lfi", "路径泄露", "目录遍历")),
    ("upload", ("文件上传", "upload")),
    ("deser", ("反序列化", "deserial", "unserialize", "php对象注入", "php 对象注入")),
    ("jwt", ("jwt",)),
    ("auth_bypass", ("认证绕过", "鉴权绕过", "权限绕过", "referer 门禁", "ua 门禁", "弱加密可伪造")),
    ("idor", ("越权", "idor", "authz")),
    ("ssti", ("ssti", "模板注入")),
    ("xxe", ("xxe",)),
    ("redirect", ("重定向", "open redirect")),
    ("info_leak", ("信息泄露", "敏感信息", "info_leak")),
)

# advisory：不进漏洞主列表的低价值项（证据不足以定级为漏洞确认）
_ADVISORY_PATTERNS: Tuple[str, ...] = (
    "缺少安全头", "建议添加安全头", "security headers", "server 头版本泄露",
    "cookie 缺少", "cookie 标志", "缓存策略", "cache-control", "pragma",
    "email_dmarc", "email_dkim", "dns_dnssec", "dns 邮件",
    "前端组件漏洞", "jquery", "bootstrap", "vue.js", "cve-2020-1102",
    "参数探索发现", "用户枚举",
)

# hard 证据的响应文本签名（大小写不敏感）
_SQL_ERROR_RE = re.compile(
    r"sql syntax|mysql_fetch|mysqli_|ora-\d+|sqlcode|pg_query|sqlite error|warning: mysql|"
    r"the credentials for the next level", re.I,
)
_CMD_OUTPUT_RE = re.compile(r"root:x:0:0|uid=\d+\(|\[pid\s+\d+\]|/bin/(ba)?sh", re.I)
_METADATA_RE = re.compile(r"169\.254\.169\.254|ami-id|instance-id|metadata.*iam", re.I)
_SENSITIVE_RE = re.compile(
    r"\$\w*(secret|pass|key|token)\w*\s*=|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|"
    r"BEGIN (RSA|OPENSSH|PRIVATE) KEY|DB_PASSWORD", re.I,
)


def infer_family(finding: Dict[str, Any]) -> str:
    """从 finding.type / engine 推家族；Unknown → 'unknown'（fail-closed）。"""
    text = " ".join(str(finding.get(k, "") or "") for k in ("type", "engine", "bundle_engine")).lower()
    for family, pats in _FAMILY_PATTERNS:
        if any(p in text for p in pats):
            return "open_redirect" if family == "redirect" else family
    return "unknown"


def _truthy(v: Any) -> bool:
    """字段真值：True / 非空字符串 / 正数均算真，避免 '0' 字符串误判。"""
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v > 0
    if isinstance(v, str):
        return v.strip().lower() not in ("", "false", "0", "none", "null")
    return bool(v)


def extract_checks(finding: Dict[str, Any]) -> Dict[str, bool]:
    """**唯一认识旧字段名的地方**：把真实 finding 字段映射到标准 check 名。

    全部来自真实报告 2422 条 finding 的字段统计与抽样：
    verified / reproduced / oob_success / cross_confirmed / exploited /
    echo_feature / has_response_diff / time_based / method / diff_ratio /
    response_evidence / rule_hit / evidence / confidence / ai_verdict。
    """
    c: Dict[str, bool] = {}
    ev = " ".join(str(finding.get(k, "") or "") for k in ("evidence", "response_evidence", "detail", "payload"))
    ev_l = ev.lower()

    # ---- 通用 hard 信号 ----
    c["exploited"] = _truthy(finding.get("exploited")) or _truthy(finding.get("verified")) or _truthy(finding.get("reproduced"))
    c["oob_callback"] = _truthy(finding.get("oob_success")) or _truthy(finding.get("oob_confirmed")) or _truthy(finding.get("collaborator_callback"))
    c["cross_identity_diff"] = _truthy(finding.get("cross_confirmed")) and (
        "身份" in ev or "identity" in ev_l or _truthy(finding.get("cross_tool_checked"))
    )
    c["auth_bypass"] = _truthy(finding.get("auth_bypass")) or (
        _truthy(finding.get("cross_confirmed")) and "鉴权" in ev
    )

    # ---- SQLi 族 ----
    # 硬证据不受 ai_verdict 影响（AI 反对只记 ai_dissent，不降级）
    c["new_sql_error"] = bool(_SQL_ERROR_RE.search(ev))
    is_time = _truthy(finding.get("time_based")) or str(finding.get("method", "")).lower() == "time_based" or (
        "时间盲注" in str(finding.get("type", "")) or "time-based" in ev_l
    )
    # 时间盲注 hard 判据：有延迟确认证据（R16as 实测 evidence 含"确认延迟 7.9s (对比请求正常)"）
    # 强证据口径：必须有 A/B 对照或复测语义（"确认延迟 Xs / 复测 / 对比请求正常"）。
    # 单纯"请求超时 (20.0s)，可能触发 SLEEP"是弱证据（网络抖动同样超时）⇒ 只 likely，不 confirm。
    _delay_ok = bool(re.search(r"确认延迟|复测|对比请求正常|ab[_ ]?verified|time[_ ]?verified", ev_l))
    _strong_engine = "高" in str(finding.get("engine_confidence", "")) or _truthy(finding.get("reproduced"))
    c["time_ab_verified"] = bool(is_time and _delay_ok and _strong_engine)
    c["ab_verified"] = _truthy(finding.get("ab_verified")) or (
        _truthy(finding.get("has_response_diff")) and _truthy(finding.get("echo_feature"))
    )
    c["reverse_verified"] = _truthy(finding.get("reverse_baseline_verified")) or _truthy(finding.get("reverse_verified"))
    c["benign_control_clean"] = _truthy(finding.get("benign_control_clean"))

    # ---- CMDI / XSS / SSRF / LFI / 反序列化 / 上传 / SSTI ----
    c["cmd_output_evidence"] = bool(_CMD_OUTPUT_RE.search(ev)) or _truthy(finding.get("cmd_exec"))
    c["browser_verified"] = _truthy(finding.get("browser_verified")) or _truthy(finding.get("hard_proof"))
    c["stored_readback_verified"] = _truthy(finding.get("stored_readback_verified"))
    c["payload_intact"] = _truthy(finding.get("payload_intact")) or (
        bool(str(finding.get("payload", "")).strip()) and str(finding.get("payload")) in str(finding.get("response_evidence", ""))
    )
    c["reflection_in_exec_context"] = _truthy(finding.get("reflection_in_exec_context")) or (
        _truthy(finding.get("echo_feature")) and "html" in ev_l
    )
    c["echo_feature"] = _truthy(finding.get("echo_feature"))
    c["metadata_evidence"] = bool(_METADATA_RE.search(ev))
    c["internal_service_evidence"] = _truthy(finding.get("internal_service_evidence"))
    c["file_content_signature"] = _truthy(finding.get("file_read")) or bool(
        re.search(r"root:x:0:0|\[extensions\]|<\?php|DB_PASSWORD|/etc/passwd", ev_l)
    )
    c["artifact_executed"] = _truthy(finding.get("artifact_executed")) or (
        _truthy(finding.get("upload_probe")) and c["exploited"]
    )
    c["upload_accepted"] = _truthy(finding.get("upload_accepted")) or _truthy(finding.get("upload_probe"))
    c["deser_confirmed"] = _truthy(finding.get("deser_confirmed")) or ("unserialize" in ev_l and c["exploited"])
    c["forged_token_accepted"] = _truthy(finding.get("forged_token_accepted")) or ("伪造" in ev and c["cross_identity_diff"])
    c["eval_result_evidence"] = _truthy(finding.get("eval_result_evidence")) or bool(re.search(r"\d+\s*[+*]\s*\d+\s*=\s*\d+", ev))
    c["file_disclosure"] = bool(re.search(r"/etc/passwd|win\.ini|DB_PASSWORD", ev_l))
    c["redirect_external_verified"] = _truthy(finding.get("redirect_external_verified"))
    c["location_diff"] = _truthy(finding.get("location_diff")) or ("location" in ev_l and "diff" in ev_l)

    # ---- 内容签名（info_leak / source_code_leak / directory_listing）----
    c["sensitive_content_signature"] = bool(_SENSITIVE_RE.search(ev)) or (
        "目录列表已开启" in ev or "index of /" in ev_l
    )

    # ---- diff 系通用 ----
    try:
        dr = float(finding.get("diff_ratio") or 0)
    except (TypeError, ValueError):
        dr = 0.0
    c["diff_signal"] = _truthy(finding.get("has_response_diff")) or dr >= 0.3 or _truthy(finding.get("diff_signal"))
    return c


def _group_hit(checks: Dict[str, bool], group: Tuple[Dict[str, bool], ...]) -> bool:
    """any-of 组：组内每个 rule 的所有 check 都为真即命中。"""
    for rule in group:
        if all(checks.get(k, False) == v for k, v in rule.items()):
            return True
    return False


def is_advisory(finding: Dict[str, Any]) -> bool:
    """低价值项判定 → 报告 advisories 区，不进漏洞主列表。"""
    # 组件 CVE 必须先判：KEV/EPSS/CVSS 命中的是漏洞候选，**不能**被宽 advisory 模式吞掉
    # （实测 bug：'前端组件漏洞' 宽模式先 return True ⇒ KEV 组件 CVE 永远进不了主列表）。
    cve_text = " ".join(str(finding.get(k, "") or "") for k in ("type", "component_cve", "evidence")).lower()
    if any(p in cve_text for p in ("cve-", "组件 · cve", "cve_index")):
        kev = _truthy(finding.get("kev")) or _truthy(finding.get("in_kev"))
        try:
            epss = float(finding.get("epss") or 0)
        except (TypeError, ValueError):
            epss = 0.0
        try:
            cvss = float(finding.get("cvss") or 0)
        except (TypeError, ValueError):
            cvss = 0.0
        return not (kev or epss >= 0.1 or cvss >= 7.0)
    text = " ".join(str(finding.get(k, "") or "") for k in ("type", "evidence", "engine")).lower()
    return any(p in text for p in _ADVISORY_PATTERNS)


def classify(finding: Dict[str, Any]) -> Dict[str, Any]:
    """确定性分级。返回 {"verdict","level","checks","missing","reason","family","ai_dissent","ai_only"}。

    硬约束：
      - hard 命中 ⇒ confirm，AI 反对只记 ai_dissent=True，不降级；
      - AI 说确认但无 check ⇒ ai_only=True，最多 suspicious；
      - advisory ⇒ 最多 suspicious（不进主列表由 is_advisory 负责）；
      - 未知家族 ⇒ fail-closed，最多 suspicious。
    """
    family = infer_family(finding)
    checks = extract_checks(finding)
    rules = FAMILY_RULES.get(family)
    ai_text = str(finding.get("ai_verdict", "") or "")
    ai_claims_real = "真实漏洞" in ai_text
    ai_claims_false = any(w in ai_text for w in ("非漏洞", "误报", "不属于漏洞"))

    result: Dict[str, Any] = {
        "family": family,
        "level": "none",
        "verdict": "suspicious",
        "checks": {k: v for k, v in checks.items() if v},
        "missing": [],
        "reason": "",
        "ai_dissent": False,
        "ai_only": False,
    }

    if is_advisory(finding):
        result.update(level="weak", verdict="suspicious", reason="advisory_low_value")
        return result

    if rules is None:
        result.update(level="weak", reason="unknown_family_fail_closed")
        return result

    hard_hit = _group_hit(checks, rules.get("hard", ()))
    diff_hit = _group_hit(checks, rules.get("diff", ()))

    if hard_hit:
        result.update(level="hard", verdict="confirm", reason="family_hard_evidence")
        result["ai_dissent"] = ai_claims_false
        return result

    if ai_claims_real and not any(checks.values()):
        result["ai_only"] = True
        result.update(level="weak", reason="ai_claim_without_evidence")
        return result

    if diff_hit:
        result.update(level="differential", verdict="likely", reason="family_differential_evidence")
        return result

    # 任何 check 命中但未成组 → weak/suspicious（不升级）
    result.update(level="weak", verdict="suspicious", reason="insufficient_checks")
    result["missing"] = [k for rule in rules.get("hard", ()) for k, v in rule.items() if v and not checks.get(k)]
    return result


def build_evidence_bundle(finding: Dict[str, Any]) -> Dict[str, Any]:
    """可复现证据包：请求/基线/响应片段/payload/差分/checks/replay_curl/sha256。"""
    checks = extract_checks(finding)
    bundle = {
        "url": str(finding.get("url", "") or ""),
        "parameter": str(finding.get("parameter", "") or ""),
        "payload": str(finding.get("payload", "") or ""),
        "evidence": str(finding.get("evidence", "") or "")[:2000],
        "response_evidence": str(finding.get("response_evidence", "") or "")[:2000],
        "curl_command": str(finding.get("curl_command", "") or ""),
        "checks": {k: v for k, v in checks.items() if v},
        "diff_ratio": finding.get("diff_ratio"),
        "verdict": classify(finding)["verdict"],
    }
    payload = json.dumps(bundle, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    bundle["sha256"] = hashlib.sha256(payload).hexdigest()
    return bundle


__all__ = [
    "LEVELS", "VERDICTS", "FAMILY_RULES", "infer_family", "extract_checks",
    "is_advisory", "classify", "build_evidence_bundle",
]
