# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""工具命中「落库」与「AI 表态」解耦（2026-11-19）。

问题（有代码与实测证据）
------------------------
nuclei 命中在**三处**调用点以字符串等值 `ai_verdict != "真实漏洞"` 做**丢弃**判定：

· `phases_recon.py:933`   —— recon 的 CVE 线
· `phases_executor.py:2663` —— CVE 专项任务
· `phases_taskgen.py:2472` —— 社区模板线

而 `verify_ai.py:512-525` 在「AI 已降级」/「未配置 AI」时把 `ai_verdict` 写成
`待复核（AI已降级）` / `待复核（未配置AI）` ⇒ 上述等值判定会把**所有**工具命中
丢弃：模板跑了、命中了、报告里 0 条。这不是去误报，是按「AI 是否可用」一刀切。

反向也错：AI 会对**不存在**的目标输出「真实漏洞」。2026-11-19 实测：
`http://127.0.0.1:9090/metrics` 本机无此服务，`verify_nuclei_with_ai_async`
仍返回 `ai_verdict='真实漏洞'`。⇒ 等值判定既漏报（AI 缺席）又盖章（AI 幻觉）。

本模块确立两条口径
------------------
1. **工具命中一律落库**（`should_land` 恒 True），并带 `judged_by="tool:<tool>"` 与
   `template_id`；AI 表态写进**非主张字段** `ai_triage` / `ai_reason`，**绝不写**
   `ai_verdict`。理由：`core/finding_schema.py:415` 把 `ai_verdict` 里含「真实漏洞」
   当作 **verification 级主张**——流水线代写该字段，等于替 AI 伪造背书；而且
   `ai_verdict` 是 AI 独占字段（`core/finding_schema.py:14`、`engines/playbook_engine.py:20`）。
2. **AI 说「疑似误报（高置信度）」不丢**：降一档 severity、标
   `ai_triage="false_positive"` / `noise_reason="ai_triage_false_positive"`，
   把去噪交给报告层（`phases_report._classify_finding_noise`、`gt_check --max-noise`），
   而不是让流水线在落库前失明。

降级/未验证的可见性：`ai_triage="unavailable"` 表示「AI 没表态」——这类命中照样落库，
报告里靠 `judged_by` 与 `ai_triage` 分辨「工具命中待人工复核」，而不是消失。
"""

from __future__ import annotations

from typing import Any, Dict

__all__ = [
    "TOOL_PREFIX",
    "BUILTIN_PREFIX",
    "AI_TRIAGE_CONFIRMED",
    "AI_TRIAGE_FALSE_POSITIVE",
    "AI_TRIAGE_DOUBTED",
    "AI_TRIAGE_SUSPECTED",
    "AI_TRIAGE_UNAVAILABLE",
    "AI_TRIAGE_UNKNOWN",
    "classify_ai_triage",
    "normalize_severity",
    "severity_down",
    "mark_tool",
    "mark_builtin",
    "ensure_provenance",
    "provenance_of",
    "tool_finding",
    "should_land",
    "summarize_provenance",
]

TOOL_PREFIX = "tool:"
BUILTIN_PREFIX = "builtin:"

# AI 表态的归一化标签（**不是** ai_verdict，后者 AI 独占）。取值固定，报告/统计按此聚合。
AI_TRIAGE_CONFIRMED = "confirmed"
AI_TRIAGE_FALSE_POSITIVE = "false_positive"
AI_TRIAGE_DOUBTED = "doubted"
AI_TRIAGE_SUSPECTED = "suspected"
AI_TRIAGE_UNAVAILABLE = "unavailable"
AI_TRIAGE_UNKNOWN = "unknown"

_SEV_ORDER = ("info", "low", "medium", "high", "critical")
_SEV_ALIAS = {
    "critical": "critical", "严重": "critical", "危急": "critical",
    "high": "high", "高": "high", "高危": "high",
    "medium": "medium", "中": "medium", "中危": "medium", "moderate": "medium",
    "low": "low", "低": "low", "低危": "low",
    "info": "info", "informational": "info", "信息": "info",
}


def normalize_severity(value: Any) -> str:
    """把任意 severity 写法归一到大写无关的五档之一；未知返回空串。

    刻意**不兜底成 medium**：`core` 里已有 `verification_gateway.normalize_severity`
    走同一套词表；这里未知就返回空串，由调用方显式决定默认值并留痕
    （`tool_finding` 会写 `severity_source="default"`）。
    """
    key = str(value or "").strip().lower()
    return _SEV_ALIAS.get(key, "")


def severity_down(value: Any) -> str:
    """降一档 severity（info 保持 info）。"""
    norm = normalize_severity(value)
    if not norm:
        return ""
    idx = _SEV_ORDER.index(norm)
    return _SEV_ORDER[max(0, idx - 1)]


def classify_ai_triage(text: Any) -> str:
    """把 AI 的自由文本表态归一化。

    判定顺序刻意固定（`疑似误报（高置信度）` 必须落到 false_positive，
    不能被「疑似」先截走；否则降噪信号会被当成「待复核」）：
    先看否定（误报/非漏洞），再看确认（真实漏洞），最后才看弱表述。
    """
    raw = str(text or "").strip()
    if not raw:
        return AI_TRIAGE_UNKNOWN
    low = raw.lower()
    if "误报" in raw or "非漏洞" in raw or "false positive" in low:
        return AI_TRIAGE_FALSE_POSITIVE
    if "真实漏洞" in raw:
        return AI_TRIAGE_CONFIRMED
    if "待复核" in raw or "已降级" in raw or "未配置" in raw or "降级" in raw:
        # 「待复核（未配置AI）」= AI 根本没表态，不能算怀疑，也不算确认。
        return AI_TRIAGE_UNAVAILABLE if ("未配置" in raw or "降级" in raw) else AI_TRIAGE_SUSPECTED
    if "可疑" in raw or "低置信" in raw:
        return AI_TRIAGE_DOUBTED
    if "疑似" in raw or "建议复核" in raw:
        return AI_TRIAGE_SUSPECTED
    return AI_TRIAGE_UNKNOWN


def mark_tool(
    finding: Dict[str, Any], tool: str, template_id: str = "", tool_version: str = ""
) -> Dict[str, Any]:
    """给 findings 打上「由工具下结论」的出处（原地修改并返回）。"""
    name = str(tool or "").strip() or "unknown"
    finding["judged_by"] = f"{TOOL_PREFIX}{name}"
    if template_id:
        finding["template_id"] = str(template_id)
    if tool_version:
        finding["tool_version"] = str(tool_version)
    return finding


def mark_builtin(finding: Dict[str, Any], engine: str = "") -> Dict[str, Any]:
    """打上「自研判据」的出处（兜底路径专用）。"""
    finding["judged_by"] = f"{BUILTIN_PREFIX}{str(engine or '').strip() or 'engine'}"
    return finding


def ensure_provenance(finding: Dict[str, Any], engine: str = "") -> Dict[str, Any]:
    """缺 `judged_by` 的 finding 一律记成 `builtin:<engine>`。

    这是**兜底标注**而不是判定：它的存在说明这条结论没有工具背书，
    报告里的 tool/builtin 比例就是「工具作主判据」的实测覆盖率。
    """
    if not isinstance(finding, dict):
        return finding
    if not str(finding.get("judged_by") or "").strip():
        src = str(engine or finding.get("engine") or finding.get("source") or "").strip()
        mark_builtin(finding, src)
    return finding


def provenance_of(finding: Dict[str, Any]) -> str:
    """返回 `judged_by`；缺失时返回空串（调用方据此决定是否补标）。"""
    if not isinstance(finding, dict):
        return ""
    return str(finding.get("judged_by") or "").strip()


def summarize_provenance(findings: Any) -> Dict[str, Any]:
    """统计 tool / builtin / 未标注 三类条数，以及按工具细分。

    报告层用它回答一个具体问题：**这一轮结论里有多少条是工具下的**。
    比例低不丢人，无声无息才丢人。
    """
    by_tool: Dict[str, int] = {}
    tool_n = builtin_n = unknown_n = 0
    for item in findings or []:
        if not isinstance(item, dict):
            continue
        tag = provenance_of(item)
        if tag.startswith(TOOL_PREFIX):
            tool_n += 1
            name = tag[len(TOOL_PREFIX):] or "unknown"
            by_tool[name] = by_tool.get(name, 0) + 1
        elif tag.startswith(BUILTIN_PREFIX):
            builtin_n += 1
        else:
            unknown_n += 1
    total = tool_n + builtin_n + unknown_n
    return {
        "total": total,
        "tool": tool_n,
        "builtin": builtin_n,
        "unknown": unknown_n,
        "by_tool": dict(sorted(by_tool.items(), key=lambda kv: (-kv[1], kv[0]))),
        "tool_share": (round(tool_n / total, 4) if total else 0.0),
    }


def should_land(item: Dict[str, Any]) -> bool:
    """工具命中是否落库 —— 恒 True（本模块的**核心契约**）。

    保留成显式函数而不是删掉判定，是为了让三处调用点共用同一句话，
    且守卫能直接断言「没有任何路径按 ai_verdict 丢弃工具命中」。
    """
    return True


def tool_finding(
    item: Dict[str, Any],
    target: str,
    *,
    tool: str = "nuclei",
    source: str = "nuclei",
    type_prefix: str = "Nuclei",
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """把一条工具命中（nuclei 解析后的 dict）转成落库 finding。

    字段口径：
    · `type`     保留调用方既有前缀（`Nuclei:` / `CVE:`），**不改**既有去重键形态；
    · `template_id` 单独成字段 —— 出处可追溯，报告能点回模板；
    · `severity` 工具给的值优先；工具没给才用 `medium` 并标 `severity_source`；
    · AI 说误报 ⇒ 降一档 + `ai_triage=false_positive` + `noise_reason`（不丢）；
    · **不写 `ai_verdict`**（AI 独占字段，代写等于伪造背书）。
    """
    data = item if isinstance(item, dict) else {}
    template_id = str(data.get("template") or data.get("template_id") or "").strip()
    label = str(data.get("info") or data.get("name") or "").strip()
    matched = str(data.get("matched") or "").strip()
    url = str(data.get("url") or "").strip() or str(target or "")

    raw_sev = str(data.get("severity") or "").strip()
    sev = normalize_severity(raw_sev)
    severity_source = "tool"
    if not sev:
        sev, severity_source = "medium", "default"

    triage = classify_ai_triage(data.get("ai_verdict"))
    noise_reason = ""
    if triage == AI_TRIAGE_FALSE_POSITIVE:
        downgraded = severity_down(sev) or sev
        if downgraded != sev:
            sev = downgraded
            noise_reason = "ai_triage_false_positive"

    ev_parts = []
    if template_id:
        ev_parts.append(f"template={template_id}")
    if matched:
        ev_parts.append(f"matched={matched[:200]}")
    elif label:
        ev_parts.append(f"info={label[:200]}")
    evidence = "; ".join(ev_parts) or "工具命中（工具未提供 matched-at 与描述）"

    finding: Dict[str, Any] = {
        "type": f"{type_prefix}: {label or template_id or '未知'}",
        "severity": sev.capitalize() if sev else "Medium",
        "evidence": evidence,
        "url": url,
        "source": source,
        "confidence": "high" if sev in ("critical", "high") else "medium",
        "engine_confidence": "待验证",
        "ai_triage": triage,
        "ai_reason": str(data.get("ai_reason") or ""),
        "severity_source": severity_source,
        "tool_severity_raw": raw_sev,
    }
    if noise_reason:
        finding["noise_reason"] = noise_reason
    mark_tool(finding, tool, template_id=template_id)
    if extra:
        for k, v in extra.items():
            if k not in finding:
                finding[k] = v
    return finding
