# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""统一"存疑 / 待复核"台账（2026-09-21，用户需求）。

用户口径："**对于扫描器本身难以判定或者存疑的，统一记录在扫描报告里面，方便类似你这样的
AI agent 来再次验证**"。

为什么需要：此前"不确定"的信息散落在各处且大多不可见 ——
  - `bundle` 判非漏洞走 `logger.debug`（默认看不到）；
  - OOB 盲打"已注入未回调"的 finding 仍带 `verdict=confirm / confidence=high` 混进报告；
  - 引擎 120s 超时、阶段超时（`agent_coordinator`/`extras`）丢掉的产出**只留一行 WARNING**；
  - 合规模式拦截 `exploit_verify` 只打印一次提示，报告里没有任何痕迹；
  - catch-all 抑制的猜测路径（OAuth 12 条那类）直接静默跳过。
⇒ 报告只呈现"结论"，不呈现"哪里没测到/为什么没确认"，AI 复核无从下手。

本模块把上述全部收敛为**一条规范化的台账条目**，随报告一起落盘（`report["pending_review"]`
+ 同目录 `needs_review_*.md` / `.jsonl`）。每条都带：
  - `reason`（机器可读枚举）+ `reason_cn`（人读）
  - `hint`（**给复核 AI 的下一步动作建议**，例如"换 ≥120s 长轮询"、"用第二身份重放对比"）
  - `reproduce_cmd` / `payload` / `evidence`（可直接复现的最小上下文）

设计红线：**只记录，不改判**。本模块绝不上调/下调任何 finding 的结论，也不抛异常。
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

__all__ = ["REASONS", "build_entry", "reason_cn", "to_markdown", "summarize"]

# 原因枚举 → (中文描述, 给复核 AI 的建议动作)
REASONS: Dict[str, tuple] = {
    "oob_no_callback": (
        "OOB 盲打已注入但未收到回调",
        "用同一 payload 重新发送到目标参数，并对 DNSLog/Interactsh 做 ≥120s 长轮询；"
        "若仍无回调则确认外发被封禁（目标 egress 阻断），不能据此报洞。",
    ),
    "verify_unconfirmed": (
        "验证未确认（模型/规则未达成一致）",
        "重放请求并保留完整响应（状态码/长度/关键回显），用人工或第二模型复核是否可复现。",
    ),
    "ai_nonvuln": (
        "AI 判定非漏洞（但引擎侧存在原生命中）",
        "比对引擎原始证据与 AI 判定理由；若含真实回显/状态突变，则 AI 判错，需人工翻案。",
    ),
    "suspicious_type": (
        "疑似型 finding（类型名带'疑似'，证据不足）",
        "补做差分实验：正常值 vs 注入值各取样 3 次，确认差异稳定且与 payload 语义相关。",
    ),
    "low_confidence": (
        "置信度低",
        "按证据链补齐最小复现（curl + 期望现象）后再决定是否提升。",
    ),
    "engine_timeout": (
        "引擎执行超时（结果不完整，可能漏检）",
        "单独对该引擎+参数重跑（可提高引擎超时），确认是目标慢还是引擎卡死。",
    ),
    "phase_timeout": (
        "所在阶段超时被中断（该阶段产出可能不完整）",
        "缩小范围重跑该阶段（或提高阶段预算），重点看被中断时正在跑的引擎组。",
    ),
    "compliance_blocked": (
        "合规模式拦截了 exploit/危险验证动作",
        "如需升级验证：设 COMPLIANCE_MODE=0（或 --dangerous）重跑同目标；注意越界红线仍生效。",
    ),
    "no_second_identity": (
        "缺少第二身份，越权类无法差分确认",
        "配置第二账号（IDOR_ROLE_COOKIES_FILE 或 --instruction 多账号）后重跑双会话差分。",
    ),
    "budget_exhausted": (
        "验证预算耗尽，未走到实锤",
        "提高验证预算或缩小候选集后重跑验证阶段。",
    ),
    "catch_all_suppressed": (
        "疑似 SPA 兜底页（路径存在性存疑，已抑制产出）",
        "手工请求该路径与一个随机不存在路径，比对响应体（长度/哈希）确认是否兜底页；"
        "若不是同一份内容，则原 finding 可能被误抑制，需要恢复。",
    ),
    "dependency": (
        "前置条件缺失（缺少候选/身份/端点等），该检测线整体未运行",
        "先补齐前置条件（端点池/身份/参数），再重跑该检测线。",
    ),
}


def reason_cn(reason: str) -> str:
    try:
        return str(REASONS.get(str(reason), ("", ""))[0]) or str(reason)
    except Exception:  # noqa: BLE001
        return str(reason)


def _hint_for(reason: str, custom: str = "") -> str:
    if custom:
        return str(custom)
    try:
        return str(REASONS.get(str(reason), ("", ""))[1])
    except Exception:  # noqa: BLE001
        return ""


def build_entry(kind: str, reason: str, finding: Optional[Dict] = None,
                hint: str = "", extra: Optional[Dict] = None,
                review_id: str = "") -> Dict[str, Any]:
    """构造一条规范化台账条目（`kind` = finding / gap / suppressed_summary）。"""
    f = finding if isinstance(finding, dict) else {}
    entry: Dict[str, Any] = {
        "review_id": review_id or "",
        "kind": str(kind or "finding"),
        "reason": str(reason or ""),
        "reason_cn": reason_cn(reason),
        "hint": _hint_for(reason, hint),
    }
    for src, dst in (("url", "url"), ("parameter", "parameter"), ("payload", "payload"),
                     ("method", "method"), ("type", "type"), ("source", "source"),
                     ("engine", "engine"), ("severity", "severity_claimed"),
                     ("confidence", "confidence"), ("evidence", "evidence"),
                     ("curl_command", "reproduce_cmd"), ("ai_verdict", "ai_verdict"),
                     ("engine_confidence", "engine_confidence"),
                     ("verdict", "verdict"), ("original_severity", "original_severity")):
        v = f.get(src)
        if v not in (None, "", [], {}):
            entry[dst] = v if not isinstance(v, (dict, list)) else str(v)[:400]
    if extra:
        try:
            entry["extra"] = {str(k): (v if isinstance(v, (int, float, bool, str, list, dict)) else str(v))
                              for k, v in dict(extra).items()}
        except Exception:  # noqa: BLE001
            entry["extra"] = {}
    return entry


def summarize(entries: List[Dict]) -> Dict[str, Any]:
    """按 kind / reason 汇总（给报告顶层一个总览，AI 先看这个再决定读哪条）。"""
    by_reason: Dict[str, int] = {}
    by_kind: Dict[str, int] = {}
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        by_reason[str(e.get("reason") or "?")] = by_reason.get(str(e.get("reason") or "?"), 0) + 1
        by_kind[str(e.get("kind") or "?")] = by_kind.get(str(e.get("kind") or "?"), 0) + 1
    return {"total": len(entries or []), "by_kind": by_kind, "by_reason": by_reason}


def to_markdown(entries: List[Dict], target: str = "", meta: Optional[Dict] = None) -> str:
    """渲染成 Markdown —— 让复核 AI 一屏看懂"哪里没测到/为什么没确认/下一步做什么"。"""
    meta = meta or {}
    s = summarize(entries)
    L: List[str] = []
    L.append("# 待复核台账（needs review）")
    L.append("")
    L.append(f"- 目标：`{target or meta.get('target', '')}`")
    L.append(f"- 生成时间：`{meta.get('ts', '')}`")
    L.append(f"- 条目总数：**{s['total']}** ｜ 分类：`{json.dumps(s['by_kind'], ensure_ascii=False)}`")
    L.append(f"- 原因分布：`{json.dumps(s['by_reason'], ensure_ascii=False)}`")
    L.append("")
    L.append("> 说明：以下条目**尚未被确认为漏洞**，也**未被确认为误报**——"
             "它们是扫描器自己判定「证据不足 / 被中断 / 被拦截」的产物，"
             "专供人工或 AI agent 二次验证。每条都带 `hint`（建议动作）与最小复现上下文。")
    L.append("")
    groups: Dict[str, List[Dict]] = {}
    for e in entries or []:
        if isinstance(e, dict):
            groups.setdefault(str(e.get("reason") or "?"), []).append(e)
    for reason, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        L.append(f"## {reason_cn(reason)}（`{reason}`，{len(items)} 条）")
        L.append("")
        L.append(f"建议动作：{_hint_for(reason)}")
        L.append("")
        for e in items[:60]:
            title = e.get("type") or e.get("extra", {}).get("phase") or e.get("kind") or "?"
            L.append(f"### [{e.get('review_id', '')}] {title}")
            for k in ("url", "parameter", "payload", "method", "source", "engine",
                      "severity_claimed", "confidence", "engine_confidence", "ai_verdict",
                      "verdict", "evidence"):
                if e.get(k):
                    L.append(f"- **{k}**：`{str(e[k])[:300]}`")
            if e.get("reproduce_cmd"):
                L.append(f"- **复现命令**：\n  ```bash\n  {str(e['reproduce_cmd'])[:400]}\n  ```")
            if e.get("extra"):
                L.append(f"- **附加上下文**：`{json.dumps(e['extra'], ensure_ascii=False)[:400]}`")
            L.append("")
    if not entries:
        L.append("_本轮没有任何存疑条目（要么全部实锤、要么没有产出）。_")
        L.append("")
    return "\n".join(L)
