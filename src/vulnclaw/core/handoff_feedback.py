# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""R146 任务②：handoff 外部裁决回读——把外部 AI/人工对移交包的结论回灌扫描器。

背景（handoff.py:22-31 查证）：移交包（handoff_*.json）已随报告落盘
（phases_report._wire_handoff_into_report，2026-10-16 接线），但外部裁决没有
任何读回通道——下次扫描对同一批 "判不了" 的项重新烧 AI 投票，逐轮不收敛。

裁决文件格式（外部 AI 在移交包 JSON 上直接批注，或另存副本）::

    {
      "handoff_id": "ho-...",
      "decisions": [
        {
          "item_id": "ho-item-001",
          "url": "...", "type": "...", "parameter": "...",
          "verdict": "confirmed" | "false_positive" | "uncertain",
          "confidence": "high|medium|low",
          "note": "人工复核说明",
          "reviewed_by": "gpt/claude/human"
        }
      ]
    }

安全边界（铁律）：
- confirmed / false_positive 是决定票：verify 阶段命中即短路——不再烧 AI 投票；
- 匹配键必须 url+type(+parameter) 全等（或 item_id 精确对应），绝不模糊匹配；
- 只搬结论不改证据：注入的 preset_ai_result 只带 verdict/confidence/source，
  finding 原有 evidence 字段原样保留；
- 文件缺失/格式坏/字段缺 => 静默返回空映射（fail-open，绝不影响扫描）。
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from vulnclaw.core.logger import logger

__all__ = ["load_handoff_verdicts", "match_verdict", "FEEDBACK_VERDICTS"]

# 决定票语义 -> verify 链认知的 ai_result 形状
FEEDBACK_VERDICTS = {"confirmed", "false_positive", "uncertain"}


def _sig(url: str, ftype: str, parameter: str = "") -> str:
    return f"{str(url or '').strip()}|{str(ftype or '').strip()}|{str(parameter or '').strip()}"


def load_handoff_verdicts(path: str) -> Dict[str, Dict[str, Any]]:
    """读外部裁决文件，返回 {匹配键: ai_result dict}；任何失败返回 {}（fail-open）。

    匹配键两种：item_id（"id:ho-item-001"）与内容键（"sig:url|type|param"）。
    """
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.loads(fh.read() or "{}")
    except Exception as exc:  # noqa: BLE001 - fail-open
        logger.debug(f"[handoff-feedback] unreadable {path}: {exc}")
        return {}
    decisions = raw.get("decisions") if isinstance(raw, dict) else None
    if not isinstance(decisions, list):
        logger.debug(f"[handoff-feedback] no decisions array: {path}")
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for d in decisions:
        if not isinstance(d, dict):
            continue
        verdict = str(d.get("verdict") or "").strip().lower()
        if verdict not in FEEDBACK_VERDICTS:
            continue
        conf = str(d.get("confidence") or "medium").strip().lower()
        src = str(d.get("reviewed_by") or "external_review")
        note = str(d.get("note") or "")
        result = {
            "verdict": "vulnerable" if verdict == "confirmed" else "safe",
            "confidence": "high" if verdict == "confirmed" and conf == "high" else conf,
            "verification_method": f"handoff_feedback:{src}",
            "feedback_verdict": verdict,
            "feedback_note": note,
        }
        item_id = str(d.get("item_id") or "").strip()
        if item_id:
            out[f"id:{item_id}"] = result
        sig = _sig(d.get("url"), d.get("type"), d.get("parameter"))
        if sig != "||":
            out[f"sig:{sig}"] = result
    if out:
        logger.info(f"[handoff-feedback] loaded {len(out)} verdicts from {path}")
    return out


def match_verdict(vuln: Dict, verdicts: Dict[str, Dict[str, Any]]):
    """finding 命中外部裁决？命中返回 preset ai_result，否则 None。

    匹配优先级：item_id（finding 里有 _handoff_item_id 时）> sig(url|type|param)。
    """
    if not verdicts:
        return None
    try:
        iid = str(vuln.get("_handoff_item_id") or "").strip()
        if iid:
            hit = verdicts.get(f"id:{iid}")
            if hit:
                return hit
        sig = _sig(vuln.get("url"), vuln.get("type"), vuln.get("parameter"))
        return verdicts.get(f"sig:{sig}")
    except Exception:  # noqa: BLE001 - fail-open
        return None
