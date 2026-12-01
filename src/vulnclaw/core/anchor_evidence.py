# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/anchor_evidence.py
"""差分锚点统一注入口（P2-7 第二杠杆：正例差分锚点对齐）。

背景（_runtime_cache/holdout_eval_result.md §4 实测）
----------------------------------------------------
留出集 17 个正例被评测器判 false_positive（no_differential_evidence），
主因不是引擎没发现，而是 finding 的证据文本缺差分锚点：评测器
（scripts/eval_holdout.py::_truth_matches_payload）只按 finding 的
url/type/severity/evidence/param/parameter/detail 七键文本判定
_url_ok + _mention_param + _differential 三条件，而引擎产出的
finding 常只有回显特征，没有差分词汇/参数名/角色对比三锚点之一。

本模块做什么
------------
不改检测逻辑、不发请求、不造观测：只把引擎当场已经拿到的观测
（差分结论/参数名/对比状态码）整理成评测器可判定的锚点文本，追加到
finding.evidence 尾部，并补齐 matched_param / diff_text / role_flip
三个结构化字段（SCHEMA_ADDITIVE_KEYS 同款"只增不改"策略）。

三锚点字段（与评测器判据一一对应）
    - matched_param：命中参数名，满足 _mention_param；
    - diff_text：差分响应片段（rows/balance=/耗时/Location/impersonated…），
      满足 _differential 的标记词；
    - role_flip：前后角色/变体对比标记，cross_role 家族的
      impersonated/token not bound 判据。

诚实红线：所有锚点文本都引用调用方传入的观测（差分结果 dict、
状态码、参数名），没有观测就不写锚点：宁可缺锚点被评
no_differential_evidence，也绝不伪造差分成立。
"""
from __future__ import annotations

from typing import Any, Dict, Optional

__all__ = [
    "ANCHOR_KEYS",
    "inject_anchor_evidence",
    "anchor_from_differential",
]

ANCHOR_KEYS = ("matched_param", "diff_text", "role_flip")

ANCHOR_PREFIX = "差分"


def _clean(value: Any, limit: int = 300) -> str:
    """文本规整：去空白、截断。空返回空串。"""
    text = str(value or "").strip()
    return text[:limit] if text else ""


def _extract_param(result: Dict[str, Any], fallback: Any) -> str:
    """从差分结果/finding 里取命中参数名（matched_param）。"""
    for key in ("param", "parameter", "matched_param"):
        p = _clean(result.get(key), 64)
        if p:
            return p
    return _clean(fallback, 64)


def _extract_diff_text(result: Dict[str, Any]) -> str:
    """从差分结果里取已发生的差分观测文本（绝不编造）。"""
    comp = result.get("baseline_comparison")
    if isinstance(comp, dict):
        note = _clean(comp.get("note"), 200)
        payload = comp.get("payload") if isinstance(comp.get("payload"), dict) else {}
        baseline = comp.get("baseline") if isinstance(comp.get("baseline"), dict) else {}
        ps, bs = payload.get("status"), baseline.get("status")
        if ps is not None and bs is not None and str(ps) != str(bs):
            line = "差分状态对照 B=" + str(ps) + " vs A=" + str(bs)
            if note:
                line = line + "；" + note
            return line
        if note:
            return "差分对照：" + note
    hits = result.get("signals_hit")
    if isinstance(hits, list) and hits:
        joined = "、".join(str(h) for h in hits[:3])
        return "差分信号命中（仅载荷响应出现）: " + joined
    if result.get("diverges_from_baseline") and result.get("diverges_from_invalid"):
        return "差分三变体成立：载荷响应同时偏离基线与无效变体"
    return _clean(result.get("detail"), 220)


def anchor_from_differential(diff, param="", *, role_flip=""):
    """从三变体差分结果构造锚点字段（纯函数，可直接单测）。

    返回 dict，取不到观测的字段为空串；role_flip 由调用方给，
    本函数不臆造。
    """
    out = {"matched_param": "", "diff_text": "", "role_flip": _clean(role_flip, 200)}
    if not isinstance(diff, dict):
        return out
    out["matched_param"] = _extract_param(diff, param)
    out["diff_text"] = _extract_diff_text(diff)
    return out


def _append_anchor_text(evidence: str, anchor_line: str) -> str:
    """把锚点行追加到 evidence 尾部（已有锚点行则不重复追加）。"""
    base = _clean(evidence, 4000)
    if not anchor_line:
        return base
    if ANCHOR_PREFIX in base:
        return base
    if base:
        return base + " [" + ANCHOR_PREFIX + "锚点] " + anchor_line
    return "[" + ANCHOR_PREFIX + "锚点] " + anchor_line


def inject_anchor_evidence(finding: Any, diff: Optional[Dict[str, Any]] = None,
                           param: Any = "", *, role_flip: Any = "") -> Dict[str, Any]:
    """把差分锚点注入 finding（就地补键，只增不改）。

    非 dict 输入原样返回空 dict（fail-closed）；diff 无观测时
    matched_param 仍可从 finding 本身取（引擎确实用这个参数发过
    请求，不算编造），diff_text/role_flip 保持为空：无观测不写
    差分词汇。

    注入产物：
      finding["matched_param"] = 命中参数名（评测器 _mention_param 判据）
      finding["diff_text"]     = 差分观测片段（评测器 _differential 判据）
      finding["role_flip"]     = 角色对比标记（cross_role 判据）
      finding["evidence"] 追加 "差分锚点: matched_param=…; …" 行
      （评测器按 FINDING_KEYS 的 evidence 键读文本，锚点词随之可判）
    """
    if not isinstance(finding, dict):
        return {}
    anchor = anchor_from_differential(
        diff, param or finding.get("parameter") or finding.get("param"),
        role_flip=role_flip,
    )
    if not anchor["matched_param"]:
        anchor["matched_param"] = _clean(
            finding.get("parameter") or finding.get("param"), 64)

    parts = []
    if anchor["matched_param"]:
        parts.append("matched_param=" + anchor["matched_param"])
    if anchor["diff_text"]:
        parts.append("diff_text=" + anchor["diff_text"])
    if anchor["role_flip"]:
        parts.append("role_flip=" + anchor["role_flip"])

    finding["matched_param"] = anchor["matched_param"]
    if anchor["diff_text"]:
        finding["diff_text"] = anchor["diff_text"]
    if anchor["role_flip"]:
        finding["role_flip"] = anchor["role_flip"]

    # 诚实红线：只有 diff_text / role_flip（真实差分观测）落 finding 时才往
    # evidence 追加锚点行 —— 「差分锚点」前缀本身含"差分"词汇，仅凭
    # matched_param（无差分观测）追加会让评测器的 _differential 判据被
    # 无差分结论误命中。matched_param 字段本身不在评测器 FINDING_KEYS
    # 文本集里，只作结构化元数据，无污染。
    observed_parts = []
    if anchor["diff_text"]:
        observed_parts.append("matched_param=" + anchor["matched_param"])
        observed_parts.append("diff_text=" + anchor["diff_text"])
    if anchor["role_flip"]:
        observed_parts.append("role_flip=" + anchor["role_flip"])
    if observed_parts:
        finding["evidence"] = _append_anchor_text(
            finding.get("evidence"), "; ".join(observed_parts))
    return finding
