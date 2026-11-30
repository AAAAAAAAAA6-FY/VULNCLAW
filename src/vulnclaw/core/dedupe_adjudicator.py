# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SP2.5 组内歧义去重裁决（纯函数规则版；LLM 裁决留 pluggable 接口）。

背景：core/dedupe.deterministic_dedupe 会把“同位置同类型、但参数/证据不同”的
finding 簇放进 ambiguous_groups（报告里即 dedupe_ambiguous 字段）；扫描链路当前
对这一层只做“全部保留备查”（phases_report.py 明示“暂未接入 LLM 裁决”）。

本模块补上**规则裁决**这一环（零网络、零 LLM 成本、纯函数可测）：
  - 同 url 同 type 同 param（高相似）→ suggest "merge"（弱者并入组内最强者）；
  - url/type/param/method/证据文本全同（近似完全重复）→ suggest "drop"；
  - severity 冲突（组内严重度跨度 >= 2 级）→ 一律 suggest "keep"（宁多报不漏报，
    待人工/LLM 复核）；
  - 其余（参数不同=可能真是不同注入点）→ 默认 suggest "keep"。

LLM 接入（**本模块不调 LLM**）：adjudicate_groups(groups, adjudicator_fn=...)
的 adjudicator_fn 是预留接口——签名 (group, rule_result) -> list[dict] | None，
传入即由它给出该组最终逐条裁决（返回非法/抛异常时 fail-open 回规则结果）。
默认 None = 纯规则裁决。消费入口（待接线）：phases_report 的 dedupe_ambiguous
字段可直接喂给本模块，接线时不动 dedupe/dedupe_adjudicator 的任何契约。
"""

import re
from typing import Any, Callable, Dict, List, Optional

_WS_RE = re.compile(r"\s+")

#: 逐条 suggested_action 的合法取值。
ACTIONS = ("keep", "merge", "drop")

#: severity 归一排序（裁决只比大小，不判业务）。
_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

#: 组内严重度跨度达到该值视为冲突（例如 Critical vs Low）。
_SEV_CONFLICT_SPREAD = 2


def _norm(v: Any) -> str:
    return _WS_RE.sub(" ", str(v or "")).strip().lower()


def _sev_rank(v: Any) -> int:
    return _SEV_RANK.get(_norm(v), 0)


def _finding_ref(c: Dict[str, Any], idx: int) -> str:
    """候选的稳定引用：优先 dedupe 给的 id（finding_id 或 url），兜底组内序号。"""
    ref = str(c.get("id") or c.get("url") or "").strip()
    return ref or "candidate-%d" % idx


def _verdict(ref: str, action: str, reason: str) -> Dict[str, str]:
    return {"finding_ref": ref, "suggested_action": action, "reason": reason}


def rule_adjudicate_group(group: Dict[str, Any]) -> List[Dict[str, str]]:
    """对一个 ambiguous 组做规则裁决，逐条输出 verdict（按位置桶+组内原序）。

    输入是 dedupe.py 产出的组（含 candidates 列表）；空组/无候选返回 []。
    规则只看 url/type/param/method/severity/证据文本，不做任何 I/O。
    """
    candidates = [c for c in (group or {}).get("candidates") or []
                  if isinstance(c, dict)]
    if not candidates:
        return []

    # severity 冲突：组内严重度跨度 >= 2 → 全组保守 keep（含本要 merge/drop 者）。
    ranks = [_sev_rank(c.get("severity")) for c in candidates]
    conflict = (max(ranks) - min(ranks)) >= _SEV_CONFLICT_SPREAD

    # 位置桶：url+type+param+method 全同者视为同位置候选，桶内比强弱。
    buckets: Dict[Any, List[int]] = {}
    for i, c in enumerate(candidates):
        key = (_norm(c.get("url")), _norm(c.get("type")),
               _norm(c.get("parameter")), _norm(c.get("method")) or "get")
        buckets.setdefault(key, []).append(i)

    out: List[Dict[str, str]] = []
    for _key, idxs in buckets.items():
        ordered = sorted(idxs,
                         key=lambda i: (-_sev_rank(candidates[i].get("severity")), i))
        strongest = ordered[0]
        for i in idxs:
            c = candidates[i]
            ref = _finding_ref(c, i)
            if len(idxs) == 1:
                out.append(_verdict(ref, "keep", "组内该位置/参数唯一候选，默认保留"))
                continue
            if conflict:
                out.append(_verdict(ref, "keep",
                                    "severity 冲突（组内严重度跨度>=2），保留待人工/LLM 复核"))
                continue
            if i == strongest:
                out.append(_verdict(ref, "keep", "同 url/type/param 候选中强度最高者，保留"))
                continue
            same_evidence = (_norm(c.get("evidence"))
                             == _norm(candidates[strongest].get("evidence")))
            if _norm(c.get("evidence")) and same_evidence:
                out.append(_verdict(ref, "drop",
                                    "与组内最强候选 url/type/param/method/证据全同，近似完全重复"))
            else:
                out.append(_verdict(ref, "merge",
                                    "同 url 同 type 同 param 高相似，建议并入组内最强候选"))
    return out


def _valid_verdicts(items: Any) -> bool:
    if not isinstance(items, list):
        return False
    return all(isinstance(v, dict) and v.get("suggested_action") in ACTIONS
               for v in items)


def adjudicate_groups(groups: List[Dict[str, Any]],
                      adjudicator_fn: Optional[Callable[..., Any]] = None
                      ) -> List[Dict[str, str]]:
    """对 ambiguous_groups 列表逐组裁决，拼接输出逐条 verdict。

    adjudicator_fn: 可插拔裁决函数 (group, rule_result) -> list[dict] | None。
      - None（默认）：纯规则裁决（rule_adjudicate_group），本模块**不调 LLM**；
      - 传入自定义函数（如未来的 LLM 裁决包装器）：其返回值作为该组最终 verdict；
        返回 None / 结构非法 / 抛异常时 fail-open 回退规则结果（不炸主流程）。
    """
    verdicts: List[Dict[str, str]] = []
    for group in (groups or []):
        if not isinstance(group, dict):
            continue
        rule_result = rule_adjudicate_group(group)
        final = rule_result
        if callable(adjudicator_fn):
            try:
                override = adjudicator_fn(group, rule_result)
            except Exception:  # noqa: BLE001 - 裁决失败不影响主流程（fail-open）
                override = None
            if _valid_verdicts(override):
                final = override
        verdicts.extend(final)
    return verdicts


__all__ = ["ACTIONS", "rule_adjudicate_group", "adjudicate_groups"]
