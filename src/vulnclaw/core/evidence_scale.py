# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/evidence_scale.py
"""两套证据口径的**映射与一致性守卫**（唯一的对照表所在处）。

背景（实测，2026-10-28）
----------------------
仓库里有**两套**描述"这条结论有多可信"的口径，此前各写各的：

| 口径 | 模块 | 维度 | 取值 |
|---|---|---|---|
| 检测等级 | `core/finding_schema.py` | 正向累积，只升不降 | `candidate / suspected / verified / reproduced / oob_confirmed` + 治理态 |
| 证据强度 + 裁决 | `core/chain_proof.py` | 可正可负 | `executed_reproducible / executed_once / static_only`；`proven / disproven / inconclusive` |

两套**不是替代关系而是互补**：
  · `finding_schema` 回答"这条 finding 在检测上走到哪一级"；
  · `chain_proof` 回答"这个**命题**被证明了、被否证了、还是没测出来"。

但互补不等于可以各说各的。真实风险是：
  · 同一份报告里一条 finding 标 `verified`，而它对应的判据结论是 `disproven`
    ⇒ 读者不知道信哪个；
  · 或 `chain_proof` 说 `static_only`，而 `finding_schema` 因某个弱信号
    推进到 `reproduced` ⇒ 报告自相矛盾。

### 为什么不"合并成一套"
astra 的 Q3 要求"strength 和 claim_status 必须分开" ——
`static_only` 不能把"未执行""执行受阻""验证失败"混成同一种状态。
`finding_schema` 的 10 态里**没有"自动否证"这个维度**（`false_positive` 是
**人工治理态**，不是机器判定的否证）。强行合并会丢掉"被证伪"这一档，
而"能证否"恰恰是本轮判据层的核心价值。

⇒ 正确做法：**保留两套 + 建映射表 + 用守卫钉住一致性**，而不是制造一个大枚举。

三条纪律
--------
1. **映射是单向、单值的**：`chain_proof` 的档位 → `finding_schema` 的**上限**。
   反向不成立（`verified` 不能反推出 `executed_once`，因为它可能来自人工复核）。
2. **不可映射处必须显式表达**：`disproven` 在 `finding_schema` 里**没有**
   等价的自动态（只有人工 `false_positive`）⇒ 映射结果带 `requires_governance=True`，
   不得自动写进 `status`。
3. **一致性可机械检查**：`check_consistency()` 返回违规列表，供报告层与守卫调用。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "STRENGTH_TO_MAX_STATUS",
    "VERDICT_TO_STATUS_CEILING",
    "strength_to_status_ceiling",
    "verdict_requires_governance",
    "check_consistency",
    "describe",
]

# ---- Delayed import of constants, to avoid module-level cyclic dependency ----
def _cp():
    from vulnclaw.core import chain_proof

    return chain_proof


def _fs():
    from vulnclaw.core import finding_schema

    return finding_schema


STRENGTH_TO_MAX_STATUS: Dict[str, str] = {
    "executed_reproducible": "reproduced",
    "executed_once": "verified",
    "static_only": "suspected",
}

#: ⇒ Must not automatically write status, must go through `false_positive` management process.
VERDICT_TO_STATUS_CEILING: Dict[str, Tuple[Optional[str], bool]] = {
    "proven": (None, False),
    "inconclusive": ("suspected", False),   # Not detected ⇒ Must not be higher than suspected.
    "disproven": (None, True),        # Need to be managed: Must not automatically enter status.
}

_STATUS_RANK: Dict[str, int] = {
    "candidate": 0,
    "suspected": 1,
    "verified": 2,
    "reproduced": 3,
    "oob_confirmed": 4,
}

GOVERNANCE_STATUSES = frozenset({
    "false_positive", "accepted", "fixed", "reopened", "closed",
})


def _rank(status: Any) -> Optional[int]:
    """检测等级的相对高低。治理态/未知 ⇒ None（不参与比较）。"""
    return _STATUS_RANK.get(str(status or ""))


def strength_to_status_ceiling(strength: Any) -> Optional[str]:
    """证据强度 → 允许的最高检测等级。未知强度 ⇒ `candidate`（最保守）。"""
    s = str(strength or "")
    if s in STRENGTH_TO_MAX_STATUS:
        return STRENGTH_TO_MAX_STATUS[s]
    return "candidate"


def verdict_requires_governance(verdict: Any) -> bool:
    """该裁决是否**必须**走人工治理（不得自动写 status）。"""
    v = str(verdict or "")
    return bool(VERDICT_TO_STATUS_CEILING.get(v, (None, False))[1])


def check_consistency(finding: Any) -> List[Dict[str, Any]]:
    """检查一条 finding 的**两套口径是否自相矛盾**。

    期望的 finding 形状（缺哪项就跳过对应检查，不误报）::

        {"status": "verified", "chain_proof": {"strength": ..., "verdict": ...}}

    返回违规列表；空列表 = 一致或信息不足（**不把"没数据"当成"违规"**）。
    """
    out: List[Dict[str, Any]] = []
    if not isinstance(finding, dict):
        return out
    cp = finding.get("chain_proof")
    if not isinstance(cp, dict):
        return out
    status = str(finding.get("status") or "")
    strength = str(cp.get("strength") or "")
    verdict = str(cp.get("verdict") or "")

    rank = _rank(status)
    if rank is None:
        # Management state: Decided by human authority, **not** compared with criterion strength (otherwise it will cause false positives).
        return out

    ceiling = strength_to_status_ceiling(strength) if strength else None
    if ceiling:
        cr = _rank(ceiling)
        if cr is not None and rank > cr:
            out.append({
                "code": "STATUS_EXCEEDS_STRENGTH",
                "detail": "检测等级 %s 高于证据强度 %s 允许的上限 %s"
                          % (status, strength, ceiling),
            })

    vc, needs_gov = VERDICT_TO_STATUS_CEILING.get(
        verdict, (None, False))
    if needs_gov:
        out.append({
            "code": "DISPROVEN_NEEDS_GOVERNANCE",
            "detail": "判据结论为 disproven，但 status=%s；"
                      "finding_schema 无自动否证态 ⇒ 必须走人工治理"
                      % (status or "?"),
        })
    elif vc:
        vr = _rank(vc)
        if vr is not None and rank > vr:
            out.append({
                "code": "STATUS_EXCEEDS_VERDICT",
                "detail": "检测等级 %s 高于裁决 %s 允许的上限 %s"
                          % (status, verdict, vc),
            })
    return out


def describe() -> Dict[str, Any]:
    """自描述：把两套口径与映射关系摊开（供文档/诊断使用）。"""
    return {
        "detection_levels": list(_STATUS_RANK),
        "governance_statuses": sorted(GOVERNANCE_STATUSES),
        "strengths": list(STRENGTH_TO_MAX_STATUS),
        "verdicts": list(VERDICT_TO_STATUS_CEILING),
        "strength_to_max_status": dict(STRENGTH_TO_MAX_STATUS),
        "verdict_to_ceiling": {k: v[0] for k, v in
                               VERDICT_TO_STATUS_CEILING.items()},
        "verdict_needs_governance": sorted(
            k for k, v in VERDICT_TO_STATUS_CEILING.items() if v[1]),
        "note": "两套口径互补：前者答'检测到哪一级'，后者答'命题是否被证明'。"
                "disproven 在 finding_schema 无自动对应态 ⇒ 必须人工治理。",
    }
