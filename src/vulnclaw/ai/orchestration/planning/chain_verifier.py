# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/planning/chain_verifier.py
"""链验证 + 干跑 —— 规划出来的链**先自证闭合**，再谈执行。

两级可信度
----------
1. `verify_chain`（纯谓词求值，零网络）：第 i 步的 requires 必须被「初始事实 ∪ 前 i-1 步
   produces」覆盖；全覆盖才算闭合。**不闭合的链一律不准执行**。
2. `execute_chain`：默认 **dry-run**（只回放校验轨迹）；要真跑必须同时满足
   `allow_real=True` **且** 过 `danger_guard.require_approval("exploit_chain")`，并注入
   `runner`（真实执行器由上层提供；本模块不内置任何 HTTP 发送）。
"""
import inspect
from typing import Any, Callable, Dict, Optional, Sequence

from vulnclaw.core.logger import logger

from .capabilities import canonical_facts
from .planner import AttackChain

__all__ = ["verify_chain", "dry_run", "execute_chain"]


def verify_chain(chain: AttackChain, caps: Optional[Sequence[Any]] = None,
                 initial_facts: Sequence[str] = ()) -> Dict[str, Any]:
    """逐步校验 pre/post 闭合。返回 {ok, violations, trace, final_facts, missing_goal}。

    `caps` 仅用于给出更可读的不可行原因（可选）。

    **口径（P0-3，2026-11-05）**：集合运算一律走 `canonical_facts` 归一 ——
    否则「规划器用规范事实找到的链」会被校验器用原样事实判成不闭合（同一批
    事实两套比对口径）。`trace` / `violations` 里回报的仍是**原样** requires /
    produces 文案：诊断与报告要能对上被校验的那条链本身。
    """
    facts = set(canonical_facts(initial_facts))
    violations: list = []
    trace: list = []
    steps = list(getattr(chain, "steps", None) or [])
    broken = False
    # Stage ④ (2026-11-07): Incorporate the impact/cleanup contract of `Capability` into the verification trace.
    # Why must this consumption point exist: `effect_scope`/`cleanup`/`budget_s`/`inputs` four fields
    _cap_by_id: Dict[str, Any] = {}
    for _c in (caps or ()):
        _cid = str(getattr(_c, "id", "") or "")
        if _cid:
            _cap_by_id[_cid] = _c

    def _impact_of(capability_id: str) -> Dict[str, Any]:
        _c = _cap_by_id.get(str(capability_id or ""))
        if _c is None:
            return {}
        return {
            "effect_scope": str(getattr(_c, "effect_scope", "") or ""),
            "cleanup": str(getattr(_c, "cleanup", "") or ""),
            "budget_s": float(getattr(_c, "budget_s", 0.0) or 0.0),
            "inputs": list(getattr(_c, "inputs", ()) or ()),
        }

    for i, st in enumerate(steps):
        if broken:
            # Chain broken → Subsequent steps **not reached**: Do not accumulate its produces, otherwise it will disguise 'not reached' as 'completed'
            trace.append({"step": i + 1, "capability": st.capability_id,
                          "requires": list(st.requires), "produces": list(st.produces),
                          "missing": [], "side_effect": bool(st.side_effect),
                          "reached": False,
                          "impact": _impact_of(st.capability_id)})
            continue
        missing = sorted({str(x) for x in st.requires
                          if str(x).strip().lower() not in facts})
        if missing:
            violations.append({"step": i + 1, "capability": st.capability_id,
                               "missing": missing})
            broken = True
            trace.append({"step": i + 1, "capability": st.capability_id,
                          "requires": list(st.requires), "produces": list(st.produces),
                          "missing": missing, "side_effect": bool(st.side_effect),
                          "reached": False,
                          "impact": _impact_of(st.capability_id),
                          "required_inputs": list(
                              getattr(_cap_by_id.get(st.capability_id), "inputs", ()) or ())})
            continue
        facts |= canonical_facts(st.produces)
        trace.append({"step": i + 1, "capability": st.capability_id,
                      "requires": list(st.requires), "produces": list(st.produces),
                      "missing": [], "side_effect": bool(st.side_effect),
                      "reached": True,
                      "impact": _impact_of(st.capability_id)})

    goal_facts = {str(f) for f in (getattr(chain, "goal_facts", None) or ())}
    missing_goal = sorted(str(f) for f in goal_facts
                          if str(f).strip().lower() not in facts) if goal_facts else []
    ok = not violations and not missing_goal
    return {"ok": ok, "violations": violations, "trace": trace,
            "final_facts": sorted(facts), "missing_goal": missing_goal}


def dry_run(chain: AttackChain, caps: Optional[Sequence[Any]] = None,
            initial_facts: Sequence[str] = ()) -> Dict[str, Any]:
    """干跑：只做谓词回放（不发任何请求），返回与 `verify_chain` 同构的结果。"""
    result = verify_chain(chain, caps, initial_facts)
    result["dry_run"] = True
    if not result["ok"] and not getattr(chain, "feasible", False):
        result["reason"] = getattr(chain, "blocked_reason", "") or "链不可行"
    return result


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def execute_chain(chain: AttackChain, *,
                        runner: Optional[Callable[[Any], Any]] = None,
                        initial_facts: Sequence[str] = (),
                        caps: Optional[Sequence[Any]] = None,
                        allow_real: bool = False) -> Dict[str, Any]:
    """执行链。**三重闸**：链闭合 → allow_real → danger_guard；任一不过即不执行。"""
    ver = verify_chain(chain, caps, initial_facts)
    if not ver["ok"]:
        return {"executed": False, "reason": "链未闭合（pre/post 校验未通过）", "verify": ver}
    if not allow_real:
        return {"executed": False, "reason": "dry-run（默认不真跑）", "verify": ver}
    if runner is None:
        return {"executed": False, "reason": "未提供 runner（仅规划，不执行）", "verify": ver}

    try:
        from vulnclaw.core.danger_guard import guard

        detail = f"chain={getattr(chain, 'id', '')} goal={getattr(chain, 'goal', '')} steps={len(ver['trace'])}"
        if not guard.require_approval("exploit_chain", detail):
            return {"executed": False, "reason": "danger_guard 拒绝（默认 deny）", "verify": ver}
    except Exception as exc:  # noqa: BLE001 - Handle guardian exceptions as rejection
        return {"executed": False, "reason": f"danger_guard 不可用: {exc}", "verify": ver}

    results = []
    for st in chain.steps:
        try:
            results.append({"capability": st.capability_id,
                            "result": await _maybe_await(runner(st))})
        except Exception as exc:  # noqa: BLE001 - Single-step failure terminates (do not continue blindly)
            logger.debug(f"[CHAIN] 步骤 {st.capability_id} 失败: {exc}")
            results.append({"capability": st.capability_id, "error": str(exc)[:200]})
            return {"executed": False, "reason": "执行中途失败", "results": results, "verify": ver}
    return {"executed": True, "results": results, "verify": ver}
