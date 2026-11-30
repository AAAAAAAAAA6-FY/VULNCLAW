# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

# core/chain_verifier_plan.py
"""chain_verifier 第一砖（2026-11-24 R13）：把 static_only 链候选变成**机器可读的重验证计划**。

定位（对应报告里的「候选需按 chain_verifier 验证」口径）：
  * 本模块**不执行**任何请求——它只把聚合层候选翻译成可执行的核查清单
    （每条 involved finding ⇒ 一个 revalidate_evidence 步骤：重放 URL 并确认
    证据仍可复现）。执行与证据记账属于后续 chain_verifier 执行层。
  * 候选 ≠ 漏洞的铁律随行：计划不改写 verdict/evidence_strength——
    static_only 在执行证据产生之前**永不**升级（chain_proof 铁律 2）。
  * fail-closed：候选非 dict / involved 缺失 ⇒ 该候选跳过；输入畸形 ⇒ []。

消费面：enrich_report（渲染侧）与 scan_runner（JSON 落盘侧）在攻击链候选
就位后调用 attach_verify_plans(report)——幂等，重复调用不改写已生成的计划。
"""
from __future__ import annotations

__all__ = ["PLAN_VERSION", "build_verification_plans", "attach_verify_plans",
          "execute_verify_plan", "execute_for_report"]

PLAN_VERSION = "cvp1"


def _plan_for_candidate(candidate: dict) -> dict | None:
    """单条候选 ⇒ 重验证计划；结构不合规 ⇒ None（fail-closed）。"""
    if not isinstance(candidate, dict):
        return None
    chain_id = str(candidate.get("chain_id") or "").strip()
    pattern = str(candidate.get("pattern") or "").strip()
    if not chain_id or not pattern:
        return None
    involved = candidate.get("involved_findings") or []
    if not isinstance(involved, list):
        return None
    steps = []
    for idx, inv in enumerate(involved, 1):
        if not isinstance(inv, dict):
            continue
        url = str(inv.get("url") or "").strip()
        ftype = str(inv.get("type") or "").strip()
        if not url or not ftype:
            continue
        evidence = str(inv.get("evidence") or "").strip()
        steps.append({
            "step": len(steps) + 1,
            "action": "revalidate_evidence",
            "url": url,
            "expect": {"type": ftype, "evidence_still_reproducible": True},
            "evidence_ref": evidence[:120],
        })
    if not steps:
        return None
    return {
        "plan_version": PLAN_VERSION,
        "chain_id": chain_id,
        "pattern": pattern,
        "pattern_name": str(candidate.get("pattern_name") or ""),
        "hosts": list(candidate.get("hosts") or []),
        "steps": steps,
        "oracle": (
            "逐步重放各步骤 URL：落点消失（非 200/unreachable）⇒ 链候选标记 "
            "chain_evidence_stale（降级/作废走治理态）；落点在但报告句式未复现 ⇒ "
            "needs_review 人工复核——不静默、不升级（双判据，R19）"
        ),
        "note": (
            "本计划是重验证清单而非漏洞利用指令；执行产生的证据必须按 chain_proof "
            "三档强度记账，static_only 在执行证据出现之前永不升级"
        ),
    }


def build_verification_plans(report_json) -> list:
    """报告（或候选列表） ⇒ 重验证计划清单（纯函数，零网络，fail-closed）。"""
    try:
        if not isinstance(report_json, dict):
            return []
        candidates = report_json.get("attack_chain_candidates")
        if not isinstance(candidates, list) or not candidates:
            return []
        plans = []
        for cand in candidates:
            plan = _plan_for_candidate(cand)
            if plan is not None:
                plans.append(plan)
        return plans
    except Exception:  # noqa: BLE001 - 计划生成失败不得影响报告链路（fail-closed）
        return []


def attach_verify_plans(report) -> int:
    """就地给 attack_chain_candidates 的每条候选补 verify_plan（幂等）。

    返回补写的候选条数；报告无候选/候选已带计划 ⇒ 0。任何异常吞掉
    （fail-closed，不影响报告链路）。
    """
    attached = 0
    try:
        if not isinstance(report, dict):
            return 0
        candidates = report.get("attack_chain_candidates")
        if not isinstance(candidates, list):
            return 0
        plans_by_id = {}
        for plan in build_verification_plans({"attack_chain_candidates": candidates}):
            plans_by_id[plan.get("chain_id")] = plan
        for cand in candidates:
            if not isinstance(cand, dict) or cand.get("verify_plan") is not None:
                continue
            plan = plans_by_id.get(str(cand.get("chain_id") or ""))
            if plan is not None:
                cand["verify_plan"] = plan
                attached += 1
        return attached
    except Exception:  # noqa: BLE001 - 计划挂载失败不影响报告链路
        return attached

async def execute_verify_plan(plan: dict, session=None, timeout: float = 15.0) -> dict:
    """执行单份 cvp1 计划：逐步重放 URL 并确认证据仍可复现。

    铁律纪律：本函数只回答「链环落点与证据还在不在」，**绝不**升级
    verdict/evidence_strength（chain_proof 铁律 2：重算旧谓词不产生新证据）。
    双判据（R19）：stale 只由「落点消失」（非 200/unreachable）触发；
    落点在但报告句式未复现 ⇒ needs_review（人工复核，不静默、不升级）。
    fail-soft：单步异常 ⇒ unreachable（不中断整份计划）。
    """
    if not isinstance(plan, dict):
        raise ValueError("plan must be a dict")
    steps_in = plan.get("steps") or []
    out_steps = []
    stale_count = 0
    unreachable_count = 0
    revalidated = 0
    needs_review_count = 0
    try:
        from vulnclaw.core.utils import async_get
    except Exception as _exc:  # noqa: BLE001 - 传输层不可用 ⇒ 整份计划 unreachable
        return {"chain_id": str(plan.get("chain_id") or ""), "steps": [],
                "revalidated": 0, "stale_count": len(steps_in),
                "unreachable_count": len(steps_in),
                "chain_evidence_stale": bool(steps_in),
                "error": f"transport unavailable: {_exc}"}
    for step in steps_in:
        if not isinstance(step, dict):
            continue
        url = str(step.get("url") or "").strip()
        ev_ref = str(step.get("evidence_ref") or "").strip()
        entry = {"step": step.get("step"), "url": url, "status": 0,
                 "evidence_present": False, "stale": True, "unreachable": False}
        if not url:
            entry["unreachable"] = True
            out_steps.append(entry)
            unreachable_count += 1
            continue
        try:
            resp = await async_get(url, session=session, timeout=timeout, no_retry=True)
            if isinstance(resp, tuple) and len(resp) >= 2:
                entry["status"] = int(resp[0] or 0)
                text = str(resp[1] or "")
            else:
                entry["unreachable"] = True
                out_steps.append(entry)
                unreachable_count += 1
                continue
            if entry["status"] == 0:
                # status 0 = 连接失败/重试耗尽（async_get 的错误形态）⇒ unreachable
                entry["unreachable"] = True
                out_steps.append(entry)
                unreachable_count += 1
                continue
        except Exception:  # noqa: BLE001 - 单步失败 ⇒ unreachable，不中断计划
            entry["unreachable"] = True
            out_steps.append(entry)
            unreachable_count += 1
            continue
        # —— 双判据（R19 演进，E2E 实测驱动）：evidence_ref 是**报告句式**，
        # 重放页面不可能逐字复现 ⇒ 单一子串判据会把活面误标 stale（保守误报）。
        #   surface_alive = 200（链环的落点还在——事实基础未消失）
        #   evidence_present = 报告句式子串仍在（强确认信号，通常只在证据为
        #   「响应内可复现文本」时成立）
        # ⇒ stale 只由「落点消失」触发；子串缺失但落点在 ⇒ needs_review（人工复核），
        #   绝不静默当作「没问题」，也绝不升级 verdict（铁律 2 不变）。
        surface_alive = entry["status"] == 200
        present = bool(ev_ref) and (ev_ref[:80] in text)
        entry["surface_alive"] = surface_alive
        entry["evidence_present"] = present
        entry["needs_review"] = bool(surface_alive and ev_ref and not present)
        entry["revalidation"] = "gone" if not surface_alive else ("strong" if present else "weak")
        entry["stale"] = not surface_alive
        if not surface_alive:
            stale_count += 1
        elif present:
            revalidated += 1
        else:
            needs_review_count += 1
        out_steps.append(entry)
    return {
        "chain_id": str(plan.get("chain_id") or ""),
        "steps": out_steps,
        "revalidated": revalidated,
        "needs_review_count": needs_review_count,
        "stale_count": stale_count,
        "unreachable_count": unreachable_count,
        "chain_evidence_stale": (stale_count + unreachable_count) > 0,
    }


async def execute_for_report(report, session=None, timeout: float = 15.0) -> int:
    """对报告内每条带 verify_plan 的候选执行重验证；结果写回候选（幂等友好）。

    写回字段：candidate["verify_exec"] = execute_verify_plan(...)；
    candidate["chain_evidence_stale"] = 结果的 staleness。verdict 永不改写。
    返回执行的候选条数。候选无计划/已执行过 ⇒ 跳过（幂等）。
    """
    executed = 0
    try:
        if not isinstance(report, dict):
            return 0
        candidates = report.get("attack_chain_candidates")
        if not isinstance(candidates, list):
            return 0
        for cand in candidates:
            if not isinstance(cand, dict):
                continue
            plan = cand.get("verify_plan")
            if not isinstance(plan, dict):
                continue
            if cand.get("verify_exec") is not None:
                continue
            result = await execute_verify_plan(plan, session=session, timeout=timeout)
            cand["verify_exec"] = result
            cand["chain_evidence_stale"] = bool(result.get("chain_evidence_stale"))
            executed += 1
        return executed
    except Exception:  # noqa: BLE001 - 执行失败不影响报告结构（fail-closed）
        return executed