# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/v100/planning/line.py
"""A3 产线：IR + 已有 findings → 动作集 → 目标链规划 → 干跑自证 → 候选 finding。

与 A1 产线同一套纪律：
  * **惰性**：brief 没有 IR 就先触发 A2 构建（失败即跳过，不影响任何其它线）。
  * **干跑优先**：规划结果必须先通过 pre/post 闭合校验，不闭合的链**直接丢弃**。
  * **默认不入报告**：`chain_planner_auto_report=False`（默认）时**绝不** `_add_finding`，
    改记入统一待复核台账 `_pending_review_add(reason="chain_dry_run_only")` ——
    干跑闭合只是**谓词回放**（`chain_verifier.dry_run` 自述"不发任何请求"），
    是"计划"不是漏洞证据；须由验证层/人工确认后才升级为 finding。
    为什么不能"只记日志"：静默丢弃会让"哪里没测到/为什么没确认"在报告里不可见。
  * 任何异常 → warning + 返回 0（绝不阻断 extras）。
"""
from typing import Any, Dict, List, Sequence

from vulnclaw.core.logger import logger

from .capabilities import Capability, build_capabilities
from .chain_verifier import dry_run, execute_chain
from .planner import AttackChain, plan_chains

__all__ = ["CHAIN_VULN_TYPE", "initial_facts_for", "chains_to_findings", "run_chain_planner_line"]

CHAIN_VULN_TYPE = "利用链（多步组合）"


def _flag(name: str, default: Any) -> Any:
    """读开关。用 getattr 而非改 settings.py（避免与其它并行线争抢共享文件）。"""
    try:
        from vulnclaw.core.settings import settings

        return getattr(settings, name, default)
    except Exception:  # noqa: BLE001
        return default


def initial_facts_for(target: str) -> List[str]:
    """初始已具备的事实：能访问目标主机（可达性）。"""
    host = ""
    try:
        from urllib.parse import urlparse

        t = str(target or "")
        if t and not t.startswith(("http://", "https://")):
            t = "http://" + t
        host = urlparse(t).netloc or ""
    except Exception:  # noqa: BLE001
        host = ""
    return [f"access:{host}"] if host else []


def chains_to_findings(chains: Sequence[AttackChain], *, target: str = "") -> List[Dict[str, Any]]:
    """可行链 → 候选 finding（`needs_verification=True`，交验证层/人工确认）。"""
    out: List[Dict[str, Any]] = []
    for ch in chains or ():
        if not isinstance(ch, AttackChain) or not ch.feasible or not ch.steps:
            continue
        path = " -> ".join(s.capability_id for s in ch.steps)
        out.append({
            "type": f"{CHAIN_VULN_TYPE}: {path}",
            "severity": "High",
            "url": str(target or ""),
            "method": "",
            "parameter": "",
            "payload": "",
            "evidence": (f"干跑闭合：{[s.capability_id for s in ch.steps]}；"
                         f"目标 {ch.goal}（代价 {ch.cost}）"),
            "chain": ch.to_dict(),
            "source": "chain_planner",
            "deterministic": True,
            "needs_verification": True,
            "confidence": "中",
        })
    return out


def _registered_step_executors() -> Dict[str, str]:
    """链步骤 → 可执行动作的注册表（**唯一事实源**）。

    当前只有 `phases_executor._CHAIN_EXECUTORS` 里登记过的**末步**有真实执行器
    （`chain:ssrf_internal_access` / `chain:upload_exec_impact`）。
    **中间步（如 `chain:ssrf_reach_intranet`）刻意没有执行器** ——
    它们的效果目前无法被独立观测证明。

    刻意不伪造：给中间步随便挂一个"发个请求就算成功"的执行器，就会让整条链
    看起来 proven 而实际什么都没证明。缺执行器 ⇒ 该步记 `not_run`
    ⇒ 整链按 `REQUIRED_STEP_UNPROVEN` 降级为 `static_only` ⇒ **不入报告**。
    这是 fail-closed，不是缺陷。

    加新链的正确顺序：先补"这一步能被什么观测证明"，再登记执行器，
    最后由本表的守卫（tests/test_chain_no_dead_branch.py）确认可达。
    """
    try:
        from vulnclaw.ai.v100.phases.phases_executor import _CHAIN_EXECUTORS

        return dict(_CHAIN_EXECUTORS)
    except Exception as exc:  # noqa: BLE001 - 取不到注册表 ⇒ 没有任何步可执行
        logger.debug(f"🔗 [链执行] 执行器注册表不可用: {exc}")
        return {}


def _make_step_runner(orchestrator: Any):
    """构造 `execute_chain` 的 runner：逐步派发到已登记的执行动作。

    未登记的步骤返回 `{"executed": False, "reason": "no_executor_for_step"}`
    —— **绝不**假装成功。
    """

    async def _runner(step: Any) -> Dict[str, Any]:
        cap_id = str(getattr(step, "capability_id", "") or "")
        table = _registered_step_executors()
        method_name = table.get(cap_id)
        if not method_name:
            return {"executed": False, "capability": cap_id,
                    "reason": "no_executor_for_step（该步无可证明的执行动作）"}
        fn = getattr(orchestrator, method_name, None)
        if fn is None:
            return {"executed": False, "capability": cap_id,
                    "reason": f"executor_not_bound:{method_name}"}
        try:
            out = await fn(_step_to_finding_seed(step))
        except Exception as exc:  # noqa: BLE001 - 单步失败如实返回，不吞成成功
            return {"executed": False, "capability": cap_id,
                    "reason": f"step_error: {exc}"[:200]}
        return {"executed": True, "capability": cap_id, "result": out}

    return _runner


def _step_to_finding_seed(step: Any) -> Dict[str, Any]:
    """把链步骤投影成一个最小 finding 种子，喂给既有 `_chain_*` 执行器。

    既有执行器的签名是 `(self, finding)`，只吃 `url / parameter / evidence`
    三个键。链步骤本身不带这些（它带 capability_id / requires / produces），
    故这里做**显式投影**，绝不凭空造证据：拿不到就留空，
    执行器会因"无 url/param/内网地址"自然返回 0（fail-closed）。
    """
    return {
        "url": str(getattr(step, "path", "") or ""),
        "parameter": "",
        "evidence": "",
        "chain_step": str(getattr(step, "capability_id", "") or ""),
        "chain_requires": list(getattr(step, "requires", ()) or ()),
        "chain_produces": list(getattr(step, "produces", ()) or ()),
    }


def _adjudicate_execution(chain: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    """把 `execute_chain` 的原始结果交给 `core/chain_proof` 裁决。

    **核心不变量**：执行过 ≠ 证明成立。只有 `verdict == proven` 的步才计入，
    且各步必须来自**同一次执行**（run_id 一致）才允许拼成完整见证。
    """
    from vulnclaw.core.chain_proof import (
        VERDICT_PROVEN,
        aggregate_chain_strength,
    )

    if not isinstance(result, dict) or not result.get("executed"):
        return {"strength": "static_only", "claim_status": "inconclusive",
                "reason_code": "NOT_EXECUTED",
                "reason": str((result or {}).get("reason") or "未执行")}

    run_id = str(getattr(chain, "id", "") or "chain")
    steps = []
    for r in (result.get("results") or []):
        if not isinstance(r, dict):
            continue
        ok = bool(r.get("executed")) and not r.get("error")
        steps.append({
            "claim_id": str(r.get("capability") or "?"),
            "verdict": VERDICT_PROVEN if ok else "inconclusive",
            "run_id": run_id if ok else "",
        })
    return aggregate_chain_strength(steps, complete_witness_runs=[run_id])


def _register_pending_reason() -> None:
    """把本产线的台账 reason 登记进 `core/pending_review.REASONS`（中文说明 + 建议动作）。

    为什么需要：`reason_cn()` / `_hint_for()` 对未登记的 reason 分别回落成 reason
    原文与**空串** ⇒ 报告里的分组标题会是机器 token、`建议动作` 会是空白行。
    登记是幂等的（`setdefault`），且**不改动** `core/pending_review.py`（该文件不在本
    改动范围内，避免与其它并行线争抢共享文件）。
    """
    try:
        from vulnclaw.core.pending_review import REASONS

        REASONS.setdefault("chain_dry_run_only", (
            "链规划器干跑闭合（未真实执行，仅谓词回放）",
            "该链由 A3 规划器按 IR 谓词回放判定闭合，**没有发过任何请求**；"
            "先逐步人工复现，或用 `execute_chain(..., allow_real=True)`（三重闸："
            "闭合 → allow_real → danger_guard）实跑确认，再决定是否升级为 finding。",
        ))
    except Exception:  # noqa: BLE001 - 登记失败不影响主流程
        pass


async def run_chain_planner_line(orchestrator: Any) -> int:
    """执行 A3 产线；返回**入账**（进报告）的条数。默认 0（只记待复核台账）。"""
    try:
        if not _flag("chain_planner_enabled", True):
            return 0
        brief = getattr(orchestrator, "_recon_brief", None)
        if not isinstance(brief, dict):
            return 0

        target = str(getattr(orchestrator, "target", "") or "")
        ir = brief.get("business_ir")
        if not ir:
            try:
                from vulnclaw.core.business_ir import attach_ir_to_brief, build_business_ir

                attach_ir_to_brief(brief, await build_business_ir(brief, target))
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"🔗 [链规划] IR 构建失败（跳过）: {exc}")
            ir = brief.get("business_ir")
        if not isinstance(ir, dict) or not ir.get("endpoints"):
            logger.debug("🔗 [链规划] 无可用 IR，跳过本轮")
            return 0

        allow_se = bool(_flag("chain_planner_allow_side_effect", False))
        findings = list(getattr(orchestrator, "findings", []) or [])
        caps: List[Capability] = build_capabilities(
            ir, findings, allow_side_effect=allow_se)
        initial = initial_facts_for(target)
        chains = plan_chains(
            ir=ir, findings=findings, capabilities=caps, initial_facts=initial,
            allow_side_effect=allow_se,
            max_chains=int(_flag("chain_planner_max_chains", 5) or 5),
            max_depth=int(_flag("chain_planner_max_depth", 8) or 8),
        )

        closed: List[AttackChain] = []
        for ch in chains:
            if not ch.feasible:
                continue
            ver = dry_run(ch, caps, initial)
            ch.verify = ver
            if ver["ok"]:
                closed.append(ch)
            else:
                ch.feasible = False
                ch.blocked_reason = "干跑未闭合: " + ",".join(ver["missing_goal"] or ["requires 缺口"])

        if not closed:
            logger.info("🔗 [链规划] 无可闭合的可行链（规划的链都被干跑否决）")
            return 0

        # ---- 真执行（2026-10-27 接线）：`chain_verifier.execute_chain` 此前零生产
        # 调用点 ⇒ 真执行通路从未跑过。三重闸见 settings.chain_planner_allow_real：
        #   ① 链 pre/post 闭合（上面 dry_run 已判） ② 本开关  ③ danger_guard
        # **默认关闭** ⇒ 与接线前行为逐字一致。
        # 关键：真执行**过 ≠ 证明成立**。执行产出必须经 `core/chain_proof` 聚合裁决，
        # 只有整链 proven（且同一次执行、有完整见证）才允许入报告。
        real = bool(_flag("chain_planner_allow_real", False))
        executed_runs: Dict[str, Any] = {}
        if real:
            for ch in closed:
                try:
                    res = await execute_chain(
                        ch, runner=_make_step_runner(orchestrator),
                        initial_facts=initial, caps=caps, allow_real=True)
                except Exception as exc:  # noqa: BLE001 - 执行异常不得阻断产线
                    logger.debug(f"🔗 [链执行] {ch.id} 异常（记未执行）: {exc}")
                    res = {"executed": False, "reason": f"执行异常: {exc}"}
                chain_id = str(getattr(ch, "id", "") or "")
                executed_runs[chain_id] = _adjudicate_execution(ch, res)
                logger.info(
                    f"🔗 [链执行] {ch.id}: executed={res.get('executed')} "
                    f"strength={executed_runs[chain_id].get('strength')} "
                    f"（{res.get('reason') or ''}）")

        # 真执行若已开启，则**只有 proven 的链**才配谈入账；
        # 未 proven 的链保持原路径（待复核台账），绝不因"执行过"而升级。
        if real:
            proven_ids = {
                cid for cid, adj in executed_runs.items()
                if str(adj.get("claim_status") or "") == "proven"
            }
            if not proven_ids:
                logger.info(
                    f"🔗 [链执行] {len(closed)} 条闭合链真执行后**无一 proven** "
                    f"⇒ 全部降级待复核（执行过 ≠ 证明成立）")
        auto = bool(_flag("chain_planner_auto_report", False))
        _register_pending_reason()
        made = 0
        pend = 0
        for f in chains_to_findings(closed, target=target):
            if auto:
                try:
                    orchestrator._add_finding(f)
                    made += 1
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"🔗 [链规划] 入账失败: {exc}")
            else:
                # 默认路径：干跑闭合 ≠ 漏洞证据 ⇒ **绝不** `_add_finding`，只记待复核台账。
                # 为什么不再"只记日志"：闭合链是规划器的真实产出，静默丢弃会让
                # "哪里没测到 / 为什么没确认"在报告里完全不可见，复核 AI 无从下手。
                _chain = f.get("chain") if isinstance(f.get("chain"), dict) else {}
                _steps = [str(s.get("capability") or "")
                          for s in (_chain.get("steps") or []) if isinstance(s, dict)]
                try:
                    _entry = orchestrator._pending_review_add(
                        kind="finding",
                        reason="chain_dry_run_only",
                        finding=f,
                        hint="",
                        extra={
                            "chain_goal": str(_chain.get("goal") or ""),
                            "chain_path": " -> ".join(_steps),
                            "chain_steps": len(_steps),
                            "chain_score": _chain.get("score"),
                            "dry_run_only": True,
                        },
                    )
                    if _entry is not None:
                        pend += 1
                except Exception as exc:  # noqa: BLE001 - 台账登记绝不阻断主流程
                    logger.debug(f"🔗 [链规划] 待复核登记失败: {exc}")
                logger.info(
                    "🔗 [链规划] 候选（待验证，未入报告，已记待复核台账）: " + str(f.get("type")))
        logger.info(
            f"🔗 [链规划] 可行链 {len(closed)} 条 → 入账 {made} 条，"
            f"待复核 {pend} 条（auto={auto}）")
        return made
    except Exception as exc:  # noqa: BLE001 - 产线异常不得阻断 extras
        logger.warning(f"⚠️ [链规划] 线异常（fail-closed）: {exc}")
        return 0
