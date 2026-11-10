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
    """可行链 → 候选 finding（`needs_verification=True`，交验证层/人工确认）。

    P1-2（2026-11-05）：severity 此前**恒为 "High"** —— 一条"访问两个端点"的链
    与一条"打到 webshell"的链同档，等于用常量冒充评估结论（而且违反
    `tests/test_severity_hygiene.py` 的存储约定之外的语义要求：严重性应反映
    **已演示的影响**）。
    现按末步产生的 impact 事实分档（存储值一律 Title 五档）：
      · `access:webshell` / `access:internal_service`（拿到执行/内网访问权）⇒ High
      · `written:*`（产生写副作用）⇒ High
      · 仅 `finding:*`（只确立"还有一类洞"）⇒ Medium
      · `role=` / `token=`（权限/凭据横向，未变现）⇒ Medium
      · 其余 ⇒ Low
    最高只给 High：候选链是**干跑闭合**（`dry_run` 自述不发请求），
    在拿到 proven 之前不给 Critical —— 严重性不能跑在执行证据前面。
    """
    out: List[Dict[str, Any]] = []
    for ch in chains or ():
        if not isinstance(ch, AttackChain) or not ch.feasible or not ch.steps:
            continue
        path = " -> ".join(s.capability_id for s in ch.steps)
        impact = [str(f).lower() for f in (ch.steps[-1].produces or ())]
        if any(f.startswith(("access:webshell", "access:internal_service")) or
               f.startswith("written:") for f in impact):
            sev = "High"
        elif any(f.startswith(("finding:", "role=", "token:", "token=", "access:"))
                 for f in impact):
            sev = "Medium"
        else:
            sev = "Low"
        out.append({
            "type": f"{CHAIN_VULN_TYPE}: {path}",
            "severity": sev,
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


def _make_step_runner(orchestrator: Any, seed: Any = None):
    """构造 `execute_chain` 的 runner：逐步派发到已登记的执行动作。

    未登记的步骤返回 `{"executed": False, "reason": "no_executor_for_step"}`
    —— **绝不**假装成功。

    P0-1c（2026-11-05）：成功分支此前是**恒真**的 ——
    只要 `fn(...)` 没抛异常就 `executed=True`，完全不看执行器返回了什么。
    而 `_chain_ssrf` / `_chain_ssrf_reach` / `_chain_upload` 的契约是**返回成立步数
    （0 或 1）**，且**证据不足一律返回 0**（fail-closed 是它们自述的判据）。
    于是"什么都没证明"会被记成"执行成功"，一路把整链顶成 proven
    —— 这正是「执行过 ≠ 证明成立」被绕开的那道口子。

    现口径（按返回值判，且只认**明确成立**）：
      · 返回 int/float/bool ⇒ 真假按数值（0/False ⇒ 未成立）；
      · 返回 dict ⇒ 显式 `executed`/`ok`/`proven` 键为真才算成立；
      · 返回 None 或其它类型 ⇒ **不成立**（执行器没表态，就不许替它表态）。
    不成立时带 `reason="executor_proved_nothing"`，让裁决侧能精确归因。

    `seed`（P1-1，2026-11-05）：这条链**起源的那条 finding**（可 None）。
    链步骤本身不带 url/parameter/evidence，执行器要靠这三样才知道往哪打；
    此前投影恒为空串 ⇒ 真执行路径下每一步都"因无 url/param 返回 0"
    ⇒ 真执行通路结构性跑不出任何结论（接上了却永远证明不了）。
    传入 seed 后由它**转发**真实取值（转发 ≠ 编造：值本来就来自这条 finding）。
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
            out = await fn(_step_to_finding_seed(step, seed))
        except Exception as exc:  # noqa: BLE001 - 单步失败如实返回，不吞成成功
            return {"executed": False, "capability": cap_id,
                    "reason": f"step_error: {exc}"[:200]}
        if not _outcome_is_proven(out):
            return {"executed": False, "capability": cap_id,
                    "result": out,
                    "reason": "executor_proved_nothing（执行器未证明该步成立）"}
        return {"executed": True, "capability": cap_id, "result": out}

    return _runner


def _outcome_is_proven(out: Any) -> bool:
    """执行器返回值是否**明确表示该步成立**（P0-1c 的唯一判据）。

    刻意 fail-closed：None / 空 dict / 其它类型一律 False。
    """
    if isinstance(out, bool):
        return out
    if isinstance(out, (int, float)):
        return float(out) != 0.0
    if isinstance(out, dict):
        return any(bool(out.get(k)) for k in ("executed", "ok", "proven"))
    return False


def _seed_finding_for_chain(ch: Any, findings: Sequence[Dict[str, Any]]):
    """这条链的**起源 finding**：其确立的事实能满足链首步的 requires。

    为什么需要它：链是从"已确认的洞"出发的依赖路径，首步的 requires 必然由
    那条 finding 确立。真执行时执行器需要 `url/parameter/evidence` 才知道
    往哪发请求，而这些只在 origin finding 上有。找不到 ⇒ None（不猜）。
    """
    from .capabilities import _finding_facts, canonical_facts, seed_is_usable

    steps = list(getattr(ch, "steps", None) or [])
    if not steps:
        return None
    need = canonical_facts(getattr(steps[0], "requires", ()) or ())
    if not need:
        return None
    for f in (findings or ()):
        if not isinstance(f, dict) or not seed_is_usable(f):
            continue
        if canonical_facts(_finding_facts(f)) & need:
            return f
    return None


def _step_to_finding_seed(step: Any, seed: Any = None) -> Dict[str, Any]:
    """把链步骤投影成一个最小 finding 种子，喂给既有 `_chain_*` 执行器。

    既有执行器的签名是 `(self, finding)`，只吃 `url / parameter / evidence`
    三个键。链步骤本身不带这些（它带 capability_id / requires / produces），
    故这里做**显式投影**，绝不凭空造证据：步骤自己有 `path` 就用它，
    否则从**起源 finding**（`seed`）转发真实取值；两处都拿不到就留空，
    执行器会因"无 url/param/内网地址"自然返回 0（fail-closed）。
    """
    src = seed if isinstance(seed, dict) else {}
    return {
        "url": str(getattr(step, "path", "") or "") or str(src.get("url") or ""),
        "parameter": str(src.get("parameter") or ""),
        "evidence": str(src.get("evidence") or ""),
        "chain_step": str(getattr(step, "capability_id", "") or ""),
        "chain_requires": list(getattr(step, "requires", ()) or ()),
        "chain_produces": list(getattr(step, "produces", ()) or ()),
    }


def _adjudicate_execution(chain: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    """把 `execute_chain` 的原始结果交给 `core/chain_proof` 裁决。

    **核心不变量**：执行过 ≠ 证明成立。只有 `verdict == proven` 的步才计入，
    且各步必须来自**同一次执行**（run_id 一致）才允许拼成完整见证。

    P0-1a（2026-11-05）——步记录的**两种读法**
    ---------------------------------------
    `execute_chain` 产出的步记录结构固定为 `{"capability": id, "result": <runner 返回值>}`
    （`chain_verifier.py:113`），而 runner 的返回值才是 `{"executed": ..., "reason": ...}`
    那一层。此前本函数只读**扁平**的 `r.get("executed")` ⇒ 在真执行路径下
    **每一步都读不到 `executed`** ⇒ 全部判 `inconclusive` ⇒ 整链永不 proven
    （即"真执行接上了，但裁决侧永远说没证明"）。
    现在两读：
      ① 步记录自带 `executed` / `error`（扁平形态，测试与外部调用方常用）；
      ② 或者 `result` 是个 dict，取其 `executed` / `error` / `reason`（真执行形态）。
    并且**任一读法说没成立**就不算成立：`ok` 必须为真且没有 error。

    报告结构（strength / claim_status / reason_code / failed_steps）与
    `aggregate_chain_strength` 逐字一致，未 proven 的步进 `failed_steps`。
    """
    from vulnclaw.core.chain_proof import (
        VERDICT_PROVEN,
        aggregate_chain_strength,
    )

    if not isinstance(result, dict) or not result.get("executed"):
        return {"strength": "static_only", "claim_status": "inconclusive",
                "reason_code": "NOT_EXECUTED",
                "reason": str((result or {}).get("reason") or "未执行"),
                "failed_steps": []}

    run_id = str(getattr(chain, "id", "") or "chain")
    steps = []
    for r in (result.get("results") or []):
        if not isinstance(r, dict):
            continue
        raw_result = r.get("result")
        inner = raw_result if isinstance(raw_result, dict) else {}
        if isinstance(raw_result, (bool, int, float)):
            # ③ 标量形态：执行器按契约直接返回"成立步数（0/1）"
            #    （`_chain_ssrf` / `_chain_ssrf_reach` / `_chain_upload` 都是这样）。
            #    此前只读 dict ⇒ 标量 1 被当成"没执行" ⇒ 真执行路径永远 inconclusive。
            executed_raw = _outcome_is_proven(raw_result)
            err = r.get("error")
        else:
            # ② 真执行形态：读 runner 返回值；① 扁平形态：读步记录自身
            executed_raw = r.get("executed", inner.get("executed"))
            err = r.get("error") or inner.get("error")
        ok = bool(executed_raw) and not err
        claim = str(r.get("capability") or inner.get("capability") or "?")
        # 阶段④（2026-11-07）：**能力级验证器**与整链裁决同源。
        # 为什么要在这里再过一道：`_run_chain_router`（扫描末期一次性串链）已接
        # `verify_capability_effects`，而本产线（规划器干跑/真执行）此前只看
        # `executed` 标志 —— 同一件「内网可达」「产物可执行」在两处会用两套口径，
        # 正是路线图 §4 明令禁止的『另建一套更宽松的 Agent 成功标准』。
        # 口径：能力声明了 verifier 且验证不通过 ⇒ 该步判 inconclusive（降级不丢弃），
        # 未声明 verifier 的能力**不额外拦截**（保持本产线既有语义，避免一刀切砍掉
        # 全部既有链）——但会在 reason 里显式标注，便于复核者区分"没验"与"验不过"。
        _cap_reason = ""
        # ⚠️ 只在执行器返回**结构化证据**时才过能力级验证器。
        # 为什么不能无条件覆盖：`_chain_ssrf` / `_chain_ssrf_reach` / `_chain_upload`
        # 的契约是直接返回标量「成立步数（0/1）」——那个 1 **就是**执行器自己的
        # 结论（它内部已跑过 OOB/回读判据）。此时 `inner` 是空 dict，无条件调验证器
        # 必然因"无 evidence"判不通过 ⇒ 把既有正确路径打成 inconclusive
        # （实测：test_real_execute_chain_into_adjudicate / test_proven_chain_still_reports
        #  两条例外断言当场红）。
        # ⇒ 分工：标量返回值 = 执行器已自证 ⇒ 尊重其结论；
        #    dict 返回值 = 提供了原始证据 ⇒ 交给验证器二次裁决（这才是路线图要的
        #   「执行器返回成功只表示动作完成」的场景）。
        # 判据升级：不仅要"是 dict"，还要**含验证器真正需要的观测键**。
        # `{"executed": True, "capability": "..."}` 这种回执式 dict 不含 evidence，
        # 若也送去验证就等于"用空证据判死"——实测会把 proven 的正对照打成
        # inconclusive（test_proven_chain_still_reports 当场红）。
        # ⇒ 只有 dict 里带 `evidence` 子结构（真执行器把原始观测放这里）才二次裁决。
        _evidence_block = inner.get("evidence") if isinstance(inner, dict) else None
        _has_structural_evidence = isinstance(_evidence_block, dict) and bool(_evidence_block)
        if ok and _has_structural_evidence:
            try:
                from vulnclaw.ai.v100.planning.capabilities import (
                    CHAIN_CAPABILITIES,
                    verify_capability_effects,
                )
                _cap = next((c for c in CHAIN_CAPABILITIES if c.id == claim), None)
                if _cap is not None and _cap.has_verifier:
                    _v = verify_capability_effects(_cap, {
                        "executed": True,
                        "evidence": _evidence_block,
                    })
                    if not _v.get("verified"):
                        ok = False
                        _cap_reason = "cap_unverified:" + str(_v.get("reason") or "unknown")
            except Exception:  # noqa: BLE001 - 验证层故障按"未证"处理（fail-closed）
                ok = False
                _cap_reason = "cap_unverified:verifier_error"
        steps.append({
            "claim_id": claim,
            "verdict": VERDICT_PROVEN if ok else "inconclusive",
            "run_id": run_id if ok else "",
            **({"reason_code": _cap_reason} if _cap_reason else {}),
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
        # P0-1b 配套：真执行开启但整链未 proven 时的台账口径。
        # 缺这条登记，报告里的分组标题会退化成机器 token、建议动作会空白。
        REASONS.setdefault("chain_executed_unproven", (
            "链已真实执行但未取得完整证明（执行过 ≠ 证明成立）",
            "该链跑过真实执行动作，但缺必需步骤证据 / 各步不属同一次执行 / "
            "整链未达 proven ⇒ 不得入报告。请查看 extra 里的 chain_reason_code 与 "
            "chain_failed_steps 定位缺失步骤，再单独复现该步（必要时补 OOB 回连或"
            "上传回执绑定），取得完整见证后才可升级为 finding。",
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
        # P0-5（2026-11-05）：初始事实必须包含**已确认 finding 确立的事实**。
        # 此前只传 `initial_facts_for(target)`（= `access:<host>`），于是任何
        # 以 finding 起头的链（如 SSRF ⇒ 内网访问）在 dry_run 里首步 requires
        # （`finding:ssrf`）永远缺 ⇒ 全部被判"干跑未闭合"⇒ 整条产线恒零产出。
        # 语义上 finding 就是"已经拿到的前置事实"，与 initial 同源，必须合并。
        initial = initial_facts_for(target)
        seed_facts = sorted({
            f for c in caps if str(getattr(c, "kind", "")) == "finding"
            for f in (getattr(c, "produces", ()) or ())
        })
        if seed_facts:
            initial = list(initial) + [f for f in seed_facts if f not in initial]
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
            findings_all = list(getattr(orchestrator, "findings", []) or [])
            for ch in closed:
                try:
                    res = await execute_chain(
                        ch,
                        # P1-1：把这条链的**起源 finding** 交给 runner，
                        # 让执行器拿到真实 url/parameter/evidence（转发，不编造）。
                        runner=_make_step_runner(
                            orchestrator, _seed_finding_for_chain(ch, findings_all)),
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
        #
        # P0-1b（2026-11-05）：此前 `proven_ids` 算出来**零消费** ——
        # 上面的注释写着"只有 proven 才配入账"，下面却仍然 `_add_finding` 全部闭合链。
        # 现状是"算了不用"的假闸门（true predicate written down, never enforced）。
        # 现在它真的参与裁决：auto=True 且真执行开启时，未 proven 的链**一律**
        # 走待复核台账，并用独立 reason 精确归因（"执行过 ≠ 证明成立"）。
        proven_ids: set = set()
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
            _chain = f.get("chain") if isinstance(f.get("chain"), dict) else {}
            _chain_id = str(_chain.get("id") or "")
            # 真执行开启时：未 proven ⇒ 剥夺入账资格（无论 auto 是否打开）
            unproven = bool(real) and _chain_id not in proven_ids
            if auto and not unproven:
                try:
                    orchestrator._add_finding(f)
                    made += 1
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"🔗 [链规划] 入账失败: {exc}")
            else:
                # 默认路径：干跑闭合 ≠ 漏洞证据 ⇒ **绝不** `_add_finding`，只记待复核台账。
                # 为什么不再"只记日志"：闭合链是规划器的真实产出，静默丢弃会让
                # "哪里没测到 / 为什么没确认"在报告里完全不可见，复核 AI 无从下手。
                reason = "chain_executed_unproven" if unproven else "chain_dry_run_only"
                _steps = [str(s.get("capability") or "")
                          for s in (_chain.get("steps") or []) if isinstance(s, dict)]
                _adj = executed_runs.get(_chain_id) or {}
                try:
                    _entry = orchestrator._pending_review_add(
                        kind="finding",
                        reason=reason,
                        finding=f,
                        hint="",
                        extra={
                            "chain_goal": str(_chain.get("goal") or ""),
                            "chain_path": " -> ".join(_steps),
                            "chain_steps": len(_steps),
                            "chain_score": _chain.get("score"),
                            "dry_run_only": not unproven,
                            "chain_strength": _adj.get("strength"),
                            "chain_claim_status": _adj.get("claim_status"),
                            "chain_reason_code": _adj.get("reason_code"),
                            "chain_failed_steps": list(_adj.get("failed_steps") or []),
                        },
                    )
                    if _entry is not None:
                        pend += 1
                except Exception as exc:  # noqa: BLE001 - 台账登记绝不阻断主流程
                    logger.debug(f"🔗 [链规划] 待复核登记失败: {exc}")
                logger.info(
                    "🔗 [链规划] 候选（待验证，未入报告，已记待复核台账）: "
                    + str(f.get("type")) + f"（reason={reason}）")
        logger.info(
            f"🔗 [链规划] 可行链 {len(closed)} 条 → 入账 {made} 条，"
            f"待复核 {pend} 条（auto={auto}）")
        return made
    except Exception as exc:  # noqa: BLE001 - 产线异常不得阻断 extras
        logger.warning(f"⚠️ [链规划] 线异常（fail-closed）: {exc}")
        return 0
