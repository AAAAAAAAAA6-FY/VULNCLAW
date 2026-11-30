# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/coverage.py
"""SP3 机器事实覆盖账本：asset x engine x status -> coverage.json（审计口径）。

strix 的 coverage 分 agent_reported（agent 自述）与 machine_observed（运行时事实），
并明说"agent 自述会造成幻觉"。本模块只做 machine_observed：引擎执行路径是确定性的，
每次 run_engine（或协调器/编排器直接调用）都落一行账，干净扫描也能回答
"检查了什么、哪些引擎被跳过/失败、为什么"。

账本行：asset | engine | status(ran/skipped/failed/blocked) | reason | findings | duration
聚合：
  - 引擎汇总（每引擎覆盖了哪些资产 / 失败次数）
  - 资产汇总（每资产跑了多少引擎 / 全过的干净面）
  - gaps（注册引擎全集 - 已记录引擎 -> 未覆盖；或已记录但 failed/blocked）
complete 标记：扫描闸门由调用方传入（scan_complete），绝不自行补写。
"""
import json
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger

COVERAGE_FILENAME = "coverage.json"
COVERAGE_SCHEMA_VERSION = 1

# 第6条: 入口健康快检（未发起任何模型调用）拦下的未执行，独立成第四因，
# 与「运行中 provider 熔断」(ai_unavailable) / 门卫拒绝(guard_rejected) / 其他(other) 分桶。
NOT_EXECUTED_SKIP_LM = "skipped_lm_unavailable"

STATUS_RAN = "ran"
STATUS_SKIPPED = "skipped"
STATUS_FAILED = "failed"
STATUS_BLOCKED = "blocked"
VALID_STATUS = {STATUS_RAN, STATUS_SKIPPED, STATUS_FAILED, STATUS_BLOCKED}


class CoverageLedger:
    """机器事实覆盖账本。线程/协程内追加，交付时输出 JSON。"""

    def __init__(self, target: str = "", started_at: Optional[float] = None):
        self.target = target or ""
        self.started_at = started_at or time.time()
        self.completed_at: Optional[float] = None
        self.scan_complete: bool = False
        self._rows: List[Dict[str, Any]] = []
        self.ai_degraded: bool = False
        self.degraded_phases: List[str] = []
        self.not_executed_by_reason: Dict[str, int] = {}
        self.skipped_lm_phases: List[str] = []
        self._degrade_reasons: set = set()
        self._quotas: List[Dict[str, Any]] = []

    def record(
        self,
        asset: str,
        engine: str,
        status: str,
        reason: str = "",
        findings: int = 0,
        duration: Optional[float] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        if status not in VALID_STATUS:
            status = STATUS_BLOCKED
        self._rows.append({
            "asset": str(asset or ""), "engine": str(engine or ""), "status": status,
            "reason": reason or "", "findings": int(findings or 0),
            "duration": duration if duration is not None else round(time.time() - self.started_at, 3),
            "ts": round(time.time(), 3),
            **(extra or {}),
        })

    def record_run(self, asset: str, engine: str, findings: int = 0,
                   duration: Optional[float] = None) -> None:
        self.record(asset, engine, STATUS_RAN, findings=findings, duration=duration)

    def record_skipped(self, asset: str, engine: str, reason: str) -> None:
        self.record(asset, engine, STATUS_SKIPPED, reason=reason)

    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    #
    # 3. not_executed_by_reason: dict —— **Bucketed by reason** of unexecuted counts
    # ('AI unavailable' and 'guard refusal' must be separated — the two reasons are completely different,

    # Risk reason classification (decides which bucket to enter)
    NOT_EXECUTED_AI_REASONS = frozenset({
        "ai_unavailable", "ai_degraded", "ai_circuit_open",
        "lm_unavailable", "breaker_open", "no_model_available",
    })
    NOT_EXECUTED_GUARD_REASONS = frozenset({
        "guard_rejected", "danger_blocked", "compliance_blocked",
        "out_of_scope", "d2_out_of_scope",
    })

    def mark_ai_degraded(self, phase: str, reason: str = "") -> None:
        """标记某阶段因 AI 不可用而降级（幂等）。"""
        self.ai_degraded = True
        ph = str(phase or "")
        if ph and ph not in self.degraded_phases:
            self.degraded_phases.append(ph)
        if reason:
            self._degrade_reasons.add(str(reason))

    def record_not_executed(self, asset: str, engine: str, reason: str) -> None:
        """记录一次「未执行」，并按原因分桶（AI 不可用 / 门卫拒绝 / LM 快检跳过 / 其他）。

        第6条: `skipped_lm_unavailable` 与 `ai_unavailable` 分开——「入口健康快检
        拦下（一次模型调用都没发起）」与「运行中 provider 熔断」是两种不同的
        降级形态，混计会让 §2.2 的空转分析把快检收益错算成损失。
        """
        rs = str(reason or "")
        bucket = "other"
        if rs == NOT_EXECUTED_SKIP_LM:
            # 第四因：入口快检拦下，独立计数；engine 视作阶段名记入 skipped_lm_phases
            bucket = NOT_EXECUTED_SKIP_LM
            ph = str(engine or "")
            if ph and ph not in self.skipped_lm_phases:
                self.skipped_lm_phases.append(ph)
        elif rs in self.NOT_EXECUTED_AI_REASONS:
            bucket = "ai_unavailable"
        elif rs in self.NOT_EXECUTED_GUARD_REASONS:
            bucket = "guard_rejected"
        self.not_executed_by_reason[bucket] = self.not_executed_by_reason.get(bucket, 0) + 1
        self.record(asset, engine, STATUS_SKIPPED, reason=rs)

    def record_failed(self, asset: str, engine: str, reason: str) -> None:
        self.record(asset, engine, STATUS_FAILED, reason=reason)

    def record_blocked(self, asset: str, engine: str, reason: str) -> None:
        self.record(asset, engine, STATUS_BLOCKED, reason=reason)

    def record_quota(self, line: str, limit: int, candidates: int, executed: int,
                     findings: int = 0, note: str = "") -> None:
        """计划线配额消耗记账。

        - truncated > 0（candidates > limit）→ **saturated**：预算截断了候选，
          说明该升预算或改成按目标规模推导；
        - executed < limit 且 candidates <= limit → **wasted**：配额没用满，纯浪费；
        - verdict 三态（saturated/wasted/balanced）+ 截断量，是后续把 7 个静态预算
          （idor_max_probes 等）接进 compute_adaptive_budget 的数据依据。
        """
        limit = max(int(limit or 0), 0)
        candidates = max(int(candidates or 0), 0)
        executed = max(int(executed or 0), 0)
        truncated = max(0, candidates - executed)
        if candidates <= 0:
            verdict = "no_candidates"
        elif candidates > limit:
            verdict = "saturated"
        elif executed < limit:
            verdict = "wasted"
        else:
            verdict = "balanced"
        row: Dict[str, Any] = {
            "line": str(line or ""), "limit": limit, "candidates": candidates,
            "executed": executed, "findings": int(findings or 0),
            "truncated": truncated, "verdict": verdict,
        }
        if note:
            row["note"] = str(note)
        self._quotas.append(row)
        logger.info(
            f"📊 [quota] {row['line']}: limit={limit} candidates={candidates} "
            f"executed={executed} truncated={truncated} → {verdict}"
        )

    def quota_usage(self) -> Dict[str, Any]:
        """配额消耗聚合：哪些线饱和（该升）、哪些线浪费（该降/该按规模算）。"""
        saturated = [q["line"] for q in self._quotas if q["verdict"] == "saturated"]
        wasted = [q["line"] for q in self._quotas if q["verdict"] == "wasted"]
        return {"lines": self._quotas, "saturated": saturated, "wasted": wasted}

    def track(self, asset: str, engine: str):
        return _TrackGuard(self, asset, engine)

    def _rollup(self, rows_list: List[Dict[str, Any]]) -> Dict[str, Any]:
        by_engine: Dict[str, Dict[str, Any]] = {}
        by_asset: Dict[str, Dict[str, Any]] = {}
        for r in rows_list:
            eng = by_engine.setdefault(r["engine"], {"ran": 0, "skipped": 0, "failed": 0,
                                                     "blocked": 0, "assets": set(), "findings": 0})
            eng[r["status"]] = eng.get(r["status"], 0) + 1
            eng["assets"].add(r["asset"])
            eng["findings"] += int(r.get("findings") or 0)
            ast = by_asset.setdefault(r["asset"], {"ran": 0, "skipped": 0, "failed": 0,
                                                   "blocked": 0, "engines": set(), "findings": 0})
            ast[r["status"]] = ast.get(r["status"], 0) + 1
            ast["engines"].add(r["engine"])
            ast["findings"] += int(r.get("findings") or 0)
        out_eng = {k: {**{s: v[s] for s in VALID_STATUS}, "assets": sorted(v["assets"]),
                        "findings": v["findings"]} for k, v in by_engine.items()}
        out_ast = {k: {**{s: v[s] for s in VALID_STATUS}, "engines": sorted(v["engines"]),
                        "findings": v["findings"]} for k, v in by_asset.items()}
        return {"by_engine": out_eng, "by_asset": out_ast}

    def gaps(self, engine_fullset: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """未覆盖 / 失败 / 被阻断的引擎集合（审计红线）。"""
        gaps: List[Dict[str, Any]] = []
        ro = self._rollup(self._rows)
        blocked_or_failed = [e for e, m in ro["by_engine"].items()
                             if m["failed"] > 0 or m["blocked"] > 0]
        for e in blocked_or_failed:
            gaps.append({"engine": e, "issue": "failed_or_blocked",
                         "ran": ro["by_engine"][e]["ran"]})
        if engine_fullset:
            ran_set = {e for e, m in ro["by_engine"].items() if m["ran"] > 0}
            for e in engine_fullset:
                if e not in ran_set:
                    gaps.append({"engine": e, "issue": "never_ran", "ran": 0})
        return gaps

    def mark_scan_complete(self) -> None:
        """由**调用方**在扫描闸门确认结束时置位（报告落盘前就必须置位）。

        2026-10-12 新增。此前 `scan_complete` 只在 `write(complete=True)` 里被设置，
        而 `runners/scan_runner.py` 的调用顺序是 :2894 渲 HTML → :2952 才 write
        ⇒ **渲染那一刻该标记恒为 False**。任何在渲染路径上读它的判定都会
        在每次干净扫描里误报"未完整结束"——误报必然被忽略（本仓库血泪教训：
        `tests/test_sp20_worker.py:298-313`），所以必须先把顺序修对。

        幂等；只置位不撤销（`snapshot()` 仍可按调用方入参覆写，那是导出语义）。
        """
        self.scan_complete = True

    def verdict(self, engine_fullset: Optional[List[str]] = None) -> Dict[str, Any]:
        """只读判定：当前账本是否构成「这块检查过了」的证据。

        **为什么需要它**（2026-10-12）：报告层有三处对用户的无条件断言
        （`core/report_generator.py:911` / `:1335` / `:1488`），它们在
        「压根没有覆盖证据」与「真查过且干净」两种情况下走**同一个分支**
        ⇒ 把「我们没测」渲染成「目标没问题」。这正是本仓库头号缺陷族
        （静默降级无痕迹）在报告层的形态。

        与 `snapshot()` 的关键差别：**本方法零副作用**。
        `snapshot()` 里 `if complete is not None: self.scan_complete = bool(complete)`
        会**改写** `scan_complete`——渲染路径绝不能调它，否则出报告这个动作
        本身会篡改扫描完整性标记。

        返回键的语义（每个都要能被报告层直接引用）：
          - `available`: 账本里**至少有一行** ⇒ 才有"检查过"的证据。全空即 False。
          - `rows` / `engines_ran` / `assets`: 规模，用于说明证据强弱。
          - `complete`: 扫描闸门是否被调用方标记为完整（**绝不自行补写**）。
          - `never_ran` / `failed` / `blocked`: 三类缺口，报告必须可见。
          - `clean_claim_allowed`: **唯一**允许报告说"干净"的条件 =
            available ∧ complete ∧ failed 空 ∧ blocked 空。

        ⚠️ **`never_ran` 刻意不进 `clean_claim_allowed`**（2026-10-12 决策）：
        fullset 用的是**注册表全集**，而实际扫描只会调度其中一个子集
        （profile 白名单/参数级轮换/兜底池共同决定）⇒ `never_ran` 在任何真实
        扫描里都非空（`phases_taskgen.py:2160-2173` 的注释亦记录该膨胀问题）。
        拿它当闸门会让**每一份干净报告**都带警告 ⇒ 噪音 ⇒ 被忽略，反而更坏。
        正解是先用"本次**应跑**的引擎集"当 fullset 再闸门；在此之前只如实
        暴露、不据此拦。该信息仍会出现在 `coverage.json` 的 `gaps` 段。
        """
        ro = self._rollup(self._rows)
        engines_ran = sorted(e for e, m in ro["by_engine"].items() if m["ran"] > 0)
        failed = sorted(e for e, m in ro["by_engine"].items() if m["failed"] > 0)
        blocked = sorted(e for e, m in ro["by_engine"].items() if m["blocked"] > 0)
        never_ran: List[str] = []
        if engine_fullset:
            ran = set(engines_ran)
            never_ran = sorted(e for e in engine_fullset if e not in ran)
        available = bool(self._rows)
        return {
            "available": available,
            "rows": len(self._rows),
            "engines_ran": engines_ran,
            "assets": sorted(ro["by_asset"].keys()),
            "complete": bool(self.scan_complete),
            "never_ran": never_ran,
            "failed": failed,
            "blocked": blocked,
            "clean_claim_allowed": bool(
                available and self.scan_complete and not failed and not blocked
            ),
        }

    def snapshot(self, engine_fullset: Optional[List[str]] = None,
                 complete: Optional[bool] = None) -> Dict[str, Any]:
        """导出快照。`complete=None`（默认）表示**不改写**扫描完整性标记。

        2026-10-12 修：签名原为 `complete: bool = False`，而函数体内是
        `if complete is not None: self.scan_complete = bool(complete)` —— 该守卫
        在默认值下**永真**（False 也不是 None）⇒ 任何裸调 `snapshot()` 都会把
        `scan_complete` **静默覆写成 False**。已确认的真实裸调方：
        `ai/orchestration/orchestrator.py:1361`（`_funnel_summary()` 里只为读
        `stats.findings_total`）。危害：报告层新增的覆盖证据判定
        （`verdict()` → `clean_claim_allowed`）会在出报告前的漏斗汇总那一步
        被清成"未完整结束"⇒ **每份干净报告都误报**。误报必然整类被忽略。
        默认改 None 与函数体守卫的**本意**一致；显式传 True/False 的调用方
        （`write(complete=...)`、测试 `snapshot(complete=True)`）行为不变。
        """
        if complete is not None:
            self.scan_complete = bool(complete)
        # 2026-10-25 P1-9: Degradation status is written to disk with the snapshot (otherwise reports and regressions cannot be seen)
        _lm_skipped = int(dict(self.not_executed_by_reason).get(NOT_EXECUTED_SKIP_LM, 0))
        self._degraded_snapshot = {
            "ai_degraded": bool(self.ai_degraded),
            "degraded_phases": list(self.degraded_phases),
            "degrade_reasons": sorted(self._degrade_reasons),
            "not_executed_by_reason": dict(self.not_executed_by_reason),
            "skipped_lm_phases": list(self.skipped_lm_phases),
            "skipped_lm_unavailable": _lm_skipped,
            # 第8条: 回归工具按本键排除退化扫描，防止污染 FP/检出基线。
            "regression_baseline_exclude": bool(self.ai_degraded or _lm_skipped > 0),
        }
        rollup = self._rollup(self._rows)
        total_ok = sum(m["ran"] for m in rollup["by_engine"].values())
        return {
            "schema_version": COVERAGE_SCHEMA_VERSION,
            "target": self.target,
            "started_at": datetime.fromtimestamp(self.started_at).strftime("%Y-%m-%d %H:%M:%S"),
            "completed_at": (datetime.fromtimestamp(self.completed_at or time.time())
                             .strftime("%Y-%m-%d %H:%M:%S")),
            "complete": self.scan_complete,
            "degradation": {
                "ai_degraded": bool(self.ai_degraded),
                "degraded_phases": list(self.degraded_phases),
                "degrade_reasons": sorted(self._degrade_reasons),
                "not_executed_by_reason": dict(self.not_executed_by_reason),
                "skipped_lm_phases": list(self.skipped_lm_phases),
                "skipped_lm_unavailable": _lm_skipped,
                "regression_baseline_exclude": bool(self.ai_degraded or _lm_skipped > 0),
            },
            "source": "machine_observed",
            "rows": self._rows,
            "rollup": rollup,
            "gaps": self.gaps(engine_fullset),
            "quota_usage": self.quota_usage(),
            "stats": {
                "assets_covered": len(rollup["by_asset"]),
                "engine_runs": len(self._rows),
                "successful_runs": total_ok,
                "findings_total": sum(r.get("findings") or 0 for r in self._rows),
            },
        }

    def write(self, out_path: Optional[str] = None, engine_fullset: Optional[List[str]] = None,
              complete: bool = False) -> str:
        obj = self.snapshot(engine_fullset=engine_fullset, complete=complete)
        path = out_path or os.path.join("_runtime_cache", "metrics", COVERAGE_FILENAME)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
        logger.info("coverage 账本已落盘: %s (rows=%d, complete=%s)",
                    path, len(obj["rows"]), obj["complete"])
        return path


_LEDGER: Optional[CoverageLedger] = None


def get_coverage_ledger(target: str = "") -> CoverageLedger:
    """进程级账本单例：引擎调用路径自动记账，收尾由报告层 write 落盘。"""
    global _LEDGER
    if _LEDGER is None:
        _LEDGER = CoverageLedger(target=target)
    return _LEDGER


def reset_coverage_ledger(target: str = "") -> CoverageLedger:
    """显式重置（新扫描开始时调用，避免跨扫描串账）。"""
    global _LEDGER
    _LEDGER = CoverageLedger(target=target)
    return _LEDGER


def profile_engine_fullset(profile_name: str) -> List[str]:
    """本次**应跑**的引擎集（按扫描档位）；拿不到就返回空列表。

    2026-11-04：修「覆盖缺口静默」。`verdict(engine_fullset=...)` 的 `never_ran`
    此前一直用**注册表全集**当 fullset，于是从未被任何档位调度的引擎全被算成
    "未执行"——实测 testasp 一次 fast 扫描：全集口径 62 个，档位口径只有 1 个
    （`log4shell`）。噪音大到没人看，反而把真正的 1 个盖掉了。

    返回 `[]` 的语义 = "不知道本次应跑什么" ⇒ 调用方应**不传** fullset（保持旧行为，
    `never_ran=[]`）。绝不在这里回退到注册表全集：那正是本函数要消除的口径。
    """
    key = str(profile_name or "").strip().lower()
    if not key:
        return []
    try:
        from vulnclaw.core.scan_profiles import PROFILES
    except Exception:  # noqa: BLE001 - Unable to retrieve gear definition → Degraded to old behavior
        return []
    prof = PROFILES.get(key)
    if prof is None:
        return []
    try:
        return [str(e) for e in (prof.engines or ()) if str(e)]
    except Exception:  # noqa: BLE001 - Abnormal gear definition form → Same as above
        return []


def coverage_verdict(engine_fullset: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
    """进程级账本的只读判定；**账本尚未创建时返回 None**。

    为什么返回 None 而不是空判定：`get_coverage_ledger()` 会**惰性创建**账本，
    而"报告渲染"这个动作不该有创建账本这种副作用（渲染是纯输出，且 MCP/CLI
    多处会调）。None 的语义 = "本次进程从未记账" = 没有证据，报告层照此处理。

    传 `engine_fullset` 会额外算出 `never_ran`（注册表全集 − 已 ran），
    但**注意它通常很大**：实际扫描只调度子集（profile 白名单/参数级轮换/
    兜底池），故 `never_ran` 只作如实展示，**不参与** `clean_claim_allowed`
    （理由见 `verdict()` docstring）。
    """
    if _LEDGER is None:
        return None
    return _LEDGER.verdict(engine_fullset=engine_fullset)


class _TrackGuard:
    """with ledger.track(asset, engine) as row: ... —— 异常自动记为 failed。"""

    def __init__(self, ledger: CoverageLedger, asset: str, engine: str):
        self._ledger = ledger
        self._asset = asset
        self._engine = engine
        self._start = time.time()

    def __enter__(self) -> dict:
        return {"asset": self._asset, "engine": self._engine}

    def __exit__(self, exc_type, exc, tb) -> bool:
        dur = round(time.time() - self._start, 3)
        if exc_type is not None:
            self._ledger.record_failed(self._asset, self._engine, "exeception: %s" % (exc or exc_type))
            return False
        self._ledger.record_run(self._asset, self._engine, duration=dur)
        return True


async def run_engine_tracked(
    engine_name: str,
    ledger: Optional[CoverageLedger],
    target: str = None,
    url: str = None,
    param: str = None,
    session=None,
    **kwargs,
) -> List[Dict[str, Any]]:
    """scanner.run_engine 的覆盖账本包装（SP3 接线点，供 MCP/协调器/编排器复用）。

    任一调用都会在 ledger 上落一行；无 ledger 时等价于直接调用 scanner.run_engine。
    """
    from vulnclaw.core.scanner import run_engine
    asset = target or url or ""
    if ledger is None:
        return await run_engine(engine_name, target=target, url=url, param=param,
                                session=session, **kwargs) or []
    _t0 = time.time()
    try:
        findings = await run_engine(engine_name, target=target, url=url, param=param,
                                    session=session, **kwargs) or []
    except Exception as exc:  # noqa: BLE001
        ledger.record_failed(asset, engine_name, str(exc))
        raise
    ledger.record_run(asset, engine_name, findings=len(findings),
                      duration=round(time.time() - _t0, 3))
    return findings


__all__ = [
    "CoverageLedger", "run_engine_tracked",
    "get_coverage_ledger", "reset_coverage_ledger", "coverage_verdict",
    "profile_engine_fullset",
    "COVERAGE_FILENAME", "COVERAGE_SCHEMA_VERSION",
    "STATUS_RAN", "STATUS_SKIPPED", "STATUS_FAILED", "STATUS_BLOCKED",
    "CONFIRMATION_STATES", "CONFIRMATION_FAILURE_REASONS",
    "CONFIRMATION_FUNNEL_PATH",
    "record_confirmation_transition", "confirmation_funnel_summary",
    "confirmation_efficiency",
]
#   "Instrument the conversion path before adding more modules: candidate → eligible →
#    attempted → evidence sufficient → confirmed or refuted. Record why each transition fails."
#   "Your metric also needs a denominator: optimize independently supported confirmations per
#    authorized exchange and per operator-hour ... Otherwise, clearing a backlog or relaxing a
#    classifier can appear to improve confirmation yield without improving evidence."

CONFIRMATION_STATES = ("candidate", "eligible", "attempted", "evidence_sufficient",
                       "confirmed", "refuted")
# Enumeration of failure reasons (astra: "Record why each transition fails")
CONFIRMATION_FAILURE_REASONS = ("no_verifier", "budget_exhausted", "missing_prerequisite",
                                "inconclusive_evidence", "duplicate", "channel_unavailable",
                                "scope_blocked", "compliance_blocked")

CONFIRMATION_TERMINAL_STATES = ("confirmed", "refuted")
CONFIRMATION_INCONCLUSIVE_REASONS = ("inconclusive_evidence",)
# ⚠️ Both must be separated: astra's "352/436 pending review" belongs to the latter (incomplete processing pipeline)
CONFIRMATION_BLOCKED_REASONS = ("scope_blocked", "compliance_blocked")

CONFIRMATION_FUNNEL_FILENAME = "confirmation_funnel.jsonl"
CONFIRMATION_FUNNEL_PATH = os.path.join("_runtime_cache", "metrics",
                                        CONFIRMATION_FUNNEL_FILENAME)
CONFIRMATION_AGE_BUCKETS = (("lt_1h", 3600.0), ("1h_6h", 21600.0), ("6h_24h", 86400.0),
                            ("1d_3d", 259200.0), ("gte_3d", None))


def _confirmation_funnel_enabled() -> bool:
    """插桩开关：settings.confirmation_funnel（默认开）。配置不可用 ⇒ True。"""
    try:
        from vulnclaw.core.settings import settings as _settings
        return bool(_settings.confirmation_funnel)
    except Exception:  # noqa: BLE001 - Configuration unavailability does not alter default instrumentation values
        return True


def _confirmation_funnel_path() -> str:
    """当前落盘路径（每次调用重读模块变量 ⇒ monkeypatch 立即生效）。"""
    return str(CONFIRMATION_FUNNEL_PATH or "")


def _load_confirmation_events() -> List[Dict[str, Any]]:
    """读回全部迁移事件。坏行/缺 case_id 行**跳过不抛**（append-only 日志可能被截断）。"""
    events: List[Dict[str, Any]] = []
    try:
        path = _confirmation_funnel_path()
        if not path or not os.path.exists(path):
            return events
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:  # noqa: BLE001 - Single line failure does not affect others
                    continue
                if not isinstance(row, dict) or not row.get("case_id"):
                    continue
                try:
                    row["duration_s"] = float(row.get("duration_s") or 0.0)
                except (TypeError, ValueError):
                    row["duration_s"] = 0.0
                try:
                    row["exchange_cost"] = int(row.get("exchange_cost") or 0)
                except (TypeError, ValueError):
                    row["exchange_cost"] = 0
                try:
                    row["ts"] = float(row.get("ts") or 0.0)
                except (TypeError, ValueError):
                    row["ts"] = 0.0
                events.append(row)
    except Exception:  # noqa: BLE001 - Read-only path exception → Empty set
        return []
    return events


def _confirmation_case_index(events: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """按 case 归并事件：首末时间、阶段耗时之和、已达状态、终态、失败原因。"""
    cases: Dict[str, Dict[str, Any]] = {}
    try:
        for ev in events:
            cid = str(ev.get("case_id") or "")
            if not cid:
                continue
            case = cases.get(cid)
            if case is None:
                case = {"first_ts": 0.0, "last_ts": 0.0, "duration_s": 0.0,
                        "reached": set(), "from_states": set(), "terminal": "",
                        "last_state": "", "reasons": []}
                cases[cid] = case
            _t = float(ev.get("ts") or 0.0)
            if _t > 0:
                if case["first_ts"] <= 0 or _t < case["first_ts"]:
                    case["first_ts"] = _t
                if _t > case["last_ts"]:
                    case["last_ts"] = _t
            case["duration_s"] += float(ev.get("duration_s") or 0.0)
            _from = str(ev.get("from_state") or "")
            _to = str(ev.get("to_state") or "")
            if _from:
                case["from_states"].add(_from)
            if _to:
                case["reached"].add(_to)
                case["last_state"] = _to
                if _to in CONFIRMATION_TERMINAL_STATES:
                    case["terminal"] = _to
            _reason = str(ev.get("reason") or "")
            if _reason:
                case["reasons"].append(_reason)
    except Exception:  # noqa: BLE001 - Merge exception → Normally return merged parts
        return cases
    return cases


def _confirmation_time_to_verdict(case: Dict[str, Any]) -> float:
    """单 case 的 time_to_verdict：各阶段 duration 之和；为 0 则退回首末事件墙钟跨度。"""
    _dur = float(case.get("duration_s") or 0.0)
    if _dur > 0:
        return _dur
    return max(0.0, float(case.get("last_ts") or 0.0) - float(case.get("first_ts") or 0.0))


def _confirmation_case_age(case: Dict[str, Any]) -> float:
    """未决 case 年龄 = max(首次事件到现在的墙钟时间, 各阶段 duration 之和)。"""
    _first = float(case.get("first_ts") or 0.0)
    _wall = max(0.0, time.time() - _first) if _first > 0 else 0.0
    return max(_wall, float(case.get("duration_s") or 0.0))


def _confirmation_age_bucket(age: float) -> str:
    """年龄落桶（含全部桶名，未命中则落最后一桶）。"""
    _age = float(age or 0.0)
    for _name, _upper in CONFIRMATION_AGE_BUCKETS:
        if _upper is None or _age < float(_upper):
            return _name
    return CONFIRMATION_AGE_BUCKETS[-1][0]


def record_confirmation_transition(case_id, from_state, to_state, *, reason="", duration_s=0.0,
                                   family="", target="", exchange_cost=0):
    """追加一条转化迁移事件到 _runtime_cache/metrics/confirmation_funnel.jsonl。

    append-only；settings.confirmation_funnel 为假 ⇒ 零副作用；异常静默（绝不影响主流程）。
    返回 True 表示已落盘一行；缺 case_id / to_state 或关闭时不落盘并返回 False。
    """
    try:
        if not _confirmation_funnel_enabled():
            return False
        _cid = str(case_id or "")
        _to = str(to_state or "")
        if not _cid or not _to:
            return False
        try:
            _dur = float(duration_s or 0.0)
        except (TypeError, ValueError):
            _dur = 0.0
        try:
            _cost = int(exchange_cost or 0)
        except (TypeError, ValueError):
            _cost = 0
        _now = time.time()
        row = {
            "ts": _now,
            "time": datetime.fromtimestamp(_now).strftime("%Y-%m-%d %H:%M:%S"),
            "case_id": _cid,
            "from_state": str(from_state or ""),
            "to_state": _to,
            "reason": str(reason or ""),
            "duration_s": _dur,
            "family": str(family or ""),
            "target": str(target or ""),
            "exchange_cost": _cost,
        }
        path = _confirmation_funnel_path()
        if not path:
            return False
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        return True
    except Exception:  # noqa: BLE001 - Instrumentation never blocks main flow
        return False


def confirmation_funnel_summary() -> Dict[str, Any]:
    """各状态计数 + 各失败原因计数 + 转化率(candidate→confirmed) + 平均 time_to_verdict
    + 未决 case 年龄分布。**必须能区分 inconclusive 与 blocked**（两个不同桶）。

    fail-open：任何异常都返回已填充的部分结果，绝不抛出、绝不修改日志文件。
    """
    summary: Dict[str, Any] = {
        "enabled": True,
        "path": "",
        "total_events": 0,
        "total_cases": 0,
        "state_counts": {s: 0 for s in CONFIRMATION_STATES},
        "cases_reached": {s: 0 for s in CONFIRMATION_STATES},
        "failure_reasons": {r: 0 for r in CONFIRMATION_FAILURE_REASONS},
        # 2026-11-17: per-family split. A single unconfigured prerequisite
        # (e.g. no second identity) produces hundreds of identical blocks; the
        # flat count reads like hundreds of separate problems (live: 220 of
        # cross_identity vs 53 of oob_blind). Keep the raw count AND the split.
        "failure_reasons_by_family": {},
        "unknown_reasons": {},
        "inconclusive": {"count": 0, "reasons": {}},
        "blocked": {"count": 0, "reasons": {}},
        "candidates": 0,
        "confirmed_cases": 0,
        "refuted_cases": 0,
        "conversion_rate_candidate_to_confirmed": None,
        "time_to_verdict_avg_s": None,
        "time_to_verdict_cases": 0,
        "unresolved_cases": 0,
        "unresolved_case_age_avg_s": None,
        "unresolved_age_buckets": {name: 0 for name, _ in CONFIRMATION_AGE_BUCKETS},
        "observation_span_s": 0.0,
    }
    try:
        summary["enabled"] = _confirmation_funnel_enabled()
        summary["path"] = _confirmation_funnel_path()
        events = _load_confirmation_events()
        summary["total_events"] = len(events)
        for ev in events:
            _to = str(ev.get("to_state") or "")
            if _to in summary["state_counts"]:
                summary["state_counts"][_to] += 1
            _reason = str(ev.get("reason") or "")
            if not _reason:
                continue
            if _reason in summary["failure_reasons"]:
                summary["failure_reasons"][_reason] += 1
                _fam = str(ev.get("family") or "unknown")
                _byfam = summary["failure_reasons_by_family"].setdefault(_reason, {})
                _byfam[_fam] = _byfam.get(_fam, 0) + 1
            else:
                summary["unknown_reasons"][_reason] = summary["unknown_reasons"].get(_reason, 0) + 1
            if _reason in CONFIRMATION_INCONCLUSIVE_REASONS:
                summary["inconclusive"]["count"] += 1
                _rs = summary["inconclusive"]["reasons"]
                _rs[_reason] = _rs.get(_reason, 0) + 1
            elif _reason in CONFIRMATION_BLOCKED_REASONS:
                summary["blocked"]["count"] += 1
                _bs = summary["blocked"]["reasons"]
                _bs[_reason] = _bs.get(_reason, 0) + 1
        cases = _confirmation_case_index(events)
        summary["total_cases"] = len(cases)
        for case in cases.values():
            for _state in case["reached"]:
                if _state in summary["cases_reached"]:
                    summary["cases_reached"][_state] += 1
        _cand = sum(1 for c in cases.values()
                    if "candidate" in c["reached"] or "candidate" in c["from_states"])
        _confirmed = sum(1 for c in cases.values() if c["terminal"] == "confirmed")
        summary["candidates"] = _cand
        summary["confirmed_cases"] = _confirmed
        summary["refuted_cases"] = sum(1 for c in cases.values() if c["terminal"] == "refuted")
        if _cand > 0:
            summary["conversion_rate_candidate_to_confirmed"] = round(_confirmed / float(_cand), 6)
        _ttv = [_confirmation_time_to_verdict(c) for c in cases.values() if c["terminal"]]
        if _ttv:
            summary["time_to_verdict_cases"] = len(_ttv)
            summary["time_to_verdict_avg_s"] = round(sum(_ttv) / float(len(_ttv)), 6)
        _ages = [_confirmation_case_age(c) for c in cases.values() if not c["terminal"]]
        summary["unresolved_cases"] = len(_ages)
        if _ages:
            summary["unresolved_case_age_avg_s"] = round(sum(_ages) / float(len(_ages)), 6)
        for _age in _ages:
            summary["unresolved_age_buckets"][_confirmation_age_bucket(_age)] += 1
        _tss = [c["first_ts"] for c in cases.values() if c["first_ts"] > 0]
        _span = (max(_tss) - min(_tss)) if _tss else 0.0
        _span = max(_span, sum(float(e.get("duration_s") or 0.0) for e in events))
        summary["observation_span_s"] = round(_span, 6)
    except Exception:  # noqa: BLE001 - Aggregation never throws: prefer partial results
        return summary
    return summary


def confirmation_efficiency() -> Dict[str, Any]:
    """astra 的四个分母指标。

    confirmed_per_exchange：分母**复用既有计数** core/utils.http_budget_stats()
        （= 已发出的"授权交换"数），本模块**不新建任何计数器**；拿不到 ⇒ None。
    confirmed_per_operator_hour：分母 = 漏斗观测窗口（首末事件跨度，若更小则取各阶段
        duration 之和）——同样只是既有记录字段的复用，不是新计数器。
    time_to_verdict_avg_s / unresolved_case_age_avg_s：来自 confirmation_funnel_summary()。

    fail-open：任何异常都返回已填充的部分结果（缺失的分母一律 None，而不是 0）。
    """
    out: Dict[str, Any] = {
        "confirmed": 0,
        "exchanges": None,
        "exchange_source": "http_budget_stats",
        "operator_hours": None,
        "confirmed_per_exchange": None,
        "confirmed_per_operator_hour": None,
        "time_to_verdict_avg_s": None,
        "unresolved_case_age_avg_s": None,
    }
    try:
        _stats = None
        try:
            from vulnclaw.core import utils as _u
            _stats = getattr(_u, "http_budget_stats", None)
        except Exception:  # noqa: BLE001 - Unable to retrieve existing count → Leave denominator as None
            _stats = None
        if callable(_stats):
            try:
                _budget = _stats() or {}
                out["exchanges"] = sum(int(v or 0) for v in dict(_budget).values())
            except Exception:  # noqa: BLE001 - Existing count read failure ⇒ denominator remains None
                out["exchanges"] = None
        _summary = confirmation_funnel_summary()
        out["confirmed"] = int(_summary.get("confirmed_cases") or 0)
        out["time_to_verdict_avg_s"] = _summary.get("time_to_verdict_avg_s")
        out["unresolved_case_age_avg_s"] = _summary.get("unresolved_case_age_avg_s")
        _span = float(_summary.get("observation_span_s") or 0.0)
        if _span > 0:
            out["operator_hours"] = round(_span / 3600.0, 6)
        if out["exchanges"]:
            out["confirmed_per_exchange"] = round(out["confirmed"] / float(out["exchanges"]), 6)
        if out["operator_hours"]:
            out["confirmed_per_operator_hour"] = round(
                out["confirmed"] / float(out["operator_hours"]), 6)
    except Exception:  # noqa: BLE001 - Metrics never block main flow
        return out
    return out
