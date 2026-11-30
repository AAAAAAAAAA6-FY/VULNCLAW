# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/experiment_loop.py
"""实验循环（Experiment Loop）—— astra 路线图阶段②的执行驱动器。

职责边界（docs/design/ASTRA_NEXT_PHASE_ROADMAP.md）：
  · 本模块**驱动**「候选 → 规格 → 验证 → 执行 → 观测 → 裁决」最小闭环；
  · 裁决权在 `core/hypothesis.evaluate`（纯函数台账），本模块**只搬运不重建**；
  · 动作/裁决规则/反证判据三注册表在 `core/experiment_spec`；
  · 漏斗统计（astra 阶段①）：triggered → inputs_ok → proposed → accepted →
    deduped/rejected → executed → observed → adjudicated 全程计数，
    每个未产生结果的任务都能归入明确原因（不统一记成"未发现"）。

反模式守卫落地（astra 第八节 → 本模块对应实现）：
  · 幻觉扩散：derived 观测登记进 store 但**永不**进台账评估（evaluate 闸门 4）；
  · 重复试探：`spec_fingerprint` 去重（`experiment_fingerprint_dedupe`）；
  · 失败后改判据：spec frozen + 指纹进台账 attempt，改判据 ⇒ 指纹不匹配 ⇒ 拒绝；
  · 跨 bundle 污染：candidate 显式携带 bundle_id，观测绑定该 bundle；
  · 模型自授权：动作 fn 由执行侧注册（`register_action`），未注册 = 能力缺口，拒绝。
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from vulnclaw.config.settings import settings
from vulnclaw.core import hypothesis as hyp
from vulnclaw.core.experiment_spec import ACTION_REGISTRY

__all__ = [
    "EXPERIMENT_LOOP_VERSION",
    "CandidateExperiment", "ExperimentResult", "ExperimentLoop",
    "ensure_default_registry", "register_default_action",
    "ensure_executor_actions", "write_funnel_report",
]

EXPERIMENT_LOOP_VERSION = "1"

#: Each level of funnel (Astra stage ①: each level must be attributable).
FUNNEL_STAGES: Tuple[str, ...] = (
    "triggered", "inputs_ok", "proposed", "accepted",
    "deduped", "rejected_pre", "executed", "observed", "adjudicated",
)


def _make_identity_digest() -> Any:
    """返回与 `ExperimentLoop` **同一口径**的身份摘要函数。

    为什么需要这个间接层：`observations_from_idor_legs`（core/hypothesis.py）
    内部用 `_sha256(f"identity:{标签}")`，而 `ExperimentLoop` 用
    `_digest(identity_ref)`（`sha256(json.dumps(...))[:16]`）—— 两套算法不一致时，
    `evaluate` 的 CONTEXT_MISMATCH 闸会让**每一份合法观测**都判失败。
    实测（2026-11-07 闭环首跑）：funnel 走到 observed 后立刻 CONTEXT_MISMATCH。
    ⇒ 统一到 loop 的口径（它是台账的权威消费方）。
    """
    return lambda label: _digest(str(label or ""))


def _digest(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
        .encode("utf-8")).hexdigest()[:16]


# ============================================================================
# ============================================================================

@dataclass
class CandidateExperiment:
    """LLM/规则产出的候选实验（**候选区**材料——不是事实）。

    family 必须在 `core.hypothesis.FAMILY_REGISTRY` 里；observations 是
    执行侧采集的**原始**观测载荷（provenance=raw 由本模块强制加盖）。
    """
    family: str
    claim: str
    alternatives: List[str]
    target: str
    action_ref: str
    typed_arguments: Dict[str, Any] = field(default_factory=dict)
    bundle_id: str = ""
    identity_ref: str = ""
    resource_ref: str = ""
    preconditions: List[Dict[str, Any]] = field(default_factory=list)
    control_experiment: Optional[Dict[str, Any]] = None
    budget: Dict[str, int] = field(default_factory=dict)
    competing_explanations: List[str] = field(default_factory=list)
    observations: List[Dict[str, Any]] = field(default_factory=list)
    #: Expected identity declared **by obligation** (must use this for multi-identity groups).
    #: Why this field is necessary (closed loop practical test on 2026-11-07):
    expected_identity_by_obligation: Dict[str, str] = field(default_factory=dict)
    action_fn: Optional[Callable[..., Any]] = None
    origin: str = "deterministic"

    def validate_inputs(self) -> List[str]:
        """输入是否满足（漏斗第 2 级）。缺字段 ⇒ 不进台账，原因可归因。"""
        bad: List[str] = []
        if not self.family or self.family not in hyp.FAMILY_REGISTRY:
            bad.append(f"unknown_family:{self.family}")
        if not self.claim:
            bad.append("claim_empty")
        if not self.alternatives:
            bad.append("alternatives_empty")
        if not self.target:
            bad.append("target_empty")
        if not self.action_ref:
            bad.append("action_ref_empty")
        if not self.bundle_id:
            bad.append("bundle_id_empty")
        return bad


@dataclass
class ExperimentResult:
    """单个候选的闭环结果。status ∈ {deduped, rejected_pre, reused_prior_support,
    adjudicated}; 内层 verdict 来自台账 evaluate（supported/falsified/indeterminate）。"""
    candidate_ref: str
    status: str
    reject_reasons: List[str] = field(default_factory=list)
    hypothesis_id: str = ""
    attempt_id: str = ""
    verdict: str = ""
    reason_code: str = ""
    reason: str = ""
    fingerprint: str = ""
    origin: str = "deterministic"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidate_ref": self.candidate_ref, "status": self.status,
            "reject_reasons": list(self.reject_reasons),
            "hypothesis_id": self.hypothesis_id, "attempt_id": self.attempt_id,
            "verdict": self.verdict, "reason_code": self.reason_code,
            "reason": self.reason, "fingerprint": self.fingerprint,
            "origin": self.origin,
        }


# ============================================================================
# ============================================================================

def _falsify_obligation_fail(observations: Iterable[Any]) -> Tuple[bool, str]:
    """反证判据：任一必需义务出现 fail ⇒ 反证命中。"""
    for o in observations or ():
        oid = getattr(o, "obligation_id", "") or (
            o.get("obligation_id", "") if isinstance(o, Mapping) else "")
        outcome = getattr(o, "outcome", "") or (
            o.get("outcome", "") if isinstance(o, Mapping) else "")
        if str(outcome) == hyp.Outcome.FAIL.value and str(oid):
            return True, f"obligation_fail:{oid}"
    return False, ""


def ensure_default_registry() -> None:
    """登记已审查的反证判据与裁决规则（幂等）。

    判据代码与 `core/hypothesis.evaluate` 的闸门 5（fail ⇒ falsified）同口径，
    但 evaluate 仍是唯一裁决者 —— 本判据仅供规格验证（引用必须已注册）与审计。
    """
    from vulnclaw.core.experiment_spec import (
        DecisionRule, FalsifyPredicate, register_decision_rule,
        register_falsify_predicate,
    )

    if __import__("vulnclaw.core.experiment_spec", fromlist=["get_falsify_predicate"]) \
            .get_falsify_predicate("obligation_fail") is None:
        register_falsify_predicate(FalsifyPredicate(
            name="obligation_fail",
            fn=_falsify_obligation_fail,
            description="任一必需义务观测为 fail ⇒ 反证命中（与台账闸门5同口径）"))
    if __import__("vulnclaw.core.experiment_spec", fromlist=["get_decision_rule"]) \
            .get_decision_rule("hypothesis_ledger_evaluate") is None:
        register_decision_rule(DecisionRule(
            name="hypothesis_ledger_evaluate",
            obligations=(),
            judge=None,
            description="裁决权交台账 evaluate：声明义务+冻结判据+同 bundle 原始观测"))


def register_default_action(name: str, schema: Mapping[str, str],
                            fn: Optional[Callable[..., Any]] = None,
                            description: str = "",
                            overwrite: bool = False) -> None:
    """登记动作（缺实现=能力缺口）。执行侧可为已登记的缺口补实现。

    schema 语义：`schema` 为空 dict 且注册表已有同名动作时，**保留原 schema**
    （执行侧只补 fn，不动契约）—— 否则 fn 注入会把契约擦掉，
    validate 的 unexpected_argument 会把本可执行的实验全部拒掉。
    """
    from vulnclaw.core.experiment_spec import ActionSpec, register_action
    existing = ACTION_REGISTRY.get(name)
    if existing is not None and existing.fn is not None and fn is not None \
            and not overwrite:
        return
    eff_schema = dict(schema) if schema else (
        dict(existing.schema) if existing is not None else {})
    eff_desc = description if description and description != "executor-injected" \
        else (existing.description if existing else "experiment-loop action")
    register_action(ActionSpec(
        name=name, schema=eff_schema, fn=fn or (existing.fn if existing else None),
        description=eff_desc,
        timeout_s=30), overwrite=overwrite or (existing is not None))


_DEFAULT_ACTIONS: Tuple[Tuple[str, Dict[str, str], str], ...] = (
    ("idor_four_leg_probe",
     {"base_url": "str", "resource_path": "str", "session_anon": "str",
      "session_low": "str", "session_high": "str", "payload_marker": "str"},
     "IDOR 四腿取证（anon 读/低权写自己/高权写自己/低权写高权）"),
    ("param_discovery_probe",
     {"base_url": "str", "endpoint": "str", "method": "str",
      "candidate_params": "list", "probe_marker": "str"},
     "参数发现验证（候选参数逐一发送并回读影响）"),
    ("chain_step_probe",
     {"chain_id": "str", "step_index": "int", "step_arguments": "dict"},
     "链步骤执行（带前置/验证器/清理的typed步骤）"),
)


def ensure_default_actions() -> None:
    from vulnclaw.core.experiment_spec import ActionSpec, register_action
    for name, schema, desc in _DEFAULT_ACTIONS:
        if name not in ACTION_REGISTRY:
            register_action(ActionSpec(
                name=name, schema=dict(schema), fn=None, description=desc))


# ============================================================================
# ============================================================================

def _mk_chain_step_probe_fn(orchestrator: Any = None) -> Callable[..., Any]:
    """chain_step_probe 的真实实现：把 typed_arguments 投影成最小 finding 种子，
    按 chain_id 派发到 phases_executor._CHAIN_EXECUTORS 登记的生产执行器。

    返回观测载荷（executed/proven 与否由执行器返回值决定——0=未证明是正确结果，
    绝不在这里放宽成"成功"）。执行器不可用 ⇒ 返回 error 观测（可归因不静默）。
    """

    async def _impl(*, chain_id: str, step_index: int,
                    step_arguments: Dict[str, Any]) -> Dict[str, Any]:
        try:
            from vulnclaw.ai.orchestration.phases.phases_executor import _CHAIN_EXECUTORS
        except Exception as exc:  # noqa: BLE001 - Registry unavailable ⇒ Capability gap, report as is
            return {"observations": [], "error": f"executor_table_unavailable:{exc}"}
        method_name = _CHAIN_EXECUTORS.get(str(chain_id))
        if not method_name:
            return {"observations": [],
                    "error": f"no_executor_for_chain:{chain_id}"}
        fn = None
        if orchestrator is not None:
            fn = getattr(orchestrator, method_name, None)
        if fn is None:
            return {"observations": [],
                    "error": f"executor_not_bound:{method_name}"}
        seed = {
            "url": str(step_arguments.get("url") or ""),
            "parameter": str(step_arguments.get("parameter") or ""),
            "evidence": str(step_arguments.get("evidence") or ""),
        }
        try:
            out = await fn(seed)
        except Exception as exc:  # noqa: BLE001 - Executor exception ⇒ Error observation
            return {"observations": [], "error": f"step_error:{exc}"[:200]}
        # Production executor contract: Return the number of established steps (0/1). 0 = Unproven (correct result, not failed).
        return {
            "observations": [{
                "obligation_id": "server_callback_observed",
                "outcome": "pass" if out else "fail",
                "payload": f"chain_step={chain_id}[{step_index}] "
                           f"executor_return={out!r}",
                "source": f"executor:{method_name}",
            }],
            "elapsed": 0.0,
        }

    def _sync_wrapper(**kw: Any) -> Dict[str, Any]:
        import asyncio as _asyncio

        try:
            _running = _asyncio.get_running_loop()
        except RuntimeError:
            _running = None
        if _running is not None:
            return _asyncio.get_event_loop().run_until_complete(_impl(**kw))
        return _asyncio.run(_impl(**kw))

    return _sync_wrapper


def ensure_executor_actions(orchestrator: Any = None) -> None:
    """给三个已登记的动作缺口补上**真实实现**（转发生产执行器，不造第二套判据）。

    - idor_four_leg_probe：调 phases_taskgen._four_leg_observations + 真实身份矩阵
      （orchestrator 持有 im 时）；无身份矩阵 ⇒ 维持缺口（正确 fail-closed）。
    - param_discovery_probe：逐候选参数发探针并做差分（复用 build_attack_url）。
    - chain_step_probe：派发到 _CHAIN_EXECUTORS 登记的生产执行器。
    orchestrator=None 时只补 chain/param 两个无状态动作；idor 保持缺口。
    """
    from vulnclaw.core.experiment_spec import ActionSpec, register_action

    def _chain_fn(**kw: Any) -> Dict[str, Any]:
        return _mk_chain_step_probe_fn(orchestrator)(**kw)

    def _param_fn(*, base_url: str, endpoint: str, method: str,
                  candidate_params: List[str], probe_marker: str) -> Dict[str, Any]:
        """参数发现验证：逐候选参数发一次探针，按响应差异升级观测档位。"""
        import asyncio as _asyncio

        from vulnclaw.core.utils import async_get, build_attack_url

        async def _impl() -> Dict[str, Any]:
            observations = []
            for pname in (candidate_params or [])[:8]:
                probe_url = build_attack_url(
                    base_url.rstrip("/") + endpoint, pname, probe_marker, "")
                try:
                    resp = await async_get(probe_url, timeout=8, no_retry=True)
                    status, text = (resp or (0, "", None))[0], str((resp or (0, "", None))[1])
                except Exception as exc:  # noqa: BLE001 - Single probe failure does not affect the rest.
                    observations.append({
                        "obligation_id": "param_sent",
                        "outcome": "error", "param": pname,
                        "payload": f"probe_error:{exc}"[:120],
                        "source": "executor:param_discovery_probe",
                    })
                    continue
                # Negative gate (Astra③): Error page/public resources/cache shell ⇒ Must not confirm.
                from vulnclaw.ai.orchestration.param_context import is_negative_case
                neg = is_negative_case(status, text, probe_url)
                accepted = bool(status and 200 <= int(status) < 300) and not neg
                observations.append({
                    "obligation_id": "param_sent",
                    "outcome": "pass" if accepted else "fail",
                    "param": pname,
                    "payload": f"status={status} len={len(text)} negative={neg}",
                    "source": "executor:param_discovery_probe",
                })
            return {"observations": observations, "elapsed": 0.0}

        try:
            _running = _asyncio.get_running_loop()
        except RuntimeError:
            _running = None
        if _running is not None:
            return _asyncio.get_event_loop().run_until_complete(_impl())
        return _asyncio.run(_impl())

    if "chain_step_probe" in ACTION_REGISTRY and \
            ACTION_REGISTRY["chain_step_probe"].fn is None:
        register_action(ActionSpec(
            name="chain_step_probe",
            schema={"chain_id": "str", "step_index": "int",
                    "step_arguments": "dict"},
            fn=_chain_fn,
            description="链步骤执行（转发 _CHAIN_EXECUTORS 生产执行器）"),
            overwrite=True)
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    #
    def _idor_fn(*, base_url: str, resource_path: str,
                 session_anon: str = "", session_low: str = "",
                 session_high: str = "", payload_marker: str = "",
                 legs: Any = None) -> Dict[str, Any]:
        """把调用方给的腿观测转成判定结论。**无 legs ⇒ 如实记前提不足**。"""
        try:
            from vulnclaw.core.idor_four_leg import (
                LegObservation,
                evaluate_four_legs,
            )
        except Exception as exc:  # noqa: BLE001 - Missing dependency ⇒ Unproven.
            return {"observations": [], "verdict": None,
                    "reason": f"four_leg_unavailable:{type(exc).__name__}"}
        raw = legs
        if raw is None:
            return {"observations": [], "verdict": None,
                    "reason": "precondition_insufficient:legs_missing",
                    "hint": "需要 anon/low/high 三条腿的原始观测（status/body/marker）"}
        built = []
        for item in (raw if isinstance(raw, (list, tuple)) else []):
            if isinstance(item, LegObservation):
                built.append(item)
                continue
            if not isinstance(item, dict):
                continue
            _fields = getattr(LegObservation, "__dataclass_fields__", {}) or {}
            built.append(LegObservation(**{
                k: item.get(k) for k in _fields if k in item
            }))
        try:
            verdict = evaluate_four_legs(built)
        except Exception as exc:  # noqa: BLE001 - Exception in judgment ⇒ Unproven
            return {"observations": [], "verdict": None,
                    "reason": f"four_leg_error:{type(exc).__name__}"}
        _vd = verdict.to_dict() if hasattr(verdict, "to_dict") else {}
        # ------------------------------------------------------------------
        #
        _legs_summary = {}
        try:
            _legs_summary = (_vd or {}).get("legs") or {}
        except Exception:  # noqa: BLE001 - Handle structural exceptions with empty summary
            _legs_summary = {}
        _obs = []
        try:
            from vulnclaw.core.hypothesis import observations_from_idor_legs
            # ⚠️ The identity summary algorithm must align with `ExperimentLoop` (`_digest(cand.identity_ref`,
            # or "anon")`), otherwise the CONTEXT_MISMATCH gate in `evaluate` will necessarily trigger ——
            _dig = _make_identity_digest()
            _obs = [o.to_dict() if hasattr(o, "to_dict") else o
                    for o in observations_from_idor_legs(
                        built, _legs_summary,
                        attempt_id=str(payload_marker or "idor-attempt"),
                        execution_bundle_id=str(base_url or "bundle"))]
            for _o in _obs:
                if isinstance(_o, dict):
                    _idk = str(_o.get("identity_digest") or "")
                    _leg = _idk.split("identity:", 1)[1] if "identity:" in _idk else ""
                    if _leg:
                        _o["identity_digest"] = _dig(_leg)
        except Exception as _oe:  # noqa: BLE001 - Projection failure ⇒ Still return verdict (missing observation can be attributed).
            return {"observations": [], "verdict": _vd,
                    "reportable": bool(getattr(verdict, "reportable", False)),
                    "missing_legs": list(getattr(verdict, "missing_legs", []) or []),
                    "reason": f"observation_projection_failed:{type(_oe).__name__}"}
        return {
            "observations": _obs,
            "verdict": _vd,
            "reportable": bool(getattr(verdict, "reportable", False)),
            "missing_legs": list(getattr(verdict, "missing_legs", []) or []),
            "reason": "" if getattr(verdict, "reportable", False)
                      else "four_legs_incomplete",
        }

    if "idor_four_leg_probe" in ACTION_REGISTRY and \
            ACTION_REGISTRY["idor_four_leg_probe"].fn is None:
        register_action(ActionSpec(
            name="idor_four_leg_probe",
            # ⚠️ The schema must **include** `legs` at the same time —— practical test: Missing it will make the real experiment in
            # proposed, never reach executed). fn can accept not equal to the contract allowed to pass.
            schema={"base_url": "str", "resource_path": "str",
                    "session_anon": "str", "session_low": "str",
                    "session_high": "str", "payload_marker": "str",
                    "legs?": "list"},
            fn=_idor_fn,
            description="IDOR 四腿取证（把调用方的腿观测交给 evaluate_four_legs 判定）"),
            overwrite=True)
    if "param_discovery_probe" in ACTION_REGISTRY and \
            ACTION_REGISTRY["param_discovery_probe"].fn is None:
        register_action(ActionSpec(
            name="param_discovery_probe",
            schema={"base_url": "str", "endpoint": "str", "method": "str",
                    "candidate_params": "list", "probe_marker": "str"},
            fn=_param_fn,
            description="参数发现验证（探针+差分+负例闸）"),
            overwrite=True)


# ============================================================================
# ============================================================================

class ExperimentLoop:
    """闭环驱动器。一次扫描一个实例（漏斗计数聚合在本实例上）。"""

    def __init__(self, *, ledger_dir: str = "", max_specs: int = 0,
                 dedupe: Optional[bool] = None, force_enabled: bool = False,
                 max_total_requests: int = 0) -> None:
        ensure_default_registry()
        ensure_default_actions()
        # Reason for appending here: `ExperimentLoop.__init__` is the **unique entry point** for creating a loop each scan,
        # no longer dependent on im (see the implementation scope of _idor_fn).
        try:
            ensure_executor_actions(None)
        except Exception:  # noqa: BLE001 - Failure in supplement implementation must not disrupt loop construction
            audit_suppressed()
        self.max_specs = int(max_specs or settings.experiment_max_specs_per_scan or 12)
        self.dedupe = settings.experiment_fingerprint_dedupe if dedupe is None \
            else bool(dedupe)
        self._protocol_forced = bool(force_enabled)
        self.max_total_requests = int(max_total_requests or 0)
        self._requests_used = 0
        self._ledger_dir = ledger_dir
        self._fingerprints: Dict[str, Dict[str, Any]] = {}
        self.funnel: Dict[str, int] = {k: 0 for k in FUNNEL_STAGES}
        self.reject_breakdown: Dict[str, int] = {}
        self.results: List[ExperimentResult] = []
        self.started_at = time.time()

    def _tick(self, stage: str) -> None:
        self.funnel[stage] = self.funnel.get(stage, 0) + 1

    def _reject(self, reasons: List[str]) -> None:
        for r in reasons:
            key = r.split(":", 1)[0] if ":" in r else r
            self.reject_breakdown[key] = self.reject_breakdown.get(key, 0) + 1

    def _ledger_path(self, target: str, hypothesis_id: str = "") -> str:
        """事件流路径。**按假设分文件**：project_hypothesis 是单假设投影器，
        per-target 文件混装多假设会让 prior_supported 投影到"最后一个假设"
        （冒烟 R8 实测）。同 id 跨扫描同文件 = 资产复利；异 id 天然隔离。"""
        if self._ledger_dir:
            base = self._ledger_dir
            try:
                os.makedirs(base, exist_ok=True)
            except Exception:  # noqa: BLE001 - Directory failure is due to append_event fail-loud.
                pass
            safe_t = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                             for ch in str(target))[:40]
            safe_h = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                             for ch in str(hypothesis_id or "shared"))[:20]
            return os.path.join(base, f"hypothesis_{safe_t}_{safe_h}.jsonl")
        return hyp.ledger_path(target)

    def run_candidate(self, cand: CandidateExperiment) -> ExperimentResult:
        """跑通一个候选的完整闭环。任何失败都有明确原因码。"""
        ref = f"{cand.family}:{_digest({'c': cand.claim, 't': cand.target})[:8]}"
        self._tick("triggered")
        res = ExperimentResult(candidate_ref=ref, status="rejected_pre",
                               origin=cand.origin)

        if len(self.results) >= self.max_specs:
            res.reject_reasons = [f"budget_exceeded:max_specs={self.max_specs}"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        # Loop is not driven (the reason for refusal can be attributed). This is settings.experiment_protocol_enabled
        if not bool(getattr(self, "_protocol_forced", False)) and \
                not settings.experiment_protocol_enabled:
            res.reject_reasons = ["protocol_disabled:experiment_protocol_enabled=False"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        bad = cand.validate_inputs()
        if bad:
            res.reject_reasons = bad
            self._reject(bad)
            self.results.append(res)
            return res
        self._tick("inputs_ok")

        obligations, controlability = hyp.FAMILY_REGISTRY[cand.family]
        pred = hyp.PredicateSpec(
            predicate_id=f"exp-{cand.family}", version="1",
            required_obligations=tuple(obligations),
            code_digest=_digest(["exp-loop", EXPERIMENT_LOOP_VERSION, cand.family]),
        )

        h = hyp.propose(
            scope={"target": cand.target, "family": cand.family,
                   "resource": cand.resource_ref, "identity": cand.identity_ref},
            claim=cand.claim, alternatives=list(cand.alternatives),
            support_predicate=pred,
            required_obligations=tuple(obligations),
            controlability=controlability,
            control_gap_reason=("族默认对照不完整" if controlability != "controlled"
                                else None),
        )
        self._tick("proposed")

        try:
            h = hyp.declare(h)
        except ValueError as exc:
            res.reject_reasons = [f"declare_failed:{exc}"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        from vulnclaw.core.experiment_spec import (
            Budget, ExperimentSpec, ObservationKind, ObservationStore,
            Precondition, validate_experiment_spec,
        )
        store = ObservationStore()
        for i, ob in enumerate(cand.observations or []):
            try:
                store.register(
                    obs_id=str(ob.get("obs_id") or f"obs-{ref}-{i}"),
                    kind=ObservationKind.RAW if not ob.get("derived")
                    else ObservationKind.DERIVED,
                    bundle_id=cand.bundle_id,
                    payload_digest=str(ob.get("raw_content_digest")
                                       or _digest(ob.get("payload", ""))),
                    source=str(ob.get("source") or cand.origin),
                    meta={"obligation_id": str(ob.get("obligation_id") or ""),
                          "outcome": str(ob.get("outcome") or "error")},
                )
            except Exception as exc:  # noqa: BLE001 - Record failure of bad observation registration truthfully
                res.reject_reasons.append(f"observation_register_failed:{exc}")

        spec = ExperimentSpec(
            hypothesis_id=h.hypothesis_id, hypothesis_version=h.revision,
            observation_refs=tuple(str(o.get("obs_id") or f"obs-{ref}-{i}")
                                   for i, o in enumerate(cand.observations or [])),
            competing_explanations=tuple(
                cand.competing_explanations or cand.alternatives),
            target=cand.target, action_ref=cand.action_ref,
            typed_arguments=dict(cand.typed_arguments),
            expected_observations=tuple(
                __import__("vulnclaw.core.experiment_spec",
                           fromlist=["ExpectedObservation"]).ExpectedObservation(
                    desc=str(oid)) for oid in obligations),
            falsify_predicate="obligation_fail",
            decision_rule_ref="hypothesis_ledger_evaluate",
            budget=Budget(
                max_requests=int(cand.budget.get("max_requests") or 8),
                max_seconds=int(cand.budget.get("max_seconds") or 60),
                max_model_calls=int(cand.budget.get("max_model_calls") or 0)),
            preconditions=tuple(
                Precondition(fact=str(p.get("fact") or ""),
                             expected=p.get("expected"))
                for p in cand.preconditions or []),
            identity_ref=cand.identity_ref or None,
            resource_ref=cand.resource_ref or None,
            control_experiment=None if not cand.control_experiment else
            __import__("vulnclaw.core.experiment_spec",
                       fromlist=["ControlExperiment"]).ControlExperiment(
                action_ref=str(cand.control_experiment.get("action_ref")
                               or cand.action_ref),
                typed_arguments=dict(
                    cand.control_experiment.get("typed_arguments") or {}),
                expect=str(cand.control_experiment.get("expect") or "")),
            stop_conditions=tuple(cand.budget.get("stop_conditions") or ()),
            cleanup_ref=cand.budget.get("cleanup_ref"),
        )
        known_facts = {p.get("fact") for p in cand.preconditions or []
                       if p.get("fact")} | {f"family:{cand.family}",
                                            f"target:{cand.target}"}
        rejects = validate_experiment_spec(spec, store, known_facts=known_facts)
        rejects.extend(res.reject_reasons)

        if cand.action_fn is not None:
            register_default_action(
                cand.action_ref, schema={}, fn=cand.action_fn,
                description="executor-injected", overwrite=True)
            rejects = [r for r in rejects if not r.startswith("action_unimplemented")]
            rejects.extend([r for r in validate_experiment_spec(
                spec, store, known_facts=known_facts)
                if r.startswith("action_unimplemented")])

        # L4: Fingerprint deduplication (repeated probe guard)
        from vulnclaw.core.experiment_spec import spec_fingerprint
        fp = spec_fingerprint(spec)
        res.fingerprint = fp
        if self.dedupe and fp in self._fingerprints:
            self._tick("deduped")
            rec = self._fingerprints[fp]
            rec["duplicate_count"] = int(rec.get("duplicate_count") or 0) + 1
            res.status = "deduped"
            res.reject_reasons = [
                f"duplicate_fingerprint:{rec.get('hypothesis_id', '')}"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        if rejects:
            res.reject_reasons = sorted(set(rejects))
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res
        # L4.5: Request cumulative budget gate (astra②-3 scheduling layer guard, Section ⑧ 'Budget authority in scheduling layer').
        req_est = int((cand.budget or {}).get("max_requests") or 8)
        if self.max_total_requests > 0 and \
                self._requests_used + req_est > self.max_total_requests:
            res.reject_reasons = ["budget_exceeded:requests"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res
        self._tick("accepted")
        self._fingerprints[fp] = {"hypothesis_id": h.hypothesis_id,
                                  "duplicate_count": 0}
        self._requests_used += req_est
        res.reject_reasons = []
        res.hypothesis_id = h.hypothesis_id

        # Rule 3: The projected hypothetical id must be completely consistent with the candidate's hypothetical id.
        path = self._ledger_path(cand.target, h.hypothesis_id)
        prior = hyp.prior_supported(
            path, scope_digest=h.scope_digest,
            family_obligations=tuple(obligations))
        prior_hyp = prior.get("hypothesis") or {}
        if prior.get("reused") and str(prior_hyp.get("hypothesis_id") or "") \
                != str(h.hypothesis_id):
            prior = {"reused": False, "hypothesis": None,
                     "reason": "投影假设 id 与本候选不一致（同 scope 异假设）"}
        if prior.get("reused"):
            res.status = "reused_prior_support"
            res.verdict = "supported"
            res.reason = f"prior_support_reused:{prior.get('reason')}"
            self._tick("executed")
            self._tick("observed")
            self._tick("adjudicated")
            self.results.append(res)
            return res

        action = __import__("vulnclaw.core.experiment_spec",
                            fromlist=["get_action"]).get_action(cand.action_ref)
        exec_ok = True
        exec_detail: Dict[str, Any] = {}
        if action is not None and action.fn is not None:
            t0 = time.time()
            try:
                raw = action.fn(**dict(spec.typed_arguments))
                exec_detail = raw if isinstance(raw, Mapping) else {"result": raw}
            except Exception as exc:  # noqa: BLE001 - Execution failure ⇒ error observation
                exec_ok = False
                exec_detail = {"error": str(exc)}
            elapsed = round(time.time() - t0, 3)
            exec_detail["_elapsed_s"] = elapsed
            # astra②-3 Timeout marker guard: elapsed exceeds candidate budget max_seconds ⇒
            # But the result must be attributable: budget_exceeded:elapsed with reject_reasons
            # Include in reject_breakdown (successful execution ≠ no timeout, both reported independently).
            raw_ms = (cand.budget or {}).get("max_seconds")
            max_seconds = 60 if raw_ms is None else int(raw_ms)
            if elapsed > max_seconds:
                res.reject_reasons.append("budget_exceeded:elapsed")
                self._reject(["budget_exceeded:elapsed"])
        self._tick("executed")

        attempts_obs: List[hyp.Observation] = []
        env_digest = _digest({"target": cand.target,
                              "identity": cand.identity_ref})
        _exp_by_oblig = dict(getattr(cand, "expected_identity_by_obligation", {}) or {})
        h2, attempt = hyp.begin_test(
            h, execution_bundle_id=cand.bundle_id,
            environment_digest=env_digest,
            identity_digest=_digest(cand.identity_ref or "anon"),
            expected_identity_by_obligation=_exp_by_oblig,
            plan_digest=fp,
        )
        res.attempt_id = attempt.attempt_id
        events_path = path
        hyp.append_event({**hyp.hypothesis_event(h2), "target": cand.target},
                         path=events_path)
        hyp.append_event({"event": hyp.EVENT_DECLARED,
                          "hypothesis_id": h2.hypothesis_id,
                          "revision": h2.revision, "target": cand.target},
                         path=events_path)
        hyp.append_event({
            "event": hyp.EVENT_TEST_BEGUN,
            "attempt_id": attempt.attempt_id,
            "hypothesis_id": attempt.hypothesis_id,
            "revision": attempt.revision,
            "execution_bundle_id": attempt.execution_bundle_id,
            "predicate_fingerprint": attempt.predicate_fingerprint,
            "plan_digest": attempt.plan_digest,
            "environment_digest": attempt.environment_digest,
            "target_state_before": attempt.target_state_before,
            "identity_digest": attempt.identity_digest,
            "target_state_after": attempt.target_state_after,
            "expected_identity_by_obligation": dict(
                attempt.expected_identity_by_obligation or {}),
            "target": cand.target,
        }, path=events_path)

        exec_obs = exec_detail.get("observations") or []
        ob_list = [o for o in exec_obs if isinstance(o, Mapping)] \
            or list(cand.observations or [])
        if not ob_list:
            ob_list = [{"obligation_id": obligations[0] if obligations else "unknown",
                        "outcome": hyp.Outcome.ERROR.value,
                        "detail": "no_observations_from_executor"
                        if exec_ok else f"executor_error:{exec_detail.get('error')}"}]
        for i, ob in enumerate(ob_list):
            oid = str(ob.get("obligation_id") or
                      (obligations[0] if obligations else "unknown"))
            outcome = str(ob.get("outcome") or hyp.Outcome.ERROR.value)
            if outcome not in (hyp.Outcome.PASS.value, hyp.Outcome.FAIL.value):
                outcome = hyp.Outcome.ERROR.value
            o = hyp.Observation(
                observation_id=str(ob.get("obs_id") or f"obs-{ref}-{i}"),
                attempt_id=attempt.attempt_id,
                execution_bundle_id=cand.bundle_id,
                run_id=fp[:12],
                obligation_id=oid,
                provenance_kind=hyp.ProvenanceKind.RAW.value,
                source_event_id=str(ob.get("source_event_id") or fp[:12]),
                request_digest=str(ob.get("request_digest") or ""),
                response_digest=str(ob.get("response_digest") or ""),
                raw_content_digest=str(ob.get("raw_content_digest")
                                       or _digest(ob.get("payload", ""))),
                identity_digest=str(ob.get("identity_digest")
                                    or attempt.identity_digest),
                target_state_before=str(
                    ob.get("target_state_before")
                    or attempt.target_state_before),
                target_state_after=ob.get("target_state_after"),
                outcome=outcome,
                environment_digest=attempt.environment_digest,
            )
            attempts_obs.append(o)
            hyp.append_event({"event": hyp.EVENT_OBSERVATION, **o.to_dict(),
                              "target": cand.target}, path=events_path)
        raw_n = sum(1 for o in attempts_obs
                    if str(o.outcome) != hyp.Outcome.ERROR.value)
        if raw_n > 0:
            self._tick("observed")

        verdict = hyp.evaluate(h2, attempt, attempts_obs)
        self._tick("adjudicated")
        hyp.append_event({
            "event": hyp.EVENT_EVALUATED,
            "hypothesis_id": h2.hypothesis_id, "attempt_id": attempt.attempt_id,
            "verdict": verdict.verdict, "reason_code": verdict.reason_code,
            "reason": verdict.reason, "target": cand.target,
        }, path=events_path)
        res.status = "adjudicated"
        res.verdict = verdict.verdict
        res.reason_code = verdict.reason_code
        res.reason = verdict.reason
        self.results.append(res)
        return res

    def funnel_report(self) -> Dict[str, Any]:
        adjudicated = self.funnel.get("adjudicated", 0)
        return {
            "version": EXPERIMENT_LOOP_VERSION,
            "started_at": self.started_at,
            "elapsed_s": round(time.time() - self.started_at, 3),
            "funnel": dict(self.funnel),
            "verdicts": {
                "supported": sum(1 for r in self.results if r.verdict == "supported"),
                "falsified": sum(1 for r in self.results if r.verdict == "falsified"),
                "indeterminate": sum(
                    1 for r in self.results if r.verdict == "indeterminate"),
            },
            "statuses": {
                s: sum(1 for r in self.results if r.status == s)
                for s in ("adjudicated", "deduped", "rejected_pre",
                          "reused_prior_support")
            },
            "reject_breakdown": dict(self.reject_breakdown),
            "adjudication_rate": round(
                adjudicated / max(1, self.funnel.get("triggered", 0)), 4),
            "results": [r.to_dict() for r in self.results],
        }


def write_funnel_report(report: Mapping[str, Any], path: str = "") -> str:
    """漏斗报告落盘（运行时产物）。返回写入路径；失败返回空串。"""
    dst = path or os.path.join("_runtime_cache", "reports",
                               "experiment_funnel.json")
    try:
        os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
        with open(dst, "w", encoding="utf-8") as fh:
            json.dump(dict(report), fh, ensure_ascii=False, indent=2,
                      sort_keys=True)
        return dst
    except Exception:  # noqa: BLE001 - Report failure does not affect closure conclusion
        return ""
