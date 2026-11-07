# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/v100/experiment_loop.py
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

#: 漏斗各级（astra 阶段①：每级都必须可归因）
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
# 1. 候选与结果数据结构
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
    #: 执行侧采集的原始观测载荷（obligation_id/outcome/*_digest/...）
    observations: List[Dict[str, Any]] = field(default_factory=list)
    #: **按义务**声明的期望身份（多身份族必须用这个）。
    #: 为什么必须有这个字段（2026-11-07 闭环实测）：
    #:   IDOR 四条腿本身就是**三个不同身份**做的（anon/low/high）。
    #:   `experiment_loop` 此前只传 `identity_digest=_digest(cand.identity_ref)`，
    #:   而 `evaluate` 的 CONTEXT_MISMATCH 闸在"无按义务声明"时会退化为
    #:   单一 identity_digest 校验 ⇒ 三条腿身份各不相同 ⇒ **必然不匹配** ⇒
    #:   每份合法观测都被判 CONTEXT_MISMATCH（实测卡在这一层）。
    #:   `core/hypothesis.py:289` 注释明确要求多身份族用本字段而不是单一字段。
    #: 键 = obligation_id，值 = 该义务应当由哪个身份完成（摘要）。
    expected_identity_by_obligation: Dict[str, str] = field(default_factory=dict)
    #: 可选的动作实现（执行侧注入；None=要求注册表已有实现）
    action_fn: Optional[Callable[..., Any]] = None
    #: LLM 溯源（评测口径：增益来自哪个环节）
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
# 2. 默认注册表内容（判据/规则已审查后登记；动作登记为缺口待实现）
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
            obligations=(),  # 按族从 FAMILY_REGISTRY 取
            judge=None,      # 裁决 = core.hypothesis.evaluate（唯一裁决者）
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
        return  # 已有实现，不覆盖
    eff_schema = dict(schema) if schema else (
        dict(existing.schema) if existing is not None else {})
    eff_desc = description if description and description != "executor-injected" \
        else (existing.description if existing else "experiment-loop action")
    register_action(ActionSpec(
        name=name, schema=eff_schema, fn=fn or (existing.fn if existing else None),
        description=eff_desc,
        timeout_s=30), overwrite=overwrite or (existing is not None))


# 三个先导场景的动作缺口登记（astra 阶段②验收：参数发现/越权/链条各一实例）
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
# 2.5 真实执行器接线（astra②验收"链条族完整实例"的落地）：
#     动作 fn 不在 experiment_loop 里造第二套判据，而是**转发**到既有
#     生产执行器（phases_executor._CHAIN_EXECUTORS / IdentityMatrix 四腿）。
#     转发 ≠ 编造：证据本来就从真实 HTTP 往返来，本层只做适配。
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
            from vulnclaw.ai.v100.phases.phases_executor import _CHAIN_EXECUTORS
        except Exception as exc:  # noqa: BLE001 - 注册表不可用 ⇒ 能力缺口，如实报告
            return {"observations": [], "error": f"executor_table_unavailable:{exc}"}
        method_name = _CHAIN_EXECUTORS.get(str(chain_id))
        if not method_name:
            return {"observations": [],
                    "error": f"no_executor_for_chain:{chain_id}"}
        fn = None
        if orchestrator is not None:
            fn = getattr(orchestrator, method_name, None)
        if fn is None:
            # orchestrator 未注入（离线/单测）⇒ 尝试直接从 phases_executor 取
            # 未绑定方法没有意义（它们都是 async 方法、需要 self.session 上下文）
            # ⇒ 如实返回"执行器未绑定"（能力缺口口径，不造证据）。
            return {"observations": [],
                    "error": f"executor_not_bound:{method_name}"}
        seed = {
            "url": str(step_arguments.get("url") or ""),
            "parameter": str(step_arguments.get("parameter") or ""),
            "evidence": str(step_arguments.get("evidence") or ""),
        }
        try:
            out = await fn(seed)
        except Exception as exc:  # noqa: BLE001 - 执行器异常 ⇒ error 观测
            return {"observations": [], "error": f"step_error:{exc}"[:200]}
        # 生产执行器契约：返回成立步数（0/1）。0 = 未证明（正确结果，不是失败）。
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
        # ExperimentLoop 在同步上下文里调 fn；本 impl 是 async ⇒ 用独立事件循环跑
        import asyncio as _asyncio

        try:
            _running = _asyncio.get_running_loop()
        except RuntimeError:
            _running = None
        if _running is not None:
            # 已在事件循环里（正常扫描路径）⇒ 直接给协程（调用方 await）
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
                except Exception as exc:  # noqa: BLE001 - 单探针失败不影响其余
                    observations.append({
                        "obligation_id": "param_sent",
                        "outcome": "error", "param": pname,
                        "payload": f"probe_error:{exc}"[:120],
                        "source": "executor:param_discovery_probe",
                    })
                    continue
                # 负例闸（astra③）：错误页/公开资源/缓存壳 ⇒ 不得确认
                from vulnclaw.ai.v100.param_context import is_negative_case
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
    # 2026-11-07：补第三个动作 `idor_four_leg_probe` 的实现。
    # ------------------------------------------------------------------
    # 缺口事实：此前 `ensure_executor_actions(None)` 实测只补 2/3 个动作 ——
    # `idor_four_leg_probe` 恒为 `fn=None`（该函数 docstring 自陈
    # "orchestrator=None 时只补 chain/param 两个无状态动作；idor 保持缺口"）。
    # 而它恰是 holdout `cross_role_access` 族（03/04）需要的动作。
    #
    # 设计口径（**不在本模块做 IO、也不复制判据**）：
    #   四条腿的原始观测由**调用方**（真实执行器/测试夹具）传入，
    #   本 fn 只把它们摆成 `LegObservation` 并交给
    #   `core.idor_four_leg.evaluate_four_legs` 判定 —— 与
    #   `phases_taskgen._four_leg_observations` 同一个"摆腿"职责。
    #   任何一条腿缺失 ⇒ 判定器必然 reportable=False ⇒ fail-closed（不报 finding）。
    #   这样即使没有 IdentityMatrix 也能工作：调用方按 schema 提供观测即可。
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
        except Exception as exc:  # noqa: BLE001 - 依赖缺失 ⇒ 未证
            return {"observations": [], "verdict": None,
                    "reason": f"four_leg_unavailable:{type(exc).__name__}"}
        raw = legs
        if raw is None:
            # 兼容：调用方按 schema 的三身份参数传材料，但没给 legs ⇒ 无法判定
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
        except Exception as exc:  # noqa: BLE001 - 判定异常 ⇒ 未证
            return {"observations": [], "verdict": None,
                    "reason": f"four_leg_error:{type(exc).__name__}"}
        _vd = verdict.to_dict() if hasattr(verdict, "to_dict") else {}
        # ------------------------------------------------------------------
        # 2026-11-07（闭环首跑暴露）：此前这里返回 `observations: []` ——
        # 而 `ExperimentLoop` 的台账要求每条观测带 `obligation_id` + `outcome`，
        # 空列表直接被判 `OBSERVATION_ERROR`（实测：funnel 走到 adjudicated 但
        # verdict=indeterminate/error，等于"跑了但什么都没证明"）。
        #
        # 修法：**复用** `core.hypothesis.observations_from_idor_legs` —— 它正是
        # "把四腿投影成义务观测"的既有实现（docstring 明确说"刻意不重新判定"，
        # 只搬运 `evaluate_four_legs` 的 satisfied）。这里不另写判据。
        # 需要 `leg_summary`（每腿 present/status/satisfied）——由 verdict 的 legs 字段给。
        _legs_summary = {}
        try:
            _legs_summary = (_vd or {}).get("legs") or {}
        except Exception:  # noqa: BLE001 - 结构异常时按空摘要处理
            _legs_summary = {}
        _obs = []
        try:
            from vulnclaw.core.hypothesis import observations_from_idor_legs
            # ⚠️ identity 摘要算法必须与 `ExperimentLoop` 对齐（`_digest(cand.identity_ref
            #    or "anon")`），否则 `evaluate` 的 CONTEXT_MISMATCH 闸必然触发 ——
            #    实测：两套摘要（`_sha256(f"identity:{x}")` vs `sha256(json(x))[:16]`）
            #    不一致 ⇒ funnel 走到 observed 后立刻被判 CONTEXT_MISMATCH。
            #    多身份族由 `expected_identity_by_obligation` 承接（loop :263 已建），
            #    本 fn 只需保证**同一条腿内的身份标签一致**。
            _dig = _make_identity_digest()
            _obs = [o.to_dict() if hasattr(o, "to_dict") else o
                    for o in observations_from_idor_legs(
                        built, _legs_summary,
                        attempt_id=str(payload_marker or "idor-attempt"),
                        execution_bundle_id=str(base_url or "bundle"))]
            # 用 loop 的口径重写 identity_digest（保持观测其余字段原样）
            for _o in _obs:
                if isinstance(_o, dict):
                    _idk = str(_o.get("identity_digest") or "")
                    _leg = _idk.split("identity:", 1)[1] if "identity:" in _idk else ""
                    if _leg:
                        _o["identity_digest"] = _dig(_leg)
        except Exception as _oe:  # noqa: BLE001 - 投影失败 ⇒ 仍返回 verdict（观测缺失可归因）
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
            # ⚠️ schema 必须**同时包含** `legs` —— 实测：漏了它会让真实实验在
            # `_args_rejects` 阶段被 `unexpected_argument:legs` 拒绝（funnel 停在
            # proposed，永远到不了 executed）。fn 能接收不等于契约允许传。
            schema={"base_url": "str", "resource_path": "str",
                    "session_anon": "str", "session_low": "str",
                    "session_high": "str", "payload_marker": "str",
                    # `legs?` = 可选（见 experiment_spec._args_rejects 的 `?` 语义）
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
# 3. 实验循环主体
# ============================================================================

class ExperimentLoop:
    """闭环驱动器。一次扫描一个实例（漏斗计数聚合在本实例上）。"""

    def __init__(self, *, ledger_dir: str = "", max_specs: int = 0,
                 dedupe: Optional[bool] = None, force_enabled: bool = False,
                 max_total_requests: int = 0) -> None:
        ensure_default_registry()
        ensure_default_actions()
        # 2026-11-07（实验闭环首个真实驱动暴露）：`ensure_executor_actions` 此前
        # **全仓零调用点** —— 只有定义和注释，没人调它 ⇒ 三个动作 `fn` 恒为 None ⇒
        # 首个真实实验直接撞 `action_unimplemented:idor_four_leg_probe`。
        # 这正是本项目「造好但跑不到」的又一例（与 core/executor、锁权闸同型）。
        # 接在这里的原因：`ExperimentLoop.__init__` 是**每次扫描唯一创建闭环的入口**，
        # 在此处补实现能保证"任何跑实验的路径都拿到可执行动作"。
        # ⚠️ 幂等：`ensure_executor_actions` 内部只在 `fn is None` 时补，重复调用无副作用。
        # ⚠️ orchestrator 恒传 None：本类是**无状态驱动器**（不持有扫描会话），
        #    idor 动作因此拿不到 IdentityMatrix —— 但它已改为「腿观测由调用方传入」，
        #    不再依赖 im（见 _idor_fn 的实现口径）。
        try:
            ensure_executor_actions(None)
        except Exception:  # noqa: BLE001 - 补实现失败不得阻断闭环构造
            audit_suppressed()
        self.max_specs = int(max_specs or settings.experiment_max_specs_per_scan or 12)
        self.dedupe = settings.experiment_fingerprint_dedupe if dedupe is None \
            else bool(dedupe)
        # force_enabled：测试/离线场景显式绕过协议总开关（仅构造方持有授权，
        # 模型侧无此入口）。生产路径默认 False ⇒ settings 开关权威。
        self._protocol_forced = bool(force_enabled)
        # astra②-3 请求预算累计闸（调度层权柄，第⑧节）：0=不限；非零时按候选
        # budget["max_requests"] 的每实验预估跨候选累计，越过上限 ⇒ 拒绝
        # budget_exceeded:requests（闸在 L4.5，未执行不消耗）。
        self.max_total_requests = int(max_total_requests or 0)
        self._requests_used = 0
        self._ledger_dir = ledger_dir
        # astra②-3 指纹去重记录升级：fp -> {"hypothesis_id": 首见假设,
        # "duplicate_count": 该指纹被重复试探提交的次数}
        self._fingerprints: Dict[str, Dict[str, Any]] = {}
        self.funnel: Dict[str, int] = {k: 0 for k in FUNNEL_STAGES}
        self.reject_breakdown: Dict[str, int] = {}
        self.results: List[ExperimentResult] = []
        self.started_at = time.time()

    # ---- 漏斗计数 ----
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
            except Exception:  # noqa: BLE001 - 目录失败由 append_event fail-loud
                pass
            safe_t = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                             for ch in str(target))[:40]
            safe_h = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                             for ch in str(hypothesis_id or "shared"))[:20]
            return os.path.join(base, f"hypothesis_{safe_t}_{safe_h}.jsonl")
        return hyp.ledger_path(target)

    # ---- 主入口 ----
    def run_candidate(self, cand: CandidateExperiment) -> ExperimentResult:
        """跑通一个候选的完整闭环。任何失败都有明确原因码。"""
        ref = f"{cand.family}:{_digest({'c': cand.claim, 't': cand.target})[:8]}"
        self._tick("triggered")
        res = ExperimentResult(candidate_ref=ref, status="rejected_pre",
                               origin=cand.origin)

        # L0：单实例预算（调度层硬边界——模型不能扩）
        if len(self.results) >= self.max_specs:
            res.reject_reasons = [f"budget_exceeded:max_specs={self.max_specs}"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        # L0.5：协议总开关（调度层权威）：experiment_protocol_enabled=False 时
        # 闭环不驱动（拒绝原因可归因）。这是 settings.experiment_protocol_enabled
        # 的**唯一调度读取点**：默认 False ⇒ 主链路零行为变更；开启后闭环接管。
        if not bool(getattr(self, "_protocol_forced", False)) and \
                not settings.experiment_protocol_enabled:
            res.reject_reasons = ["protocol_disabled:experiment_protocol_enabled=False"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        # L1：输入满足？（漏斗第 2 级）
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

        # L2：propose（台账登记 + 指纹冻结）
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

        # L2.5：declare —— 冻结实验要素（台账状态机硬性要求：
        # proposed ⇒ declared ⇒ testing，跳过 declare 就是"先看结果后补判据"）
        try:
            h = hyp.declare(h)
        except ValueError as exc:
            res.reject_reasons = [f"declare_failed:{exc}"]
            self._reject(res.reject_reasons)
            self.results.append(res)
            return res

        # L3：ExperimentSpec 构建 + 执行前验证（四类硬拒绝）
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
            except Exception as exc:  # noqa: BLE001 - 坏观测登记失败如实记录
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

        # 动作实现注入（执行侧即时注册；未注册 = 能力缺口）
        if cand.action_fn is not None:
            register_default_action(
                cand.action_ref, schema={}, fn=cand.action_fn,
                description="executor-injected", overwrite=True)
            # fn 注入后重验（清掉 action_unimplemented）
            rejects = [r for r in rejects if not r.startswith("action_unimplemented")]
            rejects.extend([r for r in validate_experiment_spec(
                spec, store, known_facts=known_facts)
                if r.startswith("action_unimplemented")])

        # L4：指纹去重（重复试探守卫）
        from vulnclaw.core.experiment_spec import spec_fingerprint
        fp = spec_fingerprint(spec)
        res.fingerprint = fp
        if self.dedupe and fp in self._fingerprints:
            self._tick("deduped")
            rec = self._fingerprints[fp]
            # astra②-3：重复试探计数升级——同一指纹每被重复提交一次 +1，
            # reject_reasons 保持 duplicate_fingerprint:{首见假设id} 可归因。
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
        # L4.5：请求预算累计闸（astra②-3 调度层守卫，第⑧节「预算权在调度层」）。
        # 按候选声明的 budget["max_requests"] 预估本实验请求量；loop 级累计
        # （_requests_used）加上预估超过构造参数 max_total_requests ⇒ 拒绝
        # budget_exceeded:requests。闸在执行前：被拒候选不消耗已入账预算。
        # max_total_requests=0（默认）= 不限，闸关闭。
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
        # 预算入账：闸已过，按预估累计请求用量（reused_prior_support 分支
        # 在更下游返回且零请求，不经此处——零消耗不入账）。
        self._requests_used += req_est
        res.reject_reasons = []
        res.hypothesis_id = h.hypothesis_id

        # L5：跨轮次复利 —— prior_supported（严格 scope+义务一致才复用）。
        # 复用闸第 3 条：投影出的假设 id 必须与本候选的假设 id 完全一致。
        # 为什么：prior_supported 只比对 scope_digest+义务集；同一 scope 下
        # 不同 claim 是不同假设，凭 scope 相等继承他人 supported =
        # "对象 A 的证据替对象 B 背书"（冒烟 R2 实测抓到）。id 不等 ⇒
        # fail-closed 重测，不凭错记忆放行。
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
            self._tick("executed")   # 未消耗请求预算，但闭环走完
            self._tick("observed")
            self._tick("adjudicated")
            self.results.append(res)
            return res

        # L6：执行动作（预算内；动作 fn 是唯一执行入口）
        action = __import__("vulnclaw.core.experiment_spec",
                            fromlist=["get_action"]).get_action(cand.action_ref)
        exec_ok = True
        exec_detail: Dict[str, Any] = {}
        if action is not None and action.fn is not None:
            t0 = time.time()
            try:
                raw = action.fn(**dict(spec.typed_arguments))
                exec_detail = raw if isinstance(raw, Mapping) else {"result": raw}
            except Exception as exc:  # noqa: BLE001 - 执行失败 ⇒ error 观测
                exec_ok = False
                exec_detail = {"error": str(exc)}
            elapsed = round(time.time() - t0, 3)
            exec_detail["_elapsed_s"] = elapsed
            # astra②-3 超时标记守卫：elapsed 超过候选预算 max_seconds ⇒
            # **不中断**（无线程化/不杀进程——动作已发生，强杀只会丢证据），
            # 但结果必须可归因：budget_exceeded:elapsed 附进 reject_reasons
            # 并计入 reject_breakdown（执行成功 ≠ 无超时，两者独立报告）。
            # 显式 max_seconds=0 = 零容忍预算（任何耗时都超）；缺省 = 60，
            # 与 spec 构造的合并默认一致。
            raw_ms = (cand.budget or {}).get("max_seconds")
            max_seconds = 60 if raw_ms is None else int(raw_ms)
            if elapsed > max_seconds:
                res.reject_reasons.append("budget_exceeded:elapsed")
                self._reject(["budget_exceeded:elapsed"])
        self._tick("executed")

        # L7：观测登记进台账（raw 强制；error 兜底——没有观测≠静默）
        attempts_obs: List[hyp.Observation] = []
        env_digest = _digest({"target": cand.target,
                              "identity": cand.identity_ref})
        # 2026-11-07：把**按义务声明的期望身份**透传给台账（此前漏接 ⇒ 多身份族
        # 的合法观测全部被 CONTEXT_MISMATCH 判死，见 CandidateExperiment 字段注释）。
        # 为空时保持既有语义（单身份族照旧走 identity_digest）。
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

        # 观测来源优先级：执行产物 > 候选自带 > error 兜底（没有观测≠静默）。
        # 执行侧返回的 observations 是唯一"真实发生过的取证"——漏接它们
        # 就等于做了实验却把证据扔掉（R1 MISSING_OBLIGATIONS 的根因）。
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
                provenance_kind=hyp.ProvenanceKind.RAW.value,  # 执行侧强制 raw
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

        # L8：裁决 —— 唯一裁决者 core.hypothesis.evaluate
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

    # ---- 汇总 ----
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
    except Exception:  # noqa: BLE001 - 报告失败不影响闭环结论
        return ""
