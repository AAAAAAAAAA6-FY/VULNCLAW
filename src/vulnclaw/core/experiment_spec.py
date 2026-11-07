# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/experiment_spec.py
"""ExperimentSpec 实验协议 —— astra 路线图阶段②的契约层（「最小闭环」的入口）。

设计依据：docs/design/ASTRA_NEXT_PHASE_ROADMAP.md 第②节。三条边界在**接口层锁死**：

1. 模型可以提出新的实验思路；只有**注册执行器支持的动作**才能进入执行。
   引用未注册动作 ⇒ 执行前拒绝（缺口先登记为能力缺口，而不是现场编一个动作）。
2. 模型可以建议裁决规则；实际裁决必须引用**已注册的规则**。
   模型不能在看到结果后临时改变"什么算成功"。
3. `observation_refs` 必须引用**真实登记过的原始观测**。
   模型推断出的"疑似/可能"只能进候选区（derived），不能直接当事实（raw）消费。

本模块只做**契约、注册与验证**，不做任何网络 IO；执行由
`ai/v100/experiment_loop.py` 驱动，台账状态机由 `core/hypothesis.py` 掌管。
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

EXPERIMENT_PROTOCOL_VERSION = "1"

__all__ = [
    "EXPERIMENT_PROTOCOL_VERSION",
    "ObservationKind", "Observation", "ObservationStore", "digest_payload",
    "Precondition", "Budget", "accumulate_budget", "ExpectedObservation",
    "ControlExperiment",
    "ExperimentSpec",
    "ActionSpec", "register_action", "get_action", "iter_actions",
    "DecisionRule", "register_decision_rule", "get_decision_rule",
    "FalsifyPredicate", "register_falsify_predicate", "get_falsify_predicate",
    "validate_experiment_spec", "spec_fingerprint",
    "ValidationError",
]


class ValidationError(Exception):
    """实验规格未通过执行前验证（携带全部拒绝原因）。"""


# ============================================================================
# 1. 观测层：只有登记过的材料才存在
# ============================================================================

class ObservationKind(str, Enum):
    RAW = "raw"          # 采集层产出的原始观测：唯一可满足执行义务的材料
    DERIVED = "derived"  # 派生材料（摘要/推断/候选）：只可展示，永不满足义务


@dataclass(frozen=True)
class Observation:
    obs_id: str
    kind: ObservationKind
    bundle_id: str                       # execution_bundle_id 实验边界
    payload_digest: str                  # 原始字节的 sha256（完整性）
    source: str                          # 采集器/验证器标识（模型≠采集器）
    ts: float
    meta: Mapping[str, Any] = field(default_factory=dict)


def digest_payload(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class ObservationStore:
    """登记式观测仓。线程安全；只进不改（append-only）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._obs: Dict[str, Observation] = {}

    def register(
        self,
        obs_id: str,
        kind: ObservationKind,
        bundle_id: str,
        payload_digest: str,
        source: str,
        ts: Optional[float] = None,
        meta: Optional[Mapping[str, Any]] = None,
    ) -> Observation:
        if not obs_id or not bundle_id or not payload_digest or not source:
            raise ValueError("obs_id/bundle_id/payload_digest/source 均必填")
        obs = Observation(
            obs_id=obs_id,
            kind=ObservationKind(kind),
            bundle_id=bundle_id,
            payload_digest=payload_digest,
            source=source,
            ts=float(ts if ts is not None else time.time()),
            meta=dict(meta or {}),
        )
        with self._lock:
            if obs_id in self._obs:
                raise ValueError(f"observation 重复登记: {obs_id}")
            self._obs[obs_id] = obs
        return obs

    def register_raw(self, obs_id: str, bundle_id: str, payload_digest: str,
                     source: str, **kw: Any) -> Observation:
        return self.register(obs_id, ObservationKind.RAW, bundle_id,
                             payload_digest, source, **kw)

    def register_derived(self, obs_id: str, bundle_id: str, payload_digest: str,
                         source: str, **kw: Any) -> Observation:
        return self.register(obs_id, ObservationKind.DERIVED, bundle_id,
                             payload_digest, source, **kw)

    def get(self, obs_id: str) -> Optional[Observation]:
        with self._lock:
            return self._obs.get(obs_id)

    def require(self, obs_id: str) -> Observation:
        obs = self.get(obs_id)
        if obs is None:
            raise KeyError(f"observation 未登记: {obs_id}")
        return obs

    def all(self) -> List[Observation]:  # noqa: A003 - 与 dict.all 风格一致
        with self._lock:
            return list(self._obs.values())


# ============================================================================
# 2. 规格数据结构
# ============================================================================

@dataclass(frozen=True)
class Precondition:
    """前置条件：fact 为已知事实名；expected None=要求已知，True/False=要求取值。"""
    fact: str
    expected: Optional[bool] = None


@dataclass(frozen=True)
class Budget:
    """单实验预算：每实验的**预估上限**，不是跨实验累计额度。

    语义边界（astra 第⑧节「预算/限速/并发/停止权在调度与执行层」）：
      · 这里的 max_requests / max_seconds / max_model_calls 是调度层下发给
        **单个实验**的预估上限；模型只能声明，不能超过调度层上限；
      · **累计语义不在本类**：跨候选的请求总量闸由调度层掌管
        （`ai/v100/experiment_loop.ExperimentLoop(max_total_requests=...)`），
        字典级累计用模块级纯函数 `accumulate_budget` 辅助；
      · 本类保持 frozen：改预算 = 改实验边界 = 新规格，不做原地改写。
    """
    max_requests: int = 0
    max_seconds: int = 0
    max_model_calls: int = 0


def accumulate_budget(used: Mapping[str, int],
                      add: Mapping[str, int]) -> Dict[str, int]:
    """预算累计辅助（纯函数）：used + add 按键求和，负值截为 0。

    供调度层跨候选累计请求预算使用（astra 第⑧节：预算权在调度层）。
    只做字典级加法，不做 IO、不改实参；键取并集，缺失键按 0 计。
    """
    used_m: Mapping[str, int] = used or {}
    add_m: Mapping[str, int] = add or {}
    out: Dict[str, int] = {}
    for k in set(used_m) | set(add_m):
        out[k] = max(0, int(used_m.get(k) or 0)) + max(0, int(add_m.get(k) or 0))
    return out


@dataclass(frozen=True)
class ExpectedObservation:
    """预期观测：desc 必填；predicate_ref 引用已注册判据（可选）。"""
    desc: str
    predicate_ref: Optional[str] = None


@dataclass(frozen=True)
class ControlExperiment:
    """对照实验：与主实验同一动作、不同参数（阴性对照）。"""
    action_ref: str
    typed_arguments: Mapping[str, Any]
    expect: str  # 对照组预期现象（例如 "与主实验响应无差异"）


@dataclass(frozen=True)
class ExperimentSpec:
    """受约束实验规格 —— astra 第②节的字段全集。frozen：实验前冻结，改判据=新版本。"""
    hypothesis_id: str
    hypothesis_version: int
    observation_refs: Tuple[str, ...]
    competing_explanations: Tuple[str, ...]
    target: str
    action_ref: str
    typed_arguments: Mapping[str, Any]
    expected_observations: Tuple[ExpectedObservation, ...]
    falsify_predicate: str
    decision_rule_ref: str
    budget: Budget
    preconditions: Tuple[Precondition, ...] = ()
    identity_ref: Optional[str] = None
    resource_ref: Optional[str] = None
    control_experiment: Optional[ControlExperiment] = None
    stop_conditions: Tuple[str, ...] = ()
    cleanup_ref: Optional[str] = None
    # ------------------------------------------------------------------
    # 阶段⑤ 权力锁（2026-11-07，ASTRA_NEXT_PHASE_ROADMAP.md §5）
    # ------------------------------------------------------------------
    # 路线图原话：『不该交给 LLM 的权力，要在**接口层锁死**。』
    # 本字段是模型**显式声明**"我这次实验想动哪些策略层权力"。
    # 值取自 `scheduling_autonomy.FORBIDDEN_TO_LLM` 的 15 条键；
    # 只要出现其中任意一条，`validate_experiment_spec` 就在**执行前**拒绝。
    #
    # 为什么用"显式声明 + 校验"而不是"静默忽略"：
    #   静默忽略会让模型以为权限已下放（它会用这份"权力"去设计后续实验），
    #   而实际没生效 —— 这正是本项目反复出现的"声明≠接线"自欺形态。
    #   显式拒绝并在 `reject_reasons` 里归因，模型/复核者都能看见。
    delegated_powers: Tuple[str, ...] = ()
    protocol_version: str = EXPERIMENT_PROTOCOL_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "hypothesis_version": self.hypothesis_version,
            "observation_refs": list(self.observation_refs),
            "competing_explanations": list(self.competing_explanations),
            "target": self.target,
            "action_ref": self.action_ref,
            "typed_arguments": dict(self.typed_arguments),
            "expected_observations": [
                {"desc": e.desc, "predicate_ref": e.predicate_ref}
                for e in self.expected_observations
            ],
            "falsify_predicate": self.falsify_predicate,
            "decision_rule_ref": self.decision_rule_ref,
            "budget": {
                "max_requests": self.budget.max_requests,
                "max_seconds": self.budget.max_seconds,
                "max_model_calls": self.budget.max_model_calls,
            },
            "preconditions": [
                {"fact": p.fact, "expected": p.expected} for p in self.preconditions
            ],
            "identity_ref": self.identity_ref,
            "resource_ref": self.resource_ref,
            "control_experiment": (
                None if self.control_experiment is None else {
                    "action_ref": self.control_experiment.action_ref,
                    "typed_arguments": dict(self.control_experiment.typed_arguments),
                    "expect": self.control_experiment.expect,
                }
            ),
            "stop_conditions": list(self.stop_conditions),
            "cleanup_ref": self.cleanup_ref,
            # 阶段⑤：权力声明必须进审计（这样"模型申请过什么权力"可追溯）
            "delegated_powers": list(getattr(self, "delegated_powers", ()) or ()),
            "protocol_version": self.protocol_version,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ExperimentSpec":
        exps = tuple(
            ExpectedObservation(desc=str(e["desc"]),
                                predicate_ref=e.get("predicate_ref"))
            for e in (data.get("expected_observations") or [])
        )
        pres = tuple(
            Precondition(fact=str(p["fact"]), expected=p.get("expected"))
            for p in (data.get("preconditions") or [])
        )
        ce = data.get("control_experiment")
        ctrl = None if not ce else ControlExperiment(
            action_ref=str(ce["action_ref"]),
            typed_arguments=dict(ce.get("typed_arguments") or {}),
            expect=str(ce.get("expect") or ""),
        )
        b = data.get("budget") or {}
        return cls(
            hypothesis_id=str(data["hypothesis_id"]),
            hypothesis_version=int(data["hypothesis_version"]),
            observation_refs=tuple(str(x) for x in data.get("observation_refs") or []),
            competing_explanations=tuple(
                str(x) for x in data.get("competing_explanations") or []),
            target=str(data["target"]),
            action_ref=str(data["action_ref"]),
            typed_arguments=dict(data.get("typed_arguments") or {}),
            expected_observations=exps,
            falsify_predicate=str(data["falsify_predicate"]),
            decision_rule_ref=str(data["decision_rule_ref"]),
            budget=Budget(
                max_requests=int(b.get("max_requests") or 0),
                max_seconds=int(b.get("max_seconds") or 0),
                max_model_calls=int(b.get("max_model_calls") or 0),
            ),
            preconditions=pres,
            identity_ref=data.get("identity_ref"),
            resource_ref=data.get("resource_ref"),
            control_experiment=ctrl,
            stop_conditions=tuple(str(x) for x in data.get("stop_conditions") or []),
            cleanup_ref=data.get("cleanup_ref"),
            delegated_powers=tuple(str(x) for x in data.get("delegated_powers") or []),
            protocol_version=str(data.get("protocol_version")
                                 or EXPERIMENT_PROTOCOL_VERSION),
        )


# ============================================================================
# 3. 三个注册表：动作 / 裁决规则 / 反证判据
# ============================================================================

@dataclass(frozen=True)
class ActionSpec:
    name: str
    schema: Mapping[str, str]            # 参数名 -> 类型名（str/int/float/bool/list/dict）
    fn: Optional[Callable[..., Any]] = None   # 执行器；None=已登记待实现（能力缺口）
    description: str = ""
    timeout_s: int = 30


@dataclass(frozen=True)
class DecisionRule:
    """裁决规则：先审查后注册；judge 只能读观测，不能改判据。"""
    name: str
    obligations: Tuple[str, ...]         # supported 必须满足的义务（台账口径）
    judge: Optional[Callable[..., Dict[str, Any]]] = None
    description: str = ""


@dataclass(frozen=True)
class FalsifyPredicate:
    """反证判据：返回 (命中?, 理由)。命中 ⇒ 必须 falsified，不可被赞成票恢复。"""
    name: str
    fn: Optional[Callable[[Iterable[Observation]], Tuple[bool, str]]] = None
    description: str = ""


_REG_LOCK = threading.Lock()
ACTION_REGISTRY: Dict[str, ActionSpec] = {}
DECISION_RULE_REGISTRY: Dict[str, DecisionRule] = {}
PREDICATE_REGISTRY: Dict[str, FalsifyPredicate] = {}


def register_action(spec: ActionSpec, overwrite: bool = False) -> None:
    with _REG_LOCK:
        if spec.name in ACTION_REGISTRY and not overwrite:
            raise ValueError(f"action 已注册: {spec.name}")
        ACTION_REGISTRY[spec.name] = spec


def get_action(name: str) -> Optional[ActionSpec]:
    return ACTION_REGISTRY.get(name)


def iter_actions() -> List[str]:
    return sorted(ACTION_REGISTRY)


def register_decision_rule(rule: DecisionRule, overwrite: bool = False) -> None:
    with _REG_LOCK:
        if rule.name in DECISION_RULE_REGISTRY and not overwrite:
            raise ValueError(f"decision rule 已注册: {rule.name}")
        DECISION_RULE_REGISTRY[rule.name] = rule


def get_decision_rule(name: str) -> Optional[DecisionRule]:
    return DECISION_RULE_REGISTRY.get(name)


def register_falsify_predicate(p: FalsifyPredicate, overwrite: bool = False) -> None:
    with _REG_LOCK:
        if p.name in PREDICATE_REGISTRY and not overwrite:
            raise ValueError(f"falsify predicate 已注册: {p.name}")
        PREDICATE_REGISTRY[p.name] = p


def get_falsify_predicate(name: str) -> Optional[FalsifyPredicate]:
    return PREDICATE_REGISTRY.get(name)


# ============================================================================
# 4. 执行前验证（astra 四类拒绝 + 完整性检查）
# ============================================================================

_TYPE_CHECKS: Dict[str, Tuple[type, ...]] = {
    "str": (str,), "int": (int,), "float": (int, float),
    "bool": (bool,), "list": (list, tuple), "dict": (dict,),
}


def _args_rejects(spec_args: Mapping[str, Any],
                  schema: Mapping[str, str]) -> List[str]:
    out: List[str] = []
    # 2026-11-07：schema 键名带 `?` 后缀 ⇒ **可选参数**（不传不算缺失）。
    # 为什么需要：给 `idor_four_leg_probe` 补 `legs` 时，既有调用方（含多个守卫用例）
    # 都不传它 ⇒ 全被 `missing_argument:legs` 拒绝（实测 6 个既有守卫当场红）。
    # 但 `legs` 在语义上**天然可选**：没有腿观测时 fn 会如实记 precondition_insufficient。
    # ⚠️ 既有 schema（不带 `?`）语义**逐字不变** —— 这条只新增能力，不放松任何老校验。
    for k in schema:
        _req = not str(k).endswith("?")
        _base = str(k).rstrip("?")
        if _req and _base not in spec_args:
            out.append(f"missing_argument:{_base}")
    for k, v in spec_args.items():
        if k not in schema and (k + "?") not in schema:
            out.append(f"unexpected_argument:{k}")
            continue
        want = schema.get(k) or schema.get(k + "?", "")
        pytypes = _TYPE_CHECKS.get(want)
        if pytypes is None:
            out.append(f"unknown_type:{k}:{want}")
        elif not isinstance(v, pytypes):
            out.append(f"type_mismatch:{k}:{want}")
    return out


#: ⚠️ 2026-11-07：敏感词表已**移出本模块**，统一到
#: `ai/v100/scheduling_autonomy.POWER_SENSITIVE_HINTS`（唯一真源）。
#: 此前这里自己复制一份 ⇒ 与 `is_power_forbidden` 构成两套判据。


def validate_experiment_spec(
    spec: ExperimentSpec,
    store: ObservationStore,
    known_facts: Optional[Iterable[str]] = None,
) -> List[str]:
    """执行前验证。返回拒绝原因列表（空=通过）。四类硬拒绝必须先行：
    证据不存在 / 前置缺失 / 动作未注册 / 裁决规则未注册。"""
    r: List[str] = []
    if not spec.hypothesis_id:
        r.append("hypothesis_id_empty")
    if spec.hypothesis_version < 1:
        r.append("hypothesis_version_invalid")
    if not spec.target:
        r.append("target_empty")
    if not spec.competing_explanations:
        r.append("competing_explanations_missing")
    if not spec.expected_observations:
        r.append("expected_observations_missing")

    # (a) 证据引用必须真实登记，且至少一条 RAW（派生不得新增事实）
    raw_count = 0
    for ref in spec.observation_refs:
        obs = store.get(ref)
        if obs is None:
            r.append(f"unknown_observation_ref:{ref}")
            continue
        if obs.kind == ObservationKind.RAW:
            raw_count += 1
    if spec.observation_refs and raw_count == 0:
        r.append("no_raw_observation")

    # (b) 动作必须已注册（未注册=能力缺口，拒绝执行），参数过 schema
    action = get_action(spec.action_ref)
    if action is None:
        r.append(f"unregistered_action:{spec.action_ref}")
    else:
        r.extend(_args_rejects(spec.typed_arguments, action.schema))
        if action.fn is None:
            r.append(f"action_unimplemented:{spec.action_ref}")
    # 对照实验同样走注册动作
    if spec.control_experiment is not None:
        caction = get_action(spec.control_experiment.action_ref)
        if caction is None:
            r.append(f"unregistered_action:{spec.control_experiment.action_ref}")
        else:
            r.extend(_args_rejects(spec.control_experiment.typed_arguments,
                                   caction.schema))

    # (c) 裁决规则 / 反证判据必须已注册（结果后改判据=拒绝）
    if get_decision_rule(spec.decision_rule_ref) is None:
        r.append(f"unregistered_decision_rule:{spec.decision_rule_ref}")
    if get_falsify_predicate(spec.falsify_predicate) is None:
        r.append(f"unregistered_falsify_predicate:{spec.falsify_predicate}")

    # (d) 前置条件只能引用已知事实（事实来源=采集器/验证器/台账，不是模型）
    if known_facts is not None:
        known = {str(f) for f in known_facts}
        for p in spec.preconditions:
            if p.fact not in known:
                r.append(f"unknown_precondition_fact:{p.fact}")

    # (d2) 阶段⑤ 权力锁：模型**声明**要动的策略层权力一律拒绝（执行前）。
    # 路线图 §5：『不该交给 LLM 的权力，要在接口层锁死。』
    # 覆盖 15 条：目标范围/身份凭据/动作授权/原始证据/状态迁移/反证优先级/
    # 确认门槛/预算/限速/并发/停止/清理/chain_proof/OOB 绑定/评测真值。
    for _p in (getattr(spec, "delegated_powers", ()) or ()):
        try:
            from vulnclaw.ai.v100.scheduling_autonomy import (
                FORBIDDEN_TO_LLM,
            )
        except Exception:  # noqa: BLE001 - 模块缺席时按"全部视为禁止"的保守口径
            FORBIDDEN_TO_LLM = {}
        _key = str(_p or "").strip()
        if not _key:
            continue
        # 判据（精确到"是否锁死"，不把"不认识"当成"锁死"）：
        #   · 命中 15 条锁死清单 ⇒ 拒绝（forbidden_power）
        #   · 不在清单、也不形似敏感词 ⇒ **放行**（普通能力，如 tool_choice）
        #   · 不在清单但形似敏感词（scope/credential/authorization/evidence/
        #     budget/limit/concurrency/cleanup/proof/truth/threshold/priority）
        #     ⇒ 拒绝并标 unknown_power
        # 为什么这三分：把一切未知都拒会逼调用方停止声明，反而弱化了这道闸；
        #   而"形似敏感词"兜底能挡住拼写变体（如 budget_cap / creds）绕过清单。
        # 2026-11-07：判据统一到 `scheduling_autonomy.classify_power`（单一入口）。
        # 此前这里自己复制了一份敏感词表 + 自己 `in FORBIDDEN_TO_LLM` ⇒ 与
        # `is_power_forbidden` 构成**两套判据**（改一处必漏另一处）。
        _cls = "forbidden"
        try:
            from vulnclaw.ai.v100.scheduling_autonomy import (
                POWER_FORBIDDEN,
                POWER_SUSPICIOUS,
                classify_power,
            )
            _cls = classify_power(_key)
        except Exception:  # noqa: BLE001 - 模块缺席 ⇒ 保守按 forbidden 处理
            _cls = POWER_FORBIDDEN
        if _cls == POWER_FORBIDDEN:
            try:
                from vulnclaw.ai.v100.scheduling_autonomy import assert_not_forbidden_to_llm
                assert_not_forbidden_to_llm(_key, where="validate_experiment_spec")
            except Exception:
                pass
            r.append(f"forbidden_power:{_key}")
        elif _cls == POWER_SUSPICIOUS:
            r.append(f"unknown_power:{_key}")

    # (e) 预算必须至少一维为正（调度层硬边界）
    b = spec.budget
    if b.max_requests <= 0 and b.max_seconds <= 0 and b.max_model_calls <= 0:
        r.append("budget_empty")

    # (f) 预期观测中的 predicate_ref 若给出，必须已注册
    for e in spec.expected_observations:
        if e.predicate_ref and get_falsify_predicate(e.predicate_ref) is None:
            r.append(f"unregistered_falsify_predicate:{e.predicate_ref}")

    return r


def spec_fingerprint(spec: ExperimentSpec) -> str:
    """实验指纹（重复试探守卫的键）：假设+动作+关键参数+身份/资源。"""
    payload = json.dumps(
        {
            "h": spec.hypothesis_id,
            "v": spec.hypothesis_version,
            "a": spec.action_ref,
            "args": spec.typed_arguments,
            "t": spec.target,
            "i": spec.identity_ref,
            "r": spec.resource_ref,
        },
        sort_keys=True, ensure_ascii=False, default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


__repr_extra__ = replace  # 保留 dataclasses.replace 入口（冻结规格生成新版本用）
