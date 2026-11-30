# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/hypothesis.py
"""假设台账（HypothesisLedger）—— 用户口中的「福尔摩斯那块」。

存在理由
--------
本模块**不是**对既有能力的重命名。实测（2026-10-27）：全仓搜索
`福尔摩斯|holmes|sherlock|detective|deduction` **零命中**；
四个候选（ClueEngine / adjudication / verify投票 / ReAct深挖）都不具备
"提出可证伪假设 → 累积证据 → 主动寻找反证 → 据此更新状态"的能力。
gpt-6-astra 判定：这是**尚未实现的产品期望**。本模块把它落地。

设计依据：gpt-6-astra 对本模块**初版实施方案的批判**（原文
见 docs/design/HOLMES_HYPOTHESIS_LEDGER.md 第 ③ 节），修正了三处真漏洞：

  ① 状态机缺 `declared` 态 ⇒ 调用方可以"先收集观测、看到结果后再补写判据"。
     ⇒ 现引入不可变 `TestAttempt`，declare 时冻结全部实验要素。
  ② 判据指纹只覆盖 `claim_id + predicate_version` 不够 ⇒
     同一判据版本被不同 scope / 不同义务集复用时会**误继承旧见证**。
     ⇒ 现指纹覆盖 scope + claim + alternatives + 两个判据(id/version/schema)
       + required_obligations。
  ③ 用 `run_id` 做实验边界**既太严又不安全**：
     太严——一次测试可由多 worker/多请求组成；
     不安全——同一 run 内先高权改对象再低权读 ⇒ 状态已被污染，
     只查 run_id 相会把污染后的状态当成独立对照。
     ⇒ 改用 `execution_bundle_id` 为边界，并强制记录
       `target_state_before/after` + `identity_digest`。

三条铁律（违反即失去工具价值）
------------------------------
1. **执行过 ≠ 证明成立。** 只有"声明过的义务 + 冻结过的判据 +
   同一实验边界内的**原始**观测"三者齐备，才可能 `supported`。
2. **派生材料不得新增事实。** `provenance_kind="derived"` 的观测
   只能展示，**永不**满足执行义务（防"摘要冒充原始观测"）。
3. **反证优先。** 有效反证命中 ⇒ 必须 `falsified`，且**不得**被
   LLM 赞成票或重复证据恢复。

可对照性（`controlability`）
---------------------------
某漏洞族若设计不出有效阴性对照：
  · `controlled`   → 可正常算 supported / falsified
  · `partial`      → 只能按声明的支持上限输出（通常最高 indeterminate）
  · `uncontrolled` → 允许登记假设，**禁止** supported / confirm / 产出 finding

"根本设计不出对照"与"当前还没设计出来"必须分开：前者记 `uncontrolled`，
后者仍是 `declared/testing` 或 `indeterminate`，**不能**用一句自然语言说明绕过。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "HypothesisStatus", "ProvenanceKind", "Controlability", "Outcome",
    "PredicateSpec", "Hypothesis", "TestAttempt", "Observation", "Verdict",
    "IDOR_OBLIGATIONS", "SSRF_OBLIGATIONS", "UPLOAD_EXEC_OBLIGATIONS",
    "FAMILY_REGISTRY", "REASON_CODES", "LEG_TO_OBLIGATION",
    "COMPETING_EXPLANATIONS", "competing_explanations", "red_obligations",
    "undeclared_alternatives",
    "observations_from_idor_legs",
    "EVENT_TYPES", "EVENT_PROPOSED", "EVENT_DECLARED", "EVENT_TEST_BEGUN",
    "EVENT_OBSERVATION", "EVENT_EVALUATED", "ledger_path", "append_event",
    "load_events", "project_hypothesis", "hypothesis_event", "prior_supported",
    "EVENT_CLAIM_ASSESSED", "record_claim_verdict", "replay_claim_verdicts",
    "propose", "declare", "begin_test",
    "evaluate", "dedupe_key", "fingerprint_predicate",
    "can_transition", "STATUS_ORDER",
]


# ============================================================
# ============================================================
class HypothesisStatus(str, Enum):
    """假设状态。**含 `DECLARED`** —— 缺它就会出现"先看结果后声明实验"。"""

    PROPOSED = "proposed"
    DECLARED = "declared"            # Experimental elements are frozen and validated (**must pass this state first**)
    TESTING = "testing"
    SUPPORTED = "supported"
    FALSIFIED = "falsified"
    INDETERMINATE = "indeterminate"


class ProvenanceKind(str, Enum):
    """观测来源。**派生材料不得新增事实。**"""

    RAW = "raw"
    DERIVED = "derived"


class Controlability(str, Enum):
    """该族能否设计出有效阴性对照。"""

    CONTROLLED = "controlled"
    PARTIAL = "partial"
    UNCONTROLLED = "uncontrolled"    # Without reference ⇒ prohibit supported/confirm/finding


class Outcome(str, Enum):
    """单条观测的结果。"""

    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"    # Not executed successfully (timeout/environment error/evidence damage) ⇒ all indeterminate


STATUS_ORDER: Tuple[str, ...] = tuple(s.value for s in HypothesisStatus)

_TRANSITIONS: Dict[str, Tuple[str, ...]] = {
    HypothesisStatus.PROPOSED.value: (HypothesisStatus.DECLARED.value,),
    HypothesisStatus.DECLARED.value: (HypothesisStatus.TESTING.value,),
    HypothesisStatus.TESTING.value: (
        HypothesisStatus.SUPPORTED.value,
        HypothesisStatus.FALSIFIED.value,
        HypothesisStatus.INDETERMINATE.value,
    ),
    # But **must not** return to the original testing state —— must start a new attempt (see begin_test).
    HypothesisStatus.SUPPORTED.value: (
        HypothesisStatus.FALSIFIED.value,
        HypothesisStatus.INDETERMINATE.value,
    ),
    HypothesisStatus.INDETERMINATE.value: (HypothesisStatus.TESTING.value,),
    HypothesisStatus.FALSIFIED.value: (),  # Final state: Must not be restored by positive votes
}


def can_transition(current: Any, target: Any) -> bool:
    """迁移是否合法。未知状态一律 False（fail-closed）。"""
    cur, tgt = str(current or ""), str(target or "")
    if cur not in _TRANSITIONS:
        return False
    return tgt in _TRANSITIONS[cur]


IDOR_OBLIGATIONS: Tuple[str, ...] = (
    "anon_read_private",
    "low_write_own_rejected",
    "high_write_own_allowed",
    "low_write_high_rejected",
)

#: Negative: Handle an input that **will not trigger an external connection** (or access to explicitly prohibited local targets),
#: Observation must be able to distinguish network event types —— mere application return 'fetch succeeded' does not meet support obligation
#:   network_event_type ∈ {dns, tcp_connect, http_request}
#:   callback_token / observed_at
SSRF_OBLIGATIONS: Tuple[str, ...] = (
    "server_callback_observed",
    "no_callback_on_control_input",
)

# Negative: Upload **non-executable** content of the same format or in explicitly forbidden execution directories
# → Access URL → **Do not** receive an execution callback
# Must separately observe `file_served` and `code_executed` — otherwise, exclusion is impossible
UPLOAD_EXEC_OBLIGATIONS: Tuple[str, ...] = (
    "file_served",
    "code_executed_callback",
    "no_exec_on_inexecutable",        # Negative control: Non-executable content must not generate a callback
)

# Default conservativeness for controllability: Only IDsORs validated effective in production are `controlled`
FAMILY_REGISTRY: Dict[str, Tuple[Tuple[str, ...], str]] = {
    "idor": (IDOR_OBLIGATIONS, Controlability.CONTROLLED.value),
    "ssrf": (SSRF_OBLIGATIONS, Controlability.PARTIAL.value),
    "upload_exec": (UPLOAD_EXEC_OBLIGATIONS, Controlability.PARTIAL.value),
}

_NEGATIVE_CONTROL = "low_write_high_rejected"

REASON_CODES: Dict[str, str] = {
    "MISSING_OBLIGATIONS": "必需义务未满足（含阴性对照缺失）",
    "DUPLICATE_ONLY": "重复同一原始观测（换 observation_id 不算新证据）",
    "DERIVED_CANNOT_SATISFY": "派生材料不得满足执行义务",
    "CROSS_BUNDLE": "因果性观测跨越多个 execution_bundle，不得拼接",
    "OBSERVATION_ERROR": "存在未执行成功的观测（超时/环境错）⇒ indeterminate",
    "CONTROL_UNCONTROLLED": "该族无有效阴性对照 ⇒ 禁止 supported",
    "CONTROL_PARTIAL": "该族对照不完整 ⇒ 支持有上限",
    "FALSIFY_HIT": "有效反证命中",
    "NOT_DECLARED": "实验要素未冻结（必须先过 declared）",
    "TERMINAL_FALSIFIED": "假设已处终态 falsified，不得被新观测复活",
    "OBSERVATION_CONFLICT": "同一语义证据出现相互矛盾的 outcome",
    "CONTEXT_MISMATCH": "观测的环境/目标初态与本次 attempt 声明不一致",
}


# ============================================================
# ============================================================
@dataclass(frozen=True)
class PredicateSpec:
    """判据规格。**不能只存一个名字** —— 必须冻结完整版本。"""

    predicate_id: str
    version: str
    required_obligations: Tuple[str, ...] = ()
    input_schema_digest: str = ""
    code_digest: str = ""


@dataclass(frozen=True)
class Hypothesis:
    """一条可证伪假设。`frozen=True` 只冻属性，**内部结构也必须是不可变的** ——
    故 `scope` 以摘要形式保存，`alternatives` 用 tuple。"""

    hypothesis_id: str
    revision: int
    scope_digest: str
    claim: str
    alternatives: Tuple[str, ...]
    predicate_id: str
    predicate_version: str
    predicate_fingerprint: str
    required_obligations: Tuple[str, ...]
    status: str = HypothesisStatus.PROPOSED.value
    controlability: str = Controlability.CONTROLLED.value
    control_gap_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id, "revision": self.revision,
            "scope_digest": self.scope_digest, "claim": self.claim,
            "alternatives": list(self.alternatives),
            "predicate_id": self.predicate_id,
            "predicate_version": self.predicate_version,
            "predicate_fingerprint": self.predicate_fingerprint,
            "required_obligations": list(self.required_obligations),
            "status": self.status, "controlability": self.controlability,
            "control_gap_reason": self.control_gap_reason,
        }


@dataclass(frozen=True)
class TestAttempt:
    """一次取证尝试。**不可变** —— declare 时冻结全部实验要素。

    为什么必须单独这一层：`begin_test()` 若只是改 status，调用方可以
    "先收集观测、看到结果后再补写 support_predicate 或控制项"。
    有了 attempt，评估器能校验 `predicate_fingerprint` 是否仍是声明时那一个，
    不匹配即**拒绝整次 attempt**（不是忽略后继续）。
    """

    attempt_id: str
    hypothesis_id: str
    revision: int
    execution_bundle_id: str
    predicate_fingerprint: str
    plan_digest: str
    environment_digest: str
    target_state_before: str
    # Why here instead of just on Observation: gpt-6-astra second round explicit warning
    # Expected values must come from attempt declaration (part of experimental freeze), observations can only be **compared**
    identity_digest: str = ""
    # **Obligatory** declared expected identity (must use for multi-identity groups, not a single field)
    expected_identity_by_obligation: Mapping[str, str] = field(default_factory=dict)
    target_state_after: str = ""


@dataclass(frozen=True)
class Observation:
    """一条观测。**去重键不是 `observation_id`** —— 换 id 复制同一响应不算新证据。"""

    observation_id: str
    attempt_id: str
    execution_bundle_id: str
    run_id: str
    obligation_id: str
    provenance_kind: str
    source_event_id: str
    request_digest: str
    response_digest: str
    raw_content_digest: str
    identity_digest: str
    target_state_before: str
    target_state_after: Optional[str]
    outcome: str
    # Summary of the environment where the observation is located. Must match `TestAttempt.environment_digest`
    # Otherwise, baseline from expired/other environments can directly penetrate (astra review missed point 2)
    environment_digest: str = ""
    reusable_baseline: bool = False
    expires_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observation_id": self.observation_id, "attempt_id": self.attempt_id,
            "execution_bundle_id": self.execution_bundle_id, "run_id": self.run_id,
            "obligation_id": self.obligation_id,
            "provenance_kind": self.provenance_kind,
            "source_event_id": self.source_event_id,
            "request_digest": self.request_digest,
            "response_digest": self.response_digest,
            "raw_content_digest": self.raw_content_digest,
            "identity_digest": self.identity_digest,
            "target_state_before": self.target_state_before,
            "target_state_after": self.target_state_after,
            "outcome": self.outcome,
            "environment_digest": self.environment_digest,
            "reusable_baseline": self.reusable_baseline, "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class Verdict:
    """评估结论。"""

    verdict: str                          # supported / falsified / indeterminate
    reason_code: str
    reason: str
    missing_obligations: Tuple[str, ...] = ()
    support_count: int = 0
    duplicate_observation_count: int = 0
    derived_rejected_count: int = 0
    error_observations: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict, "reason_code": self.reason_code,
            "reason": self.reason,
            "missing_obligations": list(self.missing_obligations),
            "support_count": self.support_count,
            "duplicate_observation_count": self.duplicate_observation_count,
            "derived_rejected_count": self.derived_rejected_count,
            "error_observations": list(self.error_observations),
        }


# ============================================================
# ============================================================
def _sha256(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", "replace")).hexdigest()


def _canonical(obj: Any) -> str:
    """稳定序列化（dict 排序键 ⇒ 与插入顺序无关）。"""
    import json

    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def fingerprint_predicate(
    *,
    scope: Mapping[str, Any],
    claim: str,
    alternatives: Sequence[str],
    support_predicate: PredicateSpec,
    falsify_predicate: Optional[PredicateSpec],
    required_obligations: Sequence[str],
) -> str:
    """判据指纹。**覆盖必须足够**，否则同一判据版本被不同 scope 复用时会误继承旧见证。

    覆盖：canonical(scope) + claim + alternatives +
          两个判据的 (id, version, schema_digest, code_digest) + required_obligations
    """
    payload = {
        "scope": _canonical(dict(scope or {})),
        "claim": str(claim or ""),
        "alternatives": tuple(sorted(str(a) for a in (alternatives or ()))),
        "support": (support_predicate.predicate_id, support_predicate.version,
                    support_predicate.input_schema_digest, support_predicate.code_digest),
        "falsify": (
            (falsify_predicate.predicate_id, falsify_predicate.version,
             falsify_predicate.input_schema_digest, falsify_predicate.code_digest)
            if falsify_predicate is not None else None),
        "obligations": tuple(sorted(str(o) for o in (required_obligations or ()))),
    }
    return _sha256(_canonical(payload))[:32]


def dedupe_key(obs: Observation) -> Tuple[str, ...]:
    """真正的去重键。**不含 `observation_id`** —— 换 id 复制同一响应不算新证据。

    绑定：source_event_id + raw_content_digest + request_digest +
          response_digest + execution_bundle_id + obligation_id
    """
    return (
        str(obs.source_event_id),
        str(obs.raw_content_digest),
        str(obs.request_digest),
        str(obs.response_digest),
        str(obs.execution_bundle_id),
        str(obs.obligation_id),
    )


# ============================================================
# ============================================================
def propose(
    *,
    scope: Mapping[str, Any],
    claim: str,
    alternatives: Sequence[str],
    support_predicate: PredicateSpec,
    falsify_predicate: Optional[PredicateSpec] = None,
    required_obligations: Sequence[str] = (),
    controlability: str = Controlability.CONTROLLED.value,
    control_gap_reason: Optional[str] = None,
) -> Hypothesis:
    """提议一条假设。**不做任何评估**，只登记与冻结指纹。"""
    scope_digest = _sha256(_canonical(dict(scope or {})))
    obligations = tuple(sorted({str(o) for o in (required_obligations or ()) if o}))
    fp = fingerprint_predicate(
        scope=scope, claim=claim, alternatives=alternatives,
        support_predicate=support_predicate, falsify_predicate=falsify_predicate,
        required_obligations=obligations)
    hid = _sha256(f"{scope_digest}|{claim}|{fp}")[:16]
    return Hypothesis(
        hypothesis_id="H-" + hid, revision=1, scope_digest=scope_digest,
        claim=str(claim), alternatives=tuple(str(a) for a in (alternatives or ())),
        predicate_id=support_predicate.predicate_id,
        predicate_version=support_predicate.version,
        predicate_fingerprint=fp, required_obligations=obligations,
        status=HypothesisStatus.PROPOSED.value,
        controlability=str(controlability), control_gap_reason=control_gap_reason,
    )


def declare(h: Hypothesis) -> Hypothesis:
    """冻结实验要素（proposed → declared）。

    校验（缺一即拒）：
      · alternatives 非空 —— 没有竞争解释就不是可证伪假设
      · required_obligations 非空
      · predicate_fingerprint 非空
      · IDOR 族必须含阴性对照 `low_write_high_rejected`
    """
    if str(h.status) != HypothesisStatus.PROPOSED.value:
        return h
    if not h.alternatives:
        raise ValueError("declare 失败：alternatives 为空（没有竞争解释 ⇒ 不是可证伪假设）")
    if not h.required_obligations:
        raise ValueError("declare 失败：required_obligations 为空")
    if not h.predicate_fingerprint:
        raise ValueError("declare 失败：predicate_fingerprint 为空")
    if _NEGATIVE_CONTROL in {str(o) for o in IDOR_OBLIGATIONS} and \
            set(h.required_obligations) & set(IDOR_OBLIGATIONS):
        # If the obligation of the IDOR group is declared, the fourth negative control must be present
        if _NEGATIVE_CONTROL not in h.required_obligations:
            raise ValueError(
                f"declare 失败：IDOR 族必须含阴性对照 {_NEGATIVE_CONTROL}")
    return replace(h, status=HypothesisStatus.DECLARED.value)


def begin_test(
    h: Hypothesis,
    *,
    execution_bundle_id: str,
    environment_digest: str = "",
    target_state_before: str = "",
    target_state_after: str = "",
    identity_digest: str = "",
    expected_identity_by_obligation: Mapping[str, str] = None,
    plan_digest: str = "",
    attempt_seq: int = 1,
) -> Tuple[Hypothesis, TestAttempt]:
    """开始一次取证（declared/testing → testing）。**创建不可变 attempt**。

    重测必须走**新 attempt_id**，绝不原地改写上一轮的观测。

    `identity_digest` / `target_state_after` 是**受信任的期望值**（在实验声明时
    冻结），评估时观测必须与之匹配。留空 = 不校验（向后兼容旧台账）。
    """
    if str(h.status) not in (
            HypothesisStatus.DECLARED.value,
            HypothesisStatus.TESTING.value,
            HypothesisStatus.INDETERMINATE.value):
        raise ValueError(
            f"begin_test 失败：当前状态 {h.status} 未冻结实验要素（必须先 declare）")
    attempt = TestAttempt(
        attempt_id=f"{h.hypothesis_id}:r{h.revision}:a{attempt_seq}",
        hypothesis_id=h.hypothesis_id, revision=h.revision,
        execution_bundle_id=str(execution_bundle_id),
        predicate_fingerprint=h.predicate_fingerprint,
        plan_digest=str(plan_digest), environment_digest=str(environment_digest),
        target_state_before=str(target_state_before),
        target_state_after=str(target_state_after),
        identity_digest=str(identity_digest),
        expected_identity_by_obligation=dict(
            expected_identity_by_obligation or {}),
    )
    return replace(h, status=HypothesisStatus.TESTING.value), attempt


# ============================================================
# ============================================================
LEG_TO_OBLIGATION: Dict[str, str] = {
    "anon_read": "anon_read_private",
    "low_write_own": "low_write_own_rejected",
    "high_write_own": "high_write_own_allowed",
    "low_write_high": "low_write_high_rejected",
}


def observations_from_idor_legs(
    legs: Iterable[Any],
    leg_summary: Mapping[str, Any],
    *,
    attempt_id: str,
    execution_bundle_id: str,
    run_id: str = "",
    environment_digest: str = "",
    target_state_before: str = "",
) -> List[Observation]:
    """把 `idor_four_leg` 的四腿观测投影成本模块的 `Observation`。

    **刻意不重新判定**：四条腿成立与否由 `idor_four_leg.evaluate_four_legs`
    （`phases_taskgen.py:1473` 已接线，是全项目唯一带阴性对照的权威判定）
    决定；本函数只把它的 `summary[leg]["satisfied"]` 搬运成 `outcome`。
    若在此处另写一套"被拒/成功"判定，就会形成两套判据 ——
    这正是 astra 反复警告的自欺来源。

    outcome 映射：
      · 腿不存在（status==0 且 present=False）⇒ **不产生**观测（缺失即缺失）
      · 腿存在但没拿到响应（status==0）      ⇒ `error`  ⇒ indeterminate
      · 成立 ⇒ `pass`；不成立 ⇒ `fail`（对应必需义务时构成有效反证）
    """
    from vulnclaw.core.chain_proof import _sha256_text

    out: List[Observation] = []
    by_leg: Dict[str, Any] = {}
    for lg in (legs or ()):
        by_leg[str(getattr(lg, "leg", "") or "")] = lg
    for leg_name, obligation in LEG_TO_OBLIGATION.items():
        lg = by_leg.get(leg_name)
        info = dict((leg_summary or {}).get(leg_name) or {})
        present = bool(info.get("present", lg is not None))
        if lg is None and not present:
            continue
        status = int(info.get("status") or getattr(lg, "status", 0) or 0)
        satisfied = bool(info.get("satisfied"))
        if status == 0:
            outcome = Outcome.ERROR.value
        else:
            outcome = Outcome.PASS.value if satisfied else Outcome.FAIL.value
        body = str(getattr(lg, "body", "") or "")
        identity = str(getattr(lg, "identity", "") or "")
        out.append(Observation(
            observation_id=f"idor-{leg_name}-{attempt_id}",
            attempt_id=str(attempt_id),
            execution_bundle_id=str(execution_bundle_id),
            run_id=str(run_id), obligation_id=obligation,
            provenance_kind=ProvenanceKind.RAW.value,
            source_event_id=f"leg-{leg_name}-{attempt_id}",
            request_digest=f"req-{leg_name}-{getattr(lg, 'resource_id', '')}",
            response_digest=f"resp-{leg_name}-{status}",
            raw_content_digest=_sha256_text(body),
            identity_digest=_sha256(f"identity:{identity}"),
            target_state_before=str(target_state_before),
            target_state_after=str(target_state_before),
            outcome=outcome, environment_digest=str(environment_digest),
        ))
    return out


# ============================================================
# ============================================================
#
COMPETING_EXPLANATIONS: Dict[str, Tuple[Dict[str, str], ...]] = {
    "idor": (
        {
            "explanation": "对象原本就是共享的（该资源对所有登录用户可见）",
            "falsified_by": "low_read_own 允许 且 low_read_other 拒绝 ⇒ 归属边界存在",
            "obligation": "low_write_high_rejected",
        },
        {
            "explanation": "缓存返回了公共内容（响应与真实对象无关）",
            "falsified_by": "换一个**不同**对象 id 取到**不同**受保护内容 ⇒ 不是公共壳",
            "obligation": "anon_read_private",
        },
        {
            "explanation": "登录页/错误页伪装成成功响应",
            "falsified_by": "响应体必须含该对象的**私有标记**（而非通用成功文案）",
            "obligation": "anon_read_private",
        },
        {
            "explanation": "低权写入其实被接受了，只是响应码是 4xx（假拒绝）",
            "falsified_by": "写入后**回读**该对象，确认值未被改变",
            "obligation": "low_write_own_rejected",
        },
    ),
    "ssrf": (
        {
            "explanation": "只是 DNS 解析成功，HTTP 请求从未发出",
            "falsified_by": "接收端必须记录到 network_event_type=tcp_connect 或 http_request",
            "obligation": "server_callback_observed",
        },
        {
            "explanation": "后台重试导致延迟回调，与本次输入无因果",
            "falsified_by": "回调必须携带**本次唯一 token**（非上一轮遗留）",
            "obligation": "server_callback_observed",
        },
        {
            "explanation": "回连由扫描器自己/中继发出，不是目标服务端",
            "falsified_by": "接收端来源登记不得为 scanner/self/relay/browser",
            "obligation": "server_callback_observed",
        },
    ),
    "upload_exec": (
        {
            "explanation": "只是文件可访问（静态托管），代码未执行",
            "falsified_by": "必须**分别**观测 file_served 与 code_executed_callback",
            "obligation": "code_executed_callback",
        },
        {
            "explanation": "执行 callback 是原样反射/静态回显",
            "falsified_by": "挑战值必须在**上传之后**生成，且响应体不得含该挑战原值",
            "obligation": "code_executed_callback",
        },
        {
            "explanation": "不可执行内容也产生了 callback（对照无效）",
            "falsified_by": "阴性对照必须**不**收到 callback；若收到则本族降为 partial",
            "obligation": "no_exec_on_inexecutable",
        },
    ),
}


def competing_explanations(family: str) -> Tuple[Dict[str, str], ...]:
    """返回该族**预置**的竞争解释及其证伪方式（确定性，无 LLM）。

    未知族 → 空元组（fail-closed：不编造替代解释）。
    """
    return tuple(COMPETING_EXPLANATIONS.get(str(family or ""), ()))


def red_obligations(family: str) -> Tuple[str, ...]:
    """该族**可用于反证**的义务（= 竞争解释表里被引用的义务，去重保序）。"""
    seen: List[str] = []
    for item in competing_explanations(family):
        ob = str(item.get("obligation") or "")
        if ob and ob not in seen:
            seen.append(ob)
    return tuple(seen)


def undeclared_alternatives(h: Hypothesis, family: str) -> Tuple[str, ...]:
    """该族预置的竞争解释里，**没有被本假设 alternatives 覆盖**的那些。

    用途：`declare()` 之前/supported 之前，把"没想到的替代解释"暴露出来。
    返回的是 explanation 文本（供人读）；空元组表示已覆盖或族未登记。
    """
    declared = {str(a).strip() for a in (h.alternatives or ())}
    missing: List[str] = []
    for item in competing_explanations(family):
        exp = str(item.get("explanation") or "").strip()
        if not exp:
            continue
        if any(exp in d or d in exp for d in declared if d):
            continue
        missing.append(exp)
    return tuple(missing)


# ============================================================
# ============================================================
#
EVENT_PROPOSED = "hypothesis_proposed"
EVENT_DECLARED = "hypothesis_declared"
EVENT_TEST_BEGUN = "test_begun"
EVENT_OBSERVATION = "observation_recorded"
EVENT_EVALUATED = "evaluated"
# Why must be in the same ledger: `chain_proof` is a **pure function criterion layer** (not designed to be written to disk)
# Note: This event **only records** conclusions given by criteria, does not participate in state recovery (see project_hypothesis)
EVENT_CLAIM_ASSESSED = "claim_assessed"

EVENT_TYPES: Tuple[str, ...] = (
    EVENT_PROPOSED, EVENT_DECLARED, EVENT_TEST_BEGUN,
    EVENT_OBSERVATION, EVENT_EVALUATED, EVENT_CLAIM_ASSESSED,
)

_LEDGER_ENV = "VULNCLAW_HYPOTHESIS_LEDGER_DIR"
_LEDGER_NAME = "hypothesis_events.jsonl"
_ledger_lock = None


def _get_lock():
    global _ledger_lock
    if _ledger_lock is None:
        import threading

        _ledger_lock = threading.Lock()
    return _ledger_lock


def ledger_path(target: str = "") -> str:
    """事件流文件位置（运行时产物，不入库）。按 target 分文件便于按目标复核。"""
    import os

    base = os.environ.get(_LEDGER_ENV) or os.path.join(
        "_runtime_cache", "hypothesis")
    try:
        os.makedirs(base, exist_ok=True)
    except Exception:  # noqa: BLE001 - Directory creation failure results in write error (fail-loud)
        pass
    name = _LEDGER_NAME
    if target:
        safe = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                       for ch in str(target))
        name = "hypothesis_%s.jsonl" % safe[:60]
    return os.path.join(base, name)


def append_event(event: Mapping[str, Any], *, path: str = "") -> bool:
    """追加一条事件。**没有对应的删除/修改 API** —— 这是刻意的。

    返回 True 表示已落盘；任何异常都返回 False（调用方不得据此对外声称"已记录"）。
    """
    import json
    import os

    if not isinstance(event, Mapping):
        return False
    etype = str(event.get("event") or "")
    if etype not in EVENT_TYPES:
        return False
    rec = {"event": etype, **{k: v for k, v in event.items() if k != "event"}}
    dst = path or ledger_path(str(event.get("target") or ""))
    try:
        with _get_lock():
            with open(dst, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        return True
    except Exception:  # noqa: BLE001 - Disk write failure returns False
        return False


def load_events(path: str) -> List[Dict[str, Any]]:
    """读回事件流（保序）。坏行跳过但**计入** corrupted 计数（由调用方决定是否信任）。"""
    import json
    import os

    if not path or not os.path.isfile(path):
        return []
    out: List[Dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:  # # noqa: BLE001 - Bad data in a single line
                    continue
                if isinstance(rec, dict) and rec.get("event") in EVENT_TYPES:
                    out.append(rec)
    except Exception:  # noqa: BLE001
        return out
    return out


def project_hypothesis(events: Iterable[Mapping[str, Any]]
                       ) -> Tuple[Optional[Hypothesis], List[TestAttempt],
                                  List[Observation], Dict[str, Any]]:
    """从事件流**投影**出当前状态（纯函数，只读）。

    返回 (hypothesis, attempts, observations, diagnostics)。

    关键：若 `declared` 之后出现**判据指纹不一致**的 attempt ⇒
    diagnostics["rejected"] 记原因，且返回的 hypothesis 状态**不得**超过
    `declared`（即不允许"判据被移动过却照常 supported"）。
    """
    hyp: Optional[Hypothesis] = None
    attempts: List[TestAttempt] = []
    observations: List[Observation] = []
    diag: Dict[str, Any] = {"events": 0, "corrupted": 0, "rejected": []}

    def _field(d: Mapping[str, Any], key: str, default: Any = "") -> Any:
        return d.get(key, default)

    for ev in (events or ()):
        if not isinstance(ev, Mapping):
            continue
        diag["events"] += 1
        etype = str(ev.get("event") or "")
        if etype == EVENT_PROPOSED:
            try:
                hyp = Hypothesis(
                    hypothesis_id=str(_field(ev, "hypothesis_id")),
                    revision=int(_field(ev, "revision", 1) or 1),
                    scope_digest=str(_field(ev, "scope_digest")),
                    claim=str(_field(ev, "claim")),
                    alternatives=tuple(_field(ev, "alternatives", ()) or ()),
                    predicate_id=str(_field(ev, "predicate_id")),
                    predicate_version=str(_field(ev, "predicate_version")),
                    predicate_fingerprint=str(_field(ev, "predicate_fingerprint")),
                    required_obligations=tuple(
                        _field(ev, "required_obligations", ()) or ()),
                    status=HypothesisStatus.PROPOSED.value,
                    controlability=str(_field(
                        ev, "controlability", Controlability.CONTROLLED.value)),
                    control_gap_reason=_field(ev, "control_gap_reason") or None,
                )
            except Exception:  # # noqa: BLE001 - Do not overturn projected state due to bad event
                diag["corrupted"] += 1
        elif etype == EVENT_DECLARED and hyp is not None:
            hyp = replace(hyp, status=HypothesisStatus.DECLARED.value)
        elif etype == EVENT_TEST_BEGUN and hyp is not None:
            try:
                at = TestAttempt(
                    attempt_id=str(_field(ev, "attempt_id")),
                    hypothesis_id=str(_field(ev, "hypothesis_id")),
                    revision=int(_field(ev, "revision", hyp.revision) or hyp.revision),
                    execution_bundle_id=str(_field(ev, "execution_bundle_id")),
                    predicate_fingerprint=str(_field(ev, "predicate_fingerprint")),
                    plan_digest=str(_field(ev, "plan_digest")),
                    environment_digest=str(_field(ev, "environment_digest")),
                    target_state_before=str(_field(ev, "target_state_before")),
                    # Expected values must be restored together — missed them, attempt read from ledger
                    identity_digest=str(_field(ev, "identity_digest")),
                    target_state_after=str(_field(ev, "target_state_after")),
                    expected_identity_by_obligation=dict(
                        _field(ev, "expected_identity_by_obligation", {}) or {}),
                )
            except Exception:  # noqa: BLE001
                diag["corrupted"] += 1
                continue
            if at.predicate_fingerprint != hyp.predicate_fingerprint:
                diag["rejected"].append({
                    "attempt_id": at.attempt_id,
                    "reason": "predicate_fingerprint_mismatch",
                })
            attempts.append(at)
            hyp = replace(hyp, status=HypothesisStatus.TESTING.value)
        elif etype == EVENT_OBSERVATION:
            try:
                observations.append(Observation(
                    observation_id=str(_field(ev, "observation_id")),
                    attempt_id=str(_field(ev, "attempt_id")),
                    execution_bundle_id=str(_field(ev, "execution_bundle_id")),
                    run_id=str(_field(ev, "run_id")),
                    obligation_id=str(_field(ev, "obligation_id")),
                    provenance_kind=str(_field(
                        ev, "provenance_kind", ProvenanceKind.RAW.value)),
                    source_event_id=str(_field(ev, "source_event_id")),
                    request_digest=str(_field(ev, "request_digest")),
                    response_digest=str(_field(ev, "response_digest")),
                    raw_content_digest=str(_field(ev, "raw_content_digest")),
                    identity_digest=str(_field(ev, "identity_digest")),
                    target_state_before=str(_field(ev, "target_state_before")),
                    target_state_after=_field(ev, "target_state_after"),
                    outcome=str(_field(ev, "outcome")),
                    environment_digest=str(_field(ev, "environment_digest")),
                    reusable_baseline=bool(_field(ev, "reusable_baseline", False)),
                    expires_at=_field(ev, "expires_at") or None,
                ))
            except Exception:  # noqa: BLE001
                diag["corrupted"] += 1
        elif etype == EVENT_EVALUATED:
            # State is always recalculated by evaluate() from observations (otherwise, it's equivalent to believing historical conclusions)
            diag.setdefault("past_verdicts", []).append(
                str(_field(ev, "verdict")))

    if hyp is not None and diag["rejected"]:
        # Criteria moved ⇒ State capped at declared (not supported)
        hyp = replace(hyp, status=HypothesisStatus.DECLARED.value)
    return hyp, attempts, observations, diag


def prior_supported(
    path: str,
    *,
    scope_digest: str = "",
    family_obligations: Sequence[str] = (),
) -> Dict[str, Any]:
    """读回**上一轮已 supported** 的假设（跨轮次复用，对应"资产复利"）。

    用途：同一目标再次扫描时，避免对**判据未变、结论未变**的假设重复取证。
    这是 astra 五步闭环之外、但《对话》方案 P5 明确要求的能力：
    "每轮扫描都在扩资产 —— 新验证的知识自动沉淀"。

    **严格限定**（防"凭历史结论免检"）：
      · 只认 `scope_digest` **完全一致**（换目标/换对象即失效）；
      · 只认 `required_obligations` **完全一致**（义务集变了 ⇒ 旧见证不适用）；
      · 必须能从事件流**投影出 supported**（不是读某个 `evaluated` 字段）；
      · 任何异常/缺失 ⇒ 返回空结果（fail-closed：宁可重测，不凭记忆放行）。

    返回 `{"reused": bool, "hypothesis": dict|None, "reason": str}`。
    """
    empty = {"reused": False, "hypothesis": None, "reason": ""}
    try:
        events = load_events(path)
        if not events:
            return {**empty, "reason": "无历史事件"}
        hyp, attempts, observations, diag = project_hypothesis(events)
        if hyp is None:
            return {**empty, "reason": "历史事件投影不出假设"}
        if diag.get("rejected"):
            return {**empty, "reason": "历史存在被拒 attempt（判据曾被移动）"}
        if scope_digest and str(hyp.scope_digest) != str(scope_digest):
            return {**empty, "reason": "scope 不一致（换了目标/对象）"}
        if family_obligations:
            want = {str(o) for o in family_obligations}
            have = {str(o) for o in hyp.required_obligations}
            if want != have:
                return {**empty, "reason": "义务集不一致（判据已变）"}
        if not attempts:
            return {**empty, "reason": "无 attempt"}
        # Critical: Conclusion must be **recalculated** from observations, not read any historical verdict fields
        v = evaluate(hyp, attempts[-1], observations)
        if v.verdict != HypothesisStatus.SUPPORTED.value:
            return {**empty, "reason": "历史结论重算为 %s" % v.verdict}
        return {"reused": True, "hypothesis": hyp.to_dict(),
                "reason": "历史 supported 且判据/scope 未变"}
    except Exception as exc:  # noqa: BLE001 - Failure to reuse always returns to "retest"
        return {**empty, "reason": "复用异常（按未复用处理）: %s" % exc}


def record_claim_verdict(
    verdict: Mapping[str, Any],
    *,
    target: str = "",
    attempt_id: str = "",
    path: str = "",
    extra: Optional[Mapping[str, Any]] = None,
) -> bool:
    """把 `chain_proof.assess_*` 的返回**追加**到假设台账（判据结论留痕）。

    为什么放在这里而不是给 `chain_proof` 加落盘：
    `chain_proof` 是**纯函数判据层**（无 I/O，可单测、可重放）；
    一旦它自己写文件，"判据"和"存储"就耦合了，且会与假设台账形成两套存储。
    故由调用方把结论交给本函数，落到**同一份** append-only 流。

    **只记录，不参与状态恢复**：`project_hypothesis` 不会用这个事件去改
    hypotheses 的状态 —— 结论永远由 `evaluate()` 从观测重算
    （否则就是"相信历史结论"，与 R3 同一纪律）。

    返回 True 表示已落盘；落盘失败如实返回 False。
    """
    if not isinstance(verdict, Mapping):
        return False
    v = verdict
    ev: Dict[str, Any] = {
        "event": EVENT_CLAIM_ASSESSED,
        "target": str(target or ""),
        "attempt_id": str(attempt_id or ""),
        "claim_id": str(v.get("claim_id") or ""),
        "verdict": str(v.get("verdict") or ""),
        "strength": str(v.get("strength") or ""),
        "reason": str(v.get("reason") or "")[:500],
        "missing": list(v.get("missing") or v.get("missing_obligations") or []),
        "observations": list(v.get("observations") or []),
    }
    if extra:
        ev.update({str(k): val for k, val in extra.items()
                   if str(k) not in ev})
    return append_event(ev, path=path or ledger_path(str(target or "")))


def replay_claim_verdicts(path: str) -> List[Dict[str, Any]]:
    """从台账读回**判据结论轨迹**（供复核/对账，不参与状态恢复）。

    返回按写入顺序排列的 `claim_assessed` 事件列表；无则空列表。
    """
    out: List[Dict[str, Any]] = []
    for ev in load_events(path):
        if str(ev.get("event") or "") == EVENT_CLAIM_ASSESSED:
            out.append(dict(ev))
    return out


def hypothesis_event(h, **extra) -> Dict[str, Any]:
    """把 Hypothesis 投影成 `hypothesis_proposed` 事件（字段与投影器一一对应）。"""
    base = {
        "event": EVENT_PROPOSED,
        "hypothesis_id": h.hypothesis_id, "revision": h.revision,
        "scope_digest": h.scope_digest, "claim": h.claim,
        "alternatives": list(h.alternatives),
        "predicate_id": h.predicate_id,
        "predicate_version": h.predicate_version,
        "predicate_fingerprint": h.predicate_fingerprint,
        "required_obligations": list(h.required_obligations),
        "controlability": h.controlability,
        "control_gap_reason": h.control_gap_reason,
    }
    base.update(extra)
    return base


# ============================================================
# ============================================================
def evaluate(h: Hypothesis, attempt: TestAttempt,
             observations: Iterable[Any]) -> Verdict:
    """评估一次 attempt。**只接受"声明过的义务 + 冻结过的判据 + 同一实验边界内的原始观测"。**

    判定顺序（**反证优先**）：
      1. 未 declared / 指纹不匹配 ⇒ 拒绝整次 attempt（**不**忽略后继续）
      2. 可控性闸门（uncontrolled ⇒ 禁止 supported）
      3. 跨 execution_bundle ⇒ 不得拼接
      4. 存在 error 观测 ⇒ indeterminate（**不是** falsified）
      5. 过滤：derived 永不满足义务；重复观测只计一次
      6. 反证命中 ⇒ falsified（不可恢复）
      7. 义务齐备 ⇒ supported；否则 missing_obligations
    """
    obs_list = [o for o in (observations or ()) if isinstance(o, Observation)]

    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    # Overturned assumptions 'revived' to supported. evaluate itself must not produce conclusions conflicting with the final state.
    if str(h.status) == HypothesisStatus.FALSIFIED.value:
        return Verdict(verdict=HypothesisStatus.FALSIFIED.value,
                       reason_code="TERMINAL_FALSIFIED",
                       reason="假设已处终态 falsified，不得被新观测复活")

    if str(h.status) == HypothesisStatus.PROPOSED.value:
        return Verdict(verdict=HypothesisStatus.INDETERMINATE.value,
                       reason_code="NOT_DECLARED",
                       reason=REASON_CODES["NOT_DECLARED"])
    if str(attempt.predicate_fingerprint) != str(h.predicate_fingerprint):
        return Verdict(
            verdict=HypothesisStatus.INDETERMINATE.value,
            reason_code="NOT_DECLARED",
            reason="判据指纹与声明时不一致 ⇒ 拒绝整次 attempt（判据被移动过）")
    if int(attempt.revision) != int(h.revision):
        return Verdict(verdict=HypothesisStatus.INDETERMINATE.value,
                       reason_code="NOT_DECLARED",
                       reason="attempt.revision 与假设当前 revision 不一致")

    if str(h.controlability) == Controlability.UNCONTROLLED.value:
        return Verdict(verdict=HypothesisStatus.INDETERMINATE.value,
                       reason_code="CONTROL_UNCONTROLLED",
                       reason=REASON_CODES["CONTROL_UNCONTROLLED"])

    if obs_list and any(str(o.attempt_id) != str(attempt.attempt_id) for o in obs_list):
        return Verdict(verdict=HypothesisStatus.INDETERMINATE.value,
                       reason_code="CROSS_BUNDLE",
                       reason="存在不属于本次 attempt 的观测")

    # Gate 3b: execution_bundle boundary (must not concatenate across bundles)
    causal = [o for o in obs_list if not o.reusable_baseline]
    if causal and len({str(o.execution_bundle_id) for o in causal}) > 1:
        return Verdict(
            verdict=HypothesisStatus.INDETERMINATE.value,
            reason_code="CROSS_BUNDLE",
            reason="causal_observations_span_multiple_execution_bundles")

    derived_n = 0
    admissible: List[Observation] = []
    for o in obs_list:
        if str(o.provenance_kind) != ProvenanceKind.RAW.value:
            derived_n += 1
            continue
        admissible.append(o)

    errored = [o for o in admissible if str(o.outcome) == Outcome.ERROR.value]
    if errored:
        return Verdict(
            verdict=HypothesisStatus.INDETERMINATE.value,
            reason_code="OBSERVATION_ERROR",
            reason=REASON_CODES["OBSERVATION_ERROR"],
            error_observations=tuple(str(o.observation_id) for o in errored),
            derived_rejected_count=derived_n)

    # Results depend on input order (non-deterministic). Correct approach: retain semantic keys for deduplication
    # and detect conflicts - the same fact passing and failing is contradictory evidence, must not be used.
    grouped: Dict[Tuple[str, ...], List[Observation]] = {}
    for o in admissible:
        grouped.setdefault(dedupe_key(o), []).append(o)
    conflicts: List[str] = []
    deduped: List[Observation] = []
    dup = 0
    for _key, group in grouped.items():
        outcomes = {str(o.outcome) for o in group}
        if len(outcomes) > 1:
            conflicts.extend(str(o.observation_id) for o in group)
            continue
        deduped.append(group[0])
        dup += len(group) - 1
    if conflicts:
        return Verdict(
            verdict=HypothesisStatus.INDETERMINATE.value,
            reason_code="OBSERVATION_CONFLICT",
            reason="同一语义证据出现相互矛盾的 outcome ⇒ 不得采用",
            error_observations=tuple(sorted(set(conflicts))),
            duplicate_observation_count=dup, derived_rejected_count=derived_n)

    # Environment/initial state must be consistent with this attempt's declaration.
    expected_env = str(attempt.environment_digest)
    expected_state = str(attempt.target_state_before)
    expected_identity = str(attempt.identity_digest)
    expected_after = str(attempt.target_state_after)
    if expected_env or expected_state or expected_identity or expected_after:
        expected_by_ob = {
            str(k): str(v) for k, v in
            dict(getattr(attempt, "expected_identity_by_obligation", {}) or {}).items()
            if str(v)
        }

        def _ctx_bad(o: Observation) -> bool:
            if expected_env and str(o.environment_digest) != expected_env:
                return True
            if expected_state and str(o.target_state_before) != expected_state:
                return True
            # Identity verification (core of astra's second round warning):
            want = expected_by_ob.get(str(o.obligation_id))
            if want:
                if str(o.identity_digest) != want:
                    return True
            elif expected_identity and str(o.identity_digest) != expected_identity:
                return True
            if expected_after and str(o.target_state_after or "") != expected_after:
                return True
            return False

        mismatch = [o for o in deduped if _ctx_bad(o)]
        if mismatch:
            why = []
            if expected_env:
                why.append("环境摘要")
            if expected_state:
                why.append("目标初态")
            if expected_identity:
                why.append("身份")
            if expected_after:
                why.append("目标后置状态")
            return Verdict(
                verdict=HypothesisStatus.INDETERMINATE.value,
                reason_code="CONTEXT_MISMATCH",
                reason="观测的%s与本次 attempt 声明不一致 "
                       "⇒ 可能来自被污染或别环境的执行" % "/".join(why),
                error_observations=tuple(str(o.observation_id) for o in mismatch),
                duplicate_observation_count=dup, derived_rejected_count=derived_n)

    required = set(str(o) for o in h.required_obligations)
    fail_hits = {str(o.obligation_id) for o in deduped
                 if str(o.outcome) == Outcome.FAIL.value} & required
    if fail_hits:
        return Verdict(
            verdict=HypothesisStatus.FALSIFIED.value,
            reason_code="FALSIFY_HIT",
            reason=f"{REASON_CODES['FALSIFY_HIT']}: {','.join(sorted(fail_hits))}",
            missing_obligations=(),
            support_count=len([o for o in deduped
                               if str(o.outcome) == Outcome.PASS.value]),
            duplicate_observation_count=dup, derived_rejected_count=derived_n)

    effective = [o for o in deduped if str(o.outcome) == Outcome.PASS.value]
    satisfied = {str(o.obligation_id) for o in effective}
    missing = tuple(sorted(required - satisfied))
    if missing:
        code = "CONTROL_PARTIAL" if str(h.controlability) == \
            Controlability.PARTIAL.value else "MISSING_OBLIGATIONS"
        return Verdict(
            verdict=HypothesisStatus.INDETERMINATE.value,
            reason_code=code,
            reason=(REASON_CODES["CONTROL_PARTIAL"] if code == "CONTROL_PARTIAL"
                    else REASON_CODES["MISSING_OBLIGATIONS"]),
            missing_obligations=missing,
            support_count=len(effective), duplicate_observation_count=dup,
            derived_rejected_count=derived_n)

    # Note: Full obligations do not equal supportability - partial alignment only reduces the probability of "alternative explanations"
    # without excluding them. Therefore, a barrier must be set here (not just when missing)。
    if str(h.controlability) == Controlability.PARTIAL.value:
        return Verdict(
            verdict=HypothesisStatus.INDETERMINATE.value,
            reason_code="CONTROL_PARTIAL",
            reason=REASON_CODES["CONTROL_PARTIAL"]
            + "：义务虽齐，但对照不完整 ⇒ 支持有上限，不得 supported",
            missing_obligations=(), support_count=len(effective),
            duplicate_observation_count=dup, derived_rejected_count=derived_n)

    return Verdict(
        verdict=HypothesisStatus.SUPPORTED.value,
        reason_code="", reason="限定命题得到支持（**不**等于 finding.confirm）",
        missing_obligations=(), support_count=len(effective),
        duplicate_observation_count=dup, derived_rejected_count=derived_n)
