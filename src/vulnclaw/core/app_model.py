# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""持久应用模型（Persistent Application Model）—— 有界工作流派：访问控制（IDOR/越权）。

为什么需要它（本文件存在的唯一理由）：
    本仓当前的 IDOR/越权判定是**逐请求、无状态**的：每个候选点独立地"换一个
    Cookie 看响应码是不是 200"，判定结果散落在 finding 里，模型**没有记忆**。
    于是：

      * 同一条"role_A 读 resource_B 被拒"的观测，在每个候选点上被重新发现一次；
      * 从没被单独观测过的组合（"role_A 是 admin 组成员 + admin 组对 X 可写"）
        永远无法被判定，因为**漏洞不在任何单个步骤里**，它只存在于步骤之间的关系里；
      * "我们为什么判定它越权"这件事无法回答 —— 观测、操作员声明的策略、
        推理出来的传递关系被混成同一团。

    本模块给出一个**持久、可序列化、可预测**的最小应用模型，覆盖一个**有界工作流派**：
    访问控制（IDOR/越权）—— 因为这是"操作员能提供预期策略"的最典型场景。

三条纪律（逐条对应 Astra 的要求，也是本文件的验收口径）：

    1. **出处与新鲜度（provenance + ts）**：每条事实都带 observed / inferred /
       operator_asserted / unresolved 之一与 ISO8601 时间戳。**推理出来的关系必须标
       inferred，绝不能冒充 observed**（见 explain() 的 chain：每一步都带自己的
       provenance，最后一步的结论单独标 inferred）。
    2. **能预测**：predict_access(identity, resource, operation) 返回 allowed / denied /
       unknown。**信息不足一律返回 unknown，绝不猜** —— 这是 Astra 的 falsifier：
       只复述观测响应的模型没有价值，所以
       tests/test_app_model.py::test_8_predicts_unobserved_combination_falsifier
       喂 3 条观测后要求预测**一个从未观测过的组合**并给出正确的非 unknown 结论。
    3. **归属/成员关系是一等公民**：attrs 里带 member_of 的成员事实 + 带 grantee 的
       组授权事实构成传递闭包，是 cross-identity 判断（"这个身份能不能动那个资源"）的前提。

判定优先级（**严格**，高优先级一旦有结论就不再往下看）：

    1. operator_asserted 策略（declare_policy 声明的预期策略）—— 权威；
    2. observed 直接观测（"role_A 读 resource_B 得到 200"）；
    3. inferred 传递闭包（成员关系 x 组权限）与显式标注 inferred 的事实 —— 结论仍标 inferred；
    4. 以上全无 => unknown。

    同一层级出现**互相矛盾**的结论（例如两条策略一放一禁）时返回 unknown 并在
    explain() 的 conflicts 里列出冲突 —— 矛盾数据不是"猜测"的理由。

边界（本版刻意不做的事，避免过度承诺）：
    * 不做 HTTP 抓取、不解析响应体；模型只吃调用方喂进来的事实；
    * 不做时间旅行推理（ts 只用于出证链上的"新鲜度"，不承载 RETRACT / 失效语义）；
    * 不做无依据泛化（不做"role_A 能看到 resource_X 就能看到同目录全部资源"这类推断）；
      通配 "*" 只允许出现在**操作员显式声明**的策略里。
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

__all__ = [
    "SUBJECT_KINDS",
    "PROVENANCE_KINDS",
    "EFFECTS",
    "PREDICTIONS",
    "WILDCARD",
    "ApplicationModel",
]

#: 主体类别 —— Astra 要求"区分事实、推断关系、操作员断言、未决问题"
SUBJECT_KINDS: Tuple[str, ...] = ("identity", "resource", "operation", "workflow_state", "transition")

#: 出处类别 —— 同一套清单同时用于事实与解释链
PROVENANCE_KINDS: Tuple[str, ...] = ("observed", "inferred", "operator_asserted", "unresolved")

#: 判定/策略的效果取值
EFFECTS: Tuple[str, ...] = ("allowed", "denied")

#: 预测的取值 —— **只有这三种，unknown 是合法答案**
PREDICTIONS: Tuple[str, ...] = ("allowed", "denied", "unknown")

#: 通配符：仅允许出现在操作员显式声明的策略里（见模块 docstring 边界）
WILDCARD = "*"

#: 出处 => 非校准的置信标签（只用于解释链的人类可读性，**不可**当作准确率）
_CONFIDENCE = {
    "operator_asserted": "asserted",
    "observed": "observed",
    "inferred": "inferred",
    "none": "none",
}


def _now_iso() -> str:
    """当前 UTC 时间（秒精度 ISO8601）—— 作为事实的默认新鲜度标记。"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_ts(ts: Any) -> str:
    """把 ts 归一成 ISO8601 字符串：None => now；int/float => UTC 秒；datetime => 补 UTC。"""
    if ts is None:
        return _now_iso()
    if isinstance(ts, bool):
        return str(ts)
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(timespec="seconds")
    if isinstance(ts, datetime):
        value = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
        return value.isoformat(timespec="seconds")
    return str(ts)


def _matches(pattern: Optional[str], value: str) -> bool:
    """通配匹配：单个星号命中一切，其余为字面相等（资源名大小写敏感）。"""
    if pattern is None:
        return False
    return pattern == WILDCARD or pattern == value


def _access_of(fact: Dict[str, Any]) -> Optional[Tuple[str, str, str, str]]:
    """把事实解析成 (actor, resource, operation, effect)；不是访问判定则返回 None。

    授权事实（带 grantee）由 _grant_of 处理，这里**排除**，否则 subject 是资源名的
    授权事实会被误读成"资源自己访问了自己"。
    """
    attrs = fact.get("attrs") or {}
    if attrs.get("grantee"):
        return None
    effect = attrs.get("effect")
    resource = attrs.get("resource")
    operation = attrs.get("operation")
    if effect not in EFFECTS or not resource or not operation:
        return None
    actor = attrs.get("identity") or fact.get("subject")
    if not actor:
        return None
    return str(actor), str(resource), str(operation), str(effect)


def _grant_of(fact: Dict[str, Any]) -> Optional[Tuple[str, str, str, str]]:
    """把事实解析成 (grantee, resource, operation, effect)；不是授权事实则返回 None。"""
    attrs = fact.get("attrs") or {}
    grantee = attrs.get("grantee")
    effect = attrs.get("effect")
    operation = attrs.get("operation")
    if not grantee or effect not in EFFECTS or not operation:
        return None
    resource = attrs.get("resource") or fact.get("subject")
    if not resource:
        return None
    return str(grantee), str(resource), str(operation), str(effect)


def _question_touches(fact: Dict[str, Any], identity: str, resource: str, operation: str) -> bool:
    """未决问题是否与这条查询相关（宽松匹配：主体相等，或资源/操作不冲突）。"""
    attrs = fact.get("attrs") or {}
    if fact.get("subject") == identity:
        return True
    for key, value in (("resource", resource), ("operation", operation)):
        if attrs.get(key) in (None, value, WILDCARD):
            continue
        return False
    return any(attrs.get(key) is not None for key in ("resource", "operation"))
class ApplicationModel:
    """持久应用模型：身份/资源/归属/操作/工作流状态/观测到的转换。

    三条纪律（Astra 逐条要求）：

      1) 每条事实带 provenance（observed/inferred/operator_asserted/unresolved）与时间戳
         —— 推理出来的关系必须标 inferred，不能冒充 observed；
      2) **能预测**：predict_access(identity, resource, operation) -> allowed/denied/unknown
         —— 只复述观测响应的模型没有价值（这是 Astra 的 falsifier）；
      3) 归属（ownership/成员关系）是一等公民：cross-identity 类判断的前提。

    用法（有界工作流派 = 访问控制 / IDOR 越权）::

        m = ApplicationModel()
        m.observe("transition", "role_A", attrs={"resource": "r1", "operation": "read", "effect": "allowed"})
        m.observe("transition", "role_B", attrs={"resource": "r1", "operation": "read", "effect": "denied"})
        m.observe("resource", "r2", attrs={"grantee": "group_billing", "operation": "read", "effect": "allowed"})
        m.observe("identity", "role_A", attrs={"member_of": "group_billing"}, provenance="inferred",
                  note="由 SSO 组成员表推断，未直接枚举")
        m.declare_policy("role_B", "r2", "read", "denied", source="PM-114 归属规则")
        m.predict_access("role_B", "r2", "read")   # -> "denied"（策略优先，且 r2 从未被观测）
    """

    #: 成员关系传递闭包的最大深度（环保护之外的第二道闸）
    MAX_MEMBERSHIP_DEPTH: int = 8

    def __init__(self) -> None:
        self._facts: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------ 写入
    def observe(
        self,
        kind: str,
        subject: str,
        *,
        attrs: Optional[Dict[str, Any]] = None,
        provenance: str = "observed",
        ts: Any = None,
        note: str = "",
    ) -> Dict[str, Any]:
        """记录一条事实。provenance 决定它在 predict_access 里排第几层。

        attrs 里被本模块**识别**的键（其余键原样保留，只是不参与推理）：

          * 访问判定：resource + operation + effect（+ 可选 identity，缺省用 subject 当主体）；
          * 组授权：grantee + operation + effect（resource 缺省用 subject）；
          * 成员关系：member_of（str 或 list[str]）；
          * 策略：由 declare_policy 写入（policy 键标记）。

        返回事实的**副本**（调用方改动它不会污染模型内部状态）。
        """
        if kind not in SUBJECT_KINDS:
            raise ValueError(f"unknown subject kind: {kind!r}; expected one of {SUBJECT_KINDS}")
        if provenance not in PROVENANCE_KINDS:
            raise ValueError(f"unknown provenance: {provenance!r}; expected one of {PROVENANCE_KINDS}")
        if not subject or not isinstance(subject, str):
            raise ValueError("subject must be a non-empty string")
        if attrs is not None and not isinstance(attrs, dict):
            raise ValueError("attrs must be a dict or None")
        fact: Dict[str, Any] = {
            "kind": kind,
            "subject": subject,
            "attrs": copy.deepcopy(attrs or {}),
            "provenance": provenance,
            "ts": _normalize_ts(ts),
            "note": note or "",
        }
        self._facts.append(fact)
        return copy.deepcopy(fact)

    def declare_policy(
        self,
        identity: str,
        resource: str,
        operation: str,
        effect: str,
        *,
        source: str = "",
        ts: Any = None,
    ) -> Dict[str, Any]:
        """操作员声明的**预期策略**（operator_asserted：不是观测，是断言）。

        策略是权威：它压过任何 observed / inferred 冲突。resource 与 operation
        可以是通配符（星号），即操作员显式声明的"role_B 不得读任何资源"这类断言。
        """
        if effect not in EFFECTS:
            raise ValueError(f"effect must be one of {EFFECTS}, got {effect!r}")
        attrs = {
            "resource": resource,
            "operation": operation,
            "effect": effect,
            "policy": True,
            "source": source or "",
        }
        return self.observe(
            "operation",
            identity,
            attrs=attrs,
            provenance="operator_asserted",
            ts=ts,
            note=f"operator policy ({source or 'unspecified source'})",
        )

    # ------------------------------------------------------------------ 读取/出证
    def facts(self) -> List[Dict[str, Any]]:
        """全部事实的深拷贝（插入顺序）。"""
        return copy.deepcopy(self._facts)

    def __len__(self) -> int:
        return len(self._facts)

    def unresolved(self) -> List[Dict[str, Any]]:
        """仍是未决问题的事实（provenance == "unresolved"）—— 与"事实"分开列出。"""
        return [copy.deepcopy(f) for f in self._facts if f.get("provenance") == "unresolved"]

    # ------------------------------------------------------------------ 预测
    def predict_access(self, identity: str, resource: str, operation: str) -> str:
        """预测：allowed / denied / **unknown**（信息不足就是 unknown，绝不猜）。"""
        return str(self._resolve(identity, resource, operation)["prediction"])

    def explain(self, identity: str, resource: str, operation: str) -> Dict[str, Any]:
        """给出预测的**依据链**：用到哪些事实、各自的 provenance 与时间戳。

        审计口径：chain 把**事实与结论分开**成一串步骤。推理出来的结论那一步
        provenance == "inferred"（哪怕它用的成员关系/授权本身是 observed）——
        它**永远不会**被标成 observed。
        """
        verdict = self._resolve(identity, resource, operation)
        verdict["facts_total"] = len(self._facts)
        return verdict

    # ------------------------------------------------------------------ 持久化
    def to_json(self, *, indent: int = 2) -> str:
        """序列化为 JSON 文本（含事实顺序、provenance、时间戳，逐字可往返）。"""
        payload = {"schema": "vulnclaw.application_model/1", "facts": self._facts}
        return json.dumps(payload, ensure_ascii=False, indent=indent, sort_keys=False)

    @classmethod
    def from_json(cls, text: str) -> "ApplicationModel":
        """从 to_json 的产物重建 —— 重建后 predict_access 逐字不变。"""
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("application model payload must be a JSON object")
        facts = payload.get("facts")
        if not isinstance(facts, list):
            raise ValueError("application model payload must carry a facts list")
        model = cls()
        for raw in facts:
            if not isinstance(raw, dict):
                raise ValueError("each fact must be a JSON object")
            kind = raw.get("kind")
            provenance = raw.get("provenance", "observed")
            if kind not in SUBJECT_KINDS:
                raise ValueError(f"unknown subject kind in payload: {kind!r}")
            if provenance not in PROVENANCE_KINDS:
                raise ValueError(f"unknown provenance in payload: {provenance!r}")
            attrs = raw.get("attrs") or {}
            if not isinstance(attrs, dict):
                raise ValueError("fact attrs must be a JSON object")
            model._facts.append(
                {
                    "kind": kind,
                    "subject": str(raw.get("subject", "")),
                    "attrs": copy.deepcopy(attrs),
                    "provenance": provenance,
                    "ts": str(raw.get("ts", "")),
                    "note": str(raw.get("note", "")),
                }
            )
        return model

    # ------------------------------------------------------------------ 内部：索引
    def _policies(self) -> List[Tuple[Dict[str, Any], Tuple[str, str, str, str]]]:
        out = []
        for fact in self._facts:
            if fact.get("provenance") != "operator_asserted":
                continue
            if not (fact.get("attrs") or {}).get("policy"):
                continue
            triple = _access_of(fact)
            if triple is not None:
                out.append((fact, triple))
        return out

    def _observed(self) -> List[Tuple[Dict[str, Any], Tuple[str, str, str, str]]]:
        out = []
        for fact in self._facts:
            if fact.get("provenance") != "observed":
                continue
            triple = _access_of(fact)
            if triple is not None:
                out.append((fact, triple))
        return out

    def _inferred_facts(self) -> List[Tuple[Dict[str, Any], Tuple[str, str, str, str]]]:
        out = []
        for fact in self._facts:
            if fact.get("provenance") != "inferred":
                continue
            triple = _access_of(fact)
            if triple is not None:
                out.append((fact, triple))
        return out

    def _grants(self) -> List[Tuple[Dict[str, Any], Tuple[str, str, str, str]]]:
        out = []
        for fact in self._facts:
            if fact.get("provenance") == "unresolved":
                continue
            grant = _grant_of(fact)
            if grant is not None:
                out.append((fact, grant))
        return out

    def _membership_edges(self) -> List[Tuple[str, str, Dict[str, Any]]]:
        edges: List[Tuple[str, str, Dict[str, Any]]] = []
        for fact in self._facts:
            if fact.get("provenance") == "unresolved":
                continue
            member_of = (fact.get("attrs") or {}).get("member_of")
            if isinstance(member_of, str) and member_of:
                edges.append((str(fact.get("subject")), member_of, fact))
            elif isinstance(member_of, (list, tuple)):
                for group in member_of:
                    if isinstance(group, str) and group:
                        edges.append((str(fact.get("subject")), group, fact))
        return edges

    def _membership_paths(self, identity: str) -> Dict[str, List[Dict[str, Any]]]:
        """identity 的成员关系传递闭包：group -> 用到的成员事实列表（含环保护）。"""
        by_member: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
        for member, group, fact in self._membership_edges():
            by_member.setdefault(member, []).append((group, fact))
        paths: Dict[str, List[Dict[str, Any]]] = {}
        frontier: List[Tuple[str, List[Dict[str, Any]]]] = [(identity, [])]
        seen = {identity}
        depth = 0
        while frontier and depth < self.MAX_MEMBERSHIP_DEPTH:
            nxt: List[Tuple[str, List[Dict[str, Any]]]] = []
            for member, path in frontier:
                for group, fact in by_member.get(member, []):
                    if group in seen:
                        continue
                    seen.add(group)
                    group_path = path + [fact]
                    paths[group] = group_path
                    nxt.append((group, group_path))
            frontier = nxt
            depth += 1
        return paths
    # ------------------------------------------------------------------ 内部：判定
    @staticmethod
    def _entry(step: str, provenance: str, ts: str, detail: str, fact: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        entry: Dict[str, Any] = {"step": step, "provenance": provenance, "ts": ts, "detail": detail}
        if fact is not None:
            entry["fact_kind"] = fact.get("kind")
            entry["subject"] = fact.get("subject")
            entry["attrs"] = copy.deepcopy(fact.get("attrs") or {})
            entry["note"] = fact.get("note") or ""
        return entry

    @staticmethod
    def _settle(effects: Sequence[str]) -> Tuple[str, List[str]]:
        """同一层级内的效果去重：唯一 => 该效果；冲突 => unknown（并列在 conflicts）。"""
        unique = sorted(set(effects))
        if len(unique) == 1:
            return unique[0], []
        return "unknown", unique

    def _resolve(self, identity: str, resource: str, operation: str) -> Dict[str, Any]:
        chain: List[Dict[str, Any]] = []

        # ---- 第 1 层：operator_asserted 策略（权威）
        policy_hits = [
            (fact, triple)
            for fact, triple in self._policies()
            if triple[0] == identity and _matches(triple[1], resource) and _matches(triple[2], operation)
        ]
        if policy_hits:
            effects = []
            for fact, triple in policy_hits:
                effects.append(triple[3])
                attrs = fact.get("attrs") or {}
                chain.append(
                    self._entry(
                        "policy",
                        "operator_asserted",
                        str(fact.get("ts", "")),
                        "operator policy {0} {1} on {2} => {3} (source={4})".format(
                            identity, triple[2], triple[1], triple[3], attrs.get("source") or "unspecified"
                        ),
                        fact,
                    )
                )
            prediction, conflicts = self._settle(effects)
            return self._verdict(identity, resource, operation, prediction, "operator_asserted", chain, conflicts)

        # ---- 第 2 层：observed 直接观测
        seen_hits = [
            (fact, triple)
            for fact, triple in self._observed()
            if triple[0] == identity and _matches(triple[1], resource) and _matches(triple[2], operation)
        ]
        if seen_hits:
            effects = []
            for fact, triple in seen_hits:
                effects.append(triple[3])
                chain.append(
                    self._entry(
                        "observation",
                        "observed",
                        str(fact.get("ts", "")),
                        "observed access {0} {1} on {2} => {3}".format(identity, triple[2], triple[1], triple[3]),
                        fact,
                    )
                )
            prediction, conflicts = self._settle(effects)
            return self._verdict(identity, resource, operation, prediction, "observed", chain, conflicts)

        # ---- 第 3 层：inferred（显式 inferred 事实 + 成员关系 x 组授权传递闭包）
        effects = []
        inferred_links = 0
        for fact, triple in self._inferred_facts():
            if triple[0] != identity or not _matches(triple[1], resource) or not _matches(triple[2], operation):
                continue
            effects.append(triple[3])
            inferred_links += 1
            chain.append(
                self._entry(
                    "inferred_fact",
                    "inferred",
                    str(fact.get("ts", "")),
                    "explicitly inferred access {0} {1} on {2} => {3}".format(identity, triple[2], triple[1], triple[3]),
                    fact,
                )
            )
        grants = self._grants()
        for group, path in self._membership_paths(identity).items():
            for grant_fact, grant in grants:
                if grant[0] != group or not _matches(grant[1], resource) or not _matches(grant[2], operation):
                    continue
                effects.append(grant[3])
                inferred_links += 1
                for member_fact in path:
                    chain.append(
                        self._entry(
                            "membership",
                            str(member_fact.get("provenance", "")),
                            str(member_fact.get("ts", "")),
                            "{0} is member of {1} (membership provenance={2})".format(
                                member_fact.get("subject"),
                                (member_fact.get("attrs") or {}).get("member_of"),
                                member_fact.get("provenance"),
                            ),
                            member_fact,
                        )
                    )
                chain.append(
                    self._entry(
                        "grant",
                        str(grant_fact.get("provenance", "")),
                        str(grant_fact.get("ts", "")),
                        "group {0} grant {1} {2} on {3} => {4}".format(group, grant[0], grant[2], grant[1], grant[3]),
                        grant_fact,
                    )
                )
        if effects:
            prediction, conflicts = self._settle(effects)
            # 结论步骤**始终**标 inferred —— 不冒充 observed，也不冒充 operator_asserted
            chain.append(
                self._entry(
                    "conclusion",
                    "inferred",
                    _now_iso(),
                    "derived by {0} inference link(s): {1} {2} on {3} => {4}".format(
                        inferred_links, identity, operation, resource, prediction
                    ),
                )
            )
            return self._verdict(identity, resource, operation, prediction, "inferred", chain, conflicts)

        # ---- 第 4 层：拿不到依据 => unknown（绝不猜 denied）
        chain.append(
            self._entry(
                "conclusion",
                "unresolved",
                _now_iso(),
                "no policy, observation or inferable grant covers {0} {1} on {2} => unknown".format(
                    identity, operation, resource
                ),
            )
        )
        return self._verdict(identity, resource, operation, "unknown", "none", chain, [])

    def _verdict(
        self,
        identity: str,
        resource: str,
        operation: str,
        prediction: str,
        basis: str,
        chain: List[Dict[str, Any]],
        conflicts: List[str],
    ) -> Dict[str, Any]:
        questions = [copy.deepcopy(f) for f in self.unresolved() if _question_touches(f, identity, resource, operation)]
        return {
            "identity": identity,
            "resource": resource,
            "operation": operation,
            "prediction": prediction,
            "basis": basis,
            "confidence": _CONFIDENCE.get(basis, "none"),
            "chain": chain,
            "conflicts": conflicts,
            "unresolved_questions": questions,
        }
