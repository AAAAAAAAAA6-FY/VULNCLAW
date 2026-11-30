# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/planning/capabilities.py
"""动作能力模型 —— 攻击链规划的基本单元。

一个 `Capability` = 一个**原子动作**：满足 `requires` 后即可获得 `produces`。
规划器（planner.py）只在这层做前/后向搜索，不关心动作背后是 IR 端点还是引擎。

事实（Fact）约定（字符串，可哈希、可排序、可复现）：
    visited:<path_template>      已到达某业务阶段
    role=<role>                  已取得某角色（admin/user/owner/anonymous）
    token:<name>                 已取得某令牌/凭据
    written:<entity>             已对某实体产生写副作用
    finding:<type>               已确认某类漏洞（供链式利用的前置）
    access:<host>                已获得某主机访问权

来源三路（与 §28.4 一致）：① IR endpoints ② IR transitions ③ 已有 findings。
**只读优先**：写动作 `side_effect=True`，默认不进规划（需显式允许）。
"""
import logging
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

__all__ = [
    "Capability",
    "ChainStep",
    "CHAIN_CAPABILITIES",
    "canonical_facts",
    "seed_is_usable",
    "read_capabilities",
    "produce_index",
    "build_capabilities",
    "parse_chain_paths",
    "path_is_evidence_backed",
    "register_capability_verifier",
    "get_capability_verifier",
    "verify_capability_effects",
]

_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


@dataclass(frozen=True)
class Capability:
    """原子动作。字段全部可哈希 → 计划可比较、可复现。"""

    id: str
    kind: str = "ir_endpoint"           # ir_endpoint | ir_transition | finding | chain
    requires: Tuple[str, ...] = ()
    produces: Tuple[str, ...] = ()
    cost: float = 1.0
    side_effect: bool = False
    method: str = "GET"
    path: str = ""
    source: str = ""
    note: str = ""
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # Two hard-coded locations, and **cannot express "how this step is truly successful"**.
    #
    # Must differentiate **expected postconditions** from **proven postconditions**. Executor returns success, only indicating action
    verifier: str = ""       # Validator name (registry key); empty = no validator ⇒ no proven fact output
    cleanup: str = ""
    budget_s: float = 0.0
    effect_scope: str = ""
    inputs: Tuple[str, ...] = ()

    def __post_init__(self):
        for attr in ("requires", "produces"):
            v = getattr(self, attr)
            object.__setattr__(self, attr, tuple(sorted({str(x) for x in (v or ()) if x})))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind,
            "requires": list(self.requires), "produces": list(self.produces),
            "cost": self.cost, "side_effect": self.side_effect,
            "method": self.method, "path": self.path,
            "source": self.source, "note": self.note,
            # Stage ④ added (backward compatible: all have default values, existing callers do not need to change)
            "verifier": self.verifier, "cleanup": self.cleanup,
            "budget_s": self.budget_s, "effect_scope": self.effect_scope,
            "inputs": list(self.inputs),
        }

    @property
    def has_verifier(self) -> bool:
        """该能力是否声明了验证器。

        **没有验证器的能力不得产出「已证事实」**（路线图 §4 硬约束）：
        执行器返回成功只代表动作跑完，不能代表该步骤的结论成立。
        """
        return bool(str(self.verifier or "").strip())


# ============================================================
# ============================================================
#
# Why this layer is necessary: `Capability.produces` is **planning period expectation**, planner relies on it for backward

_CAPABILITY_VERIFIERS: Dict[str, Any] = {}


def register_capability_verifier(name: str, fn: Any) -> None:
    """登记一个能力验证器（重复登记覆盖，便于测试替换）。"""
    key = str(name or "").strip()
    if not key:
        raise ValueError("verifier name 不能为空")
    if not callable(fn):
        raise TypeError(f"verifier {key!r} 必须可调用")
    _CAPABILITY_VERIFIERS[key] = fn


def get_capability_verifier(name: str) -> Any:
    """取验证器；未登记返回 None（**不抛**，由调用方判定）。"""
    return _CAPABILITY_VERIFIERS.get(str(name or "").strip())


def verify_capability_effects(cap: Capability, observation: Optional[Dict[str, Any]] = None,
                              ) -> Dict[str, Any]:
    """判定一个能力执行后是否真的产生了它**预期**的事实。

    返回值（全部显式，不靠调用方猜）：
      proven_facts   —— 可以喂给下游的**已证事实**（仅当验证器通过）
      expected_facts —— 该能力声明的预期 produces（**不得**直接当事实用）
      verified       —— 验证器是否通过
      reason         —— 未通过/未登记时的可读原因（用于归因，禁止静默）

    三条拒绝路径（全部 fail-closed，且**原因可归因**，不静默）:
      ① 能力未声明 verifier       ⇒ verified=False, reason="no_verifier"
      ② 声明了但注册表里没有该名字 ⇒ verified=False, reason="verifier_unregistered:<name>"
      ③ 验证器抛异常              ⇒ verified=False, reason="verifier_error:<type>"
    这三种情况下 proven_facts 一律为空 —— 与"没有产出"同义，而不是"默认成功"。
    """
    _ensure_builtin_verifiers()
    obs = observation if isinstance(observation, dict) else {}
    expected = list(canonical_facts(cap.produces))
    out = {
        "capability": cap.id,
        "proven_facts": [],
        "expected_facts": expected,
        "verified": False,
        "reason": "",
    }
    name = str(cap.verifier or "").strip()
    if not name:
        out["reason"] = "no_verifier"
        return out
    fn = get_capability_verifier(name)
    if fn is None:
        out["reason"] = f"verifier_unregistered:{name}"
        return out
    if not bool(obs.get("executed")):
        out["reason"] = "not_executed"
        return out
    try:
        ok = bool(fn(obs))
    except Exception as exc:  # noqa: BLE001 - Validator faults must be attributed to 'unproven', not as successful
        out["reason"] = f"verifier_error:{type(exc).__name__}"
        return out
    if not ok:
        out["reason"] = f"verifier_failed:{name}"
        return out
    out["verified"] = True
    out["proven_facts"] = expected
    return out


_BUILTINS_ENSURED = False


def _ensure_builtin_verifiers() -> None:
    """幂等登记内置验证器；失败静默（验证器缺席 ⇒ 该能力永远拿不到已证事实，
    属 fail-closed，绝不能让一句话反过来"默认通过"）。"""
    global _BUILTINS_ENSURED
    if _BUILTINS_ENSURED:
        return
    _BUILTINS_ENSURED = True
    try:
        from vulnclaw.ai.orchestration.planning.capability_verifiers import (
            register_builtin_verifiers,
        )
        register_builtin_verifiers()
    except Exception as exc:  # noqa: BLE001 - Registration failure does not block reading but will fail-closed
        logger.debug(f"[capabilities] 内置验证器登记失败（能力将拿不到已证事实）: {exc}")


def read_capabilities(caps: Iterable[Capability], *, allow_side_effect: bool = False) -> List[Capability]:
    """可用动作集（默认剔除写动作）。排序保证规划确定性。"""
    _ensure_builtin_verifiers()
    out = [c for c in (caps or ()) if isinstance(c, Capability)]
    if not allow_side_effect:
        out = [c for c in out if not c.side_effect]
    return sorted(out, key=lambda c: c.id)


def produce_index(caps: Iterable[Capability]) -> Dict[str, List[Capability]]:
    """事实 → 能产出它的动作（后向搜索用）。列表按 id 排序 → 选择顺序确定。

    键是**规范事实**（小写 + finding 别名展开，见 `canonical_facts`）。

    2026-11-05 修复（P0-3）：此前用**原样**事实串建索引，而链能力声明的
    requires 是小写规范事实（`finding:ssrf`），finding 能力产出的却是原样
    大小写（`finding:SSRF`）⇒ 两边字符串不等 ⇒ 后向搜索**找不到产出方**
    ⇒ 规划器永远规划不出任何 `chain:*` 步骤（实测：SSRF finding +
    `access:internal_service` 目标 ⇒ blocked_reason
    "无从获得的目标事实: access:internal_service"）。
    """
    idx: Dict[str, List[Capability]] = {}
    for c in caps or ():
        if not isinstance(c, Capability):
            continue
        for f in canonical_facts(c.produces):
            idx.setdefault(f, []).append(c)
    for f in idx:
        idx[f].sort(key=lambda c: c.id)
    return idx


def _path_template(path: str) -> str:
    from vulnclaw.core.business_ir import path_template

    try:
        return path_template(path)
    except Exception:  # noqa: BLE001 - Fallback: use original path if templating fails
        return str(path or "/")


def build_capabilities(ir: Optional[Dict[str, Any]] = None,
                       findings: Optional[Sequence[Dict[str, Any]]] = None,
                       *,
                       extra: Optional[Sequence[Capability]] = None,
                       allow_side_effect: bool = True,
                       include_chain_capabilities: bool = True) -> List[Capability]:
    """从 IR + findings 构建动作集（确定性；任何异常 → 返回已构建部分，绝不抛）。

    allow_side_effect 只控制"是否把写动作纳入集合"；是否真的允许规划走写路径
    由 planner 的参数决定（双闸，避免误开）。

    `include_chain_capabilities`（默认 True）：是否并入内置 `CHAIN_CAPABILITIES`。
    关掉它是为了兼容"只要 IR 动作集"的旧调用方（纯 IR 规划回归用），
    生产路径一律保持默认 ⇒ 规划器看得见链步骤。
    """
    caps: List[Capability] = []
    ir = ir if isinstance(ir, dict) else {}

    for ep in (ir.get("endpoints") or []):
        if not isinstance(ep, dict):
            continue
        eid = str(ep.get("id") or "")
        path = str(ep.get("path") or "")
        method = str(ep.get("method") or "GET").upper()
        if not eid or not path:
            continue
        auth = ep.get("auth") if isinstance(ep.get("auth"), dict) else {}
        requires: List[str] = []
        if auth.get("required") and auth.get("role"):
            requires.append(f"role={auth.get('role')}")
        produces = [f"visited:{_path_template(path)}"]
        for eff in (ep.get("effects") or []):
            if isinstance(eff, dict) and eff.get("entity"):
                produces.append(f"written:{eff['entity']}")
        se = method in _WRITE_METHODS
        if se and not allow_side_effect:
            continue
        caps.append(Capability(
            id=f"ep:{eid}", kind="ir_endpoint", requires=tuple(requires),
            produces=tuple(produces), side_effect=se, method=method, path=path,
            source=eid,
        ))

    for i, tr in enumerate(ir.get("transitions") or []):
        if not isinstance(tr, dict):
            continue
        via = str(tr.get("via_endpoint") or "")
        if not via:
            continue
        pre = tuple(sorted({str(x) for x in (tr.get("preconditions") or [])}))
        post = tuple(sorted({str(x) for x in (tr.get("postconditions") or [])}))
        if not post:
            continue
        caps.append(Capability(
            id=f"tr:{via}", kind="ir_transition", requires=pre, produces=post,
            cost=1.0, side_effect=False, source=via, note=f"transition#{i}",
        ))

    for i, f in enumerate(findings or ()):
        if not isinstance(f, dict):
            continue
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        if not seed_is_usable(f):
            continue
        ftype = str(f.get("type") or f.get("vuln_type") or "").strip()
        if not ftype:
            continue
        facts = [f"finding:{ftype}"]
        url = str(f.get("url") or "")
        if url:
            try:
                from urllib.parse import urlparse

                host = urlparse(url).netloc or ""
                if host:
                    facts.append(f"access:{host}")
            except Exception:  # noqa: BLE001
                pass
        caps.append(Capability(
            id=f"finding:{i}:{ftype}", kind="finding", requires=(),
            produces=tuple(facts), cost=0.0, side_effect=False, source=ftype,
        ))

    # `parse_chain_paths` merge — 'dependency path dispatch' visible, 'backward search planner'.
    # Merged order before 'extra' ⇒ Caller can override same id with 'extra' (same priority rule).
    if include_chain_capabilities:
        caps.extend(CHAIN_CAPABILITIES)

    for c in (extra or ()):
        if isinstance(c, Capability):
            caps.append(c)

    # Duplicate removal (keep the first arrival with same id) + deterministic sorting
    best: Dict[str, Capability] = {}
    for c in caps:
        best.setdefault(c.id, c)
    return sorted(best.values(), key=lambda c: c.id)

# ==================================================================
# Attack chain dependency path (astra roadmap step ⑥: generalize chain + bounded impact assessment)
# ==================================================================
# Here generalize the chain to **dependency paths**: each action declaration requires (what is needed) → produces (establishes what).
#
#   ① "Each path must identify what a step establishes and what the next step requires."
#   ② "Reject a chaining feature that increases reported severity without increasing
#      demonstrated impact."
# ⇒ (a) **Each step must have evidence source**: _backing_kind() is empty ⇒ the step **must not enter the path**;
# (b) The **last step of the path must produce demonstrated impact facts** (access:/written:/finding:/role=/token=),
# otherwise evidence_backed=False; path_is_evidence_backed() is False ⇒ caller

_IMPACT_PREFIXES: Tuple[str, ...] = ("access:", "written:", "finding:", "role=", "token=")

#:
#: Mixed slots can let 'product retrievable' dependency paths be replaced by LFI (predicate seems valid but premise differs).
#: **`finding:upload` must be retained** (path as precedent in tests/test_chain_paths.py:176).
_FINDING_ALIAS_RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("finding:ssrf", ("ssrf", "ssr")),
    ("finding:upload", ("upload", "上传")),
    ("finding:lfi", ("lfi", "文件包含", "路径遍历", "pathtraversal", "path traversal")),
)

_MAX_CHAIN_PATHS = 64

#: Built-in **chain capability table**: expresses original two special case chains as general dependency paths.
CHAIN_CAPABILITIES: Tuple[Capability, ...] = (
    Capability(
        id="chain:ssrf_reach_intranet", kind="chain",
        requires=("finding:ssrf",), produces=("reach:internal_service",),
        source="chain_router", note="SSRF 前置 → 内网地址可达性复测",
        verifier="oob_callback_observed", effect_scope="read-only",
        budget_s=30.0, inputs=("target_url", "oob_token"),
    ),
    Capability(
        id="chain:ssrf_internal_access", kind="chain",
        requires=("reach:internal_service",),
        produces=("access:internal_service", "finding:ssrf_internal_service"),
        source="chain_router", note="内网可达 → 内网服务/Redis 未授权判定",
        verifier="internal_service_response", effect_scope="read-only",
        budget_s=60.0, inputs=("target_url", "internal_addr"),
    ),
    Capability(
        id="chain:upload_artifact_reachable", kind="chain",
        requires=("finding:upload",), produces=("reach:uploaded_artifact",),
        source="chain_router", note="上传前置 → 上传产物可达性回读",
        verifier="artifact_retrievable", effect_scope="read-only",
        budget_s=30.0, inputs=("target_url", "artifact_url"),
    ),
    Capability(
        id="chain:upload_exec_impact", kind="chain",
        requires=("reach:uploaded_artifact",),
        produces=("access:webshell", "finding:upload_exec"),
        source="chain_router", note="产物可达 → 服务端解析执行判定（RCE 影响）",
        # ⚠️ This is **impact fact** (access:webshell): must be decided by empirical evidence of 'product executed',
        verifier="webshell_executed", effect_scope="write",
        budget_s=60.0, inputs=("target_url", "artifact_url"),
    ),
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # and 04 is **counterpart** — requires 'binding established' also to provide counter-evidence).
    # Executable action ⇒ direct endpoint of §4 'ability extension order determined by real failure trace'.
    #
    # Dependency fact: needs a confirmed unauthorized candidate (finding:idor) as starting point.
    # Must report insufficient premises when missing double identity/baseline, etc., and not default to secure.)
    # ---- 2026-12-01 P1-7 补全（lead，chain6 情报采纳）：判据族已落地（chain_proof.py
    # assess_redis_unauth/assess_identity_binding），执行器补齐使判据可被链式调度 ----
    Capability(
        id="chain:redis_unauth_exec", kind="chain",
        requires=("reach:internal_service",), produces=("access:redis_unauth", "finding:redis_unauth"),
        source="chain_router", note="内网可达 → Redis 未授权只读判定（INFO 探测，禁写命令）",
        verifier="redis_info_observed", effect_scope="read-only",
        budget_s=45.0, inputs=("target_url", "internal_addr"),
    ),
    Capability(
        id="chain:cross_role_exec", kind="chain",
        requires=("finding:idor",), produces=("verified:cross_role", "finding:cross_role"),
        source="chain_router", note="越权候选 → 四腿判据跨身份复测（复用 idor_four_leg）",
        verifier="cross_role_verified", effect_scope="read-only",
        budget_s=60.0, inputs=("target_url", "identity_a", "identity_b", "resource_ref"),
    ),
    Capability(
        id="chain:identity_binding_check", kind="chain",
        requires=("finding:idor",),
        produces=("verified:identity_binding", "verified:binding_enforced"),
        source="chain_router",
        note="越权候选 → 以双身份基线复测身份-资源绑定（正/对照双向结论）",
        verifier="identity_binding_verified", effect_scope="read-only",
        budget_s=60.0,
        inputs=("target_url", "identity_a", "identity_b", "resource_ref"),
    ),
)


class ChainStep:
    """依赖路径上的**一步**。

    capability_id : 该步对应的动作（见 Capability.id）
    establishes   : 该步**确立**的事实（= Capability.produces）—— "这一步拿到什么"
    requires      : 该步**需要**的前置事实（= Capability.requires）—— "下一步需要什么"
    evidence_kind : 该步的**证据来源**（空串 ⇒ 无证据来源 ⇒ 不得进入路径）：
                    "finding" | "initial_fact" | "chain:<更早那一步的 capability_id>"
    """

    __slots__ = ("capability_id", "establishes", "requires", "evidence_kind")

    def __init__(self, capability_id: str, *, establishes=(), requires=(),
                 evidence_kind: str = "") -> None:
        self.capability_id = str(capability_id or "")
        self.establishes = tuple(sorted({str(x) for x in (establishes or ()) if x}))
        self.requires = tuple(sorted({str(x) for x in (requires or ()) if x}))
        self.evidence_kind = str(evidence_kind or "")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "establishes": list(self.establishes),
            "requires": list(self.requires),
            "evidence_kind": self.evidence_kind,
        }

    def __repr__(self) -> str:  # pragma: no cover - Only for debugging readability
        return (f"ChainStep({self.capability_id!r}, requires={self.requires!r}, "
                f"establishes={self.establishes!r}, evidence_kind={self.evidence_kind!r})")


def canonical_facts(facts) -> FrozenSet[str]:
    """事实集 → **规范事实集**（唯一归一入口：小写 + finding 别名展开）。

    为什么需要它（P0-3，2026-11-05 修复的根因）
    -------------------------------------------
    本模块内同一份事实在三个方向流动：
      ① `Capability.produces` 里是**原样**文案（`finding:SSRF`、`finding:越权访问`）；
      ② `CHAIN_CAPABILITIES.requires` 里是**手写小写规范事实**（`finding:ssrf`）；
      ③ 调用方给的 `initial_facts` / `goal_facts` 是第三种写法（`finding:ssrf`）。
    此前 `produce_index()` / `_backward()` / `verify_chain()` 各自拿**原样串**做键与
    集合差 ⇒ ②与①永不相等 ⇒ 后向搜索找不到产出方 ⇒ `plan_goal` 永远规划不出
    任何 `chain:*` 步骤（实测 SSRF finding + `access:internal_service` 目标 ⇒
    blocked_reason「无从获得的目标事实: access:internal_service」）。

    归一规则（**只往下压，不改写任何字段的值**）：
      · 去首尾空白；空串丢弃；
      · 一律小写（事实是标识符，不是给人看的文案；报告仍用原样文案）；
      · 仅 `finding:` 前缀做**别名展开**（`finding:SSRF-Redis未授权` 既确立原字样
        小写版，也确立 `finding:ssrf`）—— 这正是旧字符串派发靠 `in` 子串做到的
        那件事的显式版本。

    刻意**不**改写 `Capability.produces` 字段本身：`tests/test_chain_planner.py:91`
    断言原样大小写（`"finding:越权访问" in fc[0].produces`）。归一发生在**比较侧**，
    而非常量侧 —— 这样"证据长什么样"与"怎么比对"两件事互不污染。
    """
    out = set()
    for f in (facts or ()):
        s = str(f or "").strip()
        if not s:
            continue
        low = s.lower()
        out.add(low)
        if not low.startswith("finding:"):
            continue
        tail = low[len("finding:"):]
        for canon, keys in _FINDING_ALIAS_RULES:
            if any(k in tail for k in keys):
                out.add(canon)
    return frozenset(out)


def _expand_facts(facts) -> FrozenSet[str]:
    """事实集 → 规范事实集（**委托 `canonical_facts`**，保留旧名供内部调用）。"""
    return canonical_facts(facts)


def _finding_facts(f) -> Tuple[str, ...]:
    """一个 finding 确立的**原始**事实（与 build_capabilities 第 ③ 路同口径）。"""
    if not isinstance(f, dict):
        return ()
    ftype = str(f.get("type") or f.get("vuln_type") or "").strip()
    facts: List[str] = []
    if ftype:
        facts.append(f"finding:{ftype}")
    url = str(f.get("url") or "")
    if url:
        try:
            from urllib.parse import urlparse

            host = urlparse(url).netloc or ""
            if host:
                facts.append(f"access:{host}")
        except Exception:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
            pass
    return tuple(facts)


def _seed_type_text(f: Any) -> str:
    if not isinstance(f, dict):
        return ""
    return str(f.get("type") or f.get("vuln_type") or "").strip()


def seed_is_usable(f: Any) -> bool:
    """该 finding 能否作为**链式利用的种子**（P0-2，2026-11-05）。

    为什么要有这道闸
    ----------------
    此前 `build_capabilities` 第 ③ 路与 `parse_chain_paths` 的种子构造**无任何过滤**：
    只要是 dict、只要 `type` 非空，就把 `finding:<type>` 当已确立的前置事实。
    后果是「已被判误报的洞」和「疑似型 finding」都能继续往下串链 ——
    在链证明里，前置事实就是**前提**，前提是假的一定会污染后面每一步
    （典型形态：SSRF 误报 ⇒ 链出"内网服务可达"⇒ 再链出"Redis 未授权"）。

    判据（只压不抬，且**复用既有唯一口径** `core/finding_schema`）：
      ① `is_false_positive(f)` 为真 ⇒ 不可用（显式否定信号：误报标记 / refute 裁决 /
         "非漏洞"/"误报"/"幻觉" 的 ai_verdict）；
      ② 「疑似」型（type 含「疑似」或 lower 含 `suspected`）**且**没有任何原生验证信号
         ⇒ 不可用（与 `verification_signals` 的 2026-09-20 事故口径逐字一致：
         措辞不能替代原生信号；有原生信号则可以当种子）；
      ③ 其它情况 ⇒ 可用。

    刻意**不**要求"必须 verified 才可用"：链规划器默认只产出**待复核台账**
    （`chain_planner_auto_report` 默认 False），把候选级 finding 当种子去**规划**
    （而非当结论去**报告**）是产品设计内的行为；一旦要求全 verified，
    攻击链产线在真实扫描里将恒为零产出（等于把规划器关掉）。真正的红线在入账侧，
    即 `line.run_chain_planner_line` 的 proven 闸（P0-1b）。
    """
    if not isinstance(f, dict):
        return False
    if not _seed_type_text(f):
        return False
    try:
        from vulnclaw.core.finding_schema import is_false_positive, verification_signals
    except Exception:  # noqa: BLE001 - When the diameter module is unavailable, treat it as 'available' (not silently cleared due to missing dependencies)
        return True
    try:
        if is_false_positive(f):
            return False
    except Exception:  # noqa: BLE001 - Handle false positives as 'non-false positive' when criteria are abnormal (do not clear the capability map due to criteria fluctuations)
        pass
    _type = _seed_type_text(f)
    if "疑似" in _type or "suspected" in _type.lower():
        try:
            return bool(verification_signals(f))
        except Exception:  # noqa: BLE001 - Handle abnormal signal criteria as 'no native signal' (fail-closed)
            return False
    return True


def _step_pool(capabilities) -> List[Capability]:
    """可作"路径上的一步"的动作集。

    内置链能力 + 调用方能力（同 id 时**调用方优先**，便于覆盖/测试）；
    **必须有前置**：没有前置的动作是"种子"（如 finding 本身），不是链上的一步。
    """
    merged: Dict[str, Capability] = {}
    for c in (capabilities or ()):
        if isinstance(c, Capability):
            merged.setdefault(c.id, c)
    for c in CHAIN_CAPABILITIES:
        merged.setdefault(c.id, c)
    return sorted([c for c in merged.values() if c.requires], key=lambda c: c.id)


def _backing_kind(requires, seed_src: Dict[str, str],
                  prior_steps: Sequence[ChainStep]) -> str:
    """这一步**有没有证据来源**？返回空串 ⇒ 没有 ⇒ **不得进入路径**（astra 硬闸）。

    返回的即证据种类：
      · "finding"      —— 前置事实全部直接来自已确认 finding；
      · "initial_fact" —— 前置事实全部来自调用方给定的初始事实；
      · "chain:<id>"   —— 前置事实由路径上更早的一步（<id>）确立。
    关键点：判断依据是**事实有没有出处**，而不是动作 id 长什么样
    ⇒ "无证据的步不得出现"是结构性保证，不依赖调用方自觉。
    """
    req = _expand_facts(requires)
    if not req:
        return ""
    srcs = {seed_src.get(f, "") for f in req}
    if srcs and "" not in srcs:
        return "|".join(sorted(srcs))
    for prev in prior_steps:
        if req <= (frozenset(seed_src) | _expand_facts(prev.establishes)):
            return f"chain:{prev.capability_id}"
    return ""


def _path_dict(steps: Sequence[ChainStep], finding_index: Optional[int],
               seed_src: Dict[str, str], rejected: Iterable[str]) -> Dict[str, Any]:
    """把一串 ChainStep 组装成路径记录（astra 的要求逐条落到字段上）。"""
    last = steps[-1]
    impact = [f for f in (last.establishes or ())
              if str(f).lower().startswith(_IMPACT_PREFIXES)]
    unbacked = [s.capability_id for s in steps if not s.evidence_kind]
    return {
        "steps": list(steps),
        "goal": last.capability_id,
        "evidence_backed": (not unbacked) and bool(impact),
        "unbacked_steps": unbacked,
        "demonstrated_impact": impact,
        "finding_index": finding_index,
        "path_id": " -> ".join(s.capability_id for s in steps),
        "seed_facts": sorted(seed_src),
        "rejected_steps": sorted(rejected),
    }


def _enumerate_paths(*, pool: Sequence[Capability], seed_src: Dict[str, str],
                     finding_index: Optional[int], max_depth: int) -> List[Dict[str, Any]]:
    """DFS 求**极大**路径：沿 requires→produces 扩展，扩展不动或触顶即产出一条路径。"""
    paths: List[Dict[str, Any]] = []
    rejected: set = set()
    taken: set = set()

    def _walk(steps: List[ChainStep]) -> None:
        if steps and len(steps) >= max_depth:
            paths.append(_path_dict(steps, finding_index, seed_src, rejected - taken))
            return
        if steps and len(paths) >= _MAX_CHAIN_PATHS:
            logger.debug(
                "[Capabilities] 路径数触顶 %d（finding_index=%r），停止扩展；"
                "已产出 %d 条，后续组合被截断"
                % (_MAX_CHAIN_PATHS, finding_index, len(paths)))
            paths.append(_path_dict(steps, finding_index, seed_src, rejected - taken))
            return
        extended = False
        for cap in pool:
            if cap.id in {s.capability_id for s in steps}:
                continue
            kind = _backing_kind(cap.requires, seed_src, steps)
            if not kind:
                rejected.add(cap.id)
                continue
            extended = True
            taken.add(cap.id)
            _walk(steps + [ChainStep(cap.id, establishes=cap.produces,
                                     requires=cap.requires, evidence_kind=kind)])
        if not extended and steps:
            paths.append(_path_dict(steps, finding_index, seed_src, rejected - taken))

    _walk([])
    return paths


def parse_chain_paths(*, capabilities, findings, initial_facts=(), max_depth=4):
    """**替代字符串匹配的通用派发**：从已确认 finding 出发，沿 capabilities 的
    requires→produces 关系做 BFS，产出**有序的依赖路径**（每条路径 = 一串 ChainStep）。

    每条路径保证（astra 第 ⑥ 步的逐字要求）：
      · 每一步都带 establishes（该步确立什么）与 requires（该步需要什么）；
      · **每一步都有证据来源**（前置由某个 finding/initial_fact 或更早的一步满足）
        ⇒ 无证据来源的步**不得出现在路径里**（防"报告严重性上升、影响未演示"）；
      · 深度上限 max_depth（防爆炸），路径数上限 _MAX_CHAIN_PATHS；
      · evidence_backed 还要求**末步产出影响事实**（access:/written:/finding:/role=/token=）。

    返回 [{"steps": [ChainStep...], "goal": str（末步 capability_id）, "evidence_backed": bool,
           "unbacked_steps": [...], "demonstrated_impact": [...], "finding_index": int|None,
           "path_id": str, "seed_facts": [...], "rejected_steps": [...]}]
    **fail-open**：任何异常 return []（绝不抛）。
    """
    try:
        try:
            depth = int(max_depth)
        except (TypeError, ValueError):
            depth = 4
        if depth < 1:
            return []
        pool = _step_pool(capabilities)
        if not pool:
            return []
        base: Dict[str, str] = {f: "initial_fact" for f in _expand_facts(initial_facts)}
        seed_groups: List[Tuple[Optional[int], Dict[str, str]]] = []
        rejected_seeds: List[int] = []
        if base:
            seed_groups.append((None, dict(base)))
        for i, f in enumerate(findings or ()):
            # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
            if not seed_is_usable(f):
                rejected_seeds.append(i)
                continue
            raw = _finding_facts(f)
            if not raw:
                continue
            src = {x: "finding" for x in _expand_facts(raw)}
            src.update(base)
            seed_groups.append((i, src))
        if rejected_seeds:
            logger.debug(
                "[Capabilities] 跳过 %d 个不可用种子（误报/疑似型无原生信号）: %s"
                % (len(rejected_seeds), rejected_seeds))
        if not seed_groups:
            return []
        out: List[Dict[str, Any]] = []
        for idx, src in seed_groups:
            out.extend(_enumerate_paths(pool=pool, seed_src=src,
                                        finding_index=idx, max_depth=depth))
        best: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        for p in out:
            best.setdefault((p.get("finding_index"),
                             tuple(s.capability_id for s in p["steps"])), p)
        return sorted(best.values(),
                      key=lambda p: (p.get("finding_index") if isinstance(
                          p.get("finding_index"), int) else -1, p["path_id"]))
    except Exception as exc:  # noqa: BLE001 - fail-open: Parsing failure never blocks the scan
        logger.debug(f"[Capabilities] 依赖路径解析失败（fail-open 返回空表）: {exc}")
        return []


def path_is_evidence_backed(path) -> bool:
    """astra 的**拒绝判据**：路径里**有步缺乏证据来源**（或末步未演示影响）⇒ False。

    调用方据此**拒绝**该链（不是降低它、是不产出它）。
    任何异常 ⇒ False（拒绝优先：判据自身出错时按"不背证据"处理）。
    """
    try:
        if not isinstance(path, dict):
            return False
        if path.get("evidence_backed") is False:
            return False
        if path.get("unbacked_steps"):
            return False
        if not (path.get("demonstrated_impact") or []):
            return False
        steps = path.get("steps") or []
        if not steps:
            return False
        for s in steps:
            if isinstance(s, dict):
                cid, est = s.get("capability_id"), s.get("establishes")
                req, kind = s.get("requires"), s.get("evidence_kind")
            else:
                cid = getattr(s, "capability_id", "")
                est = getattr(s, "establishes", ())
                req = getattr(s, "requires", ())
                kind = getattr(s, "evidence_kind", "")
            if not cid or not est or not req or not kind:
                return False
        return True
    except Exception:  # noqa: BLE001 - Refuse with 'no evidence' when criteria error occurs (fail-closed)
        return False
