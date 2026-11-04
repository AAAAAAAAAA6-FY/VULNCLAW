# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/v100/planning/capabilities.py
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
    "read_capabilities",
    "produce_index",
    "build_capabilities",
    "parse_chain_paths",
    "path_is_evidence_backed",
]

_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


@dataclass(frozen=True)
class Capability:
    """原子动作。字段全部可哈希 → 计划可比较、可复现。"""

    id: str
    kind: str = "ir_endpoint"           # ir_endpoint | ir_transition | finding
    requires: Tuple[str, ...] = ()
    produces: Tuple[str, ...] = ()
    cost: float = 1.0
    side_effect: bool = False
    method: str = "GET"
    path: str = ""
    source: str = ""
    note: str = ""

    def __post_init__(self):
        # 归一化为「去重 + 排序」的字符串元组 → 计划可比较、可复现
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
        }


def read_capabilities(caps: Iterable[Capability], *, allow_side_effect: bool = False) -> List[Capability]:
    """可用动作集（默认剔除写动作）。排序保证规划确定性。"""
    out = [c for c in (caps or ()) if isinstance(c, Capability)]
    if not allow_side_effect:
        out = [c for c in out if not c.side_effect]
    return sorted(out, key=lambda c: c.id)


def produce_index(caps: Iterable[Capability]) -> Dict[str, List[Capability]]:
    """事实 → 能产出它的动作（后向搜索用）。列表按 id 排序 → 选择顺序确定。"""
    idx: Dict[str, List[Capability]] = {}
    for c in caps or ():
        if not isinstance(c, Capability):
            continue
        for f in c.produces:
            idx.setdefault(f, []).append(c)
    for f in idx:
        idx[f].sort(key=lambda c: c.id)
    return idx


def _path_template(path: str) -> str:
    from vulnclaw.core.business_ir import path_template

    try:
        return path_template(path)
    except Exception:  # noqa: BLE001 - 兜底：模板化失败就用原路径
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

    # ① IR endpoints → 动作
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

    # ② IR transitions → 动作（pre/post 直接映射，语义更精确）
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

    # ③ 已确认 finding → 动作（把"已获得的洞"变成后续链的前置事实）
    for i, f in enumerate(findings or ()):
        if not isinstance(f, dict):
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

    # ④ 2026-10-27 修复：**内置链能力**此前从未进入规划器的动作集。
    #    实测后果：`plan_chains` 只看 ①②③（IR 端点 / IR 迁移 / findings），
    #    `CHAIN_CAPABILITIES`（那 4 条 `chain:*` 能力）**只**在 `_step_pool()` 里被
    #    `parse_chain_paths` 合并 —— 即"依赖路径派发"看得见它们，"后向搜索规划器"
    #    **完全看不见**。于是 `run_chain_planner_line` 规划出的链里**永远不会出现
    #    任何 `chain:*` 步骤**，只能拼出"访问某端点"这类与攻击链无关的序列。
    #    这正是 astra 说的"跑得通但产出与链无关"，也是本仓库第 2 例死分支的成因
    #    （第 1 例是 correlate_findings，已接线）。
    #    并入后：`plan_chains` 才能把 finding → chain:* 步骤串成真正的链。
    #    并入顺序在 extra 之前 ⇒ 调用方可用 extra 覆盖同名 id（同一优先级规则）。
    if include_chain_capabilities:
        caps.extend(CHAIN_CAPABILITIES)

    for c in (extra or ()):
        if isinstance(c, Capability):
            caps.append(c)

    # 去重（同 id 保留先到者）+ 确定性排序
    best: Dict[str, Capability] = {}
    for c in caps:
        best.setdefault(c.id, c)
    return sorted(best.values(), key=lambda c: c.id)

# ==================================================================
# 攻击链依赖路径（astra 路线图第 ⑥ 步：泛化链 + 有界影响评估）
# ==================================================================
# 为什么有这一层：phases_executor._run_chain_router 原先用
# if "ssrf" in ftype / elif any(k in ftype for k in ("upload","上传","lfi","文件包含"))
# 做**字符串匹配**派发 —— 两条特例链被硬编在派发逻辑里：加一条新链就要改那段 if-elif，
# 而且"能不能串起来"与"有没有证据支撑"被混成同一个 if。
# 这里把链泛化成**依赖路径**：每个动作声明 requires（需要什么）→ produces（确立什么），
# parse_chain_paths 从**已确认 finding** 出发沿该关系求有序路径；派发方只按路径**末步**
# 的 capability 选执行器（见 phases_executor._CHAIN_EXECUTORS）。
# ⇒ 加新链 = 登记一条 Capability + 一条映射，**派发逻辑不动**。
#
# astra 逐字要求（roadmap 第 ⑥ 步）与对应实现：
#   ① "Each path must identify what a step establishes and what the next step requires."
#      ⇒ 每一步（ChainStep）都带 establishes（该步确立什么）/ requires（该步需要什么）。
#   ② "Reject a chaining feature that increases reported severity without increasing
#      demonstrated impact."
#      ⇒ (a) **每步都必须有证据来源**：_backing_kind() 为空 ⇒ 该步**不得进入路径**；
#         (b) 路径**末步必须产出已演示影响事实**（access:/written:/finding:/role=/token=），
#             否则 evidence_backed=False；path_is_evidence_backed() 为假 ⇒ 调用方
#             **拒绝该链**（不是降级、是整条不产出）。

#: 视为「已演示影响」的事实前缀（衡量的是**实际拿到什么**，不是"报告里的严重性"）
_IMPACT_PREFIXES: Tuple[str, ...] = ("access:", "written:", "finding:", "role=", "token=")

#: finding 类型 → 规范事实 的**声明式**别名表（(规范事实, 关键字元组)）。
#: 关键字命中 finding 类型（小写子串）⇒ 该 finding 同时确立对应规范事实。
#: 这是**数据表**，不是派发分支：加新链只需在此加一行，不必动任何 if-elif。
#: 注：upload / 上传 / lfi / 文件包含 归一到同一规范事实 —— 对"产物能否被服务端解析执行"
#: 这条依赖路径而言它们是同一个前置（与旧派发口径逐字一致，保证零回归）。
_FINDING_ALIAS_RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("finding:ssrf", ("ssrf", "ssr")),
    ("finding:upload", ("upload", "上传", "lfi", "文件包含")),
)

#: 单次解析最多产出的路径数（防组合爆炸；超限即停止扩展）
_MAX_CHAIN_PATHS = 64

#: 内置**链能力表**：把原先两条特例链表达成通用依赖路径。
#: 加新链 = 在此登记一条（requires → produces，且**末步要产出影响事实**）
#:         + phases_executor._CHAIN_EXECUTORS 登记一条映射。
CHAIN_CAPABILITIES: Tuple[Capability, ...] = (
    # SSRF 前置 → 复测内网地址可达性（确立：能打通内网服务这一事实）
    Capability(
        id="chain:ssrf_reach_intranet", kind="chain",
        requires=("finding:ssrf",), produces=("reach:internal_service",),
        source="chain_router", note="SSRF 前置 → 内网地址可达性复测",
    ),
    # 内网可达 → Redis 未授权 / 内网服务访问权（**影响**：access:internal_service）
    Capability(
        id="chain:ssrf_internal_access", kind="chain",
        requires=("reach:internal_service",),
        produces=("access:internal_service", "finding:ssrf_internal_service"),
        source="chain_router", note="内网可达 → 内网服务/Redis 未授权判定",
    ),
    # 上传/LFI 前置 → 回读上传产物，确认其可达（确立：产物能被访问到）
    Capability(
        id="chain:upload_artifact_reachable", kind="chain",
        requires=("finding:upload",), produces=("reach:uploaded_artifact",),
        source="chain_router", note="上传前置 → 上传产物可达性回读",
    ),
    # 产物可达 → 服务端解析执行（**影响**：access:webshell）
    Capability(
        id="chain:upload_exec_impact", kind="chain",
        requires=("reach:uploaded_artifact",),
        produces=("access:webshell", "finding:upload_exec"),
        source="chain_router", note="产物可达 → 服务端解析执行判定（RCE 影响）",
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
        # 归一化：去重 + 排序 ⇒ 路径可比较、可复现（与 Capability 同口径）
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

    def __repr__(self) -> str:  # pragma: no cover - 仅调试可读性
        return (f"ChainStep({self.capability_id!r}, requires={self.requires!r}, "
                f"establishes={self.establishes!r}, evidence_kind={self.evidence_kind!r})")


def _expand_facts(facts) -> FrozenSet[str]:
    """事实集 → 规范事实集（小写 + finding 别名展开）。

    展开让 finding:SSRF-Redis未授权 既保留原字样、又同时确立 finding:ssrf，
    于是依赖路径不必逐字匹配 finding 文案（旧字符串匹配正是靠 in 子串做到的）。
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
        except Exception:  # noqa: BLE001 - URL 畸形不阻断（该 finding 仍可能只带 finding: 事实）
            pass
    return tuple(facts)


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
        return ""                       # 无前置 ⇒ 它是种子，不是一步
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
        # 判据 = ① 每步都有证据来源 且 ② 末步确实演示了影响
        "evidence_backed": (not unbacked) and bool(impact),
        "unbacked_steps": unbacked,
        "demonstrated_impact": impact,
        "finding_index": finding_index,
        "path_id": " -> ".join(s.capability_id for s in steps),
        "seed_facts": sorted(seed_src),
        # 诊断用：因"缺证据来源"被剪掉的动作（它们**没有**进入路径）
        "rejected_steps": sorted(rejected),
    }


def _enumerate_paths(*, pool: Sequence[Capability], seed_src: Dict[str, str],
                     finding_index: Optional[int], max_depth: int) -> List[Dict[str, Any]]:
    """DFS 求**极大**路径：沿 requires→produces 扩展，扩展不动或触顶即产出一条路径。"""
    paths: List[Dict[str, Any]] = []
    rejected: set = set()
    taken: set = set()

    def _walk(steps: List[ChainStep]) -> None:
        if steps and (len(steps) >= max_depth or len(paths) >= _MAX_CHAIN_PATHS):
            paths.append(_path_dict(steps, finding_index, seed_src, rejected - taken))
            return
        extended = False
        for cap in pool:
            if cap.id in {s.capability_id for s in steps}:
                continue
            kind = _backing_kind(cap.requires, seed_src, steps)
            if not kind:                 # ← 唯一证据闸：无证据来源的步不进路径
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
            depth = 4                   # 坏参数按默认深度，绝不抛
        if depth < 1:
            return []
        pool = _step_pool(capabilities)
        if not pool:
            return []
        base: Dict[str, str] = {f: "initial_fact" for f in _expand_facts(initial_facts)}
        seed_groups: List[Tuple[Optional[int], Dict[str, str]]] = []
        if base:
            seed_groups.append((None, dict(base)))
        for i, f in enumerate(findings or ()):
            raw = _finding_facts(f)
            if not raw:
                continue
            src = {x: "finding" for x in _expand_facts(raw)}
            src.update(base)            # 初始事实的出处按 initial_fact 记账
            seed_groups.append((i, src))
        if not seed_groups:
            return []
        out: List[Dict[str, Any]] = []
        for idx, src in seed_groups:
            out.extend(_enumerate_paths(pool=pool, seed_src=src,
                                        finding_index=idx, max_depth=depth))
        # 去重 + 确定性排序（同 finding 下标、同步骤序列只留一条）
        best: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        for p in out:
            best.setdefault((p.get("finding_index"),
                             tuple(s.capability_id for s in p["steps"])), p)
        return sorted(best.values(),
                      key=lambda p: (p.get("finding_index") if isinstance(
                          p.get("finding_index"), int) else -1, p["path_id"]))
    except Exception as exc:  # noqa: BLE001 - fail-open：解析失败绝不阻断扫描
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
            return False                # 未演示影响 ⇒ 拒绝（astra 逐字要求）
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
    except Exception:  # noqa: BLE001 - 判据出错时按"不背证据"拒绝（fail-closed）
        return False
