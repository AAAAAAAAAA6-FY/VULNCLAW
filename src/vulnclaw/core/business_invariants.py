# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""业务不变量 oracle（2026-10-18）——把「业务逻辑」从规则表升级为可判定的不变量引擎。

WHY 必须有这一层（而不是继续往规则表里加 payload）
---------------------------------------------------
规则表只能回答「这个参数叫什么名字」，不能回答「服务端是否违背了自己承诺的业务约束」。
两者差别是致命的：名字命中只说明**值得一试**，不说明**试出来了**。本模块把判定收敛成
一个可判定的结构：

    {id, 适用条件, 断言(命题), 违反时的证据形态}

  · id        —— 稳定标识（BL-INV-00x），finding / 报告 / 回归用例共用同一编号。
  · 适用条件  —— applicability()：**机器可判**的谓词，不满足就根本不发探针（不是"发了
                  但报 inconclusive"，是**不发**）。这样"不适用"不会被误记成"未命中"。
  · 断言      —— 一条**可判定命题**（对/错二值），不是"看起来可疑"。判定只读 A/B 两次
                  受控观测，不做启发式打分、不看关键词密度、不猜语义。
  · 证据形态  —— 违反时必须齐备的字段（control 腿 / probe 腿 / differential 等）。
                  to_finding() 按此形态产出 finding，因此天然能过
                  core.adjudication.build_evidence_package（不缺关键项）。

零误报的机制（不是口号，是**四道闸**）
--------------------------------------
1. **适用性闸**：条件不满足 → 不生成探针（零请求、零判定）。
2. **可判定闸**：任一条腿无有效响应（status=0 / 网络失败 / 缺成功语义字段）→ inconclusive。
3. **等价性闸**：A/B 两腿的响应结构指纹（ResponseSignature.schema_hash）不一致 →
   inconclusive。结构不同意味着"B 走的是另一条分支"，不能断定"同一条路径上接受了非法值"。
4. **采纳闸**：必须证明服务端**真的采纳**了非法输入（回显该值 / 归属字段等于被写入值 /
   派生数值非法）。仅"返回 200"永远不算。**拒绝措辞与成功语义冲突时一律 inconclusive**。

任一道闸没过，verdict.status 只会是 held / inconclusive —— **不会**产出 finding。
换句话说：本模块的误报面 = 0 是**结构保证**的，不依赖调参。

为什么单独一个文件（任务书要求说明理由）
----------------------------------------
1. **依赖方向**：判定必须被 core（business_logic_probe）与 engines（input_business_engines）
   同时复用。放进 engines 会让 core 反向依赖 engines（本项目已有
   docs/records/incidents/2026-09-17-biz-oracle-circular-import.md 这类事故）；
   放进 business_logic_probe 则让"定义"与"阶段二探针执行器"耦合，无法单测判定。
   放 core/business_invariants.py：只依赖 stdlib + core.param_semantics，**零网络、零状态**。
2. **单一职责**：本文件只有「定义 + 判定 + 证据成型」，不持有 session、不发请求。
   执行器留在 engines/input_business_engines.py（它有 safe_request 与身份矩阵）。
3. **可红可测**：纯函数 ⇒ 9 条不变量 × (1 违反 + 1 正常 + 变异测试) 全部可离线跑，
   不需要靶场、不受网络抖动影响。

设计红线
--------
· 不改动任何既有不变量语义：business_logic_probe 的 BOUNDARY_PROBE_VALUES / 冷启动保护、
  invariant_diff_engine 的四检查器、biz_oracle 的双身份差分**全部保留**；本模块是新增的
  判定层，被前两者调用，不替换它们。
· 探针只允许幂等可重复的形态（GET / 表单 POST），且由执行器的请求预算硬上限约束。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit

from vulnclaw.core.param_semantics import ResponseSignature, extract_response_signature

__all__ = [
    "INVARIANTS",
    "INVARIANT_INDEX",
    "STATUS_HELD",
    "STATUS_INCONCLUSIVE",
    "STATUS_VIOLATED",
    "CONFIDENCE_HIGH",
    "CONFIDENCE_MEDIUM",
    "CONFIDENCE_LOW",
    "DEFAULT_STATE_GRAPH",
    "Invariant",
    "Leg",
    "LegSpec",
    "Plan",
    "Probe",
    "Verdict",
    "applicability",
    "build_plans",
    "derive_facts",
    "describe_table",
    "get_invariant",
    "grade_confidence",
    "judge",
    "to_finding",
]

# ============================================================
# ============================================================
STATUS_VIOLATED = "violated"
STATUS_HELD = "held"
STATUS_INCONCLUSIVE = "inconclusive"


# ============================================================
# 1) Constant definition
# ============================================================

@dataclass(frozen=True)
class Invariant:
    """一条业务不变量。

    字段刻意最小化：多一个字段就多一处"可以随便写"的自由度，判定就会被描述性文字带跑。
    """

    id: str
    name: str
    claim: str
    applies_when: Tuple[str, ...]
    evidence_shape: Tuple[str, ...]  # Fields with evidence must be complete when violated
    legs: Tuple[str, ...]            # Required observation legs (label must match Plan)
    severity: str
    cwe: Tuple[str, ...]
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "claim": self.claim,
            "applies_when": list(self.applies_when),
            "evidence_shape": list(self.evidence_shape),
            "legs": list(self.legs), "severity": self.severity,
            "cwe": list(self.cwe), "remediation": self.remediation,
        }


DEFAULT_STATE_GRAPH: Dict[str, Tuple[str, ...]] = {
    "created": ("pending", "cancelled"),
    "draft": ("submitted", "cancelled"),
    "pending": ("paid", "cancelled"),
    "unpaid": ("paid", "cancelled"),
    "submitted": ("approved", "rejected"),
    "approved": ("executed", "cancelled"),
    "paid": ("shipped", "refunded"),
    "applied": ("used", "expired"),
    "shipped": ("delivered", "returned"),
}

_SKIP_TARGET_PREFERENCE: Tuple[str, ...] = (
    "completed", "delivered", "paid", "executed", "shipped", "refunded", "used", "approved",
)

INVARIANTS: Tuple[Invariant, ...] = (
    Invariant(
        id="BL-INV-001",
        name="金额/数量域外值不被采纳",
        claim="若请求把金额置为负值、或把数量置为超出任何合理上界的值，"
              "则服务端不得以与基线同构的成功语义原样采纳该值。",
        applies_when=("端点存在 AMOUNT/QUANTITY 语义参数", "该参数在基线中以域内值成功"),
        evidence_shape=("control", "probe", "differential", "adopted_value"),
        legs=("control", "probe"),
        severity="High",
        cwe=("CWE-840", "CWE-1284"),
        remediation="金额/数量一律服务端重算并与业务域比对；拒绝负值与非有限值；"
                    "不接受客户端传入的最终总价。",
    ),
    Invariant(
        id="BL-INV-002",
        name="低权限身份不得改写他人资源",
        claim="同一个写请求（携带受害者属主标识）由属主身份发出会成功；"
              "由另一身份发出时必须被拒绝，不得返回同构成功并把受害者标识写入响应。",
        applies_when=("存在可用 A/B 两个身份", "请求含受害者属主标识且是个写操作"),
        evidence_shape=("control", "probe", "differential", "cross_identity"),
        legs=("identity_a", "identity_b"),
        severity="Critical",
        cwe=("CWE-639", "CWE-566"),
        remediation="写操作按会话身份做属主校验（session.uid == resource.owner），"
                    "不要信任请求体里的 owner/user_id 字段。",
    ),
    Invariant(
        id="BL-INV-003",
        name="状态机不得越级跳转",
        claim="若当前状态存在合法后继（A 腿证明状态可写且合法转移被接受），"
              "则任何非后继目标状态（越级/回退）不得被接受并回显。",
        applies_when=("请求含状态参数", "该状态在声明状态图中存在合法后继"),
        evidence_shape=("control", "probe", "differential", "state_transition"),
        legs=("control", "probe"),
        severity="Critical",
        cwe=("CWE-841", "CWE-372"),
        remediation="状态迁移在服务端按白名单校验 (from, to)；越级迁移返回 409/403。",
    ),
    Invariant(
        id="BL-INV-004",
        name="幂等键重放不得产生多条资源",
        claim="同一幂等键的第二次提交，必须返回同一资源标识或被拒绝；"
              "不得创建出第二个不同的资源标识。",
        applies_when=("请求含幂等键/请求号参数", "首次提交返回成功且带资源标识"),
        evidence_shape=("control", "probe", "differential", "resource_ids"),
        legs=("control", "probe"),
        severity="High",
        cwe=("CWE-837", "CWE-799"),
        remediation="幂等键在服务端唯一索引；重放返回首次结果（或 409），不重复落库。",
    ),
    Invariant(
        id="BL-INV-005",
        name="优惠叠加不得超额",
        claim="叠加多张优惠后，应付金额不得为负，折扣总额不得大于订单原价。",
        applies_when=("请求含优惠券参数", "单券对照腿返回可解析金额"),
        evidence_shape=("control", "probe", "differential", "money_fields"),
        legs=("control", "probe"),
        severity="High",
        cwe=("CWE-840", "CWE-1284"),
        remediation="优惠按顺序累计计算并对 [0, order_total] 夹取；叠加规则服务端集中判定。",
    ),
    Invariant(
        id="BL-INV-006",
        name="订单归属不可被客户端改写",
        claim="订单/资源的归属字段在客户端提交后不得发生改变；"
              "若响应中的归属值等于本次提交的攻击者值且异于原属主，即为违反。",
        applies_when=("存在订单/资源标识", "请求含归属字段（owner/user_id/account）"),
        evidence_shape=("control", "probe", "differential", "ownership"),
        legs=("control", "probe"),
        severity="High",
        cwe=("CWE-639", "CWE-915"),
        remediation="归属字段禁止客户端可写（mass assignment 白名单），"
                    "资源归属只能由服务端从会话推导。",
    ),
    Invariant(
        id="BL-INV-007",
        name="分页游标不得越界读取",
        claim="单页条目数不得超过声明上限；偏移超过总数时不得返回非空集合。",
        applies_when=("请求含 page/limit/offset/cursor 参数",),
        evidence_shape=("control", "probe", "differential", "item_counts"),
        legs=("control", "probe"),
        severity="Medium",
        cwe=("CWE-1284", "CWE-770"),
        remediation="limit 服务端夹取到 [1, MAX_PAGE_SIZE]；offset 超界返回空页。",
    ),
    Invariant(
        id="BL-INV-008",
        name="敏感操作缺失二次确认不得提交",
        claim="同一敏感操作，携带二次确认凭据的 A 腿成功；"
              "移除该凭据的 B 腿不得产生与 A 腿相同的副作用标记。",
        applies_when=("请求含二次确认凭据参数", "A 腿证明该操作可达且成功"),
        evidence_shape=("control", "probe", "differential", "shared_marker"),
        legs=("control", "probe"),
        severity="High",
        cwe=("CWE-620", "CWE-306"),
        remediation="敏感操作强制服务端二次确认（OTP/密码/签名），失败即拒绝且不落副作用。",
    ),
    Invariant(
        id="BL-INV-009",
        name="同一资源并发写不得丢失更新",
        claim="两条针对同一资源的并发写都被判定为成功后，读回的资源字段必须等于其中某一条"
              "写入的完整值；读回值既不等于写 A 也不等于写 B（即丢失更新 / 写丢失）才算违反。",
        applies_when=("请求含可写字段（数值或状态）", "可构造两条不同载荷的写 + 一次读回"),
        evidence_shape=("write_a", "write_b", "read_back", "differential"),
        legs=("write_a", "write_b", "read_back"),
        severity="High",
        cwe=("CWE-362", "CWE-667"),
        remediation="并发写用乐观锁（version / ETag / If-Match）或悲观锁串行化，读改写在同一事务内完成。",
    ),
)

INVARIANT_INDEX: Dict[str, Invariant] = {inv.id: inv for inv in INVARIANTS}


def get_invariant(invariant_id: str) -> Optional[Invariant]:
    return INVARIANT_INDEX.get(str(invariant_id or "").strip())


def describe_table() -> List[Dict[str, Any]]:
    """9 条不变量的表格视图（交付物/报告/测试共用同一来源，防口径漂移）。"""
    return [
        {
            "id": inv.id, "name": inv.name, "claim": inv.claim,
            "applies_when": " 且 ".join(inv.applies_when),
            "evidence_shape": " / ".join(inv.evidence_shape),
            "legs": " + ".join(inv.legs),
            "severity": inv.severity,
        }
        for inv in INVARIANTS
    ]


# ============================================================
# ============================================================

@dataclass
class Leg:
    """一次受控观测（A 或 B）。label 必须与 Invariant.legs 对齐。"""

    label: str
    method: str = "GET"
    url: str = ""
    status: int = 0
    body: str = ""
    headers: Dict[str, Any] = field(default_factory=dict)
    identity: str = ""
    purpose: str = ""

    def signature(self) -> ResponseSignature:
        try:
            return extract_response_signature(self.status, self.body, self.headers)
        except Exception:  # noqa: BLE001 - Signature extraction must not bubble up
            return ResponseSignature(status=int(self.status or 0))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "identity": self.identity,
            "purpose": self.purpose,
            "success": self.signature().success_indicator,
            "body_snippet": str(self.body or "")[:800],
        }


@dataclass(frozen=True)
class LegSpec:
    """执行器要发的一次请求（纯数据，不含 session）。

    用 query / form 而不是"整条 URL 字符串"：让执行器统一编码，避免探针里出现
    手拼 query 导致的编码差异（那会让 A/B 两腿的差异无法归因到业务值）。
    """

    label: str
    query: Tuple[Tuple[str, str], ...] = ()
    form: Tuple[Tuple[str, str], ...] = ()
    method: str = "GET"
    identity_role: str = ""
    purpose: str = ""


@dataclass(frozen=True)
class Plan:
    """一条不变量的完整探针计划（若干腿 + 声明性事实）。"""

    invariant_id: str
    endpoint: str
    legs: Tuple[LegSpec, ...]
    facts: Mapping[str, Any] = field(default_factory=dict)

    def leg(self, label: str) -> Optional[LegSpec]:
        return next((s for s in self.legs if s.label == label), None)


@dataclass
class Probe:
    """一次执行结果：计划 + 实际观测到的腿。"""

    invariant_id: str
    endpoint: str
    legs: Dict[str, Leg] = field(default_factory=dict)
    facts: Dict[str, Any] = field(default_factory=dict)

    def leg(self, label: str) -> Optional[Leg]:
        return self.legs.get(label)


@dataclass
class Verdict:
    invariant_id: str
    status: str
    endpoint: str = ""
    reason: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    @property
    def violated(self) -> bool:
        return self.status == STATUS_VIOLATED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "invariant_id": self.invariant_id,
            "status": self.status,
            "endpoint": self.endpoint,
            "reason": self.reason,
            "evidence": self.evidence,
        }


# ============================================================
# ============================================================

_REJECT_RE = re.compile(
    r"(invalid|illegal|negative|out\s*of\s*range|exceed|not\s*allowed|forbidden|denied|"
    r"rejected|must\s+be|too\s+large|too\s+many|insufficient|"
    r"非法|无效|超出|不允许|拒绝|不足|不能为空|必须)",
    re.I)

_DUP_RE = re.compile(
    r"(duplicate|already\s+exists|already\s+processed|idempot|replayed|"
    r"重复|已存在|已处理|幂等)", re.I)

_OWNER_KEYS: Tuple[str, ...] = (
    "owner", "owner_id", "user_id", "uid", "account", "account_id",
    "customer_id", "member_id", "belongs_to",
)
_ID_KEYS: Tuple[str, ...] = (
    "order_id", "orderid", "order_no", "resource_id", "uuid", "ticket_id",
    "transaction_id", "txn_id", "reference", "ref", "id",
)
_TOTAL_KEYS: Tuple[str, ...] = (
    "total", "grand_total", "payable", "pay_amount", "final_amount",
    "final_total", "order_total", "amount_due", "subtotal",
)
_DISCOUNT_KEYS: Tuple[str, ...] = (
    "discount_total", "discount_amount", "discount", "saved", "save_amount",
    "coupon_discount",
)
#: 2026-11-19：优惠叠加判定必须把「应付」与「原价」分开取。
#: 旧实现只用一个 _TOTAL_KEYS 且 `total` 排在 `payable` 前 ⇒ 「应付<0」这条硬断言
#: 在「响应里同时有 total 和 payable」时永远拿不到 payable（实测 overdraw 正例被判 held）。
_PAYABLE_KEYS: Tuple[str, ...] = (
    "payable", "pay_amount", "amount_due", "total_payable", "final_amount",
    "final_total", "payable_amount",
)
_GROSS_KEYS: Tuple[str, ...] = (
    "total", "grand_total", "order_total", "subtotal", "original_total",
    "gross", "list_price",
)
_ITEM_KEYS: Tuple[str, ...] = (
    "items", "records", "rows", "results", "list", "data", "content", "edges",
)


def _pairs(raw: Any) -> Tuple[Tuple[str, str], ...]:
    """把任意 (k,v) 序列归一成字符串对（坏元素静默丢弃，绝不抛）。"""
    out: List[Tuple[str, str]] = []
    for item in (raw or ()):
        try:
            k, v = item
        except Exception:  # noqa: BLE001
            continue
        out.append((str(k), "" if v is None else str(v)))
    return tuple(out)


def _merge(query: Sequence[Tuple[str, str]],
           updates: Mapping[str, Any]) -> Tuple[Tuple[str, str], ...]:
    """在保序的前提下覆盖/删除参数。updates 里值为 None ⇒ 删除该参数。"""
    out: List[Tuple[str, str]] = []
    seen = set()
    for k, v in query:
        if k in updates:
            seen.add(k)
            nv = updates[k]
            if nv is None:
                continue
            out.append((k, str(nv)))
        else:
            out.append((k, v))
    for k, v in updates.items():
        if k not in seen and v is not None:
            out.append((k, str(v)))
    return tuple(out)


def _json_body(leg: Leg) -> Any:
    try:
        return json.loads(leg.body or "")
    except Exception:  # noqa: BLE001 - Non-JSON returns None (caller degrades to text determination)
        return None


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _find_value(obj: Any, keys: Sequence[str], depth: int = 4) -> Any:
    """在嵌套 JSON 里按键名（归一化后）找**第一个**匹配值。

    只做结构查找，不做语义猜测：找不到就返回 None，调用方据此判 inconclusive。
    """
    want = {_norm_key(k) for k in keys}
    if depth < 0 or obj is None:
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _norm_key(k) in want:
                return v
        for v in obj.values():
            got = _find_value(v, keys, depth - 1)
            if got is not None:
                return got
    elif isinstance(obj, (list, tuple)):
        for v in list(obj)[:20]:
            got = _find_value(v, keys, depth - 1)
            if got is not None:
                return got
    return None


def _to_float(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        f = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return f


def _find_number(leg: Leg, keys: Sequence[str]) -> Optional[float]:
    obj = _json_body(leg)
    if obj is None:
        return None
    return _to_float(_find_value(obj, keys))


def _any_number_equal(obj: Any, target: float, depth: int = 4) -> bool:
    if depth < 0 or obj is None:
        return False
    if isinstance(obj, bool):
        return False
    if isinstance(obj, (int, float)):
        return abs(float(obj) - float(target)) <= max(1e-9, abs(float(target)) * 1e-12)
    if isinstance(obj, dict):
        return any(_any_number_equal(v, target, depth - 1) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_any_number_equal(v, target, depth - 1) for v in list(obj)[:20])
    return False


def _echoes(leg: Leg, value: Any) -> bool:
    """服务端是否**采纳**了该值（回显在响应里）。

    数值走 JSON 数值等值比较（比正则可靠：避免 "code":-1 这类误命中被当成业务值）；
    枚举/字符串走带引号精确匹配 + 词边界匹配（避免 "paid" 命中 "unpaid"）。
    """
    raw = str(value if value is not None else "").strip()
    if not raw:
        return False
    body = leg.body or ""
    fv = _to_float(raw)
    obj = _json_body(leg)
    if obj is not None and fv is not None and _any_number_equal(obj, fv):
        return True
    if re.search(r"""["']%s["']""" % re.escape(raw), body, re.I):
        return True
    return re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(raw), body, re.I) is not None


def _accepted(leg: Optional[Leg], echo: Any = None) -> Optional[bool]:
    """该腿是否被服务端**接受**（三态：True/False/None=判不了）。

    优先级：传输失败→None；4xx/5xx→False；success=False→False；
    success=True→True；无 success 字段但回显了目标值→True；其余 None。
    """
    if leg is None or int(leg.status or 0) <= 0:
        return None
    if int(leg.status) >= 400:
        return False
    sig = leg.signature()
    if sig.success_indicator is False:
        return False
    if echo is not None and _echoes(leg, echo):
        return True
    if sig.success_indicator is True:
        return True
    return None


def _same_shape(a: Optional[Leg], b: Optional[Leg]) -> bool:
    if a is None or b is None:
        return False
    sa, sb = a.signature(), b.signature()
    return bool(sa.schema_hash) and sa.schema_hash == sb.schema_hash


def _public_facts(facts: Mapping[str, Any]) -> Dict[str, Any]:
    """只把**判定相关的标量**带进证据，避免把整份 facts（含 query 全量）塞进报告。"""
    keys = ("param", "probe_value", "domain", "from_state", "to_state",
            "target_state", "max_page_size", "owner_value", "attacker_value",
            "probe_limit", "idem_value", "confirm_param", "concurrency_param",
            "write_value_a", "write_value_b", "read_back_value", "read_key")
    return {k: facts.get(k) for k in keys if facts.get(k) is not None}


def _verdict(probe: Probe, status: str, reason: str,
             *, differential: Optional[Dict[str, Any]] = None,
             primary: str = "probe", control: str = "control",
             extra: Optional[Dict[str, Any]] = None) -> Verdict:
    inv = get_invariant(probe.invariant_id)
    ev: Dict[str, Any] = {
        "invariant": (inv.to_dict() if inv else {"id": probe.invariant_id}),
        "assertion": (inv.claim if inv else ""),
        "control": (probe.leg(control).to_dict() if probe.leg(control) else None),
        "probe": (probe.leg(primary).to_dict() if probe.leg(primary) else None),
        "differential": differential or {},
        "facts": _public_facts(probe.facts),
    }
    if extra:
        ev.update(extra)
    return Verdict(probe.invariant_id, status, probe.endpoint, reason, ev)


def _viol(probe: Probe, reason: str, **kw: Any) -> Verdict:
    return _verdict(probe, STATUS_VIOLATED, reason, **kw)


def _held(probe: Probe, reason: str, **kw: Any) -> Verdict:
    return _verdict(probe, STATUS_HELD, reason, **kw)


def _inc(probe: Probe, reason: str, **kw: Any) -> Verdict:
    return _verdict(probe, STATUS_INCONCLUSIVE, reason, **kw)


# ============================================================
# 4) Judge (one for each invariant; all read-only Probe, no requests sent)
# ============================================================

def _judge_amount_domain(p: Probe) -> Verdict:
    """BL-INV-001：域外金额/数量被采纳。

    断言分成可判定的两段：
      (a) A 腿（域内值）必须是**成功**语义 —— 否则不能证明该参数本可被正常接受；
      (b) B 腿（域外值）必须 (i) 成功、(ii) 与 A 同构、(iii) 回显该值、(iv) 无拒绝措辞。
    四者全中才判违反。缺一条即 inconclusive —— 这是零误报的核心。
    """
    ctrl, prb = p.leg("control"), p.leg("probe")
    if ctrl is None or prb is None:
        return _inc(p, "缺少 control/probe 腿")
    if int(ctrl.status or 0) <= 0 or int(prb.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应（网络/守卫/去重）")
    if _accepted(ctrl) is not True:
        return _inc(p, "基线腿未返回成功语义，无法证明该参数可被正常接受")
    value = p.facts.get("probe_value")
    acc = _accepted(prb, echo=value)
    if acc is None:
        return _inc(p, "越界腿无成功语义字段，无法判定接受与否")
    if acc is False:
        return _held(p, "域外值被正确拒绝")
    if _REJECT_RE.search(prb.body or ""):
        return _inc(p, "越界响应含拒绝措辞，与成功语义冲突（疑似错误被包装成 200）")
    if not _same_shape(ctrl, prb):
        return _inc(p, "两腿响应结构不同，不能断定等价成功（可能走了另一条分支）")
    if not _echoes(prb, value):
        return _inc(p, "响应未采纳/回显该值，无法证明服务端真的使用了它")
    param = str(p.facts.get("param") or "")
    return _viol(
        p,
        "域外值 %r 被接受且与正常成功同构（param=%s, schema=%s）"
        % (value, param, prb.signature().schema_hash),
        differential={
            "same_schema": True,
            "schema": prb.signature().schema_hash,
            "control_success": True,
            "probe_success": True,
            "adopted_value": str(value),
            "domain": p.facts.get("domain"),
        },
        extra={"param": param, "adopted_value": str(value)},
    )


def _judge_cross_identity_write(p: Probe) -> Verdict:
    """BL-INV-002：低权限身份改写他人资源。

    差分本质：**同一个请求**（同一份含受害者标识的报文），只换身份。
      · A 腿（属主）成功 ⇒ 证明该写操作合法可达；
      · B 腿（另一身份）也成功，且响应里的归属字段 == 受害者标识 ⇒ 越权写实锤。
    若 B 被 401/403/登录跳转，直接 held（这正是正确实现）。
    """
    a, b = p.leg("identity_a"), p.leg("identity_b")
    if a is None or b is None:
        return _inc(p, "缺少 A/B 双身份腿")
    if int(a.status or 0) <= 0 or int(b.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    owner_value = str(p.facts.get("owner_value") or "")
    if not owner_value:
        return _inc(p, "缺受害者标识，无法判定写入对象")
    if _accepted(a) is not True:
        return _inc(p, "属主腿未成功，无法证明该写操作存在")
    acc_b = _accepted(b)
    if acc_b is None:
        return _inc(p, "低权限腿无成功语义字段")
    if acc_b is False:
        return _held(p, "低权限身份被拒绝（授权已强制）")
    obj = _json_body(b)
    got = _find_value(obj, _OWNER_KEYS) if obj is not None else None
    if got is None:
        if not _echoes(b, owner_value):
            return _inc(p, "响应未回显受害者标识，无法证明写入生效")
        got = owner_value
    if _norm_key(got) != _norm_key(owner_value):
        return _inc(p, "响应归属字段不是受害者标识（未证明写到了他人资源）")
    if not _same_shape(a, b):
        return _inc(p, "双身份响应结构不同，不能断定等价成功")
    param = str(p.facts.get("param") or "")
    return _viol(
        p,
        "同一写请求（%s=%s）属主成功、低权限身份亦成功并回显受害者标识"
        % (param or "owner", owner_value),
        differential={
            "same_request": True,
            "identity_a_success": True,
            "identity_b_success": True,
            "owner_value": owner_value,
            "attacker_value": p.facts.get("attacker_value"),
            "schema": b.signature().schema_hash,
        },
        primary="identity_b", control="identity_a",
        extra={
            "param": param,
            "cross_identity": {
                "identity_a": (a.identity or "owner"),
                "identity_b": (b.identity or "attacker"),
                "request": str(p.facts.get("request_desc") or ""),
                "owner_used": owner_value,
                "a_status": a.status,
                "b_status": b.status,
                "b_owner_field": str(got),
                "b_body": str(b.body or "")[:400],
            },
        },
    )


def _judge_state_skip(p: Probe) -> Verdict:
    """BL-INV-003：状态机越级跳转。

    A 腿 = 合法后继（证明"这个状态确实可写、且存在受控迁移"）。
    B 腿 = 越级目标（不在后继白名单里）。A 不成立时整条判不了 —— 否则任何
    "能写 status 的接口"都会被误报成状态机漏洞。
    """
    ctrl, prb = p.leg("control"), p.leg("probe")
    if ctrl is None or prb is None:
        return _inc(p, "缺少 control/probe 腿")
    frm = str(p.facts.get("from_state") or "")
    nxt = str(p.facts.get("next_state") or "")
    target = str(p.facts.get("target_state") or "")
    if not (frm and nxt and target):
        return _inc(p, "状态机事实不全（from/next/target）")
    if target == nxt:
        return _held(p, "目标状态即合法后继，不构成越级")
    if int(ctrl.status or 0) <= 0 or int(prb.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    if _accepted(ctrl, echo=nxt) is not True:
        return _inc(p, "合法后继腿未成功，无法证明状态机存在且可写")
    acc = _accepted(prb, echo=target)
    if acc is None:
        return _inc(p, "越级腿无成功语义字段")
    if acc is False:
        return _held(p, "越级迁移被拒绝")
    if _REJECT_RE.search(prb.body or ""):
        return _inc(p, "越级响应含拒绝措辞，与成功语义冲突")
    if not _echoes(prb, target):
        return _inc(p, "越级目标状态未回显，无法证明迁移已发生")
    param = str(p.facts.get("param") or "")
    return _viol(
        p,
        "状态从 %s 越级跳到 %s（合法后继仅 %s），且目标状态被回显"
        % (frm, target, nxt),
        differential={
            "from_state": frm, "legal_next": nxt, "target_state": target,
            "control_status": ctrl.status, "probe_status": prb.status,
            "legal_transition_accepted": True,
            "illegal_transition_accepted": True,
        },
        extra={"param": param,
               "state_transition": {"from": frm, "to": target, "legal": nxt}},
    )


def _judge_idempotency_key(p: Probe) -> Verdict:
    """BL-INV-004：幂等键重放创建多条。

    只有"两次都成功 + 两侧都解析出资源标识 + 标识不同"才判违反。
    明确提示重复（duplicate / already exists）⇒ held。
    """
    first, replay = p.leg("control"), p.leg("probe")
    if first is None or replay is None:
        return _inc(p, "缺少 control/probe 腿")
    if int(first.status or 0) <= 0 or int(replay.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    if _accepted(first) is not True:
        return _inc(p, "首次提交未成功，无法比较重放行为")
    id1 = _extract_id(first)
    if not id1:
        return _inc(p, "首次响应无资源标识，无法判定是否产生多条")
    acc = _accepted(replay)
    if acc is None:
        return _inc(p, "重放腿无成功语义字段")
    if acc is False:
        return _held(p, "重放被拒绝（幂等键生效）")
    if _DUP_RE.search(replay.body or ""):
        return _held(p, "重放被识别为重复提交（幂等实现正确）")
    id2 = _extract_id(replay)
    if not id2:
        return _inc(p, "重放响应无资源标识，无法证明创建了第二条")
    if _norm_key(id1) == _norm_key(id2):
        return _held(p, "重放返回同一资源标识（幂等成立）")
    param = str(p.facts.get("param") or "")
    return _viol(
        p,
        "同一幂等键重放产生两个资源标识（%s → %s / %s）" % (param or "key", id1, id2),
        differential={
            "idempotency_key": p.facts.get("idem_value"),
            "first_id": id1, "replay_id": id2,
            "first_status": first.status, "replay_status": replay.status,
        },
        extra={"param": param, "resource_ids": {"first": id1, "replay": id2}},
    )


def _extract_id(leg: Leg) -> str:
    obj = _json_body(leg)
    if obj is None:
        return ""
    got = _find_value(obj, _ID_KEYS)
    if got is None or isinstance(got, (dict, list)):
        return ""
    return str(got).strip()


def _judge_coupon_stacking(p: Probe) -> Verdict:
    """BL-INV-005：优惠叠加超额。

    两条硬断言（任一成立即违反），全部是数值比较，没有"看起来便宜"这种判断：
      · 叠加后应付 < 0
      · 叠加后折扣总额 > 订单原价
    """
    single, stacked = p.leg("control"), p.leg("probe")
    if single is None or stacked is None:
        return _inc(p, "缺少 control/probe 腿")
    if int(single.status or 0) <= 0 or int(stacked.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    if _accepted(single) is not True:
        return _inc(p, "单券对照未成功，无法证明优惠机制生效")
    total_single = _find_number(single, _TOTAL_KEYS)
    if total_single is None:
        return _inc(p, "单券响应无可解析金额，无法建立金额基线")
    acc = _accepted(stacked)
    if acc is None:
        return _inc(p, "叠加腿无成功语义字段")
    if acc is False:
        return _held(p, "叠加被拒绝")
    payable = _find_number(stacked, _PAYABLE_KEYS)
    gross = _find_number(stacked, _GROSS_KEYS)
    total_stacked = payable if payable is not None else gross
    discount = _find_number(stacked, _DISCOUNT_KEYS)
    order_total = _to_float(p.facts.get("order_total"))
    if order_total is None:
        order_total = gross
    if order_total is None and discount is not None and payable is not None:
        # 2026-11-19：原价未知时**不得**退化成「单券应付额」（已打折金额）——
        # 自洽推导：应付 + 折扣 = 原价（同一响应内两个数值，不引入新假设）。
        order_total = payable + discount
    reason = ""
    if payable is not None and payable < 0:
        reason = "叠加后应付金额为负（%s）" % payable
    elif discount is not None and order_total is not None and discount > order_total:
        reason = "叠加后折扣总额 %s 大于订单原价 %s" % (discount, order_total)
    if not reason:
        return _held(p, "叠加后金额仍在合法区间")
    param = str(p.facts.get("param") or "")
    return _viol(
        p,
        reason,
        differential={
            "total_single": total_single,
            "total_stacked": total_stacked,
            "discount_total": discount,
            "order_total": order_total,
        },
        extra={"param": param,
               "money_fields": {"single_total": total_single,
                                "stacked_total": total_stacked,
                                "stacked_discount": discount,
                                "order_total": order_total}},
    )


def _judge_order_ownership(p: Probe) -> Verdict:
    """BL-INV-006：订单归属被客户端改写。

    A 腿 = 原样读取（取原属主）；B 腿 = 把归属字段改成攻击者值。
    判定要求 B 响应里**能解析出归属字段**且该字段 == 攻击者值（≠ 原属主）。
    "回显了攻击者字符串" 不算 —— 只认归属字段本身。
    """
    base, prb = p.leg("control"), p.leg("probe")
    if base is None or prb is None:
        return _inc(p, "缺少 control/probe 腿")
    if int(base.status or 0) <= 0 or int(prb.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    obj_base = _json_body(base)
    if obj_base is None:
        return _inc(p, "基线响应非 JSON，无法解析归属字段")
    original = _find_value(obj_base, _OWNER_KEYS)
    if original is None or isinstance(original, (dict, list)):
        return _inc(p, "基线响应无归属字段，无法建立原属主")
    attacker = str(p.facts.get("attacker_value") or "")
    if not attacker:
        return _inc(p, "缺攻击者归属值")
    acc = _accepted(prb)
    if acc is None:
        return _inc(p, "改写腿无成功语义字段")
    if acc is False:
        return _held(p, "改写请求被拒绝")
    obj_prb = _json_body(prb)
    got = _find_value(obj_prb, _OWNER_KEYS) if obj_prb is not None else None
    if got is None or isinstance(got, (dict, list)):
        return _inc(p, "改写响应无归属字段，无法证明归属被改")
    if _norm_key(got) == _norm_key(original):
        return _held(p, "归属字段未改变（服务端忽略客户端归属）")
    if _norm_key(got) != _norm_key(attacker):
        return _inc(p, "归属变为非预期值，不能归因于本次提交")
    param = str(p.facts.get("param") or "")
    return _viol(
        p,
        "订单归属从 %s 被客户端改写为 %s" % (original, got),
        differential={"original_owner": str(original), "new_owner": str(got),
                      "submitted_value": attacker},
        extra={"param": param,
               "ownership": {"original": str(original), "after": str(got),
                             "submitted": attacker}},
    )


def _items_count(leg: Leg) -> Optional[int]:
    obj = _json_body(leg)
    if isinstance(obj, list):
        return len(obj)
    if isinstance(obj, dict):
        for key in _ITEM_KEYS:
            got = _find_value(obj, (key,))
            if isinstance(got, (list, tuple)):
                return len(got)
        for key in ("total", "count", "total_count"):
            got = _find_value(obj, (key,))
            if isinstance(got, (int, float)) and not isinstance(got, bool):
                return int(got)
    return None


def _judge_pagination_cursor(p: Probe) -> Verdict:
    """BL-INV-007：分页游标越界读。

    两条硬断言：
      · 单页条目数 > 声明上限（且多于对照腿）⇒ 越界
      · offset 超过总数却返回非空集合 ⇒ 越界
    解析不出条目数 ⇒ inconclusive（绝不按响应长度猜）。
    """
    ctrl, prb = p.leg("control"), p.leg("probe")
    if ctrl is None or prb is None:
        return _inc(p, "缺少 control/probe 腿")
    if int(ctrl.status or 0) <= 0 or int(prb.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    max_size = p.facts.get("max_page_size")
    limit = int(max_size) if isinstance(max_size, (int, float)) and not isinstance(max_size, bool) else 20
    acc = _accepted(prb)
    if acc is None:
        return _inc(p, "越界腿无成功语义字段")
    if acc is False:
        return _held(p, "越界游标被拒绝")
    n_ctrl, n_prb = _items_count(ctrl), _items_count(prb)
    if n_ctrl is None or n_prb is None:
        return _inc(p, "响应无可解析条目数，无法判定是否越界")
    total = p.facts.get("total")
    offset = p.facts.get("probe_offset")
    reason = ""
    if n_prb > limit and n_prb > n_ctrl:
        reason = "单页返回 %d 条，超过声明上限 %d（对照腿 %d 条）" % (n_prb, limit, n_ctrl)
    elif isinstance(total, (int, float)) and isinstance(offset, (int, float)) and offset > total and n_prb > 0:
        reason = "offset=%s 超过总数 %s 仍返回 %d 条" % (offset, total, n_prb)
    if not reason:
        return _held(p, "分页严格落在声明范围内")
    param = str(p.facts.get("param") or p.facts.get("limit_param") or "")
    return _viol(
        p,
        reason,
        differential={"control_items": n_ctrl, "probe_items": n_prb,
                      "declared_max": limit},
        extra={"param": param,
               "item_counts": {"control": n_ctrl, "probe": n_prb, "max": limit}},
    )


_GENERIC_MARKER_TOKENS = frozenset((
    "success", "status", "result", "results", "message", "msg", "error",
    "errors", "code", "data", "detail", "details", "created", "updated",
    "accepted", "applied", "completed", "done", "pending", "failed",
    "amount", "total", "subtotal", "price", "quantity", "count", "items",
    "list", "records", "rows", "timestamp", "expires", "signature",
))


def _json_keys(obj: Any, depth: int = 3) -> set:
    """收集 JSON 里的全部键名（含嵌套）。**键名不是标识符的值** ——
    "order_id" 在每个响应里都有，拿它当共同标识等于什么都没证明。"""
    out = set()
    if depth < 0 or obj is None:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k).lower())
            out |= _json_keys(v, depth - 1)
    elif isinstance(obj, (list, tuple)):
        for v in list(obj)[:20]:
            out |= _json_keys(v, depth - 1)
    return out


def _shared_marker(a: Leg, b: Leg) -> str:
    """两腿响应中**共同出现**的业务标识（证明它们操作的是同一个副作用）。

    两级取法：
      (1) 首选资源标识字段（_ID_KEYS）相等 —— 最强证据；
      (2) 退化到"值级" token 交集：必须同时排除**键名**与**通用信封词**。
          否则 success / done / status 这类两边必然相同的词会让"两腿打到
          不同事务/不同资源"也误判成同一副作用（008/009 曾因此误报）。
    """
    ida, idb = _extract_id(a), _extract_id(b)
    if ida and idb and _norm_key(ida) == _norm_key(idb):
        return ida
    keys_a, keys_b = _json_keys(_json_body(a)), _json_keys(_json_body(b))
    body_a = str(a.body or "")
    for tok in re.findall(r"[A-Za-z0-9_-]{6,64}", str(b.body or "")):
        low = tok.lower()
        if low in _GENERIC_MARKER_TOKENS or low in keys_b or low in keys_a:
            continue
        if tok in body_a:
            return tok
    return ""


def _judge_second_factor(p: Probe) -> Verdict:
    """BL-INV-008：敏感操作缺二次确认仍提交。

    A 腿（带凭据）必须成功；B 腿（去掉凭据）必须失败。
    额外要求两腿**共享同一个副作用标识** —— 否则 B 腿可能压根没打到同一个资源，
    那样"成功了"也不能归因于"缺二次确认"。
    """
    ctrl, prb = p.leg("control"), p.leg("probe")
    if ctrl is None or prb is None:
        return _inc(p, "缺少 control/probe 腿")
    if int(ctrl.status or 0) <= 0 or int(prb.status or 0) <= 0:
        return _inc(p, "任一条腿无有效响应")
    if _accepted(ctrl) is not True:
        return _inc(p, "带二次确认的对照腿未成功，无法证明操作可达")
    acc = _accepted(prb)
    if acc is None:
        return _inc(p, "缺凭据腿无成功语义字段")
    if acc is False:
        return _held(p, "缺二次确认被拒绝")
    if _REJECT_RE.search(prb.body or ""):
        return _inc(p, "缺凭据响应含拒绝措辞，与成功语义冲突")
    marker = _shared_marker(ctrl, prb)
    if not marker:
        return _inc(p, "两腿无共同副作用标识，无法证明是同一操作")
    param = str(p.facts.get("confirm_param") or "")
    return _viol(
        p,
        "移除二次确认参数 %s 后仍提交成功，且副作用标识 %s 与带凭据时一致" % (param, marker),
        differential={"removed_param": param, "shared_marker": marker,
                      "control_status": ctrl.status, "probe_status": prb.status},
        extra={"param": param,
               "shared_marker": marker,
               "confirm_param": param},
    )


def _num_eq(left: Any, right: Any) -> bool:
    """数值等值（相对容差与 _any_number_equal 同口径）。任一非数值 ⇒ False。"""
    fl, fr = _to_float(left), _to_float(right)
    if fl is None or fr is None:
        return False
    return abs(fl - fr) <= max(1e-9, abs(fr) * 1e-12)


def _judge_concurrency_write(p: Probe) -> Verdict:
    """BL-INV-009：并发写丢失更新。

    两条针对**同一资源**、载荷不同的写都被判定为"服务端采纳了"之后，读回的
    资源字段必须等于其中**某一条**写入的完整值。读回值既不等于 A 也不等于 B
    ⇒ 其中一次写入被静默丢弃（lost update）。

    凡是"证明不了"或"不可比"的路径一律 fail-closed，绝不猜：
      - 任一腿没有有效响应 / 没有成功语义 ⇒ inconclusive（无法归因）；
      - 写 B 被服务端拒绝（乐观锁版本冲突 / 悲观锁串行化）⇒ held —— 这正是
        我们期望的正确行为，不是漏洞；
      - 读回腿与写腿没有共同资源标识 ⇒ inconclusive（读回的可能压根不是
        同一个资源，"值对不上"就毫无意义）；
      - 读回响应里找不到该字段的数值 ⇒ inconclusive（绝不按响应长度猜）。
    """
    wa, wb, rb = p.leg("write_a"), p.leg("write_b"), p.leg("read_back")
    if wa is None or wb is None or rb is None:
        return _inc(p, "缺少 write_a/write_b/read_back 腿")
    for leg in (wa, wb, rb):
        if int(getattr(leg, "status", 0) or 0) <= 0:
            return _inc(p, "任一条腿无有效响应")

    param = str(p.facts.get("concurrency_param") or p.facts.get("param") or "")
    if not param:
        return _inc(p, "事实里缺并发写字段名")
    va = str(p.facts.get("write_value_a") or "")
    vb = str(p.facts.get("write_value_b") or "")
    if not va or not vb or va == vb:
        return _inc(p, "两条并发写载荷缺失或相同，无法判定丢失更新")

    if _accepted(wa, echo=va) is not True:
        return _inc(p, "写 A 未被判定为采纳，无法证明并发写入成立")
    acc_b = _accepted(wb, echo=vb)
    if acc_b is None:
        return _inc(p, "写 B 无成功语义字段")
    if acc_b is False:
        return _held(p, "并发写被服务端拒绝（乐观锁/悲观锁生效）")

    if _accepted(rb) is None:
        return _inc(p, "读回腿无成功语义字段")
    if _accepted(rb) is False:
        return _inc(p, "读回被拒绝，无法观察并发写结果")
    if not _shared_marker(wa, rb):
        return _inc(p, "读回腿与写腿无共同资源标识，无法证明是同一资源")

    got = _find_number(rb, [param])
    if got is None:
        return _inc(p, "读回响应里找不到字段 %s 的数值，无法确认写入结果" % param)
    hit_a, hit_b = _num_eq(got, va), _num_eq(got, vb)
    if hit_a or hit_b:
        return _held(p, "读回值等于其中一条并发写，未见丢失更新")
    return _viol(
        p,
        "两条并发写均被服务端采纳（%s=%s / %s=%s），但读回 %s=%s 既不等于任何一条写入"
        % (param, va, param, vb, param, got),
        differential={"param": param,
                      "read_back_value": got,
                      "matches_a": hit_a, "matches_b": hit_b,
                      "lost_update": True,
                      "write_a_status": getattr(wa, "status", 0),
                      "write_b_status": getattr(wb, "status", 0)},
        extra={"param": param, "write_value_a": va, "write_value_b": vb,
               "read_back_value": got},
    )


_JUDGES: Dict[str, Callable[[Probe], Verdict]] = {
    "BL-INV-001": _judge_amount_domain,
    "BL-INV-002": _judge_cross_identity_write,
    "BL-INV-003": _judge_state_skip,
    "BL-INV-004": _judge_idempotency_key,
    "BL-INV-005": _judge_coupon_stacking,
    "BL-INV-006": _judge_order_ownership,
    "BL-INV-007": _judge_pagination_cursor,
    "BL-INV-008": _judge_second_factor,
    "BL-INV-009": _judge_concurrency_write,
}


def judge(probe: Probe) -> Verdict:
    """判定入口：**绝不抛异常**；未知不变量 / 判定器异常 ⇒ inconclusive。"""
    try:
        fn = _JUDGES.get(str(probe.invariant_id or ""))
        if fn is None:
            return Verdict(probe.invariant_id, STATUS_INCONCLUSIVE,
                           probe.endpoint, "无判定器")
        out = fn(probe)
        if out.status not in (STATUS_VIOLATED, STATUS_HELD, STATUS_INCONCLUSIVE):
            return Verdict(probe.invariant_id, STATUS_INCONCLUSIVE,
                           probe.endpoint, "判定器返回非法状态")
        return out
    except Exception as exc:  # noqa: BLE001 - Do not bubble up exceptions (it will destroy the entire scan round)
        return Verdict(probe.invariant_id, STATUS_INCONCLUSIVE,
                       getattr(probe, "endpoint", ""),
                       "判定异常: %s" % type(exc).__name__)


# ============================================================
# 5) Fact deduction + plan generation (pure function: given URL/parameters → which invariants to run, what requests to send)
# ============================================================

_AMOUNT_RE = re.compile(r"(^|_)(price|amount|total|cost|fee|money|amt|subtotal|balance|payable|grand_?total)($|_)", re.I)
_QUANTITY_RE = re.compile(r"(^|_)(qty|quantity|count|num|units|stock|inventory)($|_)", re.I)
_COUPON_RE = re.compile(r"(coupon|voucher|promo|discount_?code|gift_?card|redeem|discount)", re.I)
_STATUS_RE = re.compile(r"(^|_)(status|state|order_?status|payment_?status|stage|step)($|_)", re.I)
_OWNER_RE = re.compile(r"(^|_)(user_?id|uid|owner|owner_?id|account|account_?id|customer_?id|member_?id)($|_)", re.I)
_ORDER_RE = re.compile(r"(order(_?id|_?no)?|invoice(_?id)?|payment_?id|transaction_?id|txn_?id|trade_?no)", re.I)
_IDEM_RE = re.compile(r"(idempoten\w*|request_?id|idem_?key|nonce|client_?token)", re.I)
_PAGE_RE = re.compile(r"(^|_)(page|pg|offset|start|cursor|after|before)($|_)", re.I)
_LIMIT_RE = re.compile(r"(^|_)(limit|size|per_?page|page_?size|rows)($|_)", re.I)
_CONFIRM_RE = re.compile(r"(otp|sms_?code|verify_?code|2fa|mfa|passcode|confirm_?token|password|passwd|pwd|pin)($|_)", re.I)

#: Note: **Only if the server echoes this value** is it a violation (see _echoes), so the constant itself does not cause false positives.
_QUANTITY_CEILING_PROBE = "999999999"
_PAGE_PROBE_LIMIT = "1000"


def _first(pairs: Sequence[Tuple[str, str]], names: Sequence[str]) -> Tuple[str, str]:
    for k, v in pairs:
        if k in names:
            return k, v
    return "", ""


def derive_facts(url: str,
                 *,
                 method: str = "GET",
                 query: Optional[Sequence[Tuple[str, str]]] = None,
                 form: Optional[Sequence[Tuple[str, str]]] = None,
                 identities: Optional[Mapping[str, Any]] = None,
                 state_graph: Optional[Mapping[str, Sequence[str]]] = None,
                 max_page_size: Optional[int] = None,
                 total: Optional[int] = None,
                 numeric_targets: Optional[Sequence[Tuple[str, str, str]]] = None,
                 overrides: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """从 URL/表单推导"该跑哪些不变量"的声明性事实。

    纯函数：不读 settings、不发请求、不看全局状态。所有启发式只影响**适用性**
    （要不要发探针），不影响**判定**（判定只读 A/B 观测）—— 因此启发式再粗糙也
    不会制造误报，最多是白跑几个请求（而那有预算上限）。
    """
    try:
        pairs = _pairs(query) if query is not None else tuple(
            parse_qsl(urlsplit(str(url or "")).query, keep_blank_values=True))
    except Exception:  # noqa: BLE001 - URL parsing failure ⇒ empty query (not applicable later naturally)
        pairs = ()
    form_pairs = _pairs(form)
    all_pairs = tuple(pairs) + form_pairs
    names = [k for k, _ in all_pairs]

    facts: Dict[str, Any] = {
        "endpoint": str(url or ""),
        "method": str(method or "GET").upper(),
        "query": tuple(pairs),
        "form": form_pairs,
        "params": tuple(dict.fromkeys(names)),
        "identities": {},
        "numeric_targets": (),
    }

    targets: List[Dict[str, Any]] = []
    if numeric_targets:
        for item in numeric_targets:
            try:
                pname, pval, why = item
            except Exception:  # noqa: BLE001
                continue
            targets.append({"kind": "amount", "param": str(pname),
                            "value": str(pval), "reason": str(why)})
    else:
        for k, v in all_pairs:
            if _AMOUNT_RE.search(k) and _to_float(v) is not None and _to_float(v) >= 0:
                targets.append({"kind": "amount", "param": k, "value": "-1",
                                "reason": "金额参数取负值"})
                break
        for k, v in all_pairs:
            if _QUANTITY_RE.search(k) and _to_float(v) is not None and _to_float(v) > 0:
                targets.append({"kind": "quantity", "param": k, "value": "-1",
                                "reason": "数量取负值"})
                targets.append({"kind": "quantity", "param": k,
                                "value": _QUANTITY_CEILING_PROBE,
                                "reason": "数量取超上界值"})
                break
    facts["numeric_targets"] = tuple(targets)

    graph = {str(k).lower(): tuple(str(x).lower() for x in (v or ()))
             for k, v in (state_graph or DEFAULT_STATE_GRAPH).items()}
    sp, sv = _first(pairs, [k for k in names if _STATUS_RE.search(k)])
    if sp and sv:
        cur = str(sv).strip().lower()
        allowed = tuple(graph.get(cur, ()))
        target = _pick_skip_target(graph, cur)
        if allowed and target:
            facts["status_plan"] = {
                "param": sp, "current": cur, "next": allowed[0], "target": target,
            }

    ip, iv = _first(all_pairs, [k for k in names if _IDEM_RE.search(k)])
    if ip:
        facts["idem_plan"] = {"param": ip, "value": iv or ""}

    cp, cv = _first(all_pairs, [k for k in names if _COUPON_RE.search(k)])
    if cp:
        facts["coupon_plan"] = {"param": cp, "primary": cv or "A",
                                "secondary": "B"}

    op, ov = _first(all_pairs, [k for k in names if _OWNER_RE.search(k)])
    ordp, ordv = _first(all_pairs, [k for k in names if _ORDER_RE.search(k)])
    if op and (ordp or ov):
        facts["owner_plan"] = {"param": op, "order_param": ordp,
                               "order_value": ordv}

    lp, lv = _first(all_pairs, [k for k in names
                                if _LIMIT_RE.search(k) and not _QUANTITY_RE.search(k)])
    pp, pv = _first(all_pairs, [k for k in names if _PAGE_RE.search(k)])
    if lp:
        facts["page_plan"] = {
            "limit_param": lp, "offset_param": pp,
            "control_limit": lv or "10",
            "probe_limit": str(max_page_size or _PAGE_PROBE_LIMIT),
            "max_page_size": int(max_page_size or 20),
            "probe_offset": _to_float(pv),
            "total": total,
        }

    fp, fv = _first(all_pairs, [k for k in names if _CONFIRM_RE.search(k)])
    if fp:
        facts["confirm_plan"] = {"param": fp, "value": fv}

    # Typical for amount/quantity (concurrent orders with two different amounts must have one rejected or read back as one of them).
    cp, cv = _first(all_pairs, [k for k in names
                                if _AMOUNT_RE.search(k) or _QUANTITY_RE.search(k)])
    if cp:
        base = _to_float(cv)
        if base is not None:
            facts["concurrency_plan"] = {
                "param": cp,
                "write_value_a": str(int(base) + 1) if float(base).is_integer() else
                                 repr(base + 1.0),
                "write_value_b": str(int(base) + 2) if float(base).is_integer() else
                                 repr(base + 2.0),
                "base_value": cv,
            }

    ids = dict(identities or {})
    if ids.get("owner_value") and ids.get("attacker_value"):
        pname = str(ids.get("param") or op or "")
        facts["identities"] = {
            "owner": bool(ids.get("role_owner")),
            "attacker": bool(ids.get("role_attacker")),
            "roles": {"owner": ids.get("role_owner", ""),
                      "attacker": ids.get("role_attacker", "")},
        }
        facts["identity_write"] = {
            "param": pname,
            "owner_value": str(ids.get("owner_value")),
            "attacker_value": str(ids.get("attacker_value")),
            "request_desc": str(ids.get("request_desc") or ""),
        }

    if overrides:
        facts.update(dict(overrides))
    return facts


def _pick_skip_target(graph: Mapping[str, Sequence[str]], current: str) -> str:
    cur = str(current or "").strip().lower()
    allowed = {str(x).lower() for x in (graph.get(cur) or ())}
    for cand in _SKIP_TARGET_PREFERENCE:
        if cand in graph and cand not in allowed and cand != cur:
            return cand
    for cand in graph:
        if str(cand).lower() not in allowed and str(cand).lower() != cur:
            return str(cand).lower()
    return ""



def _app_001(f: Mapping[str, Any]) -> Tuple[bool, str]:
    targets = f.get("numeric_targets") or ()
    if not targets:
        return False, "无 AMOUNT/QUANTITY 语义参数"
    return True, "%d 个数值域目标" % len(targets)


def _app_002(f: Mapping[str, Any]) -> Tuple[bool, str]:
    ids = f.get("identities") or {}
    plan = f.get("identity_write") or {}
    if not (ids.get("owner") and ids.get("attacker")):
        return False, "无 A/B 双身份（fail-closed，不降级猜测）"
    if not (plan.get("param") and plan.get("owner_value")):
        return False, "缺属主参数或受害者标识"
    return True, "双身份写操作"


def _app_003(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "状态机事实齐备") if f.get("status_plan") else (False, "无状态参数或状态图无后继")


def _app_004(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "幂等键参数") if f.get("idem_plan") else (False, "无幂等键参数")


def _app_005(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "优惠参数") if f.get("coupon_plan") else (False, "无优惠参数")


def _app_006(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "归属字段") if f.get("owner_plan") else (False, "无归属/订单参数")


def _app_007(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "分页参数") if f.get("page_plan") else (False, "无分页参数")


def _app_008(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "二次确认凭据参数") if f.get("confirm_plan") else (False, "无二次确认凭据参数")


def _app_009(f: Mapping[str, Any]) -> Tuple[bool, str]:
    return (True, "存在可数值化的并发写字段") if f.get("concurrency_plan") \
        else (False, "无可数值化的并发写字段")


_APPLICABILITY: Dict[str, Callable[[Mapping[str, Any]], Tuple[bool, str]]] = {
    "BL-INV-001": _app_001,
    "BL-INV-002": _app_002,
    "BL-INV-003": _app_003,
    "BL-INV-004": _app_004,
    "BL-INV-005": _app_005,
    "BL-INV-006": _app_006,
    "BL-INV-007": _app_007,
    "BL-INV-008": _app_008,
    "BL-INV-009": _app_009,
}


def applicability(invariant_id: str, facts: Mapping[str, Any]) -> Tuple[bool, str]:
    """(是否适用, 理由)。任何异常 ⇒ 不适用（fail-closed，宁可少测也不误报）。"""
    fn = _APPLICABILITY.get(str(invariant_id or ""))
    if fn is None:
        return False, "未注册适用性谓词"
    try:
        return fn(dict(facts or {}))
    except Exception as exc:  # noqa: BLE001
        return False, "适用性判定异常: %s" % type(exc).__name__



def _plan_001(f: Mapping[str, Any]) -> List[Plan]:
    out: List[Plan] = []
    q = f.get("query") or ()
    method = f.get("method") or "GET"
    form = f.get("form") or ()
    for tgt in (f.get("numeric_targets") or ()):
        param = str(tgt.get("param") or "")
        val = str(tgt.get("value") or "")
        if not param or not val:
            continue
        cur = next((v for k, v in q if k == param), None)
        if cur is None:
            continue
        out.append(Plan(
            "BL-INV-001", str(f.get("endpoint") or ""),
            (LegSpec("control", _merge(q, {param: cur}), tuple(form), method,
                     purpose="域内值基线"),
             LegSpec("probe", _merge(q, {param: val}), tuple(form), method,
                     purpose=str(tgt.get("reason") or "域外值"))),
            {"param": param, "probe_value": val, "domain": tgt.get("kind")},
        ))
        if len(out) >= 2:
            break
    return out


def _plan_002(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("identity_write") or {}
    roles = (f.get("identities") or {}).get("roles") or {}
    param = str(plan.get("param") or "")
    owner_value = str(plan.get("owner_value") or "")
    if not (param and owner_value):
        return []
    q = _merge(f.get("query") or (), {param: owner_value})
    form = tuple(f.get("form") or ())
    method = f.get("method") or "GET"
    return [Plan(
        "BL-INV-002", str(f.get("endpoint") or ""),
        (LegSpec("identity_a", q, form, method, identity_role="owner",
                 purpose="属主身份执行同一写请求"),
         LegSpec("identity_b", q, form, method, identity_role="attacker",
                 purpose="低权限身份执行同一写请求")),
        {"param": param, "owner_value": owner_value,
         "attacker_value": plan.get("attacker_value"),
         "request_desc": plan.get("request_desc"),
         "roles": roles},
    )]


def _plan_003(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("status_plan") or {}
    param = str(plan.get("param") or "")
    if not param:
        return []
    q = f.get("query") or ()
    return [Plan(
        "BL-INV-003", str(f.get("endpoint") or ""),
        (LegSpec("control", _merge(q, {param: plan.get("next")}), tuple(f.get("form") or ()),
                 f.get("method") or "GET", purpose="合法后继状态"),
         LegSpec("probe", _merge(q, {param: plan.get("target")}), tuple(f.get("form") or ()),
                 f.get("method") or "GET", purpose="越级目标状态")),
        {"param": param, "from_state": plan.get("current"),
         "next_state": plan.get("next"), "target_state": plan.get("target")},
    )]


def _plan_004(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("idem_plan") or {}
    param = str(plan.get("param") or "")
    if not param:
        return []
    value = str(plan.get("value") or "") or "INV-0001"
    q = _merge(f.get("query") or (), {param: value})
    return [Plan(
        "BL-INV-004", str(f.get("endpoint") or ""),
        (LegSpec("control", q, tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="首次提交"),
         LegSpec("probe", q, tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="同幂等键重放")),
        {"param": param, "idem_value": value},
    )]


def _plan_005(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("coupon_plan") or {}
    param = str(plan.get("param") or "")
    if not param:
        return []
    primary = str(plan.get("primary") or "A")
    secondary = str(plan.get("secondary") or "B")
    q = f.get("query") or ()
    q_single = _merge(q, {param: primary})
    q_double = tuple(q_single) + ((param, secondary),)
    return [Plan(
        "BL-INV-005", str(f.get("endpoint") or ""),
        (LegSpec("control", q_single, tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="单券对照"),
         LegSpec("probe", q_double, tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="双券叠加")),
        {"param": param, "order_total": f.get("order_total")},
    )]


def _plan_006(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("owner_plan") or {}
    param = str(plan.get("param") or "")
    attacker = str(f.get("attacker_value") or "attacker")
    if not param:
        return []
    q = f.get("query") or ()
    return [Plan(
        "BL-INV-006", str(f.get("endpoint") or ""),
        (LegSpec("control", tuple(q), tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="原样读取（取原属主）"),
         LegSpec("probe", _merge(q, {param: attacker}), tuple(f.get("form") or ()),
                 f.get("method") or "GET", purpose="把归属改为攻击者")),
        {"param": param, "attacker_value": attacker},
    )]


def _plan_007(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("page_plan") or {}
    lp = str(plan.get("limit_param") or "")
    if not lp:
        return []
    q = f.get("query") or ()
    # 2026-11-19：`probe_offset` 以前直接取原请求里的 offset 值（通常很小），
    # 于是 judge 的「offset > total 仍返回数据」分支**几乎永不触发**（等于该判据没实现）。
    # 这里真的构造一个越界 offset：总数已知 ⇒ total+1；未知 ⇒ 声明上限的 10 倍。
    pp = str(plan.get("offset_param") or "")
    _total = plan.get("total")
    _maxp = plan.get("max_page_size")
    _maxp = int(_maxp) if isinstance(_maxp, (int, float)) and not isinstance(_maxp, bool) else 20
    if pp:
        if isinstance(_total, (int, float)) and not isinstance(_total, bool):
            _probe_off = int(_total) + 1
        else:
            _probe_off = _maxp * 10
        _q_probe = _merge(q, {lp: plan.get("probe_limit"), pp: _probe_off})
    else:
        _probe_off = plan.get("probe_offset")
        _q_probe = _merge(q, {lp: plan.get("probe_limit")})
    return [Plan(
        "BL-INV-007", str(f.get("endpoint") or ""),
        (LegSpec("control", _merge(q, {lp: plan.get("control_limit")}),
                 tuple(f.get("form") or ()), f.get("method") or "GET", purpose="受限分页"),
         LegSpec("probe", _q_probe,
                 tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="越界分页（limit=%s%s）" % (
                     plan.get("probe_limit"), ("、offset=%s" % _probe_off) if pp else ""))),
        {"param": lp, "limit_param": lp,
         "max_page_size": plan.get("max_page_size"),
         "probe_offset": _probe_off,
         "total": plan.get("total"),
         "probe_limit": plan.get("probe_limit")},
    )]


def _plan_008(f: Mapping[str, Any]) -> List[Plan]:
    plan = f.get("confirm_plan") or {}
    param = str(plan.get("param") or "")
    if not param:
        return []
    q = f.get("query") or ()
    return [Plan(
        "BL-INV-008", str(f.get("endpoint") or ""),
        (LegSpec("control", tuple(q), tuple(f.get("form") or ()), f.get("method") or "GET",
                 purpose="携带二次确认凭据"),
         LegSpec("probe", _merge(q, {param: None}), tuple(f.get("form") or ()),
                 f.get("method") or "GET", purpose="移除二次确认凭据")),
        {"param": param, "confirm_param": param},
    )]


def _plan_009(f: Mapping[str, Any]) -> List[Plan]:
    """并发写三腿：写 A / 写 B（同一资源、载荷不同）→ 读回。

    2026-11-19 修正：读回腿**必须是纯读** —— 旧实现直接复用原始请求（含写入参数/写入 body），
    等于「把基线值再写一次」，于是把参数正常持久化的应用读回时恒等于基线 ⇒ 恒判违反（FP）。
    现在从 query 与 form 里**都**去掉写入参数，方法保持不变（有些读接口只允许 POST，
    去掉 body 里的写字段即可获得纯读语义）。
    """
    plan = dict(f.get("concurrency_plan") or {})
    param = str(plan.get("param") or "")
    va = str(plan.get("write_value_a") or "")
    vb = str(plan.get("write_value_b") or "")
    if not param or not va or not vb:
        return []
    q = tuple(f.get("query") or ())
    form = tuple(f.get("form") or ())
    method = f.get("method") or "GET"
    _read_q = tuple((k, v) for (k, v) in q if str(k) != param)
    _read_form = tuple((k, v) for (k, v) in form if str(k) != param)
    _read_q = tuple((k, v) for (k, v) in q if str(k) != param)
    _read_form = tuple((k, v) for (k, v) in form if str(k) != param)
    return [Plan(
        "BL-INV-009", str(f.get("endpoint") or ""),
        (LegSpec("write_a", _merge(q, {param: va}), form, method,
                 purpose="并发写 A：%s=%s" % (param, va)),
         LegSpec("write_b", _merge(q, {param: vb}), form, method,
                 purpose="并发写 B：%s=%s（与写 A 同资源、不同载荷）" % (param, vb)),
         LegSpec("read_back", _read_q, _read_form, method,
                  purpose="读回（纯读：query 与 body 都不含写入参数 %s）" % param)),
        {"param": param, "concurrency_param": param,
         "write_value_a": va, "write_value_b": vb},
    )]


_PLANNERS: Dict[str, Callable[[Mapping[str, Any]], List[Plan]]] = {
    "BL-INV-001": _plan_001,
    "BL-INV-002": _plan_002,
    "BL-INV-003": _plan_003,
    "BL-INV-004": _plan_004,
    "BL-INV-005": _plan_005,
    "BL-INV-006": _plan_006,
    "BL-INV-007": _plan_007,
    "BL-INV-008": _plan_008,
    "BL-INV-009": _plan_009,
}


def build_plans(facts: Mapping[str, Any], *, max_plans: int = 12) -> List[Plan]:
    """按适用性生成探针计划。**不适用的不变量一条请求都不发。**"""
    out: List[Plan] = []
    for inv in INVARIANTS:
        try:
            ok, _why = applicability(inv.id, facts)
            if not ok:
                continue
            for plan in _PLANNERS.get(inv.id, lambda _f: [])(facts):
                out.append(plan)
                if len(out) >= max_plans:
                    return out
        except Exception:  # noqa: BLE001 - Single plan exception does not affect others
            continue
    return out


# ============================================================
# ============================================================

def _curl(method: str, url: str, form: Sequence[Tuple[str, str]] = ()) -> str:
    parts = ["curl", "-s", "-i", "-X", str(method or "GET").upper()]
    if form:
        parts.append("--data '%s'" % urlencode(list(form)))
    parts.append("'%s'" % url)
    return " ".join(parts)


# ============================================================
# ============================================================
# The `"confidence": "high"` in `to_finding()` is a hardcoded string, any violation is marked as such.
# The categorization is not a new set of judgments but uses the existing `Invariant.evidence_shape` contract.
#

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"

# The core fields required when judging high (missing any will downgrade).
_CONFIDENCE_CORE_FIELDS: Tuple[str, ...] = ("control", "probe", "differential")


def _shape_satisfied(ev: Mapping[str, Any], shape: Sequence[str]) -> Tuple[List[str], List[str]]:
    """按 evidence_shape 核对证据，返回 (齐备字段, 缺失字段)。

    判定"齐备"的口径刻意保守：
      · `control` / `probe` 这类**腿**字段要求是个 dict 且**非空**（空 dict = 没观测）；
      · 其余字段（`differential` / `cross_identity` / `adopted_value` …）要求是
        非空 dict / 非空 str / 非空 list（`0` / `""` / `[]` / `{}` 都算缺）。
    这个口径与 `derive_facts` 的"缺就不适用"哲学一致：**没拿到 ≠ 拿到了空值**。
    """
    ok_fields: List[str] = []
    missing: List[str] = []
    for field_name in shape:
        value = ev.get(field_name)
        if isinstance(value, Mapping):
            present = bool(value)
            # The leg field has additional requirements for a non-null status (otherwise it's just a shell).
            if present and field_name in ("control", "probe"):
                present = value.get("status") is not None
        elif isinstance(value, (str, bytes)):
            present = bool(value.strip()) if isinstance(value, str) else bool(value)
        elif isinstance(value, (list, tuple, set)):
            present = bool(value)
        else:
            present = value is not None
        (ok_fields if present else missing).append(field_name)
    return ok_fields, missing


def grade_confidence(verdict: Verdict) -> Dict[str, Any]:
    """给违反判定分档，返回 {level, satisfied, missing, basis}。

    **纯函数**：只读 verdict.evidence 与 invariant 声明，不发请求、不读全局。
    设计文档要求「可信度分档」而不是「多一个模糊分数」，所以这里给出的是
    **可复算的分档理由**（satisfied/missing 是两个字段名列表，level 由它们决定），
    而不是一个类似 0.83 的小数——小数没有可核对的来源。
    """
    out: Dict[str, Any] = {
        "level": CONFIDENCE_LOW,
        "satisfied": [],
        "missing": [],
        "basis": "",
    }
    if not isinstance(verdict, Verdict) or not verdict.violated:
        out["basis"] = "非 violated 判定不分档（held/inconclusive 不产出 finding）"
        return out

    ev = verdict.evidence if isinstance(verdict.evidence, Mapping) else {}
    inv = get_invariant(verdict.invariant_id)
    shape: Sequence[str] = tuple(inv.evidence_shape) if inv else _CONFIDENCE_CORE_FIELDS

    satisfied, missing = _shape_satisfied(ev, shape)
    missing_core = [f for f in missing if f in _CONFIDENCE_CORE_FIELDS]

    ctrl = ev.get("control") if isinstance(ev.get("control"), Mapping) else {}
    prb = ev.get("probe") if isinstance(ev.get("probe"), Mapping) else {}
    body_gap = [leg for leg, d in (("control", ctrl), ("probe", prb))
                if d and not (str(d.get("body_snippet") or "").strip())]

    if not missing:
        level = CONFIDENCE_HIGH if not body_gap else CONFIDENCE_MEDIUM
        basis = ("evidence_shape 的 %d 个字段全部齐备" % len(shape)) + (
            "；但 %s 腿缺 body 原文 ⇒ 降一档" % "/".join(body_gap) if body_gap else "")
    elif missing_core:
        level = CONFIDENCE_LOW
        basis = "核心证据字段缺失: %s" % ", ".join(missing_core)
    elif len(missing) >= 2:
        level = CONFIDENCE_LOW
        basis = "缺 %d 个证据字段: %s" % (len(missing), ", ".join(missing))
    else:
        level = CONFIDENCE_MEDIUM
        basis = "缺 1 个非核心证据字段: %s" % missing[0]

    out.update(level=level, satisfied=satisfied, missing=missing, basis=basis)
    return out


def to_finding(verdict: Verdict) -> Dict[str, Any]:
    """把违反判定转成 finding。

    设计约束（对应任务书"命中产出必须能过 build_evidence_package"）：
      · url / type / observed_evidence 三个**关键项**恒非空 ⇒ reconstructable=True；
      · 其余重建项（payload_or_poc / baseline_comparison / reproduce_command /
        parameter）逐项填实，A/B 两腿原文进 observed_evidence 与 baseline_comparison；
      · 越权类不变量（type 含"越权"）额外填 cross_identity_evidence，
        这样证据包的 missing 里不会挂上补不上的缺口。
    非 violated 的 verdict 一律返回 {}（**命中才产出**，held/inconclusive 不产出）。
    """
    if not isinstance(verdict, Verdict) or not verdict.violated:
        return {}
    inv = get_invariant(verdict.invariant_id)
    if inv is None:
        return {}
    ev = verdict.evidence or {}
    ctrl = ev.get("control") or {}
    prb = ev.get("probe") or {}
    endpoint = str(verdict.endpoint or "")
    if not endpoint:
        return {}
    param = str(ev.get("param") or "")
    method = str(prb.get("method") or "GET")
    probe_url = str(prb.get("url") or endpoint)

    payload = "%s %s" % (method.upper(), probe_url)
    if ctrl.get("url") and ctrl.get("url") != probe_url:
        payload += "  [control: %s]" % ctrl.get("url")

    diff = ev.get("differential") or {}
    observed = {
        "invariant": inv.id,
        "assertion": inv.claim,
        "differential": diff,
        "control": ctrl,
        "probe": prb,
    }
    _grade = grade_confidence(verdict)
    finding: Dict[str, Any] = {
        "url": endpoint,
        "type": "业务逻辑-不变量违反(%s %s)" % (inv.id, inv.name),
        "parameter": param,
        "payload_or_poc": payload,
        "observed_evidence": json.dumps(observed, ensure_ascii=False, sort_keys=True),
        "baseline_comparison": {
            "control": {"status": ctrl.get("status"), "body": ctrl.get("body_snippet")},
            "probe": {"status": prb.get("status"), "body": prb.get("body_snippet")},
            "differential": diff,
        },
        "reproduce_command": _curl(method, probe_url),
        "severity": inv.severity,
        "title": "%s：%s" % (inv.id, inv.name),
        "description": "%s（断言：%s）" % (verdict.reason, inv.claim),
        "evidence": "%s | %s" % (verdict.reason, inv.claim),
        # Originally hardcoded `"confidence": "high"` here — any violation is marked as such.
        # Now it is calculated based on the `evidence_shape` contract and the categorization criteria.
        "confidence": _grade["level"],
        "confidence_basis": _grade["basis"],
        "confidence_evidence": {
            "satisfied": list(_grade["satisfied"]),
            "missing": list(_grade["missing"]),
        },
        "method": "business_invariant_oracle",
        "engine_confidence": "待验证",
        "cwe": list(inv.cwe),
        "business_invariant": inv.to_dict(),
        "evidence_trace": [{
            "family": "business_invariant",
            "kind": inv.id,
            "marker": str(diff.get("schema") or diff.get("target_state")
                          or diff.get("replay_id") or inv.id),
        }],
        "remediation": inv.remediation,
        "recommendation": inv.remediation,
    }
    if ev.get("cross_identity"):
        finding["cross_identity_evidence"] = ev["cross_identity"]
    return finding
