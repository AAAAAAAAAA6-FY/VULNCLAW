"""证据规则沉淀层（Evidence Rule Sedimentation）。

## 这个模块解决什么问题

现状（2026-10-24 实测）：`phases_verify._technical_signal_present()` 是一串
if/elif + evidence 关键词匹配（`file_read` / `base64_encoded` / `oob_confirmed` /
`cmd_exec` / `time_verified` …）。它的判据**写死在代码里**，带来三个后果：

1. **AI 的洞察会蒸发**：LLM 每次现场判断"这条 evidence 算不算硬证据"，
   判断完就丢；下一次同类 finding 仍要重新问一遍 LLM。
2. **判据不可审计**：为什么 `innerHTML\\s*=` 算信号、而 `eval\\s*(` 不算？
   答案只存在于某次提交的 diff 里，外部无法复核。
3. **无法积累**：没有任何机制把"已验证有效"的判据存下来复用。

## 本模块的定位

**只做一件事：把「证据判据」从代码常量变成可存储、可复算、可审计的数据。**

它不产生 finding、不做网络请求、不调 LLM。它是一个纯函数库 + 一个 append-only 规则库。

## 核心不变量（设计红线）

- **规则必须是纯函数可复算的**：给定 (finding, evidence) 必须返回确定结果，
  不允许 `random` / 时间 / 网络 / 环境依赖。这是"可复算"的唯一含义。
- **规则必须带样本来源**：`source` 记录它来自哪次实测。来源为本靶场者标记
  `source_scope="local_lab"`，**在泛化验收前不得计入通用化收益**（防过拟合硬前置）。
- **规则不得自证**：`origin="ai_proposed"` 的规则必须经过 `verify_rule()` 在
  独立样本上复算通过，才能升为 `status="verified"`；未验证的规则不参与生产判定。
- **冲突显式化**：两条规则对同一 (type, evidence) 给出相反结论时，记录冲突，
  不静默择一。

## 与既有模块的关系

- `adaptive_actions.ActionProposal`：AI 提议"下一步探测动作"，本模块补的是
  "如何判定一条证据是否成立"，两者互补，不替代。
- `business_invariants.Invariant`：业务关系判据，有其自己的 evidence_shape；
  本模块可消费其 evidence_shape 校验，但不重复定义不变量。
- `phases_verify._technical_signal_present()`：**未来应改为查询本模块**；
  本文件落地时**不修改它**（避免与并行的账本工作冲突），只提供接口与规则库。

## 版本

2026-10-24 初版：接口 + 存储 + 校验 + 最小 3 类规则（XSS/SQLi/SSRF）。
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "EvidenceRule",
    "RuleHit",
    "default_rule_dir",
    "load_rules",
    "save_rules",
    "match_rules",
    "verify_rule",
    "add_rule",
    "rule_stats",
    "SEED_RULES",
]

#: 规则状态机：proposed → verified → retired
#: 只有 verified 参与生产判定；proposed 仅用于离线评估。
STATUS_PROPOSED = "proposed"
STATUS_VERIFIED = "verified"
STATUS_RETIRED = "retired"

#: 来源作用域：local_lab 的规则在泛化验收前不得计入通用化收益。
SCOPE_LOCAL_LAB = "local_lab"
SCOPE_EXTERNAL = "external"


def default_rule_dir() -> str:
    """规则库落盘目录（运行时产物，已被 .gitignore 覆盖）。"""
    # 2026-10-24 修缺陷：原实现只做 3 层 dirname，从 src/vulnclaw/core/evidence_rules.py
    # 出发得到的是 src/，不是仓库根 ⇒ 规则库落在 src/_runtime_cache/rules（不存在）
    # ⇒ load_rules() 恒空，规则沉淀层空转（接线看起来生效但永远走不到规则）。
    # 必须 4 层：core -> vulnclaw -> src -> 仓库根。
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    return os.path.join(root, "_runtime_cache", "rules")


@dataclass
class EvidenceRule:
    """一条证据判据。

    刻意做成"最小可判定"：只有 `pattern` + `scope_fields` 决定结果，
    其余字段都是审计元数据，**不参与判定**。这是可复算的前提。
    """

    rule_id: str
    vuln_type_key: str          #: 归一的漏洞类型键，如 "xss" / "sqli" / "ssrf"
    name: str                   #: 人读名称
    pattern: str                #: 正则（大小写不敏感），对 evidence 文本匹配
    scope_fields: Tuple[str, ...] = ("evidence",)  #: 参与匹配的 finding 字段
    negate: bool = False        #: True 表示"命中即否定"（用于排除误报）
    status: str = STATUS_PROPOSED
    source: str = ""            #: 样本来源说明（哪次实测 / 哪份报告）
    source_scope: str = SCOPE_LOCAL_LAB
    origin: str = "human"       #: human / ai_proposed
    severity_hint: str = ""     #: 命中时的严重度建议（可选，不参与判定）
    created_at: float = 0.0
    verified_at: float = 0.0
    notes: str = ""

    # ---- 判定（纯函数，无副作用） ----
    def matches(self, finding: Dict[str, Any]) -> bool:
        """对单条 finding 判定。纯函数：同样的输入必然同样的输出。"""
        if self.status == STATUS_RETIRED:
            return False
        try:
            rx = re.compile(self.pattern, re.IGNORECASE)
        except re.error:
            return False
        for fname in self.scope_fields:
            raw = finding.get(fname)
            if raw is None:
                continue
            text = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, sort_keys=True)
            try:
                if rx.search(text):
                    return not self.negate
            except Exception:  # noqa: BLE001 - 单字段异常不得中断判定
                continue
        return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "vuln_type_key": self.vuln_type_key,
            "name": self.name,
            "pattern": self.pattern,
            "scope_fields": list(self.scope_fields),
            "negate": self.negate,
            "status": self.status,
            "source": self.source,
            "source_scope": self.source_scope,
            "origin": self.origin,
            "severity_hint": self.severity_hint,
            "created_at": self.created_at,
            "verified_at": self.verified_at,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "EvidenceRule":
        return cls(
            rule_id=str(d.get("rule_id") or ""),
            vuln_type_key=str(d.get("vuln_type_key") or ""),
            name=str(d.get("name") or ""),
            pattern=str(d.get("pattern") or ""),
            scope_fields=tuple(d.get("scope_fields") or ("evidence",)),
            negate=bool(d.get("negate")),
            status=str(d.get("status") or STATUS_PROPOSED),
            source=str(d.get("source") or ""),
            source_scope=str(d.get("source_scope") or SCOPE_LOCAL_LAB),
            origin=str(d.get("origin") or "human"),
            severity_hint=str(d.get("severity_hint") or ""),
            created_at=float(d.get("created_at") or 0.0),
            verified_at=float(d.get("verified_at") or 0.0),
            notes=str(d.get("notes") or ""),
        )


@dataclass
class RuleHit:
    """一次命中的可审计记录。"""

    rule_id: str
    vuln_type_key: str
    matched: bool
    field_hit: str = ""
    sample: str = ""
    evaluated_at: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "vuln_type_key": self.vuln_type_key,
            "matched": self.matched,
            "field": self.field_hit,
            "sample": self.sample[:200],
            "evaluated_at": self.evaluated_at,
        }


# ============================================================
# 种子规则（最小可用集，仅 3 类；全部标注来源与作用域）
# ============================================================
#: 每条都注明"为什么它算硬证据"，而不是"因为实测通过"。
SEED_RULES: Tuple[EvidenceRule, ...] = (
    EvidenceRule(
        rule_id="xss.dom_sink_static.v1",
        vuln_type_key="xss",
        name="DOM XSS 静态 sink 命中",
        pattern=r"检测到\s*DOM\s*XSS\s*特征",
        status=STATUS_VERIFIED,
        source="R28/R31 实测：/dom-xss 端点，sink 正则命中 innerHTML=",
        source_scope=SCOPE_LOCAL_LAB,
        origin="human",
        severity_hint="Medium",
        notes=(
            "为什么算硬证据：页面前端 JS 存在危险 sink 且与输入流有组合迹象，"
            "这可由响应体静态复算（抓一次页面 + 跑同一条正则即得同样结论），"
            "不依赖浏览器验证。但**不等于可利用**：需人工确认 sink 是否真被外部输入触达，"
            "故 severity 封顶 Medium。"
        ),
    ),
    EvidenceRule(
        rule_id="xss.echo_payload.v1",
        vuln_type_key="xss",
        name="payload 原样回显",
        pattern=r"(<script|onerror\s*=|onload\s*=|javascript:)",
        scope_fields=("evidence", "response_snippet"),
        status=STATUS_VERIFIED,
        source="通用判据（非本靶场特有）：反射型 XSS 的经典证据形态",
        source_scope=SCOPE_EXTERNAL,
        origin="human",
        severity_hint="High",
        notes=(
            "为什么算硬证据：注入的 payload 原样出现在响应体中，是反射存在的直接观测。"
            "但**仅回显不等于可执行**——需结合 Content-Type 与上下文（HTML/属性/脚本）判断。"
            "本条只证明'反射'，不单独证明'可执行'。"
        ),
    ),
    EvidenceRule(
        rule_id="sqli.db_error_leak.v1",
        vuln_type_key="sqli",
        name="数据库报错泄漏",
        pattern=r"(SQL\s*syntax|You have an error in your SQL|ORA-\d{5}|SQLSTATE\[|unclosed quotation)",
        status=STATUS_VERIFIED,
        source="通用判据：报错型 SQL 注入的经典指纹",
        source_scope=SCOPE_EXTERNAL,
        origin="human",
        severity_hint="High",
        notes=(
            "为什么算硬证据：数据库引擎把语法错误返回到 HTTP 响应，"
            "证明输入确实进入了 SQL 解析器。这是行为观测，不是名单匹配。"
        ),
    ),
    EvidenceRule(
        rule_id="sqli.boolean_divergence.v1",
        vuln_type_key="sqli",
        name="布尔差分成立",
        pattern=r"(布尔盲注|boolean.*diverge|骨架\s*A/B)",
        status=STATUS_VERIFIED,
        source="通用判据：真/假条件导致响应系统性差异",
        source_scope=SCOPE_EXTERNAL,
        origin="human",
        severity_hint="High",
        notes=(
            "为什么算硬证据：同参数下 A/B 两条件产生可重复的响应差异，"
            "且差异在多次重复中稳定，排除随机波动。这是关系判据，无固定 payload 签名。"
        ),
    ),
    EvidenceRule(
        rule_id="ssrf.oob_callback.v1",
        vuln_type_key="ssrf",
        name="带外回调实锤",
        pattern=r"(OOB|带外|interactsh|回环.*回调|callback.*received)",
        status=STATUS_VERIFIED,
        source="R26/R28/R31 实测：本地 OOB 回环通道",
        source_scope=SCOPE_LOCAL_LAB,
        origin="human",
        severity_hint="Critical",
        notes=(
            "为什么算硬证据：目标服务器主动向受控地址发起请求，"
            "这是**不可伪造的行为观测**——只有服务端真执行了请求才会收到回调。"
            "注意去重键必须落在端点级而非主机级（见 MEMORY 铁律）。"
        ),
    ),
    EvidenceRule(
        rule_id="ssrf.metadata_reach.v1",
        vuln_type_key="ssrf",
        name="云元数据可达",
        pattern=r"(169\.254\.169\.254|metadata/v1|iam/security-credentials)",
        status=STATUS_VERIFIED,
        source="通用判据：云环境 SSRF 的高价值目标",
        source_scope=SCOPE_EXTERNAL,
        origin="human",
        severity_hint="Critical",
        notes=(
            "为什么算硬证据：响应中出现云元数据服务的特征内容，"
            "证明请求确实抵达链路本地地址。仅在响应体比对可复算。"
        ),
    ),
)


def _ensure_dir(path: str) -> None:
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        pass


def rule_file(rule_dir: Optional[str] = None) -> str:
    return os.path.join(rule_dir or default_rule_dir(), "evidence_rules.json")


def load_rules(rule_dir: Optional[str] = None, *, include_seed: bool = True) -> List[EvidenceRule]:
    """加载规则：种子规则 + 磁盘上已沉淀的规则（同 rule_id 时磁盘优先）。"""
    by_id: Dict[str, EvidenceRule] = {}
    if include_seed:
        for r in SEED_RULES:
            by_id[r.rule_id] = EvidenceRule.from_dict(r.to_dict())
    p = rule_file(rule_dir)
    if os.path.exists(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("rules") or []:
                r = EvidenceRule.from_dict(item)
                if r.rule_id:
                    by_id[r.rule_id] = r
        except Exception:  # noqa: BLE001 - 规则库损坏不得中断扫描
            pass
    return list(by_id.values())


def save_rules(rules: Iterable[EvidenceRule], rule_dir: Optional[str] = None) -> str:
    """原子写规则库（先写临时文件再 replace），避免半份快照。"""
    d = rule_dir or default_rule_dir()
    _ensure_dir(d)
    p = rule_file(d)
    payload = {
        "schema": "vulnclaw.evidence_rules/1",
        "saved_at": time.time(),
        "rules": [r.to_dict() for r in rules if r.rule_id],
    }
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    return p


def match_rules(
    finding: Dict[str, Any],
    rules: Optional[Sequence[EvidenceRule]] = None,
    *,
    rule_dir: Optional[str] = None,
    only_verified: bool = True,
) -> List[RuleHit]:
    """对一条 finding 跑全部规则，返回命中记录（可审计）。

    冲突处理：若同一 vuln_type_key 上同时有正向命中与 negate 命中，
    **两条都返回**，由调用方裁决 —— 本函数不静默择一。
    """
    rs = list(rules) if rules is not None else load_rules(rule_dir)
    type_key = _type_key(finding)
    hits: List[RuleHit] = []
    for r in rs:
        if only_verified and r.status != STATUS_VERIFIED:
            continue
        # 2026-10-24 修缺陷（接线时实测发现）：原条件是
        #   if type_key and r.vuln_type_key and r.vuln_type_key != type_key: continue
        # 当 finding 类型无法归一（type_key == ""）时**整段跳过类型过滤** ⇒ 所有带类型
        # 限定的规则都参与匹配。实测 xss.dom_sink_static.v1 会误命中 type=missing_security_
        # headers 的 finding（因其 evidence 恰好含 innerHTML=），违反既有守卫。
        # 正确语义：规则声明了 vuln_type_key 就必须与 finding 类型一致；
        # finding 类型不可识别时，只允许无类型限定的通用规则参与。
        if r.vuln_type_key:
            if not type_key or r.vuln_type_key != type_key:
                continue
        ok = r.matches(finding)
        if ok:
            hits.append(
                RuleHit(
                    rule_id=r.rule_id,
                    vuln_type_key=r.vuln_type_key,
                    matched=not r.negate,
                    field_hit=",".join(r.scope_fields),
                    evaluated_at=time.time(),
                    sample=str(finding.get("evidence") or "")[:200],
                )
            )
    return hits


def _type_key(finding: Dict[str, Any]) -> str:
    """把 finding.type 归一到 xss / sqli / ssrf / ... 键。"""
    t = str(finding.get("type") or "").lower()
    if not t:
        return ""
    if "xss" in t or "跨站脚本" in t:
        return "xss"
    if "sqli" in t or "sql注入" in t or "sql 注入" in t:
        return "sqli"
    if "ssrf" in t:
        return "ssrf"
    if "cmdi" in t or "命令注入" in t:
        return "cmdi"
    if "ssti" in t or "模板注入" in t:
        return "ssti"
    if "xxe" in t:
        return "xxe"
    if "nosql" in t:
        return "nosql"
    if "idor" in t or "越权" in t:
        return "idor"
    if "redirect" in t or "重定向" in t:
        return "redirect"
    return ""


def verify_rule(
    rule: EvidenceRule,
    positives: Sequence[Dict[str, Any]],
    negatives: Sequence[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    """在**独立样本**上复算一条规则，决定能否升为 verified。

    判定口径（严格，宁可错杀）：
      - 正样本召回必须 **100%**（漏一条就不算通过）
      - 负样本误报必须 **0**
      - 正负样本合计为 0 时**不通过**（无法证伪的规则不能升 verified）

    这个口径刻意严苛：规则一旦 verified 就会替代 LLM 判定，
    放一条错的进去，等于给整个 verify 链装了个假灯。
    """
    pos = list(positives or ())
    neg = list(negatives or ())
    total = len(pos) + len(neg)
    if total == 0:
        return {"ok": False, "reason": "no_samples", "recall": 0.0, "fp": 0, "total": 0}
    tp = sum(1 for x in pos if rule.matches(x))
    fp = sum(1 for x in neg if rule.matches(x))
    recall = (tp / len(pos)) if pos else 0.0
    ok = (recall == 1.0) and (fp == 0)
    return {
        "ok": ok,
        "reason": "passed" if ok else ("recall_incomplete" if recall < 1.0 else "false_positive"),
        "recall": round(recall, 4),
        "false_positive": fp,
        "tp": tp,
        "positives": len(pos),
        "negatives": len(neg),
        "total": total,
    }


def add_rule(
    rule: EvidenceRule,
    *,
    positives: Sequence[Dict[str, Any]] = (),
    negatives: Sequence[Dict[str, Any]] = (),
    rule_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """新增一条规则：先校验、后落盘。

    `origin="ai_proposed"` 的规则**必须**带正样本且通过 verify_rule 才落为 verified；
    否则落为 proposed（不参与生产判定）。这是"AI 敢想但必须自证"的闸门。
    """
    rule.created_at = rule.created_at or time.time()
    verdict = verify_rule(rule, positives, negatives)
    if rule.status == STATUS_VERIFIED and not verdict["ok"]:
        # 想直接标 verified 但没过校验 ⇒ 降级为 proposed，并记录原因
        rule.status = STATUS_PROPOSED
        rule.notes = (rule.notes + " | 降级为 proposed：" + verdict["reason"]).strip(" |")
    elif verdict["ok"]:
        rule.status = STATUS_VERIFIED
        rule.verified_at = time.time()

    rules = load_rules(rule_dir)
    existing = {r.rule_id: i for i, r in enumerate(rules)}
    if rule.rule_id in existing:
        rules[existing[rule.rule_id]] = rule
    else:
        rules.append(rule)
    path = save_rules(rules, rule_dir)
    return {"saved_to": path, "rule": rule.to_dict(), "verdict": verdict}


def rule_stats(rules: Optional[Sequence[EvidenceRule]] = None, *, rule_dir: Optional[str] = None) -> Dict[str, Any]:
    """规则库统计（供报告与验收用）。"""
    rs = list(rules) if rules is not None else load_rules(rule_dir)
    by_status: Dict[str, int] = {}
    by_scope: Dict[str, int] = {}
    by_type: Dict[str, int] = {}
    by_origin: Dict[str, int] = {}
    for r in rs:
        by_status[r.status] = by_status.get(r.status, 0) + 1
        by_scope[r.source_scope] = by_scope.get(r.source_scope, 0) + 1
        by_type[r.vuln_type_key] = by_type.get(r.vuln_type_key, 0) + 1
        by_origin[r.origin] = by_origin.get(r.origin, 0) + 1
    return {
        "total": len(rs),
        "by_status": by_status,
        "by_scope": by_scope,
        "by_type": by_type,
        "by_origin": by_origin,
        "verified": by_status.get(STATUS_VERIFIED, 0),
        "proposed": by_status.get(STATUS_PROPOSED, 0),
        "local_lab_only": by_scope.get(SCOPE_LOCAL_LAB, 0),
    }
