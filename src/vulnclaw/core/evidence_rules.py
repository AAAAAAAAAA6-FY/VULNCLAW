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
- `phases_verify._technical_signal_present()`：**2026-10-24 已实际接线**——
  它先经 `_rule_library_signal()` 查询本模块（`match_rules(only_verified=True)`），
  有 verified 规则命中即采用，无匹配规则时落回原关键词判据。
  本模块提供接口与规则库，不反向修改接线侧。

## 版本

2026-10-24 初版：接口 + 存储 + 校验 + 最小 3 类规则（XSS/SQLi/SSRF）。
2026-10-24 接线确认：phases_verify.py 先查本模块（_rule_library_signal），
无匹配规则时落回关键词判据（本模块不改接线侧）。
2026-11-02 判定核心改造：`EvidenceRule` 增 `required_kinds`（证据种类白名单，
ANY-of）与 `evidence_predicate`（PREDICATES 白名单谓词，异常 fail-closed），
pattern 命中从"充分条件"降为"必要条件之一"；种子规则 `xss.echo_payload.v1`
同步收紧（2026-11-01 CDN 边缘错误页误报事故：origin 非 application 不命中，
无 origin 信息放行不误杀旧路径）；规则库入库 `core/data/evidence_rules.json`
（bundled 种子层 + 运行时 overlay 分层，换机不丢）。
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_LOGGER = logging.getLogger(__name__)

__all__ = [
    "EvidenceRule",
    "RuleHit",
    "PREDICATES",
    "default_rule_dir",
    "bundled_rule_dir",
    "bundled_rule_file",
    "runtime_rule_dir",
    "load_rules",
    "save_rules",
    "match_rules",
    "match_reason",
    "evidence_kinds",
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


def _repo_root() -> str:
    # 必须 4 层：core -> vulnclaw -> src -> 仓库根。
    # （2026-10-24 修缺陷：只做 3 层 dirname 会得到 src/，规则库空转。）
    return os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))


def bundled_rule_dir() -> str:
    """随代码入库的种子规则库目录（core/data/，与 tool_directory.yaml 同层）。"""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def bundled_rule_file() -> str:
    """入库种子规则库文件（src/vulnclaw/core/data/evidence_rules.json，git 追踪）。"""
    return os.path.join(bundled_rule_dir(), "evidence_rules.json")


def runtime_rule_dir() -> str:
    """运行时 overlay 目录（_runtime_cache/rules，.gitignore 覆盖的历史/沉淀层）。"""
    return os.path.join(_repo_root(), "_runtime_cache", "rules")


def default_rule_dir() -> str:
    """规则库默认目录：入库种子层 core/data/（换机不丢）。

    历史：2026-10-24 修缺陷时此处 4 层 dirname 指向 _runtime_cache/rules ——
    该目录已被 .gitignore 覆盖，换机即丢。2026-11-02 起默认目录改为随代码
    入库的 core/data/；_runtime_cache/rules 降级为运行时 overlay，由
    load_rules() 分层合并（磁盘规则同 id 优先），save_rules 仍写 overlay。
    显式传 rule_dir 的调用方（测试/沙箱）语义不变。
    """
    return bundled_rule_dir()


# ============================================================
# 证据种类归一 + 白名单谓词（2026-11-02 判定核心改造）
# ============================================================
#: 证据种类别名表：`evidence_kinds()` 文本归类的唯一口径（受控子串，粗粒度，
#: 宁松勿严——判定核心的强约束在 pattern 与谓词；required_kinds 只做形态门）。
_KIND_ALIASES: Dict[str, Tuple[str, ...]] = {
    "reflected_input": ("回显", "反射", "echo", "reflect"),
    "response_body": ("响应体", "响应内容", "response_snippet", "response body", "snippet"),
    "response_header": ("响应头", "set-cookie", "response header"),
    "status_code": ("状态码", "status"),
    "oob_callback": ("oob", "带外", "interactsh", "callback", "回调"),
    "timing": ("延时", "延迟", "耗时", "sleep", "timing"),
    "db_error": ("数据库报错", "sql 报错", "sql syntax", "sqlstate", "ora-"),
    "dom_feature": ("dom", "innerhtml", "document.write", "sink"),
    "diff_divergence": ("差分", "diverge", "布尔", "长度差", "a/b"),
    "error_page": ("错误页", "error page", "error code", "cf-ray", "cloudflare"),
}

#: 响应来源语义值（与 core/response_origin.SOURCES 对齐；刻意用字面量，
#: 避免 core 内部循环依赖——response_origin 不 import 本模块）。
_ORIGIN_SOURCES: Tuple[str, ...] = ("application", "edge", "generic_error", "unknown")
_ORIGIN_APPLICATION = "application"

#: 边缘/网关错误页文本特征（口径来源：docs/records/incidents/2026-11-01-*.md
#: 与 core/response_origin.py 的边缘特征词表）。
_EDGE_TEXT_MARKERS: Tuple[str, ...] = (
    "cf-ray", "cloudflare ray id", "cloudflare", "error code:", "origin dns error",
    "attention required", "checking your browser", "bad gateway",
    "service unavailable",
)


def _looks_like_edge_error_text(text: str) -> bool:
    """文本是否带边缘/网关错误页特征词（纯子串，可复算）。"""
    t = (text or "").lower()
    if not t:
        return False
    return any(m in t for m in _EDGE_TEXT_MARKERS)


def _declared_origin(vuln: Dict[str, Any]) -> str:
    """读取 finding 上声明的响应来源，仅认 response_origin.SOURCES 语义。

    兼容键顺序：response_origin / origin（engine 侧两种写法都出现过）。
    值不在源语义集合内（如 CORS 引擎把攻击者域名写进 origin 键）一律视为
    "无 origin 信息"——判定核心不得误读语义不同的同名键。
    """
    for key in ("response_origin", "origin"):
        raw = vuln.get(key)
        if isinstance(raw, dict):
            raw = raw.get("source")
        if not isinstance(raw, str):
            continue
        val = raw.strip().lower()
        if val in _ORIGIN_SOURCES:
            return val
    return ""


def evidence_kinds(finding: Dict[str, Any]) -> Set[str]:
    """把 finding 归一为证据种类集合（required_kinds ANY-of 判定的唯一口径）。

    三层叠加：①显式声明 `evidence_kinds`/`evidence_kind`（列表/元组/逗号串，
    优先）；②结构推断（response_snippet/status 等字段存在性，可靠）；
    ③文本归类（evidence/response_snippet/detail 走 _KIND_ALIASES，粗粒度）。
    纯函数：不访问网络/时间/环境。
    """
    kinds: Set[str] = set()
    declared = finding.get("evidence_kinds", finding.get("evidence_kind"))
    if isinstance(declared, str):
        kinds.update(x.strip().lower() for x in declared.split(",") if x.strip())
    elif isinstance(declared, (list, tuple, set)):
        kinds.update(str(x).strip().lower() for x in declared)
    if finding.get("response_snippet"):
        kinds.add("response_body")
    if finding.get("response_headers"):
        kinds.add("response_header")
    if finding.get("oob_confirmed") or finding.get("oob"):
        kinds.add("oob_callback")
    blob = " ".join(
        str(finding.get(k) or "") for k in ("evidence", "response_snippet", "detail")
    ).lower()
    for kind, aliases in _KIND_ALIASES.items():
        if any(a in blob for a in aliases):
            kinds.add(kind)
    return kinds


def _pred_not_edge_origin(vuln: Dict[str, Any], rule: "EvidenceRule") -> bool:
    """拦 2026-11-01 事故：CDN/边缘错误页回显注入串被当成应用反射。

    语义（真值锚点：docs/records/incidents/2026-11-01-host-header-engine-
    cdn-error-page-false-positive.md）：
    - vuln **无 origin 信息**（键缺失/值非源语义）⇒ True 放行——不误杀
      没有接线 origin 字段的旧路径；
    - 有 origin 且 == application ⇒ True；
    - 有 origin 且 != application（edge / generic_error / unknown）⇒ False——
      响应不是应用产生，回显不构成应用反射证据。
    """
    src = _declared_origin(vuln)
    if not src:
        return True
    return src == _ORIGIN_APPLICATION


def _pred_not_upstream_error_page(vuln: Dict[str, Any], rule: "EvidenceRule") -> bool:
    """证据若自述为上游/网关错误页（状态码档位 + 特征词），不构成应用级证据。

    口径与事故记录的 `_looks_like_upstream_error_page` 对齐：
    status >= 500 恒拦；400-499 且带网关特征词拦；无状态码只看特征词；
    < 400 放行。仅使用 finding 上可复算字段（status/status_code + 文本）。
    """
    status = vuln.get("status", vuln.get("status_code"))
    try:
        code = int(status) if status is not None else None
    except (TypeError, ValueError):
        code = None
    blob = " ".join(
        str(vuln.get(k) or "") for k in ("evidence", "response_snippet", "detail")
    )
    marker = _looks_like_edge_error_text(blob)
    if code is None:
        return not marker
    if code >= 500:
        return False
    if code >= 400:
        return not marker
    return True


#: 受限白名单谓词注册表：`evidence_predicate` 只能引用这里注册的纯函数。
#: 签名统一 `(vuln: dict, rule: EvidenceRule) -> bool`；执行异常/未注册名
#: 一律 fail-closed（返回 False + warning），不允许谓词故障放行误报。
PREDICATES: Dict[str, Callable[[Dict[str, Any], "EvidenceRule"], bool]] = {
    "not_edge_origin": _pred_not_edge_origin,
    "not_upstream_error_page": _pred_not_upstream_error_page,
}


@dataclass
class EvidenceRule:
    """一条证据判据。

    判定链（2026-11-02 改造）：`pattern` + `scope_fields` 命中只是**必要条件
    之一**，随后还要过 `required_kinds`（证据种类 ANY-of 白名单，空=不设限）
    与 `evidence_predicate`（PREDICATES 白名单纯函数谓词，空=不设限；
    异常/未注册名 fail-closed False）。三关全过才命中，negate 在链尾生效。
    其余字段均为审计元数据，不参与判定。这是可复算的前提。
    """

    rule_id: str
    vuln_type_key: str          #: 归一的漏洞类型键，如 "xss" / "sqli" / "ssrf"
    name: str                   #: 人读名称
    pattern: str                #: 正则（大小写不敏感），对 evidence 文本匹配
    scope_fields: Tuple[str, ...] = ("evidence",)  #: 参与匹配的 finding 字段
    required_kinds: Tuple[str, ...] = ()  #: 证据种类白名单（ANY-of，空=不设限）
    negate: bool = False        #: True 表示"命中即否定"（用于排除误报）
    status: str = STATUS_PROPOSED
    source: str = ""            #: 样本来源说明（哪次实测 / 哪份报告）
    source_scope: str = SCOPE_LOCAL_LAB
    origin: str = "human"       #: human / ai_proposed
    evidence_predicate: str = ""  #: PREDICATES 白名单谓词名（空=不设限）
    severity_hint: str = ""     #: 命中时的严重度建议（可选，不参与判定）
    created_at: float = 0.0
    verified_at: float = 0.0
    notes: str = ""

    # ---- 判定（纯函数，无副作用） ----
    def matches(self, finding: Dict[str, Any]) -> bool:
        """对单条 finding 判定。纯函数：同样的输入必然同样的输出。

        判定链（2026-11-02 起，pattern 命中只是必要条件之一）：
          ① pattern 不命中 ⇒ False（快路径保持）；
          ② pattern 命中但 required_kinds 非空且 finding 证据不具备
             任何声明种类 ⇒ False（形态不足，回显出现不能定罪）；
          ③ evidence_predicate 已注册且对 (finding, rule) 返回 False ⇒
             False（谓词否决，如非 application 来源的错误页回显）。
          三关全过才 True；negate 语义在链尾生效（not negate）。
          predicate 未注册/执行异常 ⇒ fail-closed False + warning。
        """
        if self.status == STATUS_RETIRED:
            return False
        try:
            rx = re.compile(self.pattern, re.IGNORECASE)
        except re.error:
            return False
        hit = False
        for fname in self.scope_fields:
            raw = finding.get(fname)
            if raw is None:
                continue
            text = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, sort_keys=True)
            try:
                if rx.search(text):
                    hit = True
                    break
            except Exception:  # noqa: BLE001 - 单字段异常不得中断判定
                continue
        if not hit:
            return False
        # ② required_kinds：证据必须具备声明种类之一（ANY-of）
        required = tuple(k for k in self.required_kinds if k)
        if required:
            kinds = evidence_kinds(finding)
            if not kinds.intersection(required):
                _LOGGER.warning(
                    "evidence_rules: rule %s requires kinds %s but finding provides %s",
                    self.rule_id, list(required), sorted(kinds),
                )
                return False
        # ③ evidence_predicate：白名单纯函数，未注册/异常 fail-closed
        name = (self.evidence_predicate or "").strip()
        if name:
            fn = PREDICATES.get(name)
            if fn is None:
                _LOGGER.warning(
                    "evidence_rules: rule %s references unregistered predicate %r (fail-closed)",
                    self.rule_id, name,
                )
                return False
            try:
                if not fn(finding, self):
                    return False
            except Exception as exc:  # noqa: BLE001 - 谓词故障不得放行误报
                _LOGGER.warning(
                    "evidence_rules: predicate %r of rule %s raised %r (fail-closed)",
                    name, self.rule_id, exc,
                )
                return False
        return not self.negate

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "vuln_type_key": self.vuln_type_key,
            "name": self.name,
            "pattern": self.pattern,
            "scope_fields": list(self.scope_fields),
            "required_kinds": list(self.required_kinds),
            "negate": self.negate,
            "status": self.status,
            "source": self.source,
            "source_scope": self.source_scope,
            "origin": self.origin,
            "evidence_predicate": self.evidence_predicate,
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
            required_kinds=tuple(
                str(k) for k in (d.get("required_kinds") or ()) if str(k).strip()
            ),
            negate=bool(d.get("negate")),
            status=str(d.get("status") or STATUS_PROPOSED),
            source=str(d.get("source") or ""),
            source_scope=str(d.get("source_scope") or SCOPE_LOCAL_LAB),
            origin=str(d.get("origin") or "human"),
            evidence_predicate=str(d.get("evidence_predicate") or ""),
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
        required_kinds=("reflected_input", "response_body"),
        evidence_predicate="not_edge_origin",
        status=STATUS_VERIFIED,
        source="通用判据（非本靶场特有）：反射型 XSS 的经典证据形态",
        source_scope=SCOPE_EXTERNAL,
        origin="human",
        severity_hint="High",
        notes=(
            "为什么算硬证据：注入的 payload 原样出现在应用产生的响应体中，"
            "是反射存在的直接观测。但**仅回显不等于可执行**——需结合 Content-Type "
            "与上下文（HTML/属性/脚本）判断。本条只证明'反射'，不单独证明'可执行'。"
            "2026-11-02 收紧：required_kinds 限定反射/响应体形态；"
            "predicate=not_edge_origin 拦截 CDN/边缘错误页回显（2026-11-01 事故："
            "Cloudflare 边缘错误页回显注入 Host 被误判为应用反射）——origin 声明为"
            "非 application 时不命中，无 origin 信息放行不误杀旧路径。"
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


def _read_rule_file(path: str) -> List[EvidenceRule]:
    """读单个规则文件；损坏时返回空（调用方保证种子兜底，扫描不崩）。"""
    if not os.path.exists(path):
        return []
    out: List[EvidenceRule] = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for item in data.get("rules") or []:
            r = EvidenceRule.from_dict(item)
            if r.rule_id:
                out.append(r)
    except Exception:  # noqa: BLE001 - 规则库损坏不得中断扫描
        pass
    return out


def _merge_rules(by_id: Dict[str, EvidenceRule], incoming: Iterable[EvidenceRule]) -> None:
    """同 id 合并：后层覆盖前层；唯一例外——"旧形态快照不得降级收紧形态"。

    2026-11-02 schema 扩展（EvidenceRule 增 required_kinds / evidence_predicate）
    的一次性迁移语义：扩展**之前**落盘的快照不带新字段，若让它按磁盘优先
    覆盖种子/入库层的收紧形态，判定核心收紧在本机永久空转。故规定：
    后层副本 required_kinds 与 evidence_predicate 全空、而前层任一非空时，
    保留前层收紧形态。用户要显式关闭某条种子的收紧：编辑入库种子层该条，
    或改用新 rule_id（旧 id + 新字段仍旧尊重后层覆盖）。
    """
    for r in incoming:
        prev = by_id.get(r.rule_id)
        if prev is None:
            by_id[r.rule_id] = r
            continue
        prev_tight = bool(prev.required_kinds or prev.evidence_predicate)
        inc_tight = bool(r.required_kinds or r.evidence_predicate)
        if prev_tight and not inc_tight:
            _LOGGER.debug(
                "evidence_rules: keep tightened form of %s (later-layer copy lacks new fields)",
                r.rule_id,
            )
            continue
        by_id[r.rule_id] = r


def load_rules(rule_dir: Optional[str] = None, *, include_seed: bool = True) -> List[EvidenceRule]:
    """加载规则，分层合并、同 rule_id 后层覆盖前层（迁移例外见 _merge_rules）：

    - 默认（rule_dir=None）：SEED_RULES → 入库种子层 core/data/evidence_rules.json
      （bundled_rule_file，随代码入库换机不丢）→ 运行时 overlay
      _runtime_cache/rules/evidence_rules.json（历史沉淀与运行时新增，磁盘优先）。
    - 显式传 rule_dir（测试/沙箱）：SEED_RULES → 该目录下 evidence_rules.json，
      与既有行为一致。
    """
    by_id: Dict[str, EvidenceRule] = {}
    if include_seed:
        for r in SEED_RULES:
            by_id[r.rule_id] = EvidenceRule.from_dict(r.to_dict())
    if rule_dir is None:
        # 分层：bundled 种子层打底，运行时 overlay 覆盖（磁盘规则同 id 优先）
        _merge_rules(by_id, _read_rule_file(bundled_rule_file()))
        _merge_rules(by_id, _read_rule_file(rule_file(runtime_rule_dir())))
    else:
        _merge_rules(by_id, _read_rule_file(rule_file(rule_dir)))
    return list(by_id.values())


def save_rules(rules: Iterable[EvidenceRule], rule_dir: Optional[str] = None) -> str:
    """原子写规则库（先写临时文件再 replace），避免半份快照。

    落盘目标：显式 rule_dir（测试/沙箱）语义不变；不传 rule_dir 时写**运行时
    overlay**（_runtime_cache/rules）——沉淀是运行时状态，不得污染随代码入库的
    种子层 core/data/（读取时由 load_rules 分层合并、overlay 同 id 优先）。
    """
    d = rule_dir or runtime_rule_dir()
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
