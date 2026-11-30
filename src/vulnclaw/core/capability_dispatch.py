"""能力派发层 —— 让治理目录的「能力降级链」**真的能调度工具**（平台扩展点）。

## 为什么需要这个模块

`core/tool_governance.py::resolve_capability()` 一直只做「可用性解析 + 排序 + 内置
兜底标注」，**从不执行任何东西**。全项目唯一让它参与真实调度的地方是
`modules/recon.py::PortScanner._port_scan_order()`（且被硬编码元组收窄）。
其后果就是平台化目标里的核心病症：**工具名散落成字面量**，新增一个工具要改
Python 代码；而"声明在 YAML 里"根本不会让它被调用。

本模块把「能力 → 候选 → 处理函数」这条链抽成**与工具名无关**的机制：
调用方只声明「我具备哪个能力、每个工具名的输出由谁解析」，调度顺序与可用性
判定全部来自治理目录。

## 稳定性约定（本模块的红线）

1. **绝不 import 工具名**：本模块只处理字符串与回调，任何第三方工具名都是数据。
2. **任何异常都不得中断主流程**：`dispatch()` 对单个候选的失败只记日志并继续，
   全部候选失败也**不抛异常**（返回带 trace 的失败结果），与
   `core/tool_registry.py` 顶部的治理红线一致（"治理层任何异常都不得影响执行"）。
3. **无处理函数的候选不调度**：这是本项目已记录事故的直接教训 —— 见
   `docs/records/incidents/2026-09-18-capability-chain-dead-code.md`。
   `modules/recon.py:1200-1203` 与治理目录 `tool_directory.yaml` 的 port_scan
   注释都写明了同一理由：调度一个没有输出解析器的候选，会得到
   **"执行成功但解析为空"** 的假结果 —— 比不降级更糟，因为它是**静默漏报**。
4. **不缓存治理结果**：顺序每次现查（`resolve_capability` 自身已有指纹缓存，
   见 `ToolGovernance.directory()`），避免本层成为第二个失效点。

## 用法

    from vulnclaw.core.capability_dispatch import register_handler, dispatch

    register_handler("port_scan", "nmap", _parse_nmap_and_return_open_ports)

    outcome = await dispatch("port_scan", explicit=settings.port_scan_tool, hosts=hosts)
    if outcome.value:
        ...

`handler` 可以是同步或异步 callable，签名 `handler(**kwargs) -> Any`（或 awaitable）。
处理器返回「真值」即视为该候选成功，`dispatch()` 立即返回、不再尝试后续候选。
"""

from __future__ import annotations

import inspect
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger

__all__ = [
    "register_handler",
    "unregister_handler",
    "handler_for",
    "registered_handlers",
    "declared_capabilities",
    "capability_wiring",
    "wired_capabilities",
    "unwired_capabilities",
    "ordered_candidates",
    "dispatch",
    "DispatchOutcome",
    "AwakenCapability",
    "TriggerRule",
    "TriggerOutcome",
    "FindingTriggerState",
    "AWAKEN_CAPABILITIES",
    "match_rules",
    "trigger_finding",
    "trigger_rules",
    "awaken_capabilities",
    "engine_exists",
]

#: capability -> {tool_name -> handler}
_HANDLERS: Dict[str, Dict[str, Callable[..., Any]]] = {}


# ============================================================
# ============================================================
def register_handler(capability: str, tool: str, handler: Callable[..., Any]) -> None:
    """为 `(capability, tool)` 登记输出处理函数（平台扩展点）。

    重复登记同名工具 → 后者覆盖并告警（与 `engines/__init__.py` 的同名策略一致：
    显式覆盖要留痕，否则会是"改了没生效"的静默陷阱）。
    """
    if not capability or not tool:
        raise ValueError("capability / tool 不得为空")
    if not callable(handler):
        raise TypeError(f"handler 必须可调用，得到 {type(handler).__name__}")
    bucket = _HANDLERS.setdefault(str(capability), {})
    name = str(tool)
    if name in bucket and bucket[name] is not handler:
        logger.warning(
            "⚠️ 能力派发：%s/%s 的处理函数被覆盖（%r → %r）",
            capability, name, bucket[name], handler,
        )
    bucket[name] = handler


def unregister_handler(capability: str, tool: str) -> bool:
    """注销登记；返回是否确实移除了一条（测试与热插拔用）。"""
    bucket = _HANDLERS.get(str(capability))
    if not bucket or str(tool) not in bucket:
        return False
    del bucket[str(tool)]
    return True


def handler_for(capability: str, tool: str) -> Optional[Callable[..., Any]]:
    """取该 `(capability, tool)` 的处理函数；未登记 → None。"""
    return (_HANDLERS.get(str(capability)) or {}).get(str(tool))


def registered_handlers(capability: str) -> List[str]:
    """该能力下已登记处理函数的工具名（字典序，便于断言与展示）。"""
    return sorted((_HANDLERS.get(str(capability)) or {}).keys())


# ============================================================
# ------------------------------------------------------------
# The only authoritative source for the question 'Who has the output parser?'
#
# Dispatching, all else is dead data in YAML, and there is no mechanism to prove this (guard is missing).
# This section expands both sides into a comparable structure for guard mechanical assertions:
#
# When the governance layer is unavailable, always return empty (do not throw), and the guard's 'non-empty lower bound' assertion handles degradation.
# ============================================================
def declared_capabilities() -> Dict[str, List[str]]:
    """治目声明的能力 → 候选工具名列表（**原样**，不做可用性过滤）。

    只取 capabilities.<name>.candidates，**不含** builtin_fallback
    （后者是展示标签、不是可执行候选，见 ordered_candidates 第 ④ 条）。
    """
    try:
        from vulnclaw.core.tool_governance import get_governance

        caps = get_governance().directory().get("capabilities") or {}
    except Exception:  # noqa: BLE001 - Return empty when governance layer is unavailable (never throw)
        caps = {}
    out: Dict[str, List[str]] = {}
    for cap, spec in (caps or {}).items():
        out[str(cap)] = [str(c) for c in ((spec or {}).get("candidates") or [])]
    return out


def capability_wiring() -> Dict[str, Dict[str, Any]]:
    """每个**已声明**能力的接线状态（声明 ↔ 实际可派发）。

    返回形如：

        {"port_scan": {"candidates": ["naabu", ...], "wired_tools": ["fscan", ...],
                       "wired": True, "has_candidates": True,
                       "builtin_fallback": "builtin_socket_scan"}, ...}

    · wired_tools  —— 该能力在注册表里**真正登记了处理函数**的工具名；
    · wired       —— wired_tools 非空（= 能被 dispatch 真派发）；
    · has_candidates —— 治目里这条能力有没有候选（candidates: [] 是有意的空链，
      不算「未接线」，也不算「已接线」）。
    """
    try:
        from vulnclaw.core.tool_governance import get_governance

        caps = get_governance().directory().get("capabilities") or {}
    except Exception:  # noqa: BLE001
        caps = {}
    out: Dict[str, Dict[str, Any]] = {}
    for cap, names in declared_capabilities().items():
        wired_tools = registered_handlers(cap)
        try:
            fb = str(((caps.get(cap) or {}).get("builtin_fallback")) or "")
        except Exception:  # noqa: BLE001
            fb = ""
        out[cap] = {
            "candidates": names,
            "wired_tools": wired_tools,
            "wired": bool(wired_tools),
            "has_candidates": bool(names),
            "builtin_fallback": fb,
        }
    return out


def wired_capabilities() -> List[str]:
    """已接线（注册表里有处理函数）的能力名列表（字典序）。"""
    return sorted(cap for cap, st in capability_wiring().items() if st["wired"])


def unwired_capabilities() -> List[str]:
    """声明了候选、却**没有任何处理函数**的能力名列表（字典序）。

    ⚠️ 这就是「声明 ≠ 接线」的机器可读形态：这些能力在治目里有候选，
    但派发层拿不到任何能解析输出的执行者 ⇒ dispatch() 对它们必然返回空结果
    （静默漏报）。**它不是错误，是待接线清单** —— 谁要接线，先在这里看见它。
    """
    return sorted(cap for cap, st in capability_wiring().items()
                  if st["has_candidates"] and not st["wired"])


# ============================================================
# Candidate order (driven by governance directory)
# ============================================================
def ordered_candidates(
    capability: str,
    *,
    explicit: Optional[str] = None,
    require_handler: bool = True,
    handler_probe: Optional[Callable[[str], Any]] = None,
) -> Tuple[List[str], List[Dict[str, str]]]:
    """返回 `(可调度候选名列表, 被跳过的候选及理由)`。

    顺序语义（与 `modules/recon.py::_port_scan_order` 完全一致，此处是它的推广）：
      ① `explicit`（用户显式指定的工具）且**有处理函数** → 排第一（行为兼容）；
      ② 治理目录 `capabilities.<capability>.candidates` 里其余「可用且健康」的候选；
      ③ 无处理函数的候选默认**不调度**（理由见模块 docstring 第 3 条）；
      ④ 治理目录里的 `builtin_fallback` 是展示标签、不是函数 ⇒ 一律跳过，
         内置兜底由各调用方自己持有（见 `recon.py` 的 socket 扫描分支）。

    `handler_probe`：可选的「该工具名是否有处理函数」判定器。默认用本模块注册表
    （`handler_for`）。调用方若有**更强**的解析能力（如 `recon.py` 的
    `_port_parser_for` 在显式表之外还反射探测 `_scan_with_<名字>` 命名约定），
    应把它传进来 —— 这样「谁可调度」仍由调用方单一决定，本模块只负责
    顺序、可用性与跳过理由，避免出现第二份真相。

    治理层不可用时（导入失败/YAML 损坏）**不抛异常**：只返回 `explicit` 一项
    （若它有处理函数），并记一条 debug —— 调用方据此走自己的内置兜底。
    """
    order: List[str] = []
    skipped: List[Dict[str, str]] = []
    cap = str(capability)
    probe = handler_probe or (lambda n: handler_for(cap, n))

    def _admit(name: Optional[str], *, source: str) -> None:
        key = str(name or "").strip()
        if not key or key in order:
            return
        if source == "explicit":
            try:
                from vulnclaw.core.tool_registry import tool_available

                if not tool_available(key):
                    # ⚠️ Explicit alert is required, must not be silently skipped. This is a solidified guard in this project.
                    # （`tests/test_env_selfcheck.py::test_unavailable_capability_never_returns_silently`，
                    # Note that `tool_available` checks `TOOL_DENYLIST` (`settings.tool_denylist`)
                    logger.warning(
                        "⚠️ [能力派发] 候选 %s 不可用（未安装 / 已被 TOOL_DENYLIST 关闭），跳过（能力=%s）",
                        key,
                        cap,
                    )
                    skipped.append({"tool": key, "reason": "unavailable", "source": source})
                    return
            except Exception:  # # noqa: BLE001 - Handle failure as 'unavailable' (fail-closed).
                logger.warning(
                    "⚠️ [能力派发] 候选 %s 可用性判定异常，按不可用处理（fail-closed，能力=%s）",
                    key,
                    cap,
                )
                skipped.append({"tool": key, "reason": "availability_unknown", "source": source})
                return
        if require_handler:
            try:
                # The guard is as good as non-existent. Use bool() to unify, both forms are acceptable.
                has = bool(probe(key))
            except Exception:  # noqa: BLE001 - Handler exceptions are treated as 'no handler function'
                has = False
            if not has:
                skipped.append({"tool": key, "reason": "no_handler", "source": source})
                return
        order.append(key)

    if explicit:
        _admit(explicit, source="explicit")

    try:
        from vulnclaw.core.tool_governance import get_governance

        for cand in get_governance().resolve_capability(cap):
            name = cand.get("tool")
            if cand.get("builtin"):
                skipped.append({"tool": str(name), "reason": "builtin_label",
                                "source": "capability_chain"})
                continue
            if not cand.get("usable"):
                skipped.append({"tool": str(name), "reason": "unusable",
                                "source": "capability_chain"})
                continue
            _admit(name, source="capability_chain")
    except Exception as exc:  # noqa: BLE001 - Unavailable governance does not block scheduling
        logger.debug(f"  [~] 能力链 {cap} 解析失败（走调用方内置兜底）: {exc}")

    return order, skipped


# ============================================================
# ============================================================
class DispatchOutcome:
    """一次能力派发的结果。

    属性：
      · `value`  — 首个成功候选的返回值（全部失败 → None）
      · `tool`   — 产出该结果的工具名（全部失败 → ""）
      · `trace`  — 逐候选的 `(tool, ok, detail)`，供日志与测试断言
      · `skipped`— 被跳过的候选及理由（与 `ordered_candidates` 同形）
    """

    __slots__ = ("value", "tool", "trace", "skipped")

    def __init__(self, value: Any = None, tool: str = "",
                 trace: Optional[List[Tuple[str, bool, str]]] = None,
                 skipped: Optional[List[Dict[str, str]]] = None):
        self.value = value
        self.tool = tool
        self.trace = trace or []
        self.skipped = skipped or []

    def __bool__(self) -> bool:
        return self.tool != ""

    def __repr__(self) -> str:  # pragma: no cover - Diagnostic use only
        return (f"DispatchOutcome(tool={self.tool!r}, value={self.value!r}, "
                f"trace={self.trace!r}, skipped={self.skipped!r})")


def _shadow_record_candidates(capability: str, order: List[str],
                              skipped: Dict[str, str], explicit: Optional[str]) -> None:
    """ToolSelector 影子模式（2026-10-25）：**只记录，不决策**。

    背景（双模型讨论结论，见 docs/design/TOOLCHAIN_SELECTION_AND_REA_BORROW.md）：
    某能力下有多个工具时，"该选哪个/选几个"目前完全由 ordered_candidates 的静态
    优先级决定，没有任何数据能回答"这个选择对不对"。

    影子模式的作用：把**每次实际发生的候选排序**落进任务账本（task_events.jsonl），
    带 detail.selector="static_v1" + 候选顺序 + 被跳过原因。
    这样跑若干轮后可以离线对比：
      - 若某工具从没被选中过 → 它是死配置（或优先级配错了）
      - 若每次都只用到第一个 → 说明后面的工具是纯冗余
      - 若 skipped 里出现大量 no_handler → 声明与接线脱节

    **绝对不改变 dispatch 的行为**：不拦截、不重排、不影响返回值。
    任何异常一律吞掉（账本永不阻断主流程）。

    升级路径：等有了选择判据（目标特征/耗时/证据互补），把这里换成真正的
    ToolSelector 决策，并让 detail.selector 带上版本号便于 A/B 对比。
    """
    try:
        from vulnclaw.core.task_ledger import ledger_emit
        ledger_emit(
            "tool_candidates",
            task_id=None,
            source="capability_dispatch",
            detail={
                "capability": str(capability),
                "selector": "static_v1",
                "explicit": explicit or "",
                "order": list(order)[:8],
                "n_candidates": len(order),
                "skipped": dict(list((skipped or {}).items())[:8]),
            },
        )
    except Exception:  # # noqa: BLE001 - Ledger must not affect dispatch
        pass


def _shadow_record_outcome(capability: str, tool: str, ok: bool,
                             trace: List[Tuple[str, bool, str]],
                             skipped: List[Dict[str, str]]) -> None:
    """ToolSelector 影子模式第二段：记录**最终决策**（2026-10-25）。

    与 _shadow_record_candidates（记录候选排序）互补，这一段回答：
      - 最终用了哪个工具（tool="" 表示全败）
      - 试了几个候选才成功（trace 长度）
      - 每个候选为什么失败（trace 的 detail）

    两段合起来才能算「工具价值密度」：
      某工具成功率 = 它作为 tool 的次数 / 它在 order 里出现的次数
      某候选纯冗余 = 它在 order 里出现但从不是 tool，且失败原因恒为 no_handler

    **不改变 dispatch 行为**：只落账本，任何异常吞掉。
    """
    try:
        from vulnclaw.core.task_ledger import ledger_emit
        ledger_emit(
            "tool_selected",
            task_id=None,
            source="capability_dispatch",
            detail={
                "capability": str(capability),
                "selector": "static_v1",
                "tool": str(tool),
                "ok": bool(ok),
                "tried": len(trace),
                "trace": [[str(n), bool(o), str(d)[:80]] for n, o, d in trace[:8]],
                "n_skipped": len(skipped),
            },
        )
    except Exception:  # noqa: BLE001 - Account must not affect distribution
        pass


async def dispatch(
    capability: str,
    *,
    explicit: Optional[str] = None,
    require_handler: bool = True,
    resolver: Optional[Callable[[str], Any]] = None,
    handler_probe: Optional[Callable[[str], Any]] = None,
    **kwargs: Any,
) -> DispatchOutcome:
    """按治理能力链依次尝试候选，返回**首个真值结果**。

    · 候选的处理函数异常 / 返回假值 ⇒ 记日志并试下一候选（fail-soft）。
    · 全部候选失败 ⇒ 返回 `DispatchOutcome()`（`bool()` 为 False），**不抛异常**。
    · 处理函数为同步或异步皆可（按 `inspect.isawaitable` 判定返回值，
      不去猜函数是不是协程函数，这样 `functools.partial` 与普通 lambda 都能用）。

    `resolver`：可选的 `tool_name -> handler | None` 解析器。默认查本模块注册表
    （`handler_for`）。调用方若有**更强**的解析能力（如 `recon.py` 在显式表之外
    还反射探测 `_scan_with_<名字>` 命名约定），应传入 —— 否则会出现
    「候选被放行、取处理函数时却查不到」的自相矛盾（admitted but unresolved）。

    未显式传 `handler_probe` 时，准入判定自动复用 `resolver` 的布尔结果，
    保证「谁能进候选」与「谁能被执行」**只有一个真相**（本模块 docstring 红线 4）。
    """
    if resolver is None:
        resolver = lambda name: handler_for(capability, name)  # noqa: E731
    if handler_probe is None:
        handler_probe = resolver
    order, skipped = ordered_candidates(
        capability, explicit=explicit, require_handler=require_handler,
        handler_probe=handler_probe)
    _shadow_record_candidates(capability, order, skipped, explicit)
    trace: List[Tuple[str, bool, str]] = []

    for name in order:
        try:
            handler = resolver(name)
        except Exception as exc:  # noqa: BLE001 - Parser exceptions are treated as 'unparseable'
            trace.append((name, False, "resolver_error"))
            logger.warning(
                f"  [!] 能力 {capability} 候选 {name} 的处理器解析异常"
                f"（{type(exc).__name__}: {exc}）—— 跳过"
            )
            continue
        if handler is None:
            trace.append((name, False, "no_handler"))
            continue
        if not callable(handler):
            # Misleading fault signal like 'Candidate Execution Failed'.
            trace.append((name, False, "unresolvable"))
            logger.warning(
                f"  [!] 能力 {capability} 候选 {name} 的处理器不可调用"
                f"（{type(handler).__name__}）—— 跳过；resolver 应为 name -> handler|None"
            )
            continue
        try:
            result = handler(**kwargs)
            if inspect.isawaitable(result):
                result = await result
        except Exception as exc:  # noqa: BLE001 - Single candidate failure degrades to next candidate
            logger.warning(f"  [!] 能力 {capability} 候选 {name} 执行失败，降级下一候选: {exc}")
            trace.append((name, False, f"{type(exc).__name__}: {exc}"))
            continue
        if result:
            trace.append((name, True, "ok"))
            _shadow_record_outcome(capability, name, True, trace, skipped)
            return DispatchOutcome(value=result, tool=name, trace=trace, skipped=skipped)
        trace.append((name, False, "empty_result"))
        logger.info(f"  [~] 能力 {capability} 候选 {name} 无结果，尝试下一候选...")

    _shadow_record_outcome(capability, "", False, trace, skipped)
    return DispatchOutcome(trace=trace, skipped=skipped)

# ============================================================
# ============================================================
# ----------------------------------------------------
#
# ------------------------------
# Only **append** tasks, do not change the order of any existing stages;
#
# ------------------------------------------
#
# --------------------------------
# note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
# ============================================================


@dataclass(frozen=True)
class AwakenCapability:
    """被唤醒的一项能力（能力 ID + 它落成任务时的形态）。

    mode:
      · "param"  —— 参数级能力：投递 engine_bundle 任务，需要 (target, param)；
                    典型是"同一注入点上换一组引擎继续深挖"。
      · "target" —— 目标级能力：投递 global_scan 任务，只需要 target；
                    典型是"对同一资产做路径/暴露面探测"（如 source_code_leak）。

    engines 必须是 vulnclaw.engines.ENGINE_REGISTRY 里**真实存在**的引擎名 ——
    这是本模块 docstring 红线 3 在触发器侧的等价物：调度一个不存在的执行者，
    只会得到"执行成功但零结果"的假象（静默漏报），由 engine_exists() 在投递前剔除。
    """

    id: str
    mode: str
    engines: Tuple[str, ...]
    priority: int = 9
    payload_limit: int = 12
    note: str = ""


@dataclass(frozen=True)
class TriggerRule:
    """一条触发规则：finding 的 (type, severity, evidence 特征) -> 应唤醒的能力 ID 列表。

    · type_keywords  —— finding.type **小写子串**匹配（任一命中即可）；
    · min_severity   —— 严重度下限（info<low<medium<high<critical）；
    · evidence_any   —— 证据特征的**正则**（re.search，忽略大小写），任一命中即可；
                        为空表示"该类 finding 落地即足够"，不再要求证据特征；
    · evidence_none  —— 反证特征：任一命中则**不触发**（用于排掉易误报形态）；
    · cascade_source —— 该链路在 attack_graph._CASCADE_RULES 里的**源关键词**，
                        由 tests/test_capability_triggers.py 做一致性守卫：
                        规则表与图上已有的级联边必须指同一类关系（不许各说各话）。
    """

    id: str
    capabilities: Tuple[str, ...]
    type_keywords: Tuple[str, ...]
    min_severity: str = "low"
    evidence_any: Tuple[str, ...] = ()
    evidence_none: Tuple[str, ...] = ()
    cascade_source: str = ""
    note: str = ""


AWAKEN_CAPABILITIES: Dict[str, AwakenCapability] = {
    # --- SSRF hit and evidence shows 'Hit internal network port/Connection Failed' -> Internal Network Port/Service Probing ---
    "intranet_service_probe": AwakenCapability(
        id="intranet_service_probe", mode="param", engines=("ssrf",),
        priority=9, payload_limit=16,
        note="SSRF 已有内网回显 -> 同一注入点加深内网端口/服务枚举",
    ),
    "exposure_surface_probe": AwakenCapability(
        id="exposure_surface_probe", mode="target",
        engines=("prometheus_metrics", "spring_actuator", "admin_console_exposure"),
        priority=7, payload_limit=8,
        note="SSRF 确认出网能力 -> 同资产暴露面（指标/执行器/管理台）复核",
    ),
    "file_read_chain": AwakenCapability(
        id="file_read_chain", mode="param",
        engines=("lfi", "rfi", "backup_file_leak"),
        priority=9, payload_limit=16,
        note="LFI 确认 -> 敏感文件读取（.env / 源码备份）与远程包含",
    ),
    "credential_reuse": AwakenCapability(
        id="credential_reuse", mode="param",
        engines=("weak_credential", "jwt", "session"),
        priority=9, payload_limit=12,
        note="泄露凭据 -> 弱口令/JWT 伪造/会话固定三条复用路径",
    ),
    "auth_surface_probe": AwakenCapability(
        id="auth_surface_probe", mode="target",
        engines=("auth_enumeration", "admin_console_exposure"),
        priority=7, payload_limit=8,
        note="泄露凭据 -> 认证面枚举（账号枚举/管理台）",
    ),
    "sqli_data_extraction": AwakenCapability(
        id="sqli_data_extraction", mode="param", engines=("sqli", "idor"),
        priority=10, payload_limit=20,
        note="SQLi 确认 -> 加深数据提取，并顺带做对象级取数（idor）",
    ),
    "source_audit_chain": AwakenCapability(
        id="source_audit_chain", mode="target",
        engines=("source_code_leak", "backup_file_leak", "swagger_api_doc"),
        priority=8, payload_limit=10,
        note="备份/源码泄露 -> 源码与接口清单收集（供审计链消费）",
    ),
    "upload_exec_chain": AwakenCapability(
        id="upload_exec_chain", mode="param", engines=("file_upload", "lfi"),
        priority=9, payload_limit=12,
        note="上传确认 -> 产物可达性 + 本地包含（解析执行链）",
    ),
    "xss_session_chain": AwakenCapability(
        id="xss_session_chain", mode="param", engines=("csrf", "session", "cors"),
        priority=7, payload_limit=10,
        note="XSS 确认 -> 会话/CSRF/CORS 三条可被 XSS 放大的链路",
    ),
}


_CREDENTIAL_PATTERNS: Tuple[str, ...] = (
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"AIza[0-9A-Za-z\-_]{35}",
    r"sk-[A-Za-z0-9]{16,}",
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    r"(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\s*[=:]\s*\S{4,}",
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.",
)

#: Internal network accessibility/connection failure characteristics (SSRF evidence determination).
_INTRANET_EVIDENCE: Tuple[str, ...] = (
    r"(?:^|[^\d])(?:127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})",
    r"connection refused|failed to connect|could not connect|ECONNREFUSED"
    r"|connection timed out|no route to host|network is unreachable",
    r"(?:port|端口)\s*[:=]?\s*\d{2,5}",
)

_SOURCE_BACKUP_EVIDENCE: Tuple[str, ...] = (
    r"\.(?:zip|tar|gz|tgz|rar|7z|bak|old|orig|swp|sql|env|git|svn)\b",
    r"/\.git/|/\.svn/|/\.env\b",
    r"index of /|<title>index of",
    r"(?:backup|www\.zip|webroot|dump)\b",
)


_TRIGGER_RULES: Tuple[TriggerRule, ...] = (
    TriggerRule(
        id="ssrf_intranet",
        capabilities=("intranet_service_probe", "exposure_surface_probe"),
        type_keywords=("ssrf",),
        min_severity="medium",
        evidence_any=_INTRANET_EVIDENCE,
        cascade_source="ssrf",
        note="SSRF 响应含连接失败/端口/内网地址 -> 唤醒内网端口与服务探测",
    ),
    TriggerRule(
        id="lfi_file_read",
        capabilities=("file_read_chain",),
        type_keywords=("文件包含", "lfi", "路径遍历", "directory traversal",
                       "file read", "任意文件读取", "本地文件包含"),
        min_severity="medium",
        cascade_source="lfi",
        note="LFI/路径遍历确认 -> 唤醒敏感文件读取与远程包含",
    ),
    TriggerRule(
        id="leak_credentials",
        capabilities=("credential_reuse", "auth_surface_probe"),
        type_keywords=("泄露", "leak", "exposure", "敏感信息", "info_leak"),
        min_severity="medium",
        evidence_any=_CREDENTIAL_PATTERNS,
        cascade_source="auth bypass",
        note="信息泄露证据含密钥/口令/JWT -> 唤醒凭据复用与认证面枚举",
    ),
    TriggerRule(
        id="sqli_confirmed",
        capabilities=("sqli_data_extraction",),
        type_keywords=("sql", "sqli", "sql注入", "sql injection"),
        min_severity="high",
        cascade_source="sqli",
        note="SQLi 高危确认 -> 唤醒数据提取（加深注入 + 对象级取数）",
    ),
    TriggerRule(
        id="backup_source_leak",
        capabilities=("source_audit_chain",),
        type_keywords=("备份", "backup", "目录遍历", "路径遍历", "源码", "source",
                       "git", "svn", "泄露", "leak"),
        min_severity="info",
        evidence_any=_SOURCE_BACKUP_EVIDENCE,
        cascade_source="lfi",
        note="备份/源码泄露证据 -> 唤醒源码与接口清单收集（供审计链消费）",
    ),
    TriggerRule(
        id="upload_artifact",
        capabilities=("upload_exec_chain",),
        type_keywords=("upload", "上传"),
        min_severity="medium",
        cascade_source="file upload",
        note="上传确认 -> 唤醒产物可达性与本地包含（解析执行）",
    ),
    TriggerRule(
        id="xss_session",
        capabilities=("xss_session_chain",),
        type_keywords=("xss", "跨站"),
        min_severity="medium",
        cascade_source="xss",
        note="XSS 确认 -> 唤醒 CSRF/会话/CORS 三条可被放大的链路",
    ),
)

_SEVERITY_ORDER: Tuple[str, ...] = ("info", "low", "medium", "high", "critical")


def _severity_rank(value: Any) -> int:
    """severity -> 0..4；无法识别按 **low** 处理（比按 0 更保守：info 级不误放行）。"""
    s = str(value or "").strip().lower()
    for i, name in enumerate(_SEVERITY_ORDER):
        if s == name:
            return i
    if s.startswith("严重") or s.startswith("critical"):
        return 4
    if s.startswith("高") or s.startswith("high"):
        return 3
    if s.startswith("中") or s.startswith("medium"):
        return 2
    if s.startswith("低") or s.startswith("low") or s.startswith("info") or s.startswith("信息"):
        return 1
    return 1


# Note: ai_verdict is an exclusive field for AI (empty when AI does not express an opinion), **must not** participate in level fallback.
_SEVERITY_KEYS: Tuple[str, ...] = ("severity", "engine_confidence", "confidence")


_GRADE_PREFIXES: Tuple[Tuple[str, int], ...] = (
    ("严重", 4), ("critical", 4),
    ("高", 3), ("high", 3),
    ("中", 2), ("medium", 2),
    ("低", 1), ("low", 1), ("info", 1), ("信息", 1),
)


def _rank_known(value: Any) -> Optional[int]:
    """严格版等级解析：识别不出 -> None。

    与 _severity_rank 的差别只在"识别不出"的返回值：那边要保守地当成 low(1)，
    这边必须能区分「没写等级」和「写了 low」—— 否则回落链会把
    engine_confidence='疑似真实漏洞' 误当成 low，而不是继续找下一个字段。
    """
    s = str(value or "").strip().lower()
    if not s:
        return None
    for i, name in enumerate(_SEVERITY_ORDER):
        if s == name:
            return i
    for prefix, rank in _GRADE_PREFIXES:
        if s.startswith(prefix):
            return rank
    return None


def _effective_severity(finding: Dict) -> Any:
    """取该 finding 的有效等级：severity 缺失/不可识别时回落到 engine_confidence。

    为什么必须有这个回落（实测依据）：engines/net_ssrf_engines.py 的 12 个
    finding 形态里只有 4 个带 severity，SSRF 家族（含需求点名的
    「SSRF-内网服务发现(redis)」）普遍只写 engine_confidence='中'。而 ssrf_intranet
    规则 min_severity=medium，于是 _severity_rank(None)->1 会把真实 SSRF
    finding 全部挡下 —— 规则表在真实数据上从未生效（人造 severity=High 样本
    则全绿，形成"测试通过但功能不存在"）。

    回落顺序 severity -> engine_confidence -> confidence，取第一个**能识别**的；
    全都不认识则返回 None（由 _severity_rank 的保守语义兜底）。
    """
    for key in _SEVERITY_KEYS:
        raw = finding.get(key)
        if _rank_known(raw) is not None:
            return raw
    return None


def _evidence_blob(finding: Dict) -> str:
    """把 finding 里所有"可能承载证据"的字段拼成一串（证据特征匹配用）。

    刻意**不**只读 finding["evidence"]：各引擎把关键特征写在 payload /
    engine_confidence / response_evidence / oob_evidence 里都不少见（见
    engines/net_ssrf_engines.py 的 OOB 分支与 phases_executor 的链式 finding）。
    """
    parts: List[str] = []
    for key in ("evidence", "response_evidence", "oob_evidence", "payload",
                "attack_payload", "engine_confidence", "description", "title"):
        val = finding.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    return "\n".join(parts)[:8000]


def _type_blob(finding: Dict) -> str:
    return " ".join(
        str(finding.get(k) or "") for k in ("type", "vuln_type", "engine", "title")
    ).lower()


def _finding_key(finding: Dict) -> str:
    """finding 去重键：与 orchestrator.finding_dedup_key 同口径的四元组。

    刻意**不 import** orchestrator（会形成 core -> ai 的反向依赖）；四元组的
    字段序与那个唯一真源一致，由测试 test_finding_key_matches_orchestrator 盯住。
    """
    return "|".join((
        str(finding.get("url") or ""),
        str(finding.get("parameter") or ""),
        str(finding.get("type") or ""),
        str(finding.get("method") or "unknown"),
    ))


def match_rules(finding: Dict) -> List[TriggerRule]:
    """返回该 finding 命中的触发规则（按声明顺序；任何异常 -> 空表）。"""
    try:
        if not isinstance(finding, dict):
            return []
        types = _type_blob(finding)
        if not types.strip():
            return []
        sev = _severity_rank(_effective_severity(finding))
        blob = _evidence_blob(finding)
        out: List[TriggerRule] = []
        for rule in _TRIGGER_RULES:
            if not any(k in types for k in rule.type_keywords):
                continue
            if sev < _severity_rank(rule.min_severity):
                continue
            try:
                if rule.evidence_none and any(
                        re.search(p, blob, re.I) for p in rule.evidence_none):
                    continue
                if rule.evidence_any and not any(
                        re.search(p, blob, re.I) for p in rule.evidence_any):
                    continue
            except re.error:
                logger.warning("⚠️ [能力触发] 规则 %s 的正则无效，本条按不命中处理", rule.id)
                continue
            out.append(rule)
        return out
    except Exception as exc:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
        logger.debug("[能力触发] 规则匹配异常（按不命中处理）: %s", exc)
        return []


_ENGINE_PRESENCE: Dict[str, bool] = {}


def engine_exists(name: str) -> bool:
    """该引擎名是否真的注册在 ENGINE_REGISTRY 里（判定结果按进程缓存）。

    为什么要这一道：见模块 docstring 红线 3 —— 调度没有执行者的能力，得到的是
    "执行成功但零结果"，比不调度更糟（静默漏报）。
    """
    key = str(name or "")
    if not key:
        return False
    if key in _ENGINE_PRESENCE:
        return _ENGINE_PRESENCE[key]
    ok = False
    try:
        from vulnclaw.engines import ENGINE_REGISTRY  # Delayed import: Trigger not in import period dragging heavy dependencies

        ok = key in ENGINE_REGISTRY
    except Exception as exc:  # noqa: BLE001 - Handle unavailable engine table as 'non-existent' (fail-closed)
        logger.debug("[能力触发] 引擎表不可用，按不存在处理: %s", exc)
        ok = False
    _ENGINE_PRESENCE[key] = ok
    return ok


class FindingTriggerState:
    """一轮扫描内的触发状态（去重 + 预算 + 记账）。

    生命周期与 orchestrator 实例一致（每轮扫描一份）。**有界**：
      · _seen 只在真正投递成功后增长，且受 max_tasks 预算硬约束；
      · records 有上限（超出即丢弃最旧），避免长驻进程无界膨胀。
    """

    __slots__ = ("max_tasks", "max_per_finding", "_seen", "enqueued",
                 "records", "suppressed", "error")

    _MAX_RECORDS = 200

    def __init__(self, max_tasks: int = 12, max_per_finding: int = 3) -> None:
        try:
            self.max_tasks = max(0, int(max_tasks))
        except (TypeError, ValueError):
            self.max_tasks = 12
        try:
            self.max_per_finding = max(1, int(max_per_finding))
        except (TypeError, ValueError):
            self.max_per_finding = 3
        self._seen: Dict[str, str] = {}
        self.enqueued = 0
        self.records: List[Dict[str, Any]] = []
        self.suppressed: Dict[str, int] = {}
        self.error = ""

    def note(self, action: str, **detail: Any) -> None:
        rec = {"action": action}
        rec.update(detail)
        self.records.append(rec)
        if len(self.records) > self._MAX_RECORDS:
            del self.records[: len(self.records) - self._MAX_RECORDS]
        if action.startswith("suppressed:"):
            key = action.split(":", 1)[1]
            self.suppressed[key] = int(self.suppressed.get(key, 0)) + 1

    @property
    def budget_left(self) -> int:
        return max(0, self.max_tasks - self.enqueued)

    def summary(self) -> Dict[str, Any]:
        return {
            "enqueued": self.enqueued,
            "budget_left": self.budget_left,
            "suppressed": dict(self.suppressed),
            "error": self.error,
        }


class TriggerOutcome:
    """一次 finding 落地的触发结果（日志/测试/报告共用）。"""

    __slots__ = ("rules", "tasks", "suppressed", "budget_left", "error")

    def __init__(self, rules: Optional[List[str]] = None,
                 tasks: Optional[List[Dict[str, Any]]] = None,
                 suppressed: Optional[List[Dict[str, str]]] = None,
                 budget_left: int = 0, error: str = "") -> None:
        self.rules = rules or []
        self.tasks = tasks or []
        self.suppressed = suppressed or []
        self.budget_left = budget_left
        self.error = error

    def __bool__(self) -> bool:
        return bool(self.tasks)

    def __repr__(self) -> str:  # pragma: no cover - Diagnostic use only
        return (f"TriggerOutcome(rules={self.rules!r}, tasks={len(self.tasks)}, "
                f"suppressed={self.suppressed!r}, budget_left={self.budget_left}, "
                f"error={self.error!r})")


def _task_for(capability: AwakenCapability, finding: Dict,
              engines: Tuple[str, ...]) -> Optional[Dict[str, Any]]:
    """把能力落成一条**既有队列可执行**的任务（engine_bundle / global_scan）。"""
    url = str(finding.get("url") or "")
    target = url.split("?", 1)[0].split("#", 1)[0]
    if not target.startswith(("http://", "https://")):
        return None
    base: Dict[str, Any] = {
        "target": target,
        "priority": int(capability.priority),
        "payload_limit": int(capability.payload_limit),
        "created_at": time.time(),
        "source": "capability_trigger",
        "trigger_capability": capability.id,
        "trigger_rule": str(finding.get("type") or ""),
    }
    if capability.mode == "target":
        # Target-level task runs one engine at a time (existing global_scan contract);
        if len(engines) != 1:
            return None
        base.update({"type": "global_scan", "engine": engines[0]})
        return base
    param = str(finding.get("parameter") or finding.get("param") or "").strip()
    if not param:
        # Parameter-level capability has no injection point = no executable content (similar failure mode to live_intake's empty bundle)
        return None
    base.update({"type": "engine_bundle", "engines": list(engines), "param": param})
    return base


def trigger_finding(
    finding: Dict,
    *,
    state: FindingTriggerState,
    enqueue: Callable[[Dict[str, Any], int], Any],
    scope_check: Optional[Callable[[str], bool]] = None,
    is_sealed: Optional[Callable[[], bool]] = None,
) -> TriggerOutcome:
    """finding 落地事件 -> 唤醒关联能力并投递任务（唯一入口，fail-open）。

    enqueue(task_data, priority)：**同步**投递函数。调用方负责把它接到既有队列上
    （orchestrator 侧用 loop.create_task(self.task_queue.add_task(...))）。
    scope_check(url)：越界判定，默认用平台既有 core.http_client.url_in_scope
    （与 taskgen 预过滤 / HTTP 层 E5 ScopeGuardError 同一口径）。
    is_sealed()：队列是否已封板（生产端 done）。封板后投递只会得到
    **永远不会被执行的幽灵任务**（sentinel 已经进堆），故直接拒并记账。
    """
    out = TriggerOutcome(budget_left=state.budget_left if state is not None else 0)
    try:
        if state is None:
            out.error = "no_state"
            return out
        if scope_check is None:
            from vulnclaw.core.http_client import url_in_scope as _scope

            scope_check = _scope
        if is_sealed is None:
            is_sealed = _never_sealed
        if not isinstance(finding, dict):
            out.error = "bad_finding"
            return out

        rules = match_rules(finding)
        out.rules = [r.id for r in rules]
        if not rules:
            return out

        url = str(finding.get("url") or "")
        in_scope = bool(scope_check(url)) if url else False
        if not in_scope:
            # ⚠️ Must explicitly alert: Silent skipping makes the reader think 'This link has no subsequent capabilities'
            logger.warning(
                "   [能力触发] 越界拒绝唤醒（超出 allowed_scope）: %s type=%s",
                url[:120] or "(空 url)", finding.get("type"),
            )
            state.note("suppressed:scope", url=url, type=str(finding.get("type") or ""))
            out.suppressed.append({"reason": "scope", "url": url})
            return out

        fkey = _finding_key(finding)
        per_finding = 0
        for rule in rules:
            for cap_id in rule.capabilities:
                capability = AWAKEN_CAPABILITIES.get(cap_id)
                if capability is None:
                    state.note("suppressed:unknown_capability", capability=cap_id)
                    out.suppressed.append({"reason": "unknown_capability",
                                           "capability": cap_id})
                    continue
                dedup_key = capability.id + "::" + fkey
                if dedup_key in state._seen:
                    state.note("suppressed:duplicate", capability=capability.id, key=fkey)
                    out.suppressed.append({"reason": "duplicate", "capability": capability.id})
                    continue
                if state.enqueued >= state.max_tasks:
                    state.note("suppressed:budget", capability=capability.id, key=fkey)
                    out.suppressed.append({"reason": "budget", "capability": capability.id})
                    logger.info(
                        "   [能力触发] 本轮预算已用尽（%s），停止唤醒: %s",
                        state.max_tasks, capability.id,
                    )
                    continue
                if is_sealed():
                    state.note("suppressed:sealed", capability=capability.id, key=fkey)
                    out.suppressed.append({"reason": "sealed", "capability": capability.id})
                    continue
                engines = tuple(e for e in capability.engines if engine_exists(e))
                missing = [e for e in capability.engines if e not in engines]
                if missing:
                    logger.warning(
                        "   [能力触发] 能力 %s 的引擎未注册，已剔除: %s",
                        capability.id, missing,
                    )
                if not engines:
                    state.note("suppressed:no_engine", capability=capability.id)
                    out.suppressed.append({"reason": "no_engine", "capability": capability.id})
                    continue

                tasks: List[Dict[str, Any]] = []
                if capability.mode == "target":
                    # Take the first engine consistent with the existing contract: _task_for requires target mode
                    # Writing order is priority order (e.g., source_audit_chain for source_code_leak
                    task = _task_for(capability, finding, (engines[0],))
                    if task is not None:
                        tasks.append(task)
                    if len(engines) > 1:
                        # Maintain observability: Do not silently discard, accounting explains which engines did not expand this round
                        state.note("deferred_engines", capability=capability.id,
                                   engines=list(engines[1:]))
                else:
                    task = _task_for(capability, finding, engines)
                    if task is not None:
                        tasks.append(task)
                if not tasks:
                    state.note("suppressed:no_target", capability=capability.id, url=url)
                    out.suppressed.append({"reason": "no_target",
                                           "capability": capability.id})
                    continue

                delivered = False
                for task in tasks:
                    if state.enqueued >= state.max_tasks:
                        state.note("suppressed:budget", capability=capability.id, key=fkey)
                        out.suppressed.append({"reason": "budget",
                                               "capability": capability.id})
                        break
                    if per_finding >= state.max_per_finding:
                        # Otherwise, max_per_finding=1 may still send N messages at once (practically 2).
                        state.note("suppressed:per_finding",
                                   capability=capability.id, key=fkey)
                        out.suppressed.append({"reason": "per_finding",
                                               "capability": capability.id})
                        break
                    try:
                        enqueue(task, int(task.get("priority") or 8))
                    except Exception as exc:  # noqa: BLE001 - Delivery failure must not affect the main process
                        logger.warning("   [能力触发] 投递失败（%s）: %s", capability.id, exc)
                        state.note("suppressed:enqueue_error",
                                   capability=capability.id, error=str(exc))
                        out.suppressed.append({"reason": "enqueue_error",
                                               "capability": capability.id})
                        continue
                    state.enqueued += 1
                    state._seen[dedup_key] = capability.id
                    per_finding += 1
                    delivered = True
                    out.tasks.append(task)
                    state.note(
                        "enqueued", capability=capability.id,
                        engines=list(task.get("engines") or [task.get("engine")]),
                        target=task.get("target"), param=task.get("param", ""),
                    )
                if delivered:
                    logger.info(
                        "   ⚡ [能力触发] %s 命中 %s -> 唤醒能力 %s（本轮累计 %s/%s）",
                        finding.get("type"), rule.id, capability.id,
                        state.enqueued, state.max_tasks,
                    )
        out.budget_left = state.budget_left
        return out
    except Exception as exc:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
        out.error = type(exc).__name__ + ": " + str(exc)
        if state is not None:
            state.error = out.error
        logger.warning("⚠️ [能力触发] 触发器异常（已忽略，不影响入库）: %s", exc)
        return out


def _never_sealed() -> bool:
    """缺省 is_sealed 探针：没有队列上下文时视为"未封板"（不改变调用方语义）。"""
    return False


def trigger_rules() -> Tuple[TriggerRule, ...]:
    """只读导出：规则表（测试与报告用，杜绝外部改表）。"""
    return _TRIGGER_RULES


def awaken_capabilities() -> Dict[str, AwakenCapability]:
    """只读导出：能力目录的浅拷贝（调用方改不到内部表）。"""
    return dict(AWAKEN_CAPABILITIES)
