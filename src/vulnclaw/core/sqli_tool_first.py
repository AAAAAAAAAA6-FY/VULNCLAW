# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""sqlmap 的工具优先**基础层**（2026-11-20）：纯判据 + 三态落库/查询。

为什么单独一层：`SQLiEngine` 是**按参数**调用的 check-only 引擎，而 sqlmap 的工作单位是
"一个带参 URL"。在 check 里直接起 sqlmap 就是 O(参数数) 次、单次分钟级 —— 墙钟直接爆掉
（check 外层 `asyncio.wait_for` 只有 90s 量级）。所以接线必须分成生产者（URL 级，跑一次）
与消费者（参数级，O(1) 查）。本模块只做两边共用的**判据与存取**，不含调度，便于离线测试。

三条不可回退的口径（与 core/tool_hit_index 一致）：

  · **executed=False 一律是 None**（未知），绝不能写成"跑过且干净"——
    sqlmap CLI 侧的 `confirm()` 就是超时与"真没注入"都返回 False，这条缝不能再开第二次；
  · **干净必须肯定式**：只有出现 `all tested parameters do not appear to be injectable`
    这类显式声明才算 clean；"没有命中行"自己推不出干净（`clean_unproven`）；
  · **结论按 (url, param) 存**：索引的桶是 origin，参数只能靠 `param:<p>` 切片 +
    template 里的参数名 + matched 精确匹配三重编码，缺一条就会把"别的参数跑过"读成
    "这个参数干净"。
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote

__all__ = [
    "TOOL", "classify_sqlmap_payload", "extract_param", "sqlmap_item",
    "sqlmap_finding", "record_url_verdicts", "sqlmap_verdict",
    "param_slice", "url_slice", "CLEAN_HINTS", "INJECTABLE_HINTS",
    "SqliToolBudget", "prefetch_sqli_verdicts", "reset_sqli_tool_budget",
    "sqli_tool_snapshot",
]

TOOL = "sqlmap"

#: sqlmap JSON API 里"真的可注入"的肯定式措辞（小写比对）
INJECTABLE_HINTS = (
    "is vulnerable",
    "appears to be injectable",
    "is injectable",
    "identified the following injection point",
)

#: "真的没有注入"的**肯定式**声明。少一条就会把"跑失败/被 WAF 拦"读成干净。
CLEAN_HINTS = (
    "all tested parameters do not appear to be injectable",
    "does not seem to be injectable",
)

#: sqlmap TECHNIQUES 行里的 technique 名 -> 判据层技术标签（与 _TECHNIQUES 对齐）。
_TECHNIQUE_ALIASES = {
    "boolean-based blind": "boolean-blind",
    "time-based blind": "time-blind",
    "error-based": "error-based",
    "inline query": "inline",
    "stacked queries": "stacked",
    "union query": "union",
}

#: sqlmap logs 表里的**可注入**肯定式措辞（checks.py 的 INFO 行）。
#: 注意它带引号（"appears to be 'boolean-based' injectable"），所以 INJECTABLE_HINTS
#: 的子串匹配抓不到 ⇒ 单独一个正则。
_LOG_INJECTABLE_RE = re.compile(r"(?:appears\s+to\s+be|is)\s+'[^']*'\s+injectable", re.IGNORECASE)

_PARAM_RE = re.compile(r"[Pp]arameter '([^']+)'")
_TECHNIQUES = ("boolean-blind", "time-blind", "error-based", "union", "stacked", "inline")


def param_slice(param: str) -> str:
    """参数级覆盖切片名。`lookup(require_slices=...)` 靠它回答"这个参数真跑过吗"。"""
    return "param:" + quote(str(param or "").strip(), safe="")


def _endpoint_id(url: str) -> str:
    """URL 的**端点身份**（scheme/host 小写、去 fragment/query/尾斜杠/默认端口）。

    为什么不能直接用整串 URL：生产侧（`_check_only_global_pairs`）给的是**带 query 的端点
    URL**，消费侧（`_execute_engine_check`）拿到的却是 `task["target"]`／`split('?')[0]`
    ／被 `signed_url` 替换过的串 ⇒ 两侧字面量必然不同，`require_slices` 会在切片比较处
    就返回 None（连 `matched` 比较都走不到），表现为"工具优先完全失效但日志无异常"。
    统一到端点身份后，query 差异与签名参数被吸收；path 仍保留，
    所以"同 origin 不同路径互相冒充"依然不可能。
    """
    try:
        from vulnclaw.core.utils import endpoint_key
        return str(endpoint_key(url) or str(url or "").strip())
    except Exception:  # noqa: BLE001 - 归一失败退回原串，绝不因归一丢结论
        return str(url or "").strip()


def url_slice(url: str) -> str:
    """URL 级覆盖切片名。

    为什么必须单独有一个：索引的桶是 **origin**（scheme://netloc），
    "这个 origin 的 id 参数干净"与"另一个 URL 的 id 参数干净"是两件事。
    只按 `param:<p>` 要求覆盖 ⇒ 同源不同 URL 会互相冒充（实测：给 /item?id=1 记 clean 之后，
    `sqlmap_verdict('/other?q=1', 'id')` 返回 [] 而不是 None —— 这就是静默漏报）。
    """
    return "url:" + quote(_endpoint_id(url), safe="")


def extract_param(value: str) -> str:
    """从 sqlmap 的结果行里取出参数名；取不到返回空串（调用方按"未知参数"处理）。"""
    m = _PARAM_RE.search(str(value or ""))
    return m.group(1).strip() if m else ""


def _technique_of(value: str) -> str:
    low = str(value or "").lower()
    for t in _TECHNIQUES:
        if t.replace("-", " ") in low or t in low:
            return t
    return "unknown"


def _technique_token(name: str) -> str:
    """sqlmap 的 technique 名 -> 判据层技术标签（"boolean-based blind" -> "boolean-blind"）。"""
    low = str(name or "").strip().lower()
    if low in _TECHNIQUE_ALIASES:
        return _TECHNIQUE_ALIASES[low]
    for t in _TECHNIQUES:
        if t.replace("-", " ") in low or t in low:
            return t
    return "unknown"


def _technique_rows(value: Any) -> List[str]:
    """TECHNIQUES 行（value = list[dict]，每个 injection 一项）-> 命中行文本。

    sqlmap 的结构化命中行是唯一可信的"可注入"载体
    （thirdparty/sqlmap/lib/controller/controller.py:236 把 kb.injections 落 data 表
    CONTENT_TYPE.TECHNIQUES；api.py:_sanitizeScanData 把 injection["data"] 从
    {"1": {...}} 改成 [{"technique": "boolean-based blind", ...}, ...]）。
    这里把它翻成文本行，好让下游 sqlmap_item / extract_param / _technique_of
    这套既有判据原样复用（它们只吃字符串）。
    """
    out: List[str] = []
    if not isinstance(value, (list, tuple)):
        return out
    for injection in value:
        if not isinstance(injection, dict):
            continue
        param = str(injection.get("parameter") or "").strip()
        if not param:
            continue
        place = str(injection.get("place") or "").strip()
        names: List[str] = []
        tokens: List[str] = []
        for entry in (injection.get("data") or []):
            name = entry.get("technique") if isinstance(entry, dict) else entry
            name = str(name or "").strip()
            if not name:
                continue
            if name not in names:
                names.append(name)
            tok = _technique_token(name)
            if tok != "unknown" and tok not in tokens:
                tokens.append(tok)
        tech = ", ".join(tokens) if tokens else "unknown"
        text = ("sqlmap identified the following injection point(s): parameter '%s'%s"
                " is vulnerable to %s"
                % (param, (" (%s)" % place) if place else "", tech))
        if names:
            text += " (sqlmap technique: %s)" % ", ".join(names)
        out.append(text)
    return out


def _log_messages(data: Any) -> List[str]:
    """取 sqlmap logs 表文本（run_with_status 在删 task 之前挂到 data["_logs"]）。"""
    out: List[str] = []
    if not isinstance(data, dict):
        return out
    raw = data.get("_logs")
    if isinstance(raw, (list, tuple)):
        for item in raw:
            msg = item.get("message") if isinstance(item, dict) else item
            if isinstance(msg, str) and msg.strip():
                out.append(msg.strip())
    return out


def sqlmap_item(value: str, *, url: str, param: str = "") -> Dict[str, Any]:
    """把一条 sqlmap 结果行转成索引条目（形状与 nuclei 命中同构，便于复用 tool_finding）。"""
    p = param or extract_param(value) or "?"
    tech = _technique_of(value)
    return {
        "template": "sqlmap/%s/%s" % (p, tech),
        "template_id": "sqlmap/%s/%s" % (p, tech),
        "matched": str(url or ""),
        "url": str(url or ""),
        "severity": "High",
        "info": "sqlmap: %s" % (str(value or "").strip()[:200],),
        "raw_value": str(value or "")[:400],
    }


def classify_sqlmap_payload(
    data: Any, status: Any
) -> Tuple[str, List[str], str]:
    """(kind, rows, reason)；kind ∈ hit / clean / unknown。

    先看 status：`executed=False` 直接 unknown，**不读 data**（`{}` 与"干净"同形是历史坑）。
    """
    st = status if isinstance(status, dict) else {}
    if not st.get("executed"):
        return "unknown", [], str(st.get("reason") or "not_executed")

    values: List[str] = []
    technique_rows: List[str] = []
    logs: List[str] = []
    if isinstance(data, dict) and data.get("success") is not False:
        rows = data.get("data")
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                type_name = str(row.get("type_name") or "").strip().upper()
                v = row.get("value")
                if type_name == "TECHNIQUES" or (not type_name and isinstance(v, (list, tuple))):
                    # 命中行：value 是 list[dict]（每个 injection 一项）。原来的"只收 str"
                    # 过滤会把整行丢掉 => producer 永远落不了 hit（本次修复的根因）。
                    technique_rows.extend(_technique_rows(v))
                    continue
                s = v if isinstance(v, str) else row.get("title")
                if isinstance(s, str) and s.strip():
                    values.append(s.strip())
        logs = _log_messages(data)
    hits = [v for v in values if any(h in v.lower() for h in INJECTABLE_HINTS)]
    if technique_rows:
        hits.extend(technique_rows)
    if hits:
        return "hit", hits, ""

    # ---- 干净必须**肯定式** ----
    # sqlmap 的肯定式"干净"结论**只在 logs 表**（data 表只有 TECHNIQUES 命中行）：
    #   - "all tested parameters do not appear to be injectable."（URL 级，CRITICAL）
    #   - "parameter 'x' does not seem to be injectable"（参数级，WARNING）
    # 所以判 clean 必须同时看 logs。
    #
    # 命中**不看** logs：checks.py 的 "parameter 'x' appears to be 'boolean-based'
    # injectable"（INFO）之后可能被 WAF/IPS 误报守卫推翻（checks.py:610-625 会把
    # injectable 改回 False），拿它当命中就是自造假阳性 ⇒ 命中只认 data 表
    # TECHNIQUES 结构化行。
    all_text = values + logs
    global_clean = any("all tested parameters do not appear to be injectable" in t.lower()
                       for t in all_text)
    param_clean = any("does not seem to be injectable" in t.lower() for t in all_text)
    log_injectable = any(_LOG_INJECTABLE_RE.search(t) for t in logs)
    if global_clean:
        return "clean", [], ""
    if param_clean and not log_injectable:
        return "clean", [], ""
    # 有输出但没有一句肯定式结论：可能是连接错误、WAF 拦截、或只给了 banner
    return "unknown", [], "clean_unproven"


def sqlmap_finding(item: Dict[str, Any], url: str, param: str = "") -> Dict[str, Any]:
    """索引条目 -> 落库 finding（`judged_by=tool:sqlmap` + `template_id=sqlmap/<param>/<tech>`）。

    不走 `exposure_findings`：那个函数把 `parameter` 覆写成 matched(URL)，
    对参数级引擎会把"注入参数"写成整条 URL（报告里看不出来是哪个参数）。
    """
    from vulnclaw.core.tool_triage import tool_finding

    p = param or extract_param(str(item.get("raw_value") or "")) or "?"
    f = tool_finding(item, url, tool=TOOL, source=TOOL, type_prefix="SQLMap",
                     extra={"parameter": p})
    f["parameter"] = p
    f.setdefault("confidence", "high")
    return f


def record_url_verdicts(
    url: str,
    params: Iterable[str],
    hits: Sequence[Dict[str, Any]],
    *,
    kind: str,
) -> int:
    """把一次 URL 级 sqlmap 运行的结论落库（三态里的"命中"与"干净"两条）。

    kind="clean" 时 `hits` 必须为空：本函数不会替调用方把"没命中"翻译成干净，
    判据在 `classify_sqlmap_payload`。kind 不是 hit/clean（例如 unknown）⇒ 不写任何东西。
    """
    from vulnclaw.core.tool_hit_index import record_hits

    if kind not in ("hit", "clean"):
        return 0
    slices = tuple(param_slice(p) for p in (params or ()) if str(p or "").strip())
    if not slices:
        return 0
    slices = slices + (url_slice(url),)
    rows = list(hits or ()) if kind == "hit" else []
    return record_hits(TOOL, url, rows, slices=slices, degraded=False)


def sqlmap_verdict(url: str, param: str) -> Optional[List[Dict[str, Any]]]:
    """三态查询：None=工具没跑过（含预算耗尽/失败）｜[]=跑过且该参数干净｜[..]=命中。

    三重限制缺一不可：`require_slices`（这个参数真覆盖过）、template 里的参数名、
    `matched == url`（同 origin 不同 URL 不许串味）。
    """
    from vulnclaw.core.tool_hit_index import lookup

    p = str(param or "").strip()
    if not p:
        return None
    rows = lookup(TOOL, url, template_substrings=("/%s/" % (p,),),
                  require_slices=(param_slice(p), url_slice(url)))
    if rows is None:
        return None
    want = _endpoint_id(url)
    # 命中的 matched 仍写原始 URL（审计可读），比较时两边都归一到端点身份
    return [r for r in rows if _endpoint_id(r.get("matched")) == want]# ============================================================
# 生产者（URL 级，跑一次）：预算 + 单飞 + 熔断
# ============================================================
import asyncio
import time
from dataclasses import dataclass


@dataclass
class SqliToolBudget:
    """每 origin 的 sqlmap 预算（默认偏保守：sqlmap 单次是分钟级）。"""
    max_runs_per_origin: int = 3
    max_seconds_per_origin: float = 180.0
    max_urls_per_origin: int = 10
    per_url_timeout_s: float = 60.0
    #: 剩余预算不足这个数就不起跑：注定 timeout 的运行只会烧预算
    min_run_s: float = 20.0
    #: 连续失败到上限就整轮不再尝试（API 离线时别把预算烧在 instant-fail 上）
    max_consecutive_failures: int = 2


_BUDGET: Dict[str, Dict[str, Any]] = {}
_GLOBAL_CB: Dict[str, int] = {}   # 工具级连续失败计数（跨 origin）
_LOCKS: Dict[str, Any] = {}


def reset_sqli_tool_budget() -> None:
    """每轮扫描开始时清零（预算/熔断/去重锁都是本轮概念，跨轮复用会让测试不可复现）。"""
    _BUDGET.clear()
    _LOCKS.clear()
    _GLOBAL_CB.clear()


def sqli_tool_snapshot() -> Dict[str, Any]:
    return {k: dict(v) for k, v in _BUDGET.items()}


def _global_failures() -> int:
    """工具级连续失败数（跨 origin）。熔断本意是"API 离线就别烧预算"——那是工具级事实。"""
    return _GLOBAL_CB.get("consecutive_failures", 0)


def _record_failure() -> None:
    _GLOBAL_CB["consecutive_failures"] = _global_failures() + 1


def _record_success() -> None:
    _GLOBAL_CB["consecutive_failures"] = 0


def _circuit_open(limit: int) -> bool:
    return _global_failures() >= max(1, int(limit))


def _bucket(origin: str) -> Dict[str, Any]:
    return _BUDGET.setdefault(origin, {
        "runs_used": 0, "seconds_used": 0.0, "urls_run": 0,
        "consecutive_failures": 0, "circuit_open": False,
        "reason_hist": {}, "verdicts": {},
    })


async def prefetch_sqli_verdicts(
    pairs: Iterable[Tuple[str, str]],
    *,
    budget: Optional[SqliToolBudget] = None,
    deadline: Optional[float] = None,
    client_factory: Optional[Any] = None,
) -> Dict[str, Any]:
    """按 URL 聚合参数，跑**一次** sqlmap，把三态结论落进共享索引。

    只做生产者，不改编排：调用方要自己在引擎开始跑之前调一次。三条硬约束：
      · 预算耗尽/不可达 ⇒ **什么都不写**（不许 mark_ran(True) 冒充"工具说干净"）；
      · 只落 hit/clean，unknown 一律不落；
      · 单飞：同一 URL 并发调用只跑一次（否则 N 个 worker 起 N 次 sqlmap）。
    """
    from vulnclaw.core.tool_hit_index import origin_key

    b = budget or SqliToolBudget()
    stats: Dict[str, Any] = {
        "urls_considered": 0, "urls_run": 0, "runs_ok": 0,
        "runs_unknown": 0, "reason_hist": {},
    }
    t0 = time.monotonic()
    grouped: Dict[str, List[str]] = {}
    for pair in pairs or ():
        try:
            url, param = str(pair[0]), str(pair[1])
        except Exception:  # noqa: BLE001 - 形态异常的对直接跳过
            continue
        if not url or not param:
            continue
        grouped.setdefault(url, [])
        if param not in grouped[url]:
            grouped[url].append(param)
    stats["urls_considered"] = len(grouped)

    for url, params in list(grouped.items()):
        origin = origin_key(url)
        st = _bucket(origin)
        # 熔断是**工具级**的：任何 origin 连续失败都在累加同一把计数器，
        # 达上限后本轮剩余 URL 一律不起跑（API 离线时 5 个 origin 各试一次纯属烧钱）。
        if (_circuit_open(b.max_consecutive_failures)
                or st["runs_used"] >= b.max_runs_per_origin
                or st["urls_run"] >= b.max_urls_per_origin):
            stats["reason_hist"]["budget"] = stats["reason_hist"].get("budget", 0) + 1
            continue
        remaining = b.max_seconds_per_origin - float(st["seconds_used"])
        if remaining < b.min_run_s:
            stats["reason_hist"]["budget"] = stats["reason_hist"].get("budget", 0) + 1
            continue
        if deadline is not None and (float(deadline) - time.monotonic()) < b.min_run_s:
            stats["reason_hist"]["deadline"] = stats["reason_hist"].get("deadline", 0) + 1
            continue
        timeout = float(min(b.per_url_timeout_s, remaining))
        if deadline is not None:
            timeout = float(min(timeout, max(1.0, float(deadline) - time.monotonic() - 5.0)))

        lock = _LOCKS.get(url)
        if lock is None:
            lock = asyncio.Lock()
            _LOCKS[url] = lock
        async with lock:
            if url in st["verdicts"]:      # 别的协程刚跑过
                continue
            client = client_factory() if callable(client_factory) else None
            if client is None:
                try:
                    from vulnclaw.deepsec.sqlmap_wrapper import SQLMapAPIClient
                    client = SQLMapAPIClient()
                except Exception:  # noqa: BLE001 - 客户端不可用 ⇒ 未知，不落库
                    stats["runs_unknown"] += 1
                    stats["reason_hist"]["no_client"] = stats["reason_hist"].get("no_client", 0) + 1
                    st["consecutive_failures"] += 1
                    _record_failure()
                    continue
            started = time.monotonic()
            try:
                data, status = await client.run_with_status(
                    url, {"level": 2, "risk": 1}, timeout=int(max(5, timeout)))
            except Exception as exc:  # noqa: BLE001 - 异常一律按未知处理
                data, status = {}, {"executed": False,
                                    "reason": "exception:%s" % (type(exc).__name__,)}
            cost = time.monotonic() - started
            st["runs_used"] += 1
            st["urls_run"] += 1
            st["seconds_used"] += cost
            kind, rows, reason = classify_sqlmap_payload(data, status)
            st["verdicts"][url] = kind
            if kind == "unknown":
                stats["runs_unknown"] += 1
                stats["reason_hist"][reason or "unknown"] = (
                    stats["reason_hist"].get(reason or "unknown", 0) + 1)
                st["consecutive_failures"] += 1
                _record_failure()
                continue
            hits = [sqlmap_item(v, url=url) for v in rows] if kind == "hit" else []
            if kind == "hit":
                # 只有**被证明可注入**的参数才算覆盖：同一 URL 的其它参数只是
                # "没命中"，按模块口径那是 clean_unproven（不能当干净）⇒ 不给它们
                # 记切片，消费侧继续走引擎。
                hit_params: List[str] = []
                for v in rows:
                    _p = extract_param(v)
                    if _p and _p not in hit_params:
                        hit_params.append(_p)
                record_url_verdicts(url, hit_params or list(params), hits, kind=kind)
            else:
                record_url_verdicts(url, params, hits, kind=kind)
            stats["runs_ok"] += 1
            st["consecutive_failures"] = 0
            _record_success()

    stats["elapsed_s"] = round(time.monotonic() - t0, 3)
    return stats
