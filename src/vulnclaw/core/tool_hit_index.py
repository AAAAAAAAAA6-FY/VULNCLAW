# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""共享工具命中索引：一次工具运行、多引擎复用（2026-11-19）。

为什么需要它
------------
口径换成「现成工具作主判据」后，第一个工程问题是**成本**：如果每个暴露面引擎
（prometheus_metrics / spring_actuator / swagger_api_doc / admin_console_exposure …）
各自调一次 nuclei，同一个目标会被扫十几遍模板库 —— 那是把 one-shot 工具变成 O(n) 次，
墙钟直接翻几倍，最后换来的是「召回没涨、时间超标」。

正确形态是反过来：**工具跑一次，结论按引擎切片分发**。

  · 产出方（recon / executor / 社区线）拿到 nuclei 结果后 `record_hits("nuclei", target, results)`；
  · 引擎在自己的 scan() 里 `lookup("nuclei", target, template_any=(...))`：
      - 命中 ⇒ 直接产 `judged_by=tool:nuclei` 的 finding（工具下的结论）；
      - 工具**跑过**但没命中该切片 ⇒ 返回 []，**不再**用自研判据二次猜（避免重复报与误报）；
      - 工具**没跑过**（未装/超时/不可达）⇒ `tool_ran()` 为 False，引擎退回自研判据兜底。

三条纪律
--------
1. **只存工具自己的字段，不做任何过滤**：索引不筛命中、不判真假。注意实现细节——
   索引按**引用**保存工具解析出的 dict，而 `verify_nuclei_with_ai_async` 之后会往
   同一批 dict 里回写 `ai_verdict`；因此落库时 `tool_finding` 能读到 AI 表态并折算成
   `ai_triage`（只读、只用于标注，不参与「这条命中是否存在」的判定）。
2. **键按 netloc 归一**：`http://h:8080/a` 与 `http://h:8080/b` 同属一个 origin；
   nuclei 的 `host` 字段形如 `http://h:8080/`，两边必须能对上（历史事故：
   `/metrics` 被两个引擎重复报，就是因为各记各的账）。
3. **有界**：`MAX_HITS_PER_TARGET` / `MAX_TARGETS` 兜底，防止批量扫描把内存吃满；
   超界不静默——`dropped` 计数留在快照里，报告可见。
"""

from __future__ import annotations

import threading
from typing import Any, Dict, Iterable, List, Optional

__all__ = [
    "record_hits",
    "mark_ran",
    "tool_ran",
    "lookup",
    "origin_key",
    "snapshot",
    "reset",
    "MAX_HITS_PER_TARGET",
    "MAX_TARGETS",
]

MAX_HITS_PER_TARGET = 500
MAX_TARGETS = 64

_LOCK = threading.Lock()
_REGISTRY: Dict[str, Dict[str, Any]] = {}
_DROPPED = {"targets": 0, "hits": 0}


def origin_key(url: Any) -> str:
    """把任意 URL 归一成 `scheme://netloc`（无 scheme 时补 http）。

    只保留 origin 是刻意的：nuclei 报的是 `http://h:8080/`，而引擎拿到的可能是
    `http://h:8080/safe`。按 origin 对齐才能让「工具在这台主机上的结论」被所有
    同主机引擎看见。空输入返回空串（调用方据此跳过索引，不做猜测）。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    scheme, _, rest = raw.partition("://")
    netloc = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not netloc:
        return ""
    return f"{scheme.lower()}://{netloc.lower()}"


def _bucket(key: str) -> Dict[str, Any]:
    """取（必要时创建）某 origin 的账本；超 `MAX_TARGETS` 时丢弃最旧的一个。"""
    bucket = _REGISTRY.get(key)
    if bucket is not None:
        return bucket
    if len(_REGISTRY) >= MAX_TARGETS:
        # 丢弃最旧（dict 保序）——批量扫描下引擎只关心当前目标。
        _oldest = next(iter(_REGISTRY))
        _REGISTRY.pop(_oldest, None)
        _DROPPED["targets"] += 1
    bucket = {"hits": {}, "ran": {}, "slices": {}, "drops": 0}
    _REGISTRY[key] = bucket
    return bucket


def _hit_key(item: Dict[str, Any]) -> tuple:
    """同一次命中的身份：(template, matched-at)。

    nuclei 的 jsonl 每条都有 template-id 与 matched-at；两者相同即同一条命中。
    `replaces` 语义被废弃就是因为这个键能在**不丢历史**的前提下做到幂等。
    """
    tid = str(item.get("template") or item.get("template_id") or "").strip()
    where = str(item.get("matched") or item.get("url") or "").strip()
    # 2026-11-19 实测缺陷：一个模板可以用**多个具名 matcher**，nuclei 会为每个 matcher
    # 各出一条结果（http-missing-security-headers 在无安全头的站点上，同一条 URL 出 10 条）。
    # 只用 (template, matched-at) 当身份会把 10 条压成 1 条，且**不计入 dropped_hits**
    # ——它不是"超上界"，是"被当成重复"。matcher 属于事实本身，必须进键。
    matcher = str(
        item.get("matcher")
        or (item.get("raw") or {}).get("matcher-name")
        or ""
    ).strip()
    return (tid, where, matcher)


def record_hits(
    tool: str,
    target: Any,
    hits: Iterable[Any],
    *,
    slices: Iterable[str] = (),
    degraded: bool = False,
) -> int:
    """登记一次工具运行的结果（原始输出，未经过 AI/规则过滤）。

    Args:
        tool: 工具名（如 `nuclei`），与 `judged_by=tool:<name>` 同名。
        target: 该次运行的目标（任意形式 URL，按 origin 归一）。
        hits: 工具解析后的命中列表（dict）。非 dict 条目跳过并计数。
        slices: 本次运行**实际请求过的模板切片**（如 `http/exposed-panels`）。
            这是「工具跑过」与「工具覆盖过我这一类」的分界线：不记 slices，
            引擎的 `require_slices` 永远对不上 ⇒ 引擎退回自研兜底（安全但零收益）；
            记错了则相反（引擎闭嘴而实际没覆盖 ⇒ 静默漏报）。**宁可少记，不可猜记。**

    Returns:
        实际登记的条数（可能因上界少于 `len(hits)`，差额计入 `snapshot()['dropped_hits']`）。
    """
    name = str(tool or "").strip()
    key = origin_key(target)
    if not name or not key:
        return 0
    rows: List[Dict[str, Any]] = []
    bad = 0
    for item in hits or []:
        if isinstance(item, dict):
            rows.append(item)
        else:
            bad += 1
    with _LOCK:
        bucket = _bucket(key)
        store: List[Dict[str, Any]] = bucket["hits"].setdefault(name, [])
        # 幂等去重：同一模板 + 同一 matched-at 只留一条。
        # 为什么要去重而不是 replaced 语义：nuclei 会在 recon / CVE 任务 / 社区线**各跑一次**，
        # 每次只覆盖自己的模板子集；用"后跑清空前者"会把 recon 的暴露面板结论抹掉，
        # 引擎那边就变成"工具没跑过"→ 退回自研猜，正好退回我们要消灭的旧行为。
        _seen = {_hit_key(x) for x in store}
        fresh = [x for x in rows if _hit_key(x) not in _seen]
        room = MAX_HITS_PER_TARGET - len(store)
        keep = fresh[:max(0, room)]
        overflow = len(fresh) - len(keep)
        if overflow > 0:
            bucket["drops"] = int(bucket.get("drops") or 0) + overflow
            _DROPPED["hits"] += overflow
        store.extend(keep)
        bucket["ran"][name] = True
        # degraded=True 表示「工具名义上跑了，但运行质量不可信」（大面积报错/覆盖不足）。
        # 这类运行的"0 命中"不是结论；lookup 会据此返回 None，让引擎走自研兜底。
        bucket.setdefault("degraded", {})[name] = bool(degraded)
        _wanted = {str(s).strip() for s in slices if str(s).strip()}
        if _wanted:
            # 只累积"实际请求过的切片"；空集表示调用方没说明覆盖范围（= 未知）。
            bucket.setdefault("slices", {}).setdefault(name, set()).update(_wanted)
    if bad:
        from vulnclaw.core.logger import logger
        logger.debug(
            "[tool_hit_index] %s 有 %d 条非 dict 命中被跳过（工具输出格式异常）", name, bad)
    return len(keep)


def mark_ran(tool: str, target: Any, ran: bool = True) -> None:
    """登记「工具跑过（或确认没跑）」而不带命中 —— 空结果也是结论。

    这条区分是本模块的核心：`ran=True` + 0 命中 ⇒ 引擎应当**闭嘴**（工具说没有）；
    `ran=False`（没有记录）⇒ 引擎退回自研判据兜底。把两者混为一谈，
    就会出现「工具跑过干净」被当成「没扫过」而重复自研猜一遍的老问题。
    """
    name = str(tool or "").strip()
    key = origin_key(target)
    if not name or not key:
        return
    with _LOCK:
        _bucket(key)["ran"][name] = bool(ran)


def covered_slices(tool: str, target: Any) -> set:
    """该工具在本 origin 上**实际请求过**的模板切片集合（未知时为空集）。"""
    name = str(tool or "").strip()
    key = origin_key(target)
    if not name or not key:
        return set()
    with _LOCK:
        bucket = _REGISTRY.get(key) or {}
        return set(((bucket.get("slices") or {}).get(name)) or set())


def tool_ran(tool: str, target: Any) -> bool:
    """该工具是否在**本 origin** 上跑过（有记录即 True，含 0 命中）。"""
    name = str(tool or "").strip()
    key = origin_key(target)
    if not name or not key:
        return False
    with _LOCK:
        bucket = _REGISTRY.get(key) or {}
        return bool((bucket.get("ran") or {}).get(name))


def lookup(
    tool: str,
    target: Any,
    *,
    template_any: Iterable[str] = (),
    template_substrings: Iterable[str] = (),
    require_slices: Iterable[str] = (),
    limit: int = 0,
) -> Optional[List[Dict[str, Any]]]:
    """取该工具在本 origin 上、符合模板筛选的命中。

    Returns:
        `None` —— 工具没跑过（调用方应退回自研兜底，且报告要标 coverage 缺失）；
        `[]`   —— 工具跑过、但没有匹配这些模板的命中（调用方应闭嘴，不要二次猜）；
        `[..]` —— 工具命中的切片（**degraded 也返回**：已经拿到的命中是证据，
             只是"没有命中"不再被当成干净）。

    语义上的 `None` vs `[]` 是本模块唯一容易写错的地方，故写进签名说明并
    由 tests/test_tool_hit_index.py 的 `test_lookup_none_means_not_run` 钉死。
    """
    if not tool_ran(tool, target):
        return None
    name = str(tool or "").strip()
    key = origin_key(target)
    # 「跑过」≠「覆盖过我这一类」：recon 的 nuclei 只跑 critical,high，而暴露面板模板
    # 多是 medium/low/info。若调用方要求切片而本次运行没请求它，这里必须返回 None
    # （= 未知，调用方退回自研兜底），**绝不能**返回 []（那会被读成「工具说没有」）。
    with _LOCK:
        _deg = bool(((_REGISTRY.get(key) or {}).get("degraded") or {}).get(name))
    # 注意顺序：degraded 只否定「**没有命中 = 干净**」这个推论，不否定**已经拿到的命中**。
    # 2026-11-19 实测教训：一次运行 errors=5140/5652（80% 报错）但同时带回 10 条真实命中；
    # 若在这里无脑 return None，就把证据一起丢了 —— 那是"为了保守而漏报"。
    # ⇒ 先把切片算出来，有命中就返回；没有命中且 degraded 才返回 None（未知）。
    _need = {str(s).strip() for s in require_slices if str(s).strip()}
    if _need and not _need <= covered_slices(tool, target):
        return None
    ids = [str(t).strip() for t in template_any if str(t).strip()]
    subs = [str(t).strip().lower() for t in template_substrings if str(t).strip()]
    with _LOCK:
        bucket = _REGISTRY.get(key) or {}
        store = list(((bucket.get("hits") or {}).get(name)) or [])
    out: List[Dict[str, Any]] = []
    for item in store:
        tid = str(item.get("template") or item.get("template_id") or "").strip()
        if ids and tid not in ids:
            continue
        if subs and not any(s in tid.lower() for s in subs):
            continue
        out.append(item)
        if limit and len(out) >= limit:
            break
    if not out and _deg:
        # 运行质量不可信，且这条切片没有命中 ⇒ 结论只能是「未知」：
        # 既不能说干净（大部分请求根本没成功），也不能凭空给结论。
        return None
    return out


def snapshot() -> Dict[str, Any]:
    """索引当前状态（供报告/诊断：工具跑过哪些 origin、存了多少条、丢了多少）。"""
    with _LOCK:
        per_tool: Dict[str, int] = {}
        slices_by_tool: Dict[str, List[str]] = {}
        degraded_by_tool: Dict[str, bool] = {}
        origins = 0
        total_hits = 0
        # 全局计数 _DROPPED["hits"] 是唯一口径：bucket["drops"] 只是每 origin 的明细，
        # 两者相加会双计（本守卫就是这么发现 25 变 50 的）。
        drops = int(_DROPPED["hits"])
        for bucket in _REGISTRY.values():
            origins += 1
            for tool, rows in (bucket.get("hits") or {}).items():
                total_hits += len(rows)
                per_tool[tool] = per_tool.get(tool, 0) + len(rows)
            for tool, dg in (bucket.get("degraded") or {}).items():
                degraded_by_tool[tool] = bool(degraded_by_tool.get(tool) or dg)
            for tool, sl in (bucket.get("slices") or {}).items():
                slices_by_tool[tool] = sorted(set(slices_by_tool.get(tool) or set()) | set(sl))
    return {
        "origins": origins,
        "total_hits": total_hits,
        "by_tool": dict(sorted(per_tool.items(), key=lambda kv: (-kv[1], kv[0]))),
        "slices_by_tool": slices_by_tool,
        "degraded_by_tool": dict(sorted(degraded_by_tool.items())),
        "dropped_hits": drops,
        "dropped_targets": int(_DROPPED["targets"]),
        "max_hits_per_target": MAX_HITS_PER_TARGET,
        "max_targets": MAX_TARGETS,
    }


def reset() -> None:
    """清空索引（测试与逐目标重跑用；生产不调用也能靠 origin 键隔离）。"""
    with _LOCK:
        _REGISTRY.clear()
        _DROPPED["targets"] = 0
        _DROPPED["hits"] = 0
