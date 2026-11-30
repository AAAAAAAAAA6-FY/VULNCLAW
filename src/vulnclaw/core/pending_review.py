# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""统一"存疑 / 待复核"台账（2026-09-21，用户需求）。

用户口径："**对于扫描器本身难以判定或者存疑的，统一记录在扫描报告里面，方便类似你这样的
AI agent 来再次验证**"。

为什么需要：此前"不确定"的信息散落在各处且大多不可见 ——
  - `bundle` 判非漏洞走 `logger.debug`（默认看不到）；
  - OOB 盲打"已注入未回调"的 finding 仍带 `verdict=confirm / confidence=high` 混进报告；
  - 引擎 120s 超时、阶段超时（`agent_coordinator`/`extras`）丢掉的产出**只留一行 WARNING**；
  - 合规模式拦截 `exploit_verify` 只打印一次提示，报告里没有任何痕迹；
  - catch-all 抑制的猜测路径（OAuth 12 条那类）直接静默跳过。
⇒ 报告只呈现"结论"，不呈现"哪里没测到/为什么没确认"，AI 复核无从下手。

本模块把上述全部收敛为**一条规范化的台账条目**，随报告一起落盘（`report["pending_review"]`
+ 同目录 `needs_review_*.md` / `.jsonl`）。每条都带：
  - `reason`（机器可读枚举）+ `reason_cn`（人读）
  - `hint`（**给复核 AI 的下一步动作建议**，例如"换 ≥120s 长轮询"、"用第二身份重放对比"）
  - `reproduce_cmd` / `payload` / `evidence`（可直接复现的最小上下文）

设计红线：**只记录，不改判**。本模块绝不上调/下调任何 finding 的结论，也不抛异常。

生命周期（2026-10-25 · P1-8 残差未知台账）
--------------------------------------------------------------------
本模块原本**只能追加、不可关闭**（全文无 close/resolve/status）⇒ 降级 finding 进了台账
就出不来：R35 实测 206 条堆积（low_confidence 164 / verify_unconfirmed 26 / ai_nonvuln 24 /
suspicious_type 7 / engine_timeout 2 / ai_unavailable_static 1），复核结论无处回写。
现在补**三态生命周期**（open → resolved / wontfix），对照 REA 的
`record_unknown` → `list_unknowns` → `verify_unknown_resolution` 四件套：

  - `status` 字段（新增，默认 `open`）；**老数据没有该字段 ⇒ 一律视为 open**；
  - `close_review(...)` 原子写回台账（`core/utils.atomic_write_text` + 进程内锁）；
  - `list_open / open_by_reason` 供报告只列"还没查完的"。

向后兼容：`build_entry` / `summarize` / `to_markdown` **签名逐参数不变**，
返回值只做**加性**扩展（`summarize` 新增 `by_status` / `open_total`，既有键不动）。
"""
from __future__ import annotations

import contextlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

__all__ = [
    "REASONS", "build_entry", "reason_cn", "to_markdown", "summarize",
    "STATUSES", "STATUS_CN", "STATUS_OPEN", "STATUS_RESOLVED", "STATUS_WONTFIX",
    "status_cn", "entry_status", "list_open", "open_by_reason", "residual_unknowns",
    "close_review", "load_ledger", "save_ledger", "ledger_path",
]

# Reason enumeration → (Chinese description, suggested action for review AI).
REASONS: Dict[str, tuple] = {
    "oob_no_callback": (
        "OOB 盲打已注入但未收到回调",
        "用同一 payload 重新发送到目标参数，并对 DNSLog/Interactsh 做 ≥120s 长轮询；"
        "若仍无回调则确认外发被封禁（目标 egress 阻断），不能据此报洞。",
    ),
    "verify_unconfirmed": (
        "验证未确认（模型/规则未达成一致）",
        "重放请求并保留完整响应（状态码/长度/关键回显），用人工或第二模型复核是否可复现。",
    ),
    "ai_nonvuln": (
        "AI 判定非漏洞（但引擎侧存在原生命中）",
        "比对引擎原始证据与 AI 判定理由；若含真实回显/状态突变，则 AI 判错，需人工翻案。",
    ),
    "suspicious_type": (
        "疑似型 finding（类型名带'疑似'，证据不足）",
        "补做差分实验：正常值 vs 注入值各取样 3 次，确认差异稳定且与 payload 语义相关。",
    ),
    "low_confidence": (
        "置信度低",
        "按证据链补齐最小复现（curl + 期望现象）后再决定是否提升。",
    ),
    "no_differential_evidence": (
        "缺差分证据（无回显/状态差/长度差/回调等可验证证据的断言）",
        "补做差分实验：正常值 vs 注入值各取样并比对状态码/长度/回显；"
        "OOB 类对 DNSLog/Interactsh 做 ≥120s 长轮询；拿不到差分证据前不得按已确认处理。",
    ),
    "engine_timeout": (
        "引擎执行超时（结果不完整，可能漏检）",
        "单独对该引擎+参数重跑（可提高引擎超时），确认是目标慢还是引擎卡死。",
    ),
    "phase_timeout": (
        "所在阶段超时被中断（该阶段产出可能不完整）",
        "缩小范围重跑该阶段（或提高阶段预算），重点看被中断时正在跑的引擎组。",
    ),
    "compliance_blocked": (
        "合规模式拦截了 exploit/危险验证动作",
        "如需升级验证：设 COMPLIANCE_MODE=0（或 --dangerous）重跑同目标；注意越界红线仍生效。",
    ),
    "no_second_identity": (
        "缺少第二身份，越权类无法差分确认",
        "配置第二账号（IDOR_ROLE_COOKIES_FILE 或 --instruction 多账号）后重跑双会话差分。",
    ),
    "budget_exhausted": (
        "验证预算耗尽，未走到实锤",
        "提高验证预算或缩小候选集后重跑验证阶段。",
    ),
    "catch_all_suppressed": (
        "疑似 SPA 兜底页（路径存在性存疑，已抑制产出）",
        "手工请求该路径与一个随机不存在路径，比对响应体（长度/哈希）确认是否兜底页；"
        "若不是同一份内容，则原 finding 可能被误抑制，需要恢复。",
    ),
    "dependency": (
        "前置条件缺失（缺少候选/身份/端点等），该检测线整体未运行",
        "先补齐前置条件（端点池/身份/参数），再重跑该检测线。",
    ),
    "ai_correlate_likely": (
        "AI 语义关联产出的链级危害聚合（**未实测**，仅推理聚合）",
        "按 chain_of 溯源逐条复核被引用的发现；若要升级为已确认漏洞，"
        "必须对该链做真实执行取证（见 core/chain_proof 的分层判据），"
        "语义聚合本身不构成执行证据。",
    ),
    # —— 验证残差三类补全（2026-11-30 · P1-1，audit-doc 二-2）——
    # REA:166-167 / SYNTHESIS:190 设计要求三类并列（budget_exhausted /
    # coverage_gap / tool_unavailable），此前只登记了 budget_exhausted ⇒
    # "预算花完"可见，而"测了没覆盖"与"工具不可用没法验证"两类残差
    # 掉出台账（降级为不可见）。
    "coverage_gap": (
        "覆盖率缺口：预算/调度未覆盖该端点（测了没覆盖 ≠ 测了没问题）",
        "对该端点单独补测：先确认端点可达与参数面，再针对其形态选引擎定向重跑"
        "（必要时提高预算或缩小候选集），拿到实锤或明确排除后才可关闭。",
    ),
    "tool_unavailable": (
        "所需外部工具不可用（未安装/被 denylist/解析失败），验证无法进行",
        "按 tool_directory.yaml 声明并安装/修复该工具（或换等效工具），"
        "确认 tool_available 通过后重跑同参数验证；修复前不得把该端点当作已验证。",
    ),
    # 拒收桶本身也登记：to_markdown 分组标题与"建议动作"对拒收条目可读，
    # 不再回落成机器 token；逐条原 token 由 build_entry 无损回填进 hint/reason_cn。
    "__invalid_reason__": (
        "拒收：reason 未登记进 REASONS（未知原因枚举）",
        "该条目 reason 不在白名单，已归入拒收桶；原 token 已保留在条目 hint 里，"
        "先在 core/pending_review.REASONS 补登记该 reason（中文说明+建议动作），"
        "再复核条目本身是否有效。",
    ),
}

# 未知 reason 的拒收桶（2026-11-30 · P1-1）：reason 必须在 REASONS 登记；
# 未登记值一律归入该桶（不抛异常——模块红线），hint 给出登记指引。
_INVALID_REASON = "__invalid_reason__"


def reason_cn(reason: str) -> str:
    try:
        return str(REASONS.get(str(reason), ("", ""))[0]) or str(reason)
    except Exception:  # noqa: BLE001
        return str(reason)


def _hint_for(reason: str, custom: str = "") -> str:
    # 未知 reason（不在 REASONS）按"拒收"处理：不抛异常（模块红线），但条目
    # reason 归入 _INVALID_REASON 桶并给出登记指引 hint，绝不静默放行成盲数据。
    if custom:
        return str(custom)
    try:
        return str(REASONS.get(str(reason), ("", ""))[1])
    except Exception:  # noqa: BLE001
        return ""


def build_entry(kind: str, reason: str, finding: Optional[Dict] = None,
                hint: str = "", extra: Optional[Dict] = None,
                review_id: str = "") -> Dict[str, Any]:
    """构造一条规范化台账条目（`kind` = finding / gap / suppressed_summary）。

    2026-10-25（P1-8）：新增 `status` 字段，**默认 open**。签名与既有字段全部不变，
    只是多一个键 ⇒ 老调用方（orchestrator / phases_* / chain_planner / mcp_server）
    零改动；老台账文件里没有该键的条目由 `entry_status()` 统一兜成 open。

    2026-11-30（P1-1）：reason **白名单校验**——reason 必须在 `REASONS` 登记
    （含 planning/line.py 等运行时 `setdefault` 注册的动态枚举）；未登记值按
    "拒收"归入 `_INVALID_REASON` 桶（不抛异常，模块红线），hint 给出登记指引。
    防止新增登记点把机器 token 直接灌进台账造成不可对账的哑数据。
    """
    f = finding if isinstance(finding, dict) else {}
    # P1-1（2026-11-30）reason 白名单：必须在 REASONS 登记（含运行时 setdefault
    # 注册的动态枚举）；未登记值按"拒收"归入 _INVALID_REASON 桶——不抛异常
    # （模块红线），且**原 token 无损保留**（reason_cn/hint 走拒收专用文案 +
    # 原 token 进 hint，供复核 AI 追溯与后续补登记），绝不静默放行成盲数据。
    _reason_text = str(reason or "")
    _reason_key = _reason_text if _reason_text in REASONS else _INVALID_REASON
    _reason_cn_text = reason_cn(_reason_key)
    if _reason_key == _INVALID_REASON and _reason_text:
        # 无损拒收：原 token 回填人读字段（"拒收："前缀），并进 hint 供追溯。
        _reason_cn_text = "拒收：未登记 reason %r" % _reason_text
        if not hint:
            hint = "该条目的 reason 未登记进 REASONS，已按拒收桶 %s 收账；"                    "原 reason=%r —— 请在 core/pending_review.REASONS 补登记后再复跑。"                    % (_INVALID_REASON, _reason_text)
    entry: Dict[str, Any] = {
        "review_id": review_id or "",
        "kind": str(kind or "finding"),
        "reason": _reason_key,
        "reason_cn": _reason_cn_text,
        "hint": _hint_for(_reason_key, hint),
        "status": STATUS_OPEN,
    }
    for src, dst in (("url", "url"), ("parameter", "parameter"), ("payload", "payload"),
                     ("method", "method"), ("type", "type"), ("source", "source"),
                     ("engine", "engine"), ("severity", "severity_claimed"),
                     ("confidence", "confidence"), ("evidence", "evidence"),
                     ("curl_command", "reproduce_cmd"), ("ai_verdict", "ai_verdict"),
                     ("engine_confidence", "engine_confidence"),
                     ("verdict", "verdict"), ("original_severity", "original_severity")):
        v = f.get(src)
        if v not in (None, "", [], {}):
            entry[dst] = v if not isinstance(v, (dict, list)) else str(v)[:400]
    if extra:
        try:
            entry["extra"] = {str(k): (v if isinstance(v, (int, float, bool, str, list, dict)) else str(v))
                              for k, v in dict(extra).items()}
        except Exception:  # noqa: BLE001
            entry["extra"] = {}
    return entry


def summarize(entries: List[Dict]) -> Dict[str, Any]:
    """按 kind / reason / status 汇总（给报告顶层一个总览，AI 先看这个再决定读哪条）。

    向后兼容（P1-8）：`total` / `by_kind` / `by_reason` 三个键的**含义与算法一律不变**
    （老调用方 phases_report.py:874 与 scan_runner.py:2968 直接吃这三个键）。
    新增两个**纯加性**键：
      - `by_status`：open / resolved / wontfix 分布（老数据无 status ⇒ 计入 open）；
      - `open_total`：open 条数 == `by_status["open"]`，供"残差未知台账"直接显示。
    """
    by_reason: Dict[str, int] = {}
    by_kind: Dict[str, int] = {}
    by_status: Dict[str, int] = {STATUS_OPEN: 0, STATUS_RESOLVED: 0, STATUS_WONTFIX: 0}
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        by_reason[str(e.get("reason") or "?")] = by_reason.get(str(e.get("reason") or "?"), 0) + 1
        by_kind[str(e.get("kind") or "?")] = by_kind.get(str(e.get("kind") or "?"), 0) + 1
        _st = entry_status(e)
        by_status[_st] = by_status.get(_st, 0) + 1
    return {
        "total": len(entries or []),
        "by_kind": by_kind,
        "by_reason": by_reason,
        "by_status": by_status,
        "open_total": by_status.get(STATUS_OPEN, 0),
    }


def to_markdown(entries: List[Dict], target: str = "", meta: Optional[Dict] = None) -> str:
    """渲染成 Markdown —— 让复核 AI 一屏看懂"哪里没测到/为什么没确认/下一步做什么"。"""
    meta = meta or {}
    s = summarize(entries)
    L: List[str] = []
    L.append("# 待复核台账（needs review）")
    L.append("")
    L.append(f"- 目标：`{target or meta.get('target', '')}`")
    L.append(f"- 生成时间：`{meta.get('ts', '')}`")
    L.append(f"- 条目总数：**{s['total']}** ｜ 分类：`{json.dumps(s['by_kind'], ensure_ascii=False)}`")
    L.append(f"- 原因分布：`{json.dumps(s['by_reason'], ensure_ascii=False)}`")
    L.append("")
    L.append("> 说明：以下条目**尚未被确认为漏洞**，也**未被确认为误报**——"
             "它们是扫描器自己判定「证据不足 / 被中断 / 被拦截」的产物，"
             "专供人工或 AI agent 二次验证。每条都带 `hint`（建议动作）与最小复现上下文。")
    L.append("")
    groups: Dict[str, List[Dict]] = {}
    for e in entries or []:
        if isinstance(e, dict):
            groups.setdefault(str(e.get("reason") or "?"), []).append(e)
    for reason, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        L.append(f"## {reason_cn(reason)}（`{reason}`，{len(items)} 条）")
        L.append("")
        L.append(f"建议动作：{_hint_for(reason)}")
        L.append("")
        for e in items[:60]:
            title = e.get("type") or e.get("extra", {}).get("phase") or e.get("kind") or "?"
            L.append(f"### [{e.get('review_id', '')}] {title}")
            for k in ("url", "parameter", "payload", "method", "source", "engine",
                      "severity_claimed", "confidence", "engine_confidence", "ai_verdict",
                      "verdict", "evidence"):
                if e.get(k):
                    L.append(f"- **{k}**：`{str(e[k])[:300]}`")
            if e.get("reproduce_cmd"):
                L.append(f"- **复现命令**：\n  ```bash\n  {str(e['reproduce_cmd'])[:400]}\n  ```")
            if e.get("extra"):
                L.append(f"- **附加上下文**：`{json.dumps(e['extra'], ensure_ascii=False)[:400]}`")
            L.append("")
    if not entries:
        L.append("_本轮没有任何存疑条目（要么全部实锤、要么没有产出）。_")
        L.append("")
    return "\n".join(L)


# Old data without status field => treated as open (entry_status unified fallback), do not chase historical files.
STATUS_OPEN = "open"
STATUS_RESOLVED = "resolved"
STATUS_WONTFIX = "wontfix"
STATUSES = (STATUS_OPEN, STATUS_RESOLVED, STATUS_WONTFIX)
STATUS_CN = {
    STATUS_OPEN: "待复核",
    STATUS_RESOLVED: "已复核（已确认/已排除）",
    STATUS_WONTFIX: "不再跟进",
}


def status_cn(status: str) -> str:
    try:
        return STATUS_CN.get(str(status or STATUS_OPEN), str(status))
    except Exception:  # noqa: BLE001
        return str(status)


def entry_status(entry: Any) -> str:
    """取条目状态；老数据（无 status 键）一律 open。"""
    if not isinstance(entry, dict):
        return STATUS_OPEN
    st = str(entry.get("status") or "").strip()
    return st if st in STATUSES else STATUS_OPEN


def list_open(entries: List[Dict]) -> List[Dict]:
    """只返回 open 的条目（残差未知台账的主视图）。"""
    return [e for e in (entries or []) if isinstance(e, dict) and entry_status(e) == STATUS_OPEN]


def open_by_reason(entries: List[Dict]) -> Dict[str, int]:
    """按 reason 统计 open 条数（按量降序）。"""
    out: Dict[str, int] = {}
    for e in list_open(entries):
        r = str(e.get("reason") or "?")
        out[r] = out.get(r, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def residual_unknowns(entries: List[Dict]) -> Dict[str, Any]:
    """残差未知台账总览（REA 的 record_unknown / verify_unknown_resolution 范式）。

    回答一个问题：扫描器自己知道哪些地方没测到 / 没确认。
    这是 CT-4「失败被降级为空」的对立面 —— 失败不再消失，而是留在台账里可被追问。
    """
    s = summarize(entries)
    return {
        "total": s.get("total", 0),
        "open_total": s.get("open_total", 0),
        "by_status": s.get("by_status", {}),
        "open_by_reason": open_by_reason(entries),
    }


def ledger_path(target: str = "") -> str:
    """台账文件默认位置（运行时产物，不入库）。"""
    base = os.environ.get("VULNCLAW_PENDING_LEDGER_DIR") or os.path.join(
        "_runtime_cache", "pending_review")
    try:
        os.makedirs(base, exist_ok=True)
    except Exception:  # noqa: BLE001
        pass
    name = "pending_review_ledger.jsonl"
    if target:
        safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(target))
        name = "pending_review_" + safe[:60] + ".jsonl"
    return os.path.join(base, name)


_ledger_lock = threading.Lock()


def load_ledger(path: str) -> List[Dict]:
    """读台账文件（JSONL）。文件不存在 => 空列表（不是错误）。"""
    out: List[Dict] = []
    try:
        if not path or not os.path.isfile(path):
            return out
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    o = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(o, dict):
                    out.append(o)
    except Exception:  # noqa: BLE001
        return out
    return out


def save_ledger(entries: List[Dict], path: str) -> str:
    """原子写台账文件（临时文件 + os.replace），避免半份快照。"""
    if not path:
        raise ValueError("path 不能为空")
    d = os.path.dirname(os.path.abspath(path))
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp." + str(os.getpid()) + "." + str(threading.get_ident())
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            for e in (entries or []):
                if isinstance(e, dict):
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        with contextlib.suppress(Exception):
            os.remove(tmp)
        raise
    return path


def close_review(review_id: str, status: str = STATUS_RESOLVED,
                 resolution: str = "", by: str = "", path: str = "",
                 entries: Optional[List[Dict]] = None) -> Dict[str, Any]:
    """把一条台账条目置为 resolved / wontfix（只能关，不能删）。

    语义要点：
    - 只关不删：条目仍留在文件里（可审计「曾经没测到过」）；
    - 老数据无 status => 视为 open，可被关；
    - 写回用原子替换，失败时原文件不动。
    """
    st = str(status or STATUS_RESOLVED)
    if st not in STATUSES:
        st = STATUS_RESOLVED
    if entries is None:
        if not path:
            return {"ok": False, "error": "既未给 entries 也未给 path"}
        with _ledger_lock:
            cur = load_ledger(path)
    else:
        cur = list(entries)
    changed = False
    for e in cur:
        if not isinstance(e, dict):
            continue
        if str(e.get("review_id") or "") == str(review_id or ""):
            if entry_status(e) != st:
                e["status"] = st
                changed = True
            e["status_cn"] = status_cn(st)
            e["resolution"] = str(resolution or "")
            e["closed_by"] = str(by or "")
            e["closed_at"] = datetime.now(timezone.utc).isoformat()
            break
    if path and entries is None:
        with _ledger_lock:
            save_ledger(cur, path)
    return {
        "ok": True,
        "review_id": str(review_id or ""),
        "status": st,
        "changed": changed,
        "total_open": len(list_open(cur)),
    }
