# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""自动成长桥接层：主流程最小接线（方向1 + 方向2 的副作用入口）。

设计约束（防冲突 + 零回归）：
- 全部默认关闭：开关走 settings 动态属性 getattr(..., False)，未声明即关，
  无需改 settings.py 显式字段；接入后对现有扫描行为零影响。
- 失败静默：桥接函数内部吞异常，扫描主流程不受任何影响。
- 接线位（scan_runner.main_async）：
    1. 扫描开始前  maybe_ingest_cves()    -> 方向1 情报增量摄入
    2. 扫描结束后  maybe_absorb_scan()    -> 方向2 经验回灌
  供给端 adaptive_payloads() 供 exploit_chain/taskgen 复用历史有效载荷。
"""
import re
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger

GROWTH_FEEDBACK_KEY = "enable_growth_feedback"
GROWTH_INGEST_KEY = "enable_growth_ingest"
GROWTH_INGEST_LLM_KEY = "enable_growth_ingest_llm"


def _flag(key: str, default: bool = False) -> bool:
    try:
        from vulnclaw.config.settings import settings
        return bool(getattr(settings, key, default))
    except Exception:  # noqa: BLE001
        return default


def maybe_absorb_scan(report: Dict[str, Any]) -> bool:
    """方向2：扫描结束后吸收本次 findings 为经验事实。

    默认关（enable_growth_feedback=False 不落任何数据）。
    返回是否实际写入了经验。
    """
    if not _flag(GROWTH_FEEDBACK_KEY):
        return False
    try:
        from vulnclaw.growth.feedback_ledger import get_feedback_ledger
        vulns = report.get("vulnerabilities") or []
        if not vulns:
            return False
        n = get_feedback_ledger().absorb_scan(
            vulns, target=str(report.get("target", "")),
        )
        if n:
            logger.info(f"growth: 回灌吸收 {n} 条经验")
        return n > 0
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"growth: absorb 失败（忽略，不影响主流程）: {exc}")
        return False


def maybe_absorb_verify(
    finding: Dict[str, Any],
    verdict: str,
    reason: str = "",
    payload: str = "",
    payload_reproduced: bool = False,
    target: str = "",
    tech_stack: Optional[List[str]] = None,
) -> bool:
    """方向2 回流写端（单条 AI 验证裁决）。

    把 verify 阶段对某 finding 的裁决结论写回经验账本
    （结论/理由/payload/证据摘要/是否复现成功）。默认关
    （enable_growth_feedback=False 不落任何数据）；失败静默不影响验证主流程。
    返回是否实际写入了该条经验。
    """
    if not _flag(GROWTH_FEEDBACK_KEY):
        return False
    try:
        from vulnclaw.growth.feedback_ledger import get_feedback_ledger
        return get_feedback_ledger().absorb_verify(
            finding, verdict=verdict, reason=reason, payload=payload,
            payload_reproduced=payload_reproduced, target=target,
            tech_stack=tech_stack,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"growth: verify 回流失败（忽略，不影响主流程）: {exc}")
        return False


def maybe_ingest_cves(limit: int = 50) -> Dict[str, Any]:
    """方向1：扫描开始前增量摄入 CVE -> 草稿（确定性骨架，LLM 增强按开关）。

    默认关（enable_growth_ingest=False 不摄入）。
    返回摄入统计或 {"skipped": True}。
    """
    if not _flag(GROWTH_INGEST_KEY):
        return {"skipped": True}
    try:
        from vulnclaw.growth.cve_ingest import CveIngest
        return CveIngest().ingest_batch(
            limit=limit, enable_llm=_flag(GROWTH_INGEST_LLM_KEY),
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"growth: CVE 摄入失败（忽略）: {exc}")
        return {"error": str(exc), "ingested": 0}


def draft_component_cves(eco: str, pkg: str, version: str = "") -> Dict[str, Any]:
    """方向3（P2-③，2026-09-15）：组件 KB 命中 → CVE 声明草稿。

    供 recon/依赖审计侧调用：发现目标用了 (pkg, version) → 查 OSV KB
    自动生成组件声明草稿（人审后并入 builtin）。开关复用 enable_growth_ingest。
    """
    if not _flag(GROWTH_INGEST_KEY):
        return {"skipped": True}
    try:
        from vulnclaw.growth.component_osv_ingest import ComponentOsvIngest
        d = ComponentOsvIngest().ingest(eco, pkg, version)
        return d or {"no_kb_hit": True, "eco": eco, "pkg": pkg, "version": version}
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"growth: 组件 CVE 草稿失败（忽略）: {exc}")
        return {"error": str(exc)}


def adaptive_payloads(
    vuln_type: str,
    tech_stack: Optional[List[str]] = None,
    k: int = 3,
) -> List[str]:
    """方向2 供给端：按 漏洞类型 x 技术栈 返回历史有效载荷（默认关返回空）。

    供 exploit_chain / taskgen 复用；返回的 payload 均未被误报污染。

    T11 影子模式：主开关未开时**仍照常计算**，把命中情况计入影子统计，
    但**返回空**（不注入、不改变任何行为）——用真实流量积累"该不该翻转
    主开关"的数据，而不是拍脑袋裸开主链路。
    """
    live = _flag(GROWTH_FEEDBACK_KEY)
    if not live and not _shadow_enabled():
        return []
    try:
        from vulnclaw.growth.feedback_ledger import get_feedback_ledger
        rec = get_feedback_ledger().recommend_payloads(vuln_type, tech_stack, k)
    except Exception:  # noqa: BLE001
        return []
    _SHADOW_STATS["recommend_calls"] += 1
    if rec:
        _SHADOW_STATS["recommend_hits"] += 1
        _SHADOW_STATS["recommend_payloads"] += len(rec)
    return rec if live else []


_SIG_CACHE: Dict[str, Any] = {}

_LIVE_SUPPRESSED_TOTAL = {"count": 0}

_SHADOW_STATS: Dict[str, Any] = {
    "recommend_calls": 0,
    "recommend_hits": 0,
    "recommend_payloads": 0,
    "suppress_calls": 0,
    "suppress_hits": 0,
}


def _shadow_enabled() -> bool:
    """影子模式开关（默认开）：主开关关闭时是否仍"跑判定但只统计"。"""
    try:
        from vulnclaw.config.settings import settings
        return bool(settings.growth_shadow_mode)
    except Exception:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
        return True


def shadow_stats() -> Dict[str, Any]:
    """影子期统计快照（含两个命中率）。"""
    s = dict(_SHADOW_STATS)
    rc = s.get("recommend_calls", 0)
    sc = s.get("suppress_calls", 0)
    s["recommend_hit_rate"] = round(s["recommend_hits"] / rc, 4) if rc else 0.0
    s["suppress_hit_rate"] = round(s["suppress_hits"] / sc, 4) if sc else 0.0
    lc = s.get("lesson_query_calls", 0)
    s["lesson_hit_rate"] = (
        round(s.get("lesson_query_hits", 0) / lc, 4) if lc else 0.0
    )
    fc = s.get("lesson_fp_calls", 0)
    s["lesson_fp_hit_rate"] = (
        round(s.get("lesson_fp_hits", 0) / fc, 4) if fc else 0.0
    )
    for _k in (
        "lesson_query_calls",
        "lesson_query_hits",
        "lesson_payloads",
        "lesson_fp_calls",
        "lesson_fp_hits",
    ):
        s.setdefault(_k, 0)
    return s


def shadow_report(path: str = "") -> Dict[str, Any]:
    """T11 验收物：产出"推荐命中率 / 抑制命中率"报表并落盘。

    报表同时记录当前两个开关的取值，避免"脱离配置读报表"导致误判
    （例如影子率很高但主开关早已打开，那不是影子数据）。
    """
    stats = shadow_stats()
    stats["live_enabled"] = bool(_flag(GROWTH_FEEDBACK_KEY))
    stats["shadow_enabled"] = bool(_shadow_enabled())
    try:
        import json as _json
        import os as _os
        out = path or "_runtime_cache/growth_shadow_report.json"
        _os.makedirs(_os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            _json.dump(stats, fh, ensure_ascii=False, indent=2)
        stats["report_path"] = out
    except Exception:  # noqa: BLE001 - Report disk failure does not affect the main process.
        pass
    return stats


def _active_signatures(min_shadow: int = 2) -> List[str]:
    """读取账本强误报签名（mtime 缓存；失败静默返回空）。

    签名形如 "<vuln_type>|<归一化参数>"，来自 feedback_ledger.suppressed_signatures。
    """
    try:
        import os as _os
        from vulnclaw.growth.feedback_ledger import get_feedback_ledger
        ledger = get_feedback_ledger()
        path = getattr(ledger, "_path", "") or ""
        mtime = _os.path.getmtime(path) if path and _os.path.exists(path) else 0.0
        cached = _SIG_CACHE.get("sigs")
        if cached and cached.get("mtime") == mtime and cached.get("path") == path \
                and cached.get("min_shadow") == min_shadow:
            return cached["sigs"]
        sigs = ledger.suppressed_signatures(min_shadow=min_shadow)
        _SIG_CACHE["sigs"] = {"mtime": mtime, "path": path,
                              "min_shadow": min_shadow, "sigs": sigs}
        return sigs
    except Exception:  # noqa: BLE001
        return []


def maybe_suppressed_signatures(min_shadow: int = 2) -> List[str]:
    """方向2 读取端（查询通道）：当前账本强误报抑制名单（默认关返回空）。

    供 SOC/扫描侧审计展示；命中这些签名的 (漏洞类型, 参数) 将不进报告。
    """
    if not _flag(GROWTH_FEEDBACK_KEY):
        return []
    return _active_signatures(min_shadow=min_shadow)


def _suppression_key(vuln_type: str, param: str) -> str:
    """与账本签名同口径生成匹配键（必须与 suppressed_signatures 完全一致）。"""
    try:
        from vulnclaw.growth.feedback_ledger import _norm_param
    except Exception:  # noqa: BLE001
        _norm_param = lambda s: str(s or "").strip().lower()[:64]  # noqa: E731
    vt = str(vuln_type or "").strip().lower()
    np_ = _norm_param(param)
    return f"{vt}|{np_}" if np_ else f"{vt}|*"


def suppress_findings(
    findings: Any,
    min_shadow: int = 2,
) -> tuple:
    """方向2 读取端（过滤通道）：按账本强误报指纹过滤 findings。

    - findings：单条 dict 或 list[dict]；
    - 默认关（enable_growth_feedback=False）原样返回 (findings, [])；
    - 返回 (kept, suppressed)：kept 为放行集合，suppressed 为命中抑制条目
      （移出主链路但不丢弃，供统计/审计）。失败静默不改动输入。
    """
    live = _flag(GROWTH_FEEDBACK_KEY)
    if not live and not _shadow_enabled():
        return (findings, [])
    single = isinstance(findings, dict)
    items = [findings] if single else [f for f in (findings or []) if isinstance(f, dict)]
    if not items:
        return (findings, [])
    sigs = set(_active_signatures(min_shadow=min_shadow))
    if not sigs:
        return (findings, [])
    kept: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    for f in items:
        # 2026-11-20 契约：**工具结论不进自研误报抑制**。
        # 理由：账本记的是"自研引擎历史上报过的强误报签名"，它没有资格否定
        # 一次独立工具运行给出的结论（judged_by=tool:<name>）。以前这里只看
        # (type, parameter)，一旦 enable_growth_feedback 打开，三条调用链
        # （scanner.py / scan_runner.py / phases_executor.py）会一起把工具命中吞掉，
        # 而且是静默的。实际碰撞概率低（工具 type 形如 "SQLMap: …"），但没有契约
        # 保证就只是巧合——巧合不配当安全边界。
        if str(f.get("judged_by") or "").startswith("tool:"):
            kept.append(f)
            continue
        vt = str(f.get("type") or f.get("vuln_type") or "")
        pm = str(f.get("parameter") or f.get("param") or "")
        if _suppression_key(vt, pm) in sigs:
            suppressed.append(f)
        else:
            kept.append(f)
    _SHADOW_STATS["suppress_calls"] += len(items)
    _SHADOW_STATS["suppress_hits"] += len(suppressed)
    if not live:
        # 影子期：照常计算只统计（返回原输入集合，不拦截）
        return (findings, [])
    _LIVE_SUPPRESSED_TOTAL["count"] += len(suppressed)
    if single:
        return (kept[0] if kept else None, suppressed)
    return (kept, suppressed)
def absorb_reports_dir(
    reports_dir: str = "_runtime_cache/reports",
    limit: int = 0,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """存量报告批量回灌（飞轮点火）：把历史扫描报告灌入经验账本。

    - 幂等：按 (vuln_type|param|payload|target) 指纹跳过已导入条目，
      重复执行不产生重复经验；
    - 不依赖开关（仅显式调用时才执行），fail-silent 保持主流程零影响；
    - limit：最多处理多少份报告（0=全部）；dry_run：只统计不落盘。
    """
    import glob as _glob
    import json as _json
    import os as _os

    stats: Dict[str, Any] = {"reports_found": 0, "reports_used": 0,
                             "findings": 0, "absorbed": 0,
                             "skipped_dupes": 0, "errors": 0}
    try:
        from vulnclaw.growth.feedback_ledger import get_feedback_ledger
        ledger = get_feedback_ledger()
        seen = set()
        for row in ledger.rows():
            if str(row.get("kind")) != "finding":
                continue
            seen.add((
                str(row.get("vuln_type") or ""),
                str(row.get("param") or ""),
                str(row.get("payload") or ""),
                str(row.get("target_host") or ""),
            ))
        paths = sorted(_glob.glob(_os.path.join(reports_dir, "*.json")))
        if limit and limit > 0:
            paths = paths[:limit]
        stats["reports_found"] = len(paths)
        for p in paths:
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    report = _json.load(fh)
            except Exception:  # noqa: BLE001 - Single file damage does not block batch
                stats["errors"] += 1
                continue
            if not isinstance(report, dict):
                stats["errors"] += 1
                continue
            vulns = report.get("vulnerabilities") or report.get("findings") or []
            if not vulns:
                continue
            target = str(report.get("target") or "")
            # The host port must match the target_host written to feedback_ledger exactly
            # (_host_of: only take hostname, remove scheme/port/path), otherwise, the idempotent fingerprint will never match.
            host = str(report.get("target_host") or "")
            if not host:
                from urllib.parse import urlparse as _urlparse
                try:
                    host = _urlparse(target).hostname or target.split("/")[0]
                except Exception:  # noqa: BLE001
                    host = target
            fresh = []
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                fp = (
                    str(v.get("type") or v.get("vuln_type") or ""),
                    str(v.get("parameter") or v.get("param") or ""),
                    str(v.get("payload") or ""),
                    host,
                )
                if fp in seen:
                    stats["skipped_dupes"] += 1
                    continue
                seen.add(fp)
                fresh.append(v)
            stats["findings"] += len(vulns)
            stats["reports_used"] += 1
            if fresh and not dry_run:
                stats["absorbed"] += ledger.absorb_scan(fresh, target=target)
        logger.info(
            f"growth: 存量报告回灌 {stats['reports_used']}/{stats['reports_found']} 份，"
            f"吸收 {stats['absorbed']} 条（跳过重复 {stats['skipped_dupes']}，"
            f"解析失败 {stats['errors']}）")
    except Exception as exc:  # noqa: BLE001
        stats["error"] = str(exc)
        logger.debug(f"growth: 存量报告回灌失败: {exc}")
    return stats
# ============================================================================
# ============================================================================
# confidence —— otherwise it's 'AI changes judgment by memory'.
#
# - Silent failure: any exception → return an empty result + counter continues normally, no impact on the main scanning process.

# Extract payload from historical lessons: from lesson.context / lesson.reason to get 'look like'
# 2) Cross-token SQL injection skeleton: <prefix> UNION [ALL] SELECT ... (space-separated, must be the whole segment);
# Should not be considered as payload —— otherwise, the verification phase will use garbage payload for probing.
_QUOTED_HINT_RE = re.compile(r"['\"]([^'\"\n]{2,200})['\"]")
_UNION_HINT_RE = re.compile(
    r"(?:[^\s;'\"\n]{1,40}\s+)?\bunion\s+(?:all\s+)?select\b[^'\"\n;]{0,180}",
    re.IGNORECASE,
)
_TOKEN_MARK_RE = re.compile(r"(?:=|%3d|\bunion\s+select\b|<\s*script)", re.IGNORECASE)
_URL_LIKE_RE = re.compile(
    r"(?:^[a-z][a-z0-9+.-]*://)|(?:\?[^\s]*=)|(?:^[a-z0-9._-]+/[^\s?]*[?=:])",
    re.IGNORECASE,
)


_LABEL_PREFIX_RE = re.compile(
    r"^(?:payload|param|parameter|input|value|query|request|body|data|example|test)"
    r"\s*[:=]\s*",
    re.IGNORECASE,
)


def _lesson_payload_from_text(text: str) -> List[str]:
    """从一段自由文本里抽取候选 payload（纯函数，无 IO，异常返回已收集项）。"""
    out: List[str] = []

    def _add(payload: Any) -> None:
        p = str(payload or "").strip()
        p = _LABEL_PREFIX_RE.sub("", p).strip()
        if len(p) >= 3 and p not in out:
            out.append(p)

    try:
        rest = str(text or "")
        for _m in _QUOTED_HINT_RE.finditer(rest):
            _add(_m.group(1))
        for _m in _UNION_HINT_RE.finditer(rest):
            _add(_m.group(0))
            rest = rest[: _m.start()] + " " * (_m.end() - _m.start()) + rest[_m.end():]
        for _tok in rest.replace(";", " ").split():
            _tok = _tok.strip()
            if len(_tok) < 3 or _URL_LIKE_RE.search(_tok):
                continue
            if not _TOKEN_MARK_RE.search(_tok):
                continue
            _add(_tok)
    except Exception:  # noqa: BLE001
        return out
    return out


def lesson_target_hash(target: Any) -> str:
    """教训库 target_hash 口径：**全仓统一** sha256(target)[:16]。

    与 core/adjudication.py:506/1172、modules/vuln_scanner/directory_ffuf.py:122
    同口径（否则教训与裁决层永远对不上）。
    空目标返回 ""（查询端拿空 hash 必然无命中，天然短路）。
    """
    try:
        t = str(target or "").strip()
        if not t:
            return ""
        import hashlib
        return hashlib.sha256(t.encode("utf-8")).hexdigest()[:16]
    except Exception:  # noqa: BLE001
        return ""


def lesson_payload_hints(target: Any, vuln_type: Any, k: int = 3) -> Dict[str, Any]:
    """读取点1：历史教训里的 payload 变体（**只补验证用 payload，不改任何结论**）。

    返回 {"calls":1,"hits":n,"payloads":[...]}；
      - 存储故障 / 命中为空 -> hits=0, payloads=[]（静默回退原行为）；
      - 影子期（开关未开但 growth_shadow_mode=True）-> 照常统计 hits，
        但 payloads 返回 []（只统计不注入，与 adaptive_payloads 同口径）。
    """
    out: Dict[str, Any] = {"calls": 1, "hits": 0, "payloads": []}
    live = _flag(GROWTH_FEEDBACK_KEY)
    if not live and not _shadow_enabled():
        return out
    try:
        th = lesson_target_hash(target)
        vt = str(vuln_type or "").strip()
        if not th or not vt:
            return out
        from vulnclaw.ai.memory.lessons.lesson_store import query_lessons
        lessons = query_lessons(th, vt) or []
        pays: List[str] = []
        limit = max(1, int(k))
        for ls in lessons:
            for p in (_lesson_payload_from_text(getattr(ls, "context", ""))
                      + _lesson_payload_from_text(getattr(ls, "reason", ""))):
                if p not in pays:
                    pays.append(p)
                    if len(pays) >= limit:
                        break
            if len(pays) >= limit:
                break
        out["hits"] = len(lessons)
        out["payloads"] = pays
        _SHADOW_STATS["lesson_query_calls"] = _SHADOW_STATS.get("lesson_query_calls", 0) + 1
        if out["hits"]:
            _SHADOW_STATS["lesson_query_hits"] = _SHADOW_STATS.get("lesson_query_hits", 0) + 1
        if pays:
            _SHADOW_STATS["lesson_payloads"] = _SHADOW_STATS.get("lesson_payloads", 0) + len(pays)
        if not live:
            out["payloads"] = []
        return out
    except Exception:  # noqa: BLE001
        return out


def lesson_fp_hint(target: Any, vuln_type: Any) -> Dict[str, Any]:
    """读取点2：历史误报提示（**只作人工复核提示，不降权、不改判**）。

    返回 {"fp_hint": bool, "count": int, "reasons": [str, ...]}。
    命中只写日志 + pending_review hint 字段，**绝不**改 verdict / severity /
    confidence / verified_count —— 「AI 凭记忆改判」是本模块明令禁止的。
    """
    out: Dict[str, Any] = {"fp_hint": False, "count": 0, "reasons": []}
    live = _flag(GROWTH_FEEDBACK_KEY)
    if not live and not _shadow_enabled():
        return out
    try:
        th = lesson_target_hash(target)
        vt = str(vuln_type or "").strip()
        if not th or not vt:
            return out
        from vulnclaw.ai.memory.lessons.lesson_store import has_false_positive
        hit = bool(has_false_positive(th, vt))
        out["fp_hint"] = hit
        out["count"] = 1 if hit else 0
        _SHADOW_STATS["lesson_query_calls"] = _SHADOW_STATS.get("lesson_query_calls", 0) + 1
        _SHADOW_STATS["lesson_fp_calls"] = _SHADOW_STATS.get("lesson_fp_calls", 0) + 1
        if hit:
            _SHADOW_STATS["lesson_fp_hits"] = _SHADOW_STATS.get("lesson_fp_hits", 0) + 1
        return out
    except Exception:  # noqa: BLE001
        return out

# ---------------------------------------------------------------------------
# Gate and read end are consistent (GROWTH_FEEDBACK_KEY + shadow mode statistics); silent failure, never affects the main process.
def lesson_record(target: Any, vuln_type: Any, reason: str, context: str = "") -> bool:
    """写端入口：confirmed 经验 reason 用 'local_rule_confirmed'，FP 经验用 'prescreen_fp_candidate'。

    返回 True 表示已写入（或影子期已计数）。失败静默返回 False。
    """
    live = _flag(GROWTH_FEEDBACK_KEY)
    if not live:
        if _shadow_enabled():
            _SHADOW_STATS["lesson_record_calls"] = _SHADOW_STATS.get("lesson_record_calls", 0) + 1
        return False
    try:
        th = lesson_target_hash(target)
        vt = str(vuln_type or "").strip()
        rs = str(reason or "").strip()
        if not th or not vt or not rs:
            return False
        from vulnclaw.ai.memory.lessons.lesson_store import record_lesson
        record_lesson(th, vt, rs, context=str(context or "")[:200])
        _SHADOW_STATS["lesson_record_writes"] = _SHADOW_STATS.get("lesson_record_writes", 0) + 1
        return True
    except Exception:  # noqa: BLE001 - Failing to record experience must never affect the main scanning process.
        return False

