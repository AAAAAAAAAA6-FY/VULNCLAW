# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/finding_lifecycle.py
"""SP10 finding 生命周期台账：new / reconfirmed / fixed / deprecated。

DeepSec revalidate 会翻 git 历史确认"漏洞是否已修过"；动态扫描没有 git 可翻，
等价物是"跨扫描状态"。本模块把它工程化为两条路径：

1. apply_lifecycle(report) —— 单次报告路径（扫描收尾钩子）：
   查寿命账本（_runtime_cache/metrics/finding_lifecycle.json）决定 new/reconfirmed，
   注入 lifecycle 字段、按生命周期分组、更新账本（first_seen/last_seen/scan_count/history）。

2. migrate(baseline, current) —— 显式两次扫描对比路径（CI/复测脚本）：
   基线独有 -> fixed（保留基线证据）、当前独有 -> new、共存 -> reconfirmed。
   指纹键复用 SP2 的 findings_fingerprint（url|method|type|param，比 report_generator
   diff_reports 的 (url,type,param) 键更严，同根因同位置同向量视为同一漏洞）。

报告侧：report["lifecycle_groups"] + report["lifecycle_summary"] 供 HTML 渲染
（治理台账视角：新增/持续/已修复），与 SP3 覆盖账本同属"机器事实"口径。

⚠️ 2026-10-13 修缺陷 SP10-D2：「基线独有」不再**无条件**等于「已修复」。
   migrate() 与 mark_fixed_in_ledger() 都改为先问同进程 SP3 覆盖账本
   （core.coverage.coverage_verdict，read-only、零副作用）要证据：账本存在且
   available ∧ complete ∧ clean_claim_allowed 三者皆真才判 fixed；账本自陈
   覆盖不足时这些键判 LIFECYCLE_UNVERIFIED（「未确认」）并附 unverified_reason。
   任何读取异常一律 fail-closed（读不到证据 ≠ 覆盖良好）。理由：引擎没跑 /
   被拦下 / 超时时"没看到"和"真修好了"在返回值上完全一样，而报告侧会把它
   渲染成绿色「已修复 N」徽章 —— 那是把"我们没测"说成"你们修好了"。
   范式对齐 core/baseline.py:657「无法判定 → 必须按"有变化"处理，不可静默
   判成"无变化"」。注意本仓现状：**migrate() 与 mark_fixed_in_ledger() 在 src/
   里都没有生产调用方**（唯一生产调用方是 phases_report.py:960 调
   apply_lifecycle），故该修复当前是"防御性正确"，不影响在跑的报告链路。
"""
import json
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.dedupe import findings_fingerprint

# ---------------------------------------------------------------------------
# 状态机定义
# ---------------------------------------------------------------------------
LIFECYCLE_NEW = "new"  # 本次扫描新出现
LIFECYCLE_RECONFIRMED = "reconfirmed"  # 上次存在、本次仍存在（持续暴露）
LIFECYCLE_FIXED = "fixed"  # 上次存在、本次消失（判定已修复，证据留存）
LIFECYCLE_DEPRECATED = "deprecated"  # 检测能力下线/不再适用（显式标注用）
# 2026-10-13 修缺陷 SP10-D2 新增：基线里存在、本次没看到，**但本次没有覆盖证据**
# （引擎没跑 / 被拦下 / 超时 / 账本缺失）。此时**不得**断言"已修复"——
# 参照 `core/baseline.py:652 diff_has_changes` 的降级约定「无法判定 → 必须按
# "有变化"处理，不可静默判成"无变化"（退出码会骗人）」：这里的对偶是
# 「无法确认修复 → 不可静默判成已修复（报告会骗人）」。
LIFECYCLE_UNVERIFIED = "unverified"  # 疑似已修复但**本次未覆盖**，未确认

VALID_LIFECYCLE = {LIFECYCLE_NEW, LIFECYCLE_RECONFIRMED, LIFECYCLE_FIXED,
                   LIFECYCLE_DEPRECATED, LIFECYCLE_UNVERIFIED}
# ⚠️ `unverified` 必须进 ORDER：`_group`（:99）把**不在 VALID_LIFECYCLE 的状态
# 静默折叠成 `new`** ⇒ 若漏登记，一条「未确认」会被渲染成「新增」，比不报更坏。
LIFECYCLE_ORDER = [LIFECYCLE_RECONFIRMED, LIFECYCLE_NEW, LIFECYCLE_FIXED,
                   LIFECYCLE_UNVERIFIED, LIFECYCLE_DEPRECATED]

LIFECYCLE_FILENAME = "finding_lifecycle.json"
LIFECYCLE_SCHEMA_VERSION = 1

_LEDGER_DIR = os.path.join("_runtime_cache", "metrics")


def lifecycle_key(finding: Dict[str, Any]) -> str:
    """生命周期指纹键：与 SP2 去重指纹完全一致（同根因+同位置+同向量=同一漏洞）。"""
    return findings_fingerprint(finding)


def _strip_internal(v: Dict[str, Any]) -> Dict[str, Any]:
    """去掉内部字段（_lc_*），保持 finding 落盘/报告干净。"""
    return {k: val for k, val in v.items() if not str(k).startswith("_lc_")}


# ---------------------------------------------------------------------------
# 路径一：单次报告（扫描收尾）
# ---------------------------------------------------------------------------
def apply_lifecycle(report: Dict[str, Any], ledger_path: Optional[str] = None) -> Dict[str, Any]:
    """给报告注入生命周期分组并更新寿命账本（构建失败不阻塞，直接降级返回原报告）。"""
    try:
        findings = list((report or {}).get("vulnerabilities") or [])
        ledger = load_lifecycle_ledger(ledger_path)
        known = set(ledger.get("findings", {}))
        out: List[Dict[str, Any]] = []
        for f in findings:
            f = dict(f)
            key = lifecycle_key(f)
            f["_lc_key"] = key
            f["lifecycle"] = LIFECYCLE_RECONFIRMED if key in known else LIFECYCLE_NEW
            out.append(f)
        ledger = _upsert_ledger(ledger, out, target=report.get("target", ""))
        save_lifecycle_ledger(ledger, ledger_path)
        # 分组视图（内部字段剥离后再入组，避免 _lc_key 泄漏进报告）
        grouped = _group(out)
        report["vulnerabilities"] = [_strip_internal(f) for f in out]
        report["lifecycle_groups"] = grouped
        report["lifecycle_summary"] = {k: len(v) for k, v in grouped.items() if v}
        if report["lifecycle_summary"]:
            logger.info(
                "   SP10 生命周期台账: 新增 %d / 持续 %d",
                report["lifecycle_summary"].get(LIFECYCLE_NEW, 0),
                report["lifecycle_summary"].get(LIFECYCLE_RECONFIRMED, 0),
            )
    except Exception as exc:  # noqa: BLE001
        # 2026-10-13 修缺陷 SP10-D1：降级从 debug 提到 **warning**。
        # 原为 `logger.debug(...)`，而 debug 级在默认日志配置下**根本不会输出** ⇒
        # 生命周期块在报告里整块消失、且不留任何痕迹（默认 log_level=INFO，
        # 收尾日志 `SP10 生命周期台账: 新增 %d / 持续 %d` 也不再出现）。
        # 这正是本仓库头号缺陷族：静默降级无痕迹。
        # 行为契约**保持不变**：仍返回原报告、不重新抛出（"降级不崩"）。
        logger.warning(
            "⚠️ [SP10] finding 生命周期合并失败，报告降级跳过（生命周期块已缺失，"
            "「新增/持续/已修复」三项计数不可信）: %s",
            exc,
        )
        report["lifecycle_error"] = str(exc)
    return report


def _group(findings: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    groups: Dict[str, List[Dict[str, Any]]] = {s: [] for s in LIFECYCLE_ORDER}
    for f in findings:
        state = str(f.get("lifecycle") or LIFECYCLE_NEW)
        groups.setdefault(state if state in VALID_LIFECYCLE else LIFECYCLE_NEW, []).append(_strip_internal(f))
    return groups


# ---------------------------------------------------------------------------
# 路径二：显式两次扫描对比
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 覆盖证据闸门（2026-10-13 修缺陷 SP10-D2）
# ---------------------------------------------------------------------------
def _coverage_gate() -> Dict[str, Any]:
    """本次扫描的覆盖证据是否足以支撑「已修复」这种**否定性断言**。

    为什么需要它：`migrate()` 的 `b_keys - c_keys`（基线有、本次没有）在
    `report_generator.py:2155-2161` 被渲染成绿色「已修复 N」徽章。而「本次
    没有」有两种**完全相反**的成因：
      (a) 漏洞真的修好了        -> 可以断言 fixed；
      (b) 检测它的引擎本轮没跑 / 被授权拦下 / 超时 / 整个账本不存在
                                -> 断言 fixed 就是**把"我们没测"说成"你们修好了"**。
    二者在返回值上都是"该键不在当前集合里"，单看 migrate 的入参**无法区分**。
    唯一诚实的办法是问同进程的覆盖账本（SP3）要证据。

    **fail-closed**：读证据这一步的**任何异常**、缺键、形状不对，一律按"无证据"
    处理。理由同上——把"读不出来"当成 clean，与这个闸门要防的缺陷是同一个。

    ⚠️ **一个刻意的边界：`coverage_verdict()` 返回 `None` 不阻断**（2026-10-13）。
    `None` 的唯一含义是「本进程从未创建过账本」（`core/coverage.py:309-313` 的
    docstring 原文如此），即**没有任何一方就本次覆盖表过态**。一个没有表态的
    东西无法反驳「已修复」，把它算成"证据不足"是凭空指控。更关键的是
    `migrate()` 自己的 docstring（`:17-18`）声明它是**「显式两次扫描对比路径
    （CI/复测脚本）」**——这类调用方运行在扫描进程**之外**，账本永远不会存在。
    若 None 阻断，`migrate()` 在它唯一被声明的用途里将**永远无法断言任何一条
    已修复**，等于把功能关掉。所以：
      - None（从未表态）      -> ok=True，reason 里注明"无覆盖声明可被反驳"；
      - 账本存在且 available=False / complete=False / clean_claim_allowed=False
        （= 该账本**正面声明**本次扫描没覆盖全、有引擎失败或被拦）
                             -> ok=False，阻断。这些才是真正能反驳 FIXED 的
                                场景，而真实扫描链路必然有账本
                                （`runners/scan_runner.py:2952` 才落盘）。
    注意 `clean_claim_allowed` 实际等于 `available ∧ complete ∧ ¬failed ∧
    ¬blocked`，所以它 False 时上面三条原因至少有一条成立；这里仍分开判断以便
    reason 写清到底缺哪一条。与 `core/baseline.py:657`「无法判定 → 必须按
    "有变化"处理，不可静默判成"无变化"」同族：方向相反，判据相同 —— 都以
    「本次是否真的测过」为准。

    返回 `{"ok": bool, "reason": str}`：
      - `ok=True`  -> available ∧ complete ∧ clean_claim_allowed 三者皆真，
                     `migrate()` 走原路径（**行为完全不变**）；
      - `ok=False` -> reason 里写明是哪一条不满足，附到每条未确认 finding 上，
                     使「未确认」在报告里自带解释，而不是一个孤零零的计数。
    """
    try:
        from vulnclaw.core.coverage import coverage_verdict

        verdict = coverage_verdict()
    except Exception as exc:  # noqa: BLE001 - 读不到证据 != 覆盖良好
        logger.warning(
            "⚠️ [SP10] 覆盖账本判定不可用（异常: %s）⇒ 本次基线差异**一律记为"
            "「未确认」而非「已修复」**（fail-closed：无法确认覆盖不等于覆盖良好）",
            exc,
        )
        return {"ok": False, "reason": f"coverage_verdict 异常: {exc}"}

    if verdict is None:
        # None = 账本从未创建 = 本进程从未记账 = **没有任何一方就本次覆盖表过态**。
        # 见 docstring「一个刻意的边界」：不表态的东西无法反驳「已修复」，因此
        # 不阻断；但 reason 会随条目流转，报告里能看到"本次无覆盖声明"。
        return {"ok": True,
                "reason": "本次进程无覆盖账本记录（账本从未创建，无覆盖声明可被反驳）"}

    try:
        available = bool(verdict.get("available"))
        complete = bool(verdict.get("complete"))
        clean = bool(verdict.get("clean_claim_allowed"))
    except AttributeError as exc:
        # verdict 不是 dict（上游改签名/改返回值）⇒ 同样 fail-closed。
        logger.warning(
            "⚠️ [SP10] 覆盖判定结果形状异常（%s）⇒ 基线差异记为「未确认」", exc,
        )
        return {"ok": False, "reason": f"覆盖判定结果形状异常: {exc}"}

    if available and complete and clean:
        return {"ok": True, "reason": ""}
    parts = []
    if not available:
        parts.append("账本无任何引擎记录（available=False）")
    if not complete:
        parts.append("扫描未标记为完整（complete=False）")
    if not clean:
        parts.append("存在 failed/blocked 引擎（clean_claim_allowed=False）")
    return {"ok": False, "reason": "覆盖不足：" + "；".join(parts)}


def _coverage_shortfall_reasons(verdict: Optional[Dict[str, Any]]) -> str:
    """把 failed / blocked 的引擎名列出来，附在「未确认」条目上。

    只列**名字**不做判断：账本粒度是「引擎 × 资产」，而 migrate 的入参只有
    finding 列表、**无法知道某个键该由哪个引擎负责**（指纹键是
    `findings_fingerprint`，不含引擎名）。所以这里只能如实说"本次有这些
    引擎失败/被拦"，由读报告的人自己对号入座；**不做**"这些引擎大概能检出
    这个漏洞"之类的推测——那正是本仓库反复出现的编造式降级。
    """
    if not isinstance(verdict, dict):
        return ""
    bits = []
    failed = verdict.get("failed")
    blocked = verdict.get("blocked")
    if isinstance(failed, list) and failed:
        bits.append("failed=" + ",".join(str(x) for x in failed[:10]))
    if isinstance(blocked, list) and blocked:
        bits.append("blocked=" + ",".join(str(x) for x in blocked[:10]))
    return "；".join(bits)


def migrate(baseline_report: Dict[str, Any], current_report: Dict[str, Any]) -> Dict[str, Any]:
    """跨扫描状态迁移。返回 current（注入 lifecycle）+ fixed（含基线证据）+ summary。

    **2026-10-13 修缺陷 SP10-D2**：原实现无条件把 `b_keys - c_keys` 全判
    `LIFECYCLE_FIXED`。但"本次没看到"不等于"已修复"——引擎本轮没跑 / 被拦下 /
    超时时同样是"没看到"，而报告侧 `core/report_generator.py:2155-2161` 会把它
    渲染成绿色「已修复 N」徽章 ⇒ **把"我们没测"说成"你们修好了"**。

    现在按同进程覆盖账本分流（判据见 `_coverage_gate`）：
      - 证据充分（账本存在 ∧ available ∧ complete ∧ clean_claim_allowed）
        ⇒ **完全沿用原语义**（`fixed` 里就是 LIFECYCLE_FIXED），下游/既有测试
        无感知，`summary` 仍是原来那 5 个键；
      - 账本存在但自陈覆盖不足（available/complete/clean_claim_allowed 任一为
        假）⇒ 这批键判 `LIFECYCLE_UNVERIFIED`（「未确认」），仍放在 `fixed`
        列表里以保持返回结构与键集合不变（调用方按 URL 取基线证据的行为不变），
        但 `lifecycle` 字段不再说"已修复"，并附 `unverified_reason` 说明为什么
        无法确认；`summary.fixed_count` 只数**已确认修复**，另加
        `unverified_count` 与 `disappeared_count` 两个键把话说全。
      - 账本从未创建（None）⇒ 不阻断，见 `_coverage_gate` docstring 的边界说明。

    为什么新增 `unverified` 而不是"干脆不报"：不报 = 又一次静默（下游和读报告
    的人都看不到这批基线项的存在）。为什么不是直接沿用 `deprecated`：那个状态
    的语义是"检测能力下线/不再适用"，与"能力没跑"不是一回事，混用会污染台账。
    对照本仓既有的降级范式：`core/baseline.py:657`「无法判定 → 必须按"有变化"
    处理，不可静默判成"无变化"」。
    """
    baseline = {
        lifecycle_key(v): dict(v)
        for v in ((baseline_report or {}).get("vulnerabilities") or []) if lifecycle_key(v)
    }
    current = {
        lifecycle_key(v): dict(v)
        for v in ((current_report or {}).get("vulnerabilities") or []) if lifecycle_key(v)
    }
    b_keys, c_keys = set(baseline), set(current)

    # ---- 覆盖闸门：本次有没有资格做「否定性断言」 ----
    gate = _coverage_gate()
    try:
        from vulnclaw.core.coverage import coverage_verdict

        _verdict = coverage_verdict()
    except Exception:  # noqa: BLE001 - 已 fail-closed 过一次，此处只取名字，失败即忽略
        _verdict = None

    confirmed: List[Dict[str, Any]] = []
    unverified: List[Dict[str, Any]] = []
    for k in sorted(b_keys - c_keys):
        item = {**baseline[k], "lifecycle": LIFECYCLE_FIXED}
        if gate["ok"]:
            confirmed.append(item)
            continue
        # 证据不足 ⇒ 不说"已修复"，改说"未确认"，并把原因挂在条目上。
        detail = _coverage_shortfall_reasons(_verdict)
        reason = gate["reason"] + (f"（{detail}）" if detail else "")
        item["lifecycle"] = LIFECYCLE_UNVERIFIED
        item["unverified_reason"] = reason
        unverified.append(item)

    # `fixed` 键保留两种条目：调用方拿到的仍是"基线有、本次没看到"的全部条目，
    # 结构与修复前一致；只是 `lifecycle` 字段开始说实话。
    fixed = confirmed + unverified

    current_out = []
    for k in sorted(c_keys):
        dup = dict(current[k])
        dup["lifecycle"] = LIFECYCLE_RECONFIRMED if k in b_keys else LIFECYCLE_NEW
        current_out.append(dup)
    summary = {
        "baseline_total": len(b_keys),
        "current_total": len(c_keys),
        "new_count": len(c_keys - b_keys),
        "reconfirmed_count": len(c_keys & b_keys),
        "fixed_count": len(confirmed),
    }
    if unverified:
        # 只有真的出现「未确认」时才增加这两个键：这样证据充分的正常路径
        # 返回的 summary 仍**恰好**是原来那 5 个键，下游与既有测试无感知
        # （tests/test_finding_lifecycle.py:74 断言的是整字典相等，不是子集）。
        summary["disappeared_count"] = len(fixed)
        summary["unverified_count"] = len(unverified)
        # 显式 warning：读日志的人**必须**看到"报告里的已修复数被打了折"。
        logger.warning(
            "⚠️ [SP10] 基线差异 %d 条中**只有 %d 条**有覆盖证据支撑「已修复」，"
            "另 %d 条判为「未确认」（%s）⇒ 报告中的「已修复」计数"
            "已按证据收敛，不要按 %d 读。",
            len(fixed), len(confirmed), len(unverified), gate["reason"], len(fixed),
        )
        logger.info(
            "   SP10 migrate: 新增 %d / 持续 %d / 已修复 %d（未确认 %d）",
            summary["new_count"], summary["reconfirmed_count"],
            summary["fixed_count"], summary["unverified_count"],
        )
    else:
        logger.info(
            "   SP10 migrate: 新增 %d / 持续 %d / 已修复 %d",
            summary["new_count"], summary["reconfirmed_count"], summary["fixed_count"],
        )
    return {"current": current_out, "fixed": fixed, "summary": summary}


def mark_fixed_in_ledger(current_keys: List[str], ledger_path: Optional[str] = None) -> Dict[str, Any]:
    """完整重扫场景：账本中存在但本次扫描未出现的键 -> 标 fixed（证据为历史记录）。

    ⚠️ 2026-10-13 修缺陷 SP10-D2 的**同源第二处**：本函数与 `migrate()` 用
    的是**同一个错误前提** —— 「本次扫描没出现」被直接当成「已修复」。而
    docstring 自称的适用场景是「完整重扫」，**这个前提没有任何校验**：
    引擎被 profile 白名单裁掉、被授权拦下、或扫到一半超时，都会走到这里，
    然后把整本账本标记成 fixed ⇒ **下一次 apply_lifecycle 会把全部条目
    判成 LIFECYCLE_NEW**（"曾修过又重现"的信息被抹掉）。
    对齐 `migrate()` 的做法：证据不足时**不写 fixed**，改为记
    `LIFECYCLE_UNVERIFIED` 并把原因挂进 history。
    证据充分（available ∧ complete ∧ clean_claim_allowed）时**行为完全不变**
    —— 既有测试 `tests/test_finding_lifecycle.py:106` 断言的正是那条路径。
    """
    ledger = load_lifecycle_ledger(ledger_path)
    now = time.time()
    cur = set(current_keys)
    changed = False
    gate = _coverage_gate()
    for key, rec in ledger.get("findings", {}).items():
        if key in cur:
            continue
        if rec.get("state") == LIFECYCLE_FIXED:
            continue  # 已是 fixed，不重复写 history（与原逻辑一致）
        stamp = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
        changed = True
        if gate["ok"]:
            rec["state"] = LIFECYCLE_FIXED
        else:
            rec["state"] = LIFECYCLE_UNVERIFIED
            rec["unverified_reason"] = gate["reason"]
        rec["last_seen"] = stamp
        rec.setdefault("history", []).append({"at": stamp, "state": rec["state"]})
    if changed:
        save_lifecycle_ledger(ledger, ledger_path)
        if not gate["ok"]:
            logger.warning(
                "⚠️ [SP10] 本次覆盖不足（%s）⇒ 账本中未再出现的键记为「未确认」"
                "而非「已修复」；它们不会被计入已修复数，也不会抹掉历史状态。",
                gate["reason"],
            )
    return ledger


# ---------------------------------------------------------------------------
# 寿命账本（_runtime_cache/metrics/）
# ---------------------------------------------------------------------------
def _default_ledger_path() -> str:
    return os.path.join(_LEDGER_DIR, LIFECYCLE_FILENAME)


def load_lifecycle_ledger(path: Optional[str] = None) -> Dict[str, Any]:
    try:
        with open(path or _default_ledger_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("findings"), dict):
            return data
    except (OSError, ValueError, TypeError):
        pass
    return {
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "target": "",
        "updated_at": "",
        "findings": {},
    }


def save_lifecycle_ledger(ledger: Dict[str, Any], path: Optional[str] = None) -> str:
    out = path or _default_ledger_path()
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    ledger["schema_version"] = LIFECYCLE_SCHEMA_VERSION
    ledger["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(ledger, f, ensure_ascii=False, indent=2)
    return out


def _upsert_ledger(ledger: Dict[str, Any], findings: List[Dict[str, Any]],
                   target: str = "") -> Dict[str, Any]:
    now = time.time()
    stamp = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
    store = ledger.setdefault("findings", {})
    for f in findings:
        key = f.get("_lc_key") or lifecycle_key(f)
        rec = store.get(key)
        if rec is None:
            rec = {
                "key": key,
                "url": str(f.get("url", "")),
                "type": str(f.get("type", "")),
                "method": str(f.get("method", "") or "get"),
                "parameter": str(f.get("parameter", "") or ""),
                "severity": str(f.get("severity", "") or ""),
                "first_seen": stamp,
                "last_seen": stamp,
                "scan_count": 1,
                "state": str(f.get("lifecycle") or LIFECYCLE_NEW),
                "history": [{"at": stamp, "state": str(f.get("lifecycle") or LIFECYCLE_NEW)}],
            }
            store[key] = rec
        else:
            rec["scan_count"] = int(rec.get("scan_count") or 0) + 1
            rec["last_seen"] = stamp
            cur_state = str(f.get("lifecycle") or LIFECYCLE_NEW)
            if cur_state == LIFECYCLE_RECONFIRMED and rec.get("state") == LIFECYCLE_FIXED:
                cur_state = LIFECYCLE_RECONFIRMED  # 曾修过又重现 -> 回持续，最坏状态优先
            rec["state"] = cur_state
            rec["severity"] = rec.get("severity") or str(f.get("severity", "") or "")
            hist = rec.setdefault("history", [])
            if not hist or hist[-1].get("state") != cur_state:
                hist.append({"at": stamp, "state": cur_state})
    if target:
        ledger["target"] = str(target)
    return ledger


# ---------------------------------------------------------------------------
# 报告分组（SP10.3 治理台账视角）
# ---------------------------------------------------------------------------
def group_by_lifecycle(report: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """按 finding.lifecycle 分组并注入 report.lifecycle_groups / lifecycle_summary。"""
    findings = list((report or {}).get("vulnerabilities") or [])
    grouped = _group(findings)
    report["lifecycle_groups"] = grouped
    report["lifecycle_summary"] = {k: len(v) for k, v in grouped.items() if v}
    return grouped


__all__ = [
    "apply_lifecycle", "migrate", "group_by_lifecycle", "mark_fixed_in_ledger",
    "lifecycle_key", "load_lifecycle_ledger", "save_lifecycle_ledger",
    "LIFECYCLE_NEW", "LIFECYCLE_RECONFIRMED", "LIFECYCLE_FIXED", "LIFECYCLE_DEPRECATED",
    "LIFECYCLE_UNVERIFIED",
    "LIFECYCLE_FILENAME", "LIFECYCLE_SCHEMA_VERSION",
]
