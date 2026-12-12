#!/usr/bin/env python3
"""任务账本对账器（阶段1 建账本验收工具，2026-10-24）。

读 _runtime_cache/ledger/task_events.jsonl，按 task_id 聚合，校验恒等式。
设计原则：**只对"出现过的事件类型"校验**——某类事件完全没打点时输出 SKIP 而非 FAIL，
因为打点是分批接入的，早期跑出全红等于没有信号。

退出码：全 PASS/SKIP = 0；任一 FAIL = 1。

恒等式（Σ 均为事件出现次数；同一 task_id 可多轮 retry，attempt 语义见下）：
  I1 Σenqueued == Σdispatched + Σdropped(派发前) + Σskipped(派发前)
  I2 Σdispatched == Σstarted + Σdropped(派发后) + Σskipped(派发后)  [started 未接入时 SKIP]
  I3 Σstarted == Σfinished + Σfailed                               [started 未接入时 SKIP]
  I4 Σlanded(finding轨) == Σreport_included(finding轨) + Σreport_pending(finding轨)
       + Σdropped(reason=dedup*) + Σdropped(reason=negative_endpoint)
  I5 无 kind 标签且非 verify 族的 NO_TASK_ID 事件 == 0（>0 = 有调用点没传
     task_id，报警并按 (event,engine) 给分布；带 kind 标签或 verify 族的
     task_id=None 是设计协议——铁律3：缺 id 显式传 None，不编造）
  I6 未知事件名 == 0（打错字会让事件静默丢失）

retry/attempt 口径（对账器如何处理同一 task_id 的多次 enqueued/dispatched）：
  一次 retry 会再产生一行 enqueued（smart_queue 打 detail.retry=True）以及随后
  可能再一行的 dispatched。对账器**不要求 emitter 带显式 attempt 字段**：
  同一 task_id 的 dispatched 行按出现顺序天然就是第 k 个 attempt
  （_attempt_dispatch[tid] 计数），其后出现的 dropped/skipped 归属
  「最近一次已见 dispatched」所在的 attempt——按事件流顺序匹配，
  而不是按 task_id 一次性全局归类（后者会把重试后的丢弃错记到首轮）。
  若 emitter 将来在 detail 里带 attempt 字段，可无缝升级为精确匹配。

无主事件口径：
  task_id 为 None/NO_TASK_ID 的 dropped/skipped（如 ReActDive 子步骤等从未入队的
  内部动作）不进任务级恒等式 I1/I2——它们没有 enqueued 对账起点，算进去只会
  制造假 FAIL；漏接 task_id 的接线缺陷由 I5 报警兜底。

finding/verify 轨口径（2026-10-24 实测修正）：
  finding 级 landed/dropped/report_included/report_pending 的 kind 在**事件顶层**
  （kind="finding"，detail.kind 仅兜底——真实账本 orchestrator.py L1777/L1805/
  L1846/L1863/L1885 全部是顶层）与 verify 轨 landed(kind="verify") 属 finding 轨
  事件，**刻意 task_id=None**（设计协议），不进任务级恒等式 I1-I3，只进 I4
  （verify 轨单列信息行）。I5 报警口径：**带 kind 标签（任意值）或属于 verify_*
  事件族**的 NO_TASK_ID 是设计协议（铁律3：缺 id 显式传 None，不编造）；
  既无 id 又无标签的任务级事件（enqueued/dispatched/started/finished/failed/
  skipped/dropped 无 kind）视为疑似漏传，FAIL 并按 (event,engine) 给分布。
  汇总行口径：kind∈{finding_summary, pending_review_summary} 是报告前快照计数
  （orchestrator._funnel_summary），不进任何恒等式——否则与逐条行双计必 FAIL。
I4 口径偏离说明（相对任务书字面"Σdropped(reason=dedup 之后)"）：
  negative_endpoint 丢弃是设计内第四去向（弱证据丢弃且逐条留痕
  orchestrator.py L1805），与 dedup 同级计入右端，否则真实账本 I4 永远红、
  淹没真丢失；reason 不属于 dedup*/negative_endpoint 的 finding 级 dropped
  记残差（终局对账残差须为 0，扫描进行中属在途）。
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys
import time

KNOWN_EVENTS = {
    "enqueued", "dispatched", "started", "finished", "failed", "skipped", "dropped",
    "verify_entered", "verify_passed", "verify_pending", "landed",
    "report_included", "report_pending",
    # 2026-10-26 P1（体检报告复核的**追加**发现）：`capability_dispatch._emit_tool_selected`
    # 一直在发 `tool_selected`（实测账本 11 条），但本表没登记它 ⇒ I6 判"未知事件名"、
    # I5 判"疑似漏传 task_id"，对账器在这两条上**恒 FAIL**（与降级不可见同族：
    # 账本发了、消费者不认）。它是**子步骤观测**（任务级事件之外的工具选择留痕），
    # 刻意 `task_id=None`，故同时登记为设计协议事件。
    "tool_selected",
    # 2026-12-07: SIGKILL gap reap event (scan_main._reap_stale_scan_sentinel)
    "scan_abnormal_exit",
    # 2026-12-07：capability_dispatch 子步骤观测（同 tool_selected 族，历史 1 条）。
    "tool_candidates",
}
# 刻意 task_id=None 的子步骤观测事件（不是"漏传 task_id"）。
# 判据：事件自身带足以下任一自述字段 ⇒ 它描述的是子步骤而非任务。
PROTOCOL_NONE_TASK_EVENTS = {
    "tool_selected": ("capability", "tool", "selector"),
    "scan_abnormal_exit": ("reason", "pid"),
    "tool_candidates": ("capability", "selector"),
}
TERMINAL = {"finished", "failed"}
# finding/verify 轨与汇总行的 kind 标签（见模块 docstring 轨口径）
FINDING_KINDS = {"finding"}
VERIFY_KINDS = {"verify"}
SUMMARY_KINDS = {"finding_summary", "pending_review_summary"}


def _kind(r):
    """取事件 kind：顶层优先，detail.kind 兜底（真实账本全部是顶层）。"""
    k = r.get("kind")
    if k is None:
        d = r.get("detail")
        if isinstance(d, dict):
            k = d.get("kind")
    return "" if k is None else str(k)


def _drop_reason(r):
    d = r.get("detail")
    if isinstance(d, dict) and d.get("reason") is not None:
        return str(d["reason"])
    return "" if r.get("reason") is None else str(r.get("reason"))


def _load(path):
    recs = []
    if not os.path.exists(path):
        return recs, []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                recs.append(json.loads(line))
            except Exception:  # noqa: BLE001 - 对账脚本：坏行登记为 _bad_line 后继续，不丢其余行
                recs.append({"_bad_line": i})
    return recs, recs


def _ratio(n, d):
    return 0.0 if d == 0 else n * 100.0 / d


def _fkey(r):
    """finding 身份键：target + type + param（与 orchestrator 去重粗粒度一致）。
    集合语义下用于判断 report_pending 是否已被 report_included 覆盖。"""
    d = r.get("detail") or {}
    return (str(r.get("target") or ""),
            str(d.get("type") or r.get("type") or ""),
            str(r.get("param") or ""))


def reconcile(path, no_summary=False, only_process=None, since: float = 0.0):
    recs, _ = _load(path)
    # 2026-10-24 进程/队列隔离（R33 教训）：账本是进程级共享追加文件，而 SmartTaskQueue
    # 有多个实例（orchestrator 主队列 / dag_executor 装配队列 / pytest 夹具各一个）。
    # 不隔离时，「A 队列 enqueued、B 队列 dispatched」与「任务凭空消失」在账本里逐字相同。
    if only_process:
        _pfx = str(only_process)
        _kept = []
        for _r in recs:
            if "_bad_line" in _r:
                _kept.append(_r)
                continue
            _q = str((_r.get("detail") or {}).get("queue_id") or "")
            if _q.startswith(_pfx):
                _kept.append(_r)
        recs = _kept
    # 2026-12-07：--since 窗口对账（历史缺口与未来扫描分离审计）。
    # 非法半行（SIGKILL 写一半）无 ts 可判，保留计数——I0 是独立的口径项。
    if since > 0:
        _kept = []
        for _r in recs:
            if "_bad_line" in _r:
                _kept.append(_r)
                continue
            if float(_r.get("ts") or 0) >= since:
                _kept.append(_r)
        recs = _kept
    ev = collections.Counter()
    per_task = collections.defaultdict(list)
    per_task_rows = collections.defaultdict(list)  # task_id -> [完整事件记录]（queue_id 分组诊断用）
    unknown = collections.Counter()
    no_task = 0
    bad = 0
    # 2026-10-24 口径修正（对账器自测抓出）：dropped/skipped 必须按「是否已派发」拆两半，
    # 否则「入队后直接被 deadline 清掉」会被错算进 dispatched 的账，恒等式永远 FAIL。
    _seen_dispatch = set()
    _attempt_dispatch = {}  # task_id -> 已见 dispatched 次数（第 k 次 = 第 k 个 attempt）
    dropped_before = 0   # 派发前就丢弃/跳过（计入 I1 的 enqueued 去向）
    # 2026-10-24 R33 修正：任务级恒等式只能用**有真实 task_id** 的事件。
    # NO_TASK_ID 的 finished/failed 来自 verify 轨等非任务来源，混进来会让 I3 虚高。
    t_dispatched = t_started = t_finished = t_failed = t_enqueued = 0
    dropped_after = 0    # 派发后丢弃/跳过（计入 I2 的 dispatched 去向）
    # ---- finding/verify 轨计数（I4 与信息行）----
    f_landed = 0
    f_report_included = 0
    f_report_pending = 0
    f_dropped_dedup = 0   # reason 以 dedup 开头（dedup_key / dedup_evidence_identical）
    f_dropped_neg = 0     # reason=negative_endpoint（设计内第四去向）
    f_dropped_other = 0   # 其他 reason：落地后蒸发（I4 残差，终局对账应为 0）
    v_landed = 0          # verify 轨 landed（信息行，不进 I4）
    # 2026-10-26 P1（体检报告复核）：`tool_degraded` 此前只被下面 :219 **豁免**
    # （`continue` 掉，不进任务级恒等式），**从未被计数或展示** ⇒ 降级事件写进了
    # 账本，但对账器与报告都不消费它 ⇒ 「哪条能力这轮其实是降级跑的」在输出里
    # 完全不可见，等于白记。体检原话：「降级事件落进了账本，但账本对账器与报告
    # 都不消费它 ⇒ 降级仍然不可见」。
    # 修法：单独计数 + 在报告里出一段「能力降级」清单（不进任何恒等式，
    # 与既有豁免语义完全一致 —— 它本来就不是任务级事件）。
    _degraded = collections.Counter()   # (tool, capability) -> 次数
    _degraded_fallback = collections.Counter()  # fallback 路径 -> 次数
    # 2026-10-24 R32 集合语义修正：I4 原先用「计数相加」，但实测 report_pending
    # 是 report_included 的子集（174/174 全重叠）⇒ 相加必然重复计数，永远 FAIL。
    # 改为按 (target, type, param) 三元组做**集合并集**。
    _k_landed = set()
    _k_included = set()
    _k_pending = set()
    _k_dropped = set()
    f_no_task_id = 0      # finding/verify/summary 轨刻意 NO_TASK_ID（设计协议）
    no_task_alarm = 0     # 无 kind 标签的 NO_TASK_ID（疑似漏传，报警）
    _alarm_break = collections.Counter()  # 漏传按 (event, engine) 分布
    for r in recs:
        if "_bad_line" in r:
            bad += 1
            continue
        name = str(r.get("event") or "")
        ev[name] += 1
        if name not in KNOWN_EVENTS:
            unknown[name] += 1
        kind = _kind(r)
        tid = r.get("task_id")
        unowned = tid in (None, "", "NO_TASK_ID")
        if unowned:
            no_task += 1
            # 2026-10-26 P1：三类都算「设计协议」而非「漏传」——
            #   ① 带 kind 标签；② verify 族；③ PROTOCOL_NONE_TASK_EVENTS 里声明过的
            #   子步骤观测事件（且自身带足自述字段，证明不是漏传）。
            _proto_fields = PROTOCOL_NONE_TASK_EVENTS.get(name)
            _is_protocol_substep = bool(
                _proto_fields
                and isinstance(r.get("detail"), dict)
                and any(r["detail"].get(f) not in (None, "") for f in _proto_fields)
            )
            if kind or name.startswith("verify_") or _is_protocol_substep:
                f_no_task_id += 1   # 带 kind 标签 / verify 族 / 已登记子步骤：刻意 task_id=None
            else:
                no_task_alarm += 1  # 既无 id 又无标签：疑似调用点漏传，I5 报警
                _alarm_break[(name, str(r.get("engine") or ""))] += 1
        else:
            per_task[tid].append(name)
            per_task_rows[tid].append(r)
        # ---- 轨分流（2026-10-24 实测：kind 在事件顶层）----
        if kind in SUMMARY_KINDS:
            continue  # 汇总行（报告前快照计数）不进任何恒等式，防与逐条行双计
        if kind in VERIFY_KINDS:
            if name == "landed":
                v_landed += 1
            continue
        is_finding_track = kind in FINDING_KINDS
        # 任务级计数（排除 NO_TASK_ID 与 finding/verify 轨）
        if not unowned and not is_finding_track and kind not in VERIFY_KINDS and name in (
                "enqueued", "dispatched", "started", "finished", "failed"):
            if name == "enqueued":
                t_enqueued += 1
            elif name == "dispatched":
                t_dispatched += 1
            elif name == "started":
                t_started += 1
            elif name == "finished":
                t_finished += 1
            elif name == "failed":
                t_failed += 1
        if name == "dispatched" and not unowned:
            _seen_dispatch.add(tid)
            # retry 语义：同一 task_id 第 k 次 dispatched = 第 k 个 attempt；
            # 其后的 dropped/skipped 归属该 attempt（按事件流顺序，见模块 docstring）。
            _attempt_dispatch[tid] = _attempt_dispatch.get(tid, 0) + 1
        elif name in ("dropped", "skipped") and not is_finding_track:
            # 2026-10-24 R34 修正：bundle 内部的 skipped（all_engines_failed / engine_timeout）
            # 不是"任务级跳过"——bundle 任务本身已 dispatched 且会有自己的終态事件，
            # 内部 skipped 只是子步骤结果。算进 I2 右端会让 dispatched < started+skipped。
            _dk = str((r.get("detail") or {}).get("kind") or "")
            # 2026-10-25（清单4）：tool_degraded = 「外部工具不可用 → 能力显式降级」
            # 的子步骤事件（core/task_ledger.py::ledger_tool_degraded）。它**不是**
            # 任务被跳过：任务仍会跑，只是该能力换了一条路径。若调用方顺手传了
            # task_id，不豁免就会让 I2 右端凭空多一项 ⇒ 假 FAIL。
            if name == "skipped" and _dk in ("bundle", "engine_check", "tool_degraded"):
                # 2026-10-26 P1：豁免的同时**记账**（此前只豁免、从不展示 ⇒ 降级不可见）。
                # 仍不进任务级恒等式，语义与改前一致。
                if _dk == "tool_degraded":
                    _dd = r.get("detail") or {}
                    _degraded[(
                        str(_dd.get("tool") or "?"),
                        str(_dd.get("capability") or "?"),
                    )] += 1
                    _degraded_fallback[str(_dd.get("fallback") or "?")] += 1
                continue
            if unowned:
                continue  # 无主事件（未入队子步骤）不进任务级恒等式，由 I5 报警兜底
            if _attempt_dispatch.get(tid, 0) > 0:
                dropped_after += 1
            else:
                dropped_before += 1
        elif name == "landed":
            f_landed += 1  # kind=finding 或无 kind 的 landed 都算 finding 轨（verify 已分流）
            _k_landed.add(_fkey(r))
        elif name in ("report_included", "report_pending"):
            if kind in FINDING_KINDS or kind == "":
                if name == "report_included":
                    f_report_included += 1
                    _k_included.add(_fkey(r))
                else:
                    f_report_pending += 1
                    _k_pending.add(_fkey(r))
        elif name == "dropped" and is_finding_track:
            reason = _drop_reason(r).lower()
            if reason.startswith("dedup"):
                f_dropped_dedup += 1
            elif reason == "negative_endpoint":
                f_dropped_neg += 1
            else:
                f_dropped_other += 1  # 落地后蒸发：I4 残差
            _k_dropped.add(_fkey(r))

    lines = []
    ok = True

    def emit(status, name, detail):
        nonlocal ok
        if status == "FAIL":
            ok = False
        lines.append("[%s] %-3s %s" % (status, name, detail))

    lines.append("账本: %s" % path)
    if only_process:
        lines.append("进程过滤: queue_id 前缀 %s（无 queue_id 的历史数据已排除）" % only_process)
    lines.append("事件总数: %d   task_id 数: %d   坏行: %d" % (len(recs), len(per_task), bad))
    if bad:
        # 2026-12-07：--since 窗口下坏行无法判窗（无 ts），只提示不 FAIL——
        # 既往窗口的半行（SIGKILL 写一半）用全量对账查看。
        if since > 0:
            lines.append("[INFO] I0 %d 行非法 JSON（既往窗口，--since 模式不判）" % bad)
        else:
            emit("FAIL", "I0", "存在 %d 行非法 JSON" % bad)
    lines.append("")
    lines.append("--- 事件计数 ---")
    for k, n in ev.most_common():
        lines.append("  %8d  %s" % (n, k))
    lines.append("")

    def identity(code, need, lhs, rhs, note=""):
        missing = [x for x in need if ev.get(x, 0) == 0]
        if missing:
            emit("SKIP", code, "事件未接入: %s" % ",".join(missing))
            return
        diff = lhs - rhs
        if diff == 0:
            emit("PASS", code, "%d == %d%s" % (lhs, rhs, note))
        else:
            emit("FAIL", code, "%d != %d  (差 %+d)%s" % (lhs, rhs, diff, note))

    # I1：入队后的去向（派发 + 派发前丢弃/跳过）
    e = ev.get("enqueued", 0)
    d = ev.get("dispatched", 0)
    identity("I1", ["enqueued"], e, d + dropped_before,
             "  (enqueued vs dispatched+dropped(派发前)+skipped(派发前))")
    # 2026-10-24 根因诊断（R33 实测）：I1 差值为正时，把"入队但从未派发"的任务按**入队时刻**
    # 分组打印。真实成因是「生产者没停、消费者已走」（动态补测任务在 sentinel 后仍持续
    # add_task），分批涌入的特征是每批几十条、时间戳集中在同一秒——与优先级无关。
    if e > (d + dropped_before):
        _never = [t for t, names in per_task.items()
                  if "enqueued" in names and "dispatched" not in names]
        if _never:
            # 2026-10-24 队列实例分组（P1 实现 detail.queue_id）：
            # 同一 queue_id 内「有 enqueued 无 dispatched」才是真丢失；
            # 跨 queue_id 则是「入队到 A、消费走 B」的分裂，不是丢失。
            _by_q = collections.Counter()
            for _t in _never:
                for _r2 in per_task_rows.get(_t, []):
                    if str(_r2.get("event") or "") == "enqueued":
                        _by_q[str((_r2.get("detail") or {}).get("queue_id") or "(no-queue-id)")] += 1
                        break
            _q_rows = [x for x in _by_q.items() if x[0] != "(no-queue-id)"]
            if _q_rows:
                lines.append("       按队列实例分组（同实例内未派发才是真丢失）：")
                for _q, _n in sorted(_q_rows, key=lambda x: -x[1])[:6]:
                    lines.append("         %-14s %d 条" % (_q, _n))
            _noq = _by_q.get("(no-queue-id)", 0)
            if _noq:
                lines.append("         %-14s %d 条（未带 queue_id：P1 打点前的历史数据或绕过 add_task）" % ("(no-queue-id)", _noq))
            _by_ts = collections.Counter()
            for _t in _never:
                _parts = str(_t).rsplit("_", 1)
                _ts = _parts[-1] if len(_parts) == 2 and _parts[-1].isdigit() else "?"
                _by_ts[_ts] += 1
            _lead = "       未派发 %d 条，按入队时刻分组：" % len(_never)
            lines.append(_lead)
            for _ts, _n in _by_ts.most_common(8):
                try:
                    _hms = time.strftime("%H:%M:%S", time.localtime(int(_ts)))
                except Exception:  # noqa: BLE001 - 对账脚本：时长不可解析时记 '?'，保留行本身
                    _hms = "?"
                lines.append("         %s  %d 条" % (_hms, _n))
            if time.localtime().tm_year and _by_ts:
                lines.append("       判读：分批且集中在少数几秒 = 生成侧仍在灌、消费侧已退出")

    # I2/I3 需要 started；当前打点未接入 → SKIP
    identity("I2", ["dispatched", "started"], t_dispatched, t_started + dropped_after,
             "  (任务级: dispatched vs started+dropped/skipped(派发后))")
    # 2026-10-24 R33 实测修正：同一 task 可能产生**多条终态事件**（例：phases_executor 的
    # 超时分支显式打 failed，随后 complete_task(success=False) 又打一条 failed ⇒ 1 任务 2 条）。
    # I3 应问"每个任务是否都有"终态，而不是"终态事件共有几条" ⇒ 按 task_id 去重计。
    _term_tasks = set()
    for _r in recs:
        if "_bad_line" in _r:
            continue
        if str(_r.get("event") or "") not in ("finished", "failed"):
            continue
        _t = _r.get("task_id")
        if _t in (None, "", "NO_TASK_ID"):
            continue
        _k = _kind(_r)
        if _k in FINDING_KINDS or _k in VERIFY_KINDS or _k in SUMMARY_KINDS:
            continue
        _term_tasks.add(_t)
    identity("I3", ["started"], t_started, len(_term_tasks),
             "  (任务级去重: started vs 有终态的任务数; 差值为负=重复终态, 正=无终态)")

    # I4：finding 轨落地的去向（只统计 finding 轨事件；verify 轨单列信息行）。
    # negative_endpoint 是设计内第四去向（docstring）；dedup 系按 reason 前缀归桶；
    # 其余 reason 记残差（终局对账应为 0，扫描进行中属在途）。
    if f_landed == 0 and f_report_included == 0 and f_report_pending == 0 \
            and f_dropped_dedup == 0 and f_dropped_neg == 0 and f_dropped_other == 0:
        emit("SKIP", "I4", "落地/报告活动未接入（finding 轨 landed/report/dropped 均为 0）")
    else:
        # 2026-10-24 R32 集合语义（决定性修正）：report_pending 是 report_included 的
        # **子集**（实测 174/174 全重叠），用「计数相加」必然重复计数 ⇒ 永远 FAIL。
        # 正确口径：报告侧 = included ∪ pending ∪ dropped（按三元组去重），与 landed 集合比。
        _union = _k_included | _k_pending | _k_dropped
        l_landed = len(_k_landed) if _k_landed else f_landed
        l_union = len(_union) if _union else (f_report_included + f_report_pending)
        _lost = _k_landed - _union      # 落地后蒸发（真丢失）
        _ghost = _union - _k_landed     # 报告侧凭空出现（无落地记录）
        note4 = ("  (集合语义: landed{%d} vs included∪pending∪dropped{%d},"
                 " 蒸发%d 凭空%d)" % (l_landed, l_union, len(_lost), len(_ghost)))
        if l_landed == l_union:
            emit("PASS", "I4", "%d == %d%s" % (l_landed, l_union, note4))
        else:
            emit("FAIL", "I4", "%d != %d  (差 %+d)%s"
                 % (l_landed, l_union, l_landed - l_union, note4))
            if _lost:
                lines.append("       蒸发样例: %s" % list(sorted(_lost))[:3])
            if _ghost:
                lines.append("       凭空样例: %s" % list(sorted(_ghost))[:3])
    if v_landed:
        lines.append("[INFO] verify 轨 landed %d 条（不进 I4，报告侧由 finding 轨对账）" % v_landed)

    # I5：NO_TASK_ID 报警——带 kind 标签 / verify 族是设计协议（铁律3：缺 id
    # 显式传 None）；两者皆无的任务级事件才算疑似漏传，并给 (event,engine) 分布。
    if no_task == 0:
        emit("PASS", "I5", "所有事件都带 task_id")
    elif no_task_alarm == 0:
        emit("PASS", "I5", "NO_TASK_ID %d 条均为设计协议事件（带 kind 标签或 verify 族，刻意 task_id=None）" % no_task)
    else:
        emit("FAIL", "I5", "NO_TASK_ID 共 %d 条：疑似漏传 %d 条，设计协议 %d 条；漏传分布 %s"
             % (no_task, no_task_alarm, f_no_task_id, dict(_alarm_break)))
    if not unknown:
        emit("PASS", "I6", "无未知事件名")
    else:
        emit("FAIL", "I6", "未知事件名: %s" % dict(unknown))

    # 孤儿检查：有 landed 但从未 enqueued 的 task_id
    orphans = [t for t, es in per_task.items() if "landed" in es and "enqueued" not in es]
    if orphans:
        emit("WARN", "I7", "%d 个 task_id 有 landed 但无 enqueued（跨进程/账本分片）" % len(orphans))
    else:
        emit("PASS", "I7", "无孤儿 landed")

    if not no_summary:
        # 2026-10-26 P1（体检报告复核）：能力降级清单。此前 `tool_degraded` 事件
        # 写进账本却**没有任何消费者** ⇒ 「这轮哪条能力其实是降级跑的」不可见。
        # 本段只做展示，**不进任何恒等式**（它从来就不是任务级事件）。
        lines.append("")
        lines.append("--- 能力降级（tool_degraded：外部工具不可用 → 显式降级）---")
        if not _degraded:
            lines.append("  (无降级事件 —— 本轮所有能力均走主路径)")
        else:
            _tot = sum(_degraded.values())
            lines.append("  合计 %d 次，涉及 %d 条能力：" % (_tot, len(_degraded)))
            for (tool, cap), n in _degraded.most_common():
                lines.append("    %-22s %-26s x%d" % (tool, cap, n))
            if _degraded_fallback:
                lines.append("  降级后走向（fallback）：")
                for fb, n in _degraded_fallback.most_common():
                    lines.append("    %-40s x%d" % (fb[:40], n))
            lines.append("  [!] 有降级的扫描**不可**当作「该能力已覆盖」的证据。")

        lines.append("")
        lines.append("--- 每 task_id 事件序列（任务级事件，按账本出现顺序）---")
        if not per_task:
            lines.append("  (无任务级事件)")
        for tid, seq in per_task.items():
            att = seq.count("enqueued")
            att_s = " attempts=%d" % att if att > 1 else ""
            lines.append("  %s%s: %s" % (tid, att_s, " -> ".join(seq)))

    lines.append("")
    lines.append("结果: %s" % ("ALL PASS" if ok else "FAIL"))
    return ok, "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="任务账本对账器")
    ap.add_argument("--ledger", default=os.path.join("_runtime_cache", "ledger", "task_events.jsonl"))
    ap.add_argument("--no-summary", action="store_true", help="省略每 task_id 事件序列段")
    ap.add_argument("--process", default=None,
                    help="只对某进程的队列对账（queue_id 前缀 p<pid>）；账本跨进程共享时必用")
    ap.add_argument("--since", default="0",
                    help="只对账 ts >= 此 unix 时间戳的事件（历史缺口与未来扫描分离审计）")
    a = ap.parse_args()
    ok, report = reconcile(a.ledger, no_summary=a.no_summary, only_process=a.process,
                           since=float(a.since))
    print(report)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
