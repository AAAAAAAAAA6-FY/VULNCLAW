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
  I4 Σlanded == Σreport_included + Σreport_pending + Σdropped(finding级)
  I5 task_id 缺失/NO_TASK_ID 的事件数 == 0（>0 说明有调用点没传 task_id，报警）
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
  制造假 FAIL；漏接 task_id 的接线缺陷由 I5 报警兜底。finding 级 dropped
  （detail.kind=="finding"）单列，只进 I4。
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys

KNOWN_EVENTS = {
    "enqueued", "dispatched", "started", "finished", "failed", "skipped", "dropped",
    "verify_entered", "verify_passed", "verify_pending", "landed",
    "report_included", "report_pending",
}
TERMINAL = {"finished", "failed"}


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
            except Exception:
                recs.append({"_bad_line": i})
    return recs, recs


def _ratio(n, d):
    return 0.0 if d == 0 else n * 100.0 / d


def reconcile(path):
    recs, _ = _load(path)
    ev = collections.Counter()
    per_task = collections.defaultdict(list)
    unknown = collections.Counter()
    no_task = 0
    bad = 0
    # 2026-10-24 口径修正（对账器自测抓出）：dropped/skipped 必须按「是否已派发」拆两半，
    # 否则「入队后直接被 deadline 清掉」会被错算进 dispatched 的账，恒等式永远 FAIL。
    _seen_dispatch = set()
    _attempt_dispatch = {}  # task_id -> 已见 dispatched 次数（第 k 次 = 第 k 个 attempt）
    dropped_before = 0   # 派发前就丢弃/跳过（计入 I1 的 enqueued 去向）
    dropped_after = 0    # 派发后丢弃/跳过（计入 I2 的 dispatched 去向）
    dropped_finding = 0  # finding 级丢弃（计入 I4）
    for r in recs:
        if "_bad_line" in r:
            bad += 1
            continue
        name = str(r.get("event") or "")
        ev[name] += 1
        if name not in KNOWN_EVENTS:
            unknown[name] += 1
        tid = r.get("task_id")
        if tid in (None, "", "NO_TASK_ID"):
            no_task += 1
        else:
            per_task[tid].append(name)
        if name == "dispatched" and tid not in (None, "", "NO_TASK_ID"):
            _seen_dispatch.add(tid)
            # retry 语义：同一 task_id 第 k 次 dispatched = 第 k 个 attempt；
            # 其后的 dropped/skipped 归属该 attempt（按事件流顺序，见模块 docstring）。
            _attempt_dispatch[tid] = _attempt_dispatch.get(tid, 0) + 1
        elif name in ("dropped", "skipped"):
            _is_finding = str((r.get("detail") or {}).get("kind") or "") == "finding"
            if _is_finding:
                if name == "dropped":
                    dropped_finding += 1
                continue  # finding 级不进任务级恒等式
            if tid in (None, "", "NO_TASK_ID"):
                continue  # 无主事件（未入队子步骤）不进任务级恒等式，由 I5 报警兜底
            if _attempt_dispatch.get(tid, 0) > 0:
                dropped_after += 1
            else:
                dropped_before += 1

    lines = []
    ok = True

    def emit(status, name, detail):
        nonlocal ok
        if status == "FAIL":
            ok = False
        lines.append("[%s] %-3s %s" % (status, name, detail))

    lines.append("账本: %s" % path)
    lines.append("事件总数: %d   task_id 数: %d   坏行: %d" % (len(recs), len(per_task), bad))
    if bad:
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

    # I2/I3 需要 started；当前打点未接入 → SKIP
    identity("I2", ["dispatched", "started"], d, ev.get("started", 0) + dropped_after,
             "  (dispatched vs started+dropped(派发后)+skipped(派发后))")
    identity("I3", ["started"], ev.get("started", 0), ev.get("finished", 0) + ev.get("failed", 0),
             "  (started vs finished+failed)")

    # I4：落地 finding 的三条去向（只统计 finding 级 dropped）
    landed = ev.get("landed", 0)
    identity("I4", ["landed"], landed,
             ev.get("report_included", 0) + ev.get("report_pending", 0) + dropped_finding,
             "  (landed vs report_included+report_pending+dropped(finding级))")

    # I5 / I6
    if no_task == 0:
        emit("PASS", "I5", "所有事件都带 task_id")
    else:
        emit("FAIL", "I5", "%d 条事件 task_id 缺失或为 NO_TASK_ID" % no_task)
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

    lines.append("")
    lines.append("结果: %s" % ("ALL PASS" if ok else "FAIL"))
    return ok, "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="任务账本对账器")
    ap.add_argument("--ledger", default=os.path.join("_runtime_cache", "ledger", "task_events.jsonl"))
    a = ap.parse_args()
    ok, report = reconcile(a.ledger)
    print(report)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
