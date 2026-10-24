"""任务账本对账器守卫测试（阶段1 建账本）。

被测：scripts/ledger_reconcile.py
原则：全部用 tmp_path 合成事件序列，不碰真实账本。
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

from ledger_reconcile import reconcile  # noqa: E402


def _write(tmp_path, events):
    p = tmp_path / "task_events.jsonl"
    with open(p, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    return str(p)


def _ev(name, tid="t1", **kw):
    d = {"ts": 1.0, "event": name, "task_id": tid}
    d.update(kw)
    return d


def test_full_chain_passes(tmp_path):
    """全链闭合：enqueued->dispatched->started->finished，且 landed 有下落。"""
    p = _write(tmp_path, [
        _ev("enqueued"),
        _ev("dispatched"),
        _ev("started"),
        _ev("finished"),
        _ev("landed"),
        _ev("report_included"),
    ])
    ok, out = reconcile(p)
    assert ok is True, out
    assert "[PASS] I1" in out
    assert "[PASS] I3" in out
    assert "[PASS] I4" in out


def test_missing_finished_fails_i3(tmp_path):
    """started 有 2 条但 finished+failed 只 1 条 => I3 必须 FAIL。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"), _ev("enqueued", "b"),
        _ev("dispatched", "a"), _ev("dispatched", "b"),
        _ev("started", "a"), _ev("started", "b"),
        _ev("finished", "a"),
    ])
    ok, out = reconcile(p)
    assert ok is False
    assert "[FAIL] I3" in out


def test_dropped_mismatch_fails_i1(tmp_path):
    """enqueued 3 条但只 dispatched 1 条且无 dropped/skipped => I1 FAIL。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"), _ev("enqueued", "b"), _ev("enqueued", "c"),
        _ev("dispatched", "a"),
    ])
    ok, out = reconcile(p)
    assert ok is False
    assert "[FAIL] I1" in out


def test_no_task_id_fails_i5(tmp_path):
    """有事件没带 task_id => I5 报警。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"),
        _ev("enqueued", None),
    ])
    ok, out = reconcile(p)
    assert ok is False
    assert "[FAIL] I5" in out


def test_unknown_event_fails_i6(tmp_path):
    """打错字的事件名 => I6 报警（否则事件静默丢失）。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"),
        _ev("enqued_typo", "a"),
    ])
    ok, out = reconcile(p)
    assert ok is False
    assert "[FAIL] I6" in out


def test_unwired_events_skip_not_fail(tmp_path):
    """没接入 started 时 I2/I3 应 SKIP 而不是 FAIL（打点分批接入的现实）。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"), _ev("dispatched", "a"), _ev("finished", "a"),
    ])
    ok, out = reconcile(p)
    assert "[SKIP] I3" in out
    assert "[FAIL] I3" not in out


def test_retry_attempt_not_double_counted(tmp_path):
    """同 task 两轮 retry：enqueued×2 / dispatched×2 / started×1 + 第二轮派发后 dropped。

    attempt 语义：第 2 次 dispatched 是新 attempt，其后的 dropped 归第二轮；
    I1/I2 仍闭合，不得因「同一 task_id 见过一次 dispatched」而全局归类。
    """
    p = _write(tmp_path, [
        _ev("enqueued", "r"), _ev("dispatched", "r"), _ev("started", "r"),
        # 第一轮失败回队重试（smart_queue 形态：再入队 + 再派发）
        _ev("enqueued", "r", detail={"retry": True}),
        _ev("dispatched", "r"),
        # 第二轮派发后直接被预算清场
        _ev("dropped", "r"),
    ])
    ok, out = reconcile(p)
    assert "[PASS] I1" in out, out   # 2 enq == 2 disp
    assert "[PASS] I2" in out, out   # 2 disp == 1 started + 1 dropped(派发后)
    assert "[FAIL] I3" in out, out   # started 1 但无 finished/failed => 必须红


def test_unowned_skipped_not_in_i1(tmp_path):
    """无主 skipped（task_id=None，如 ReActDive 子步骤）不得算进 I1 的去向。

    它从未入队；算进去会让 I1 假 FAIL（真实账本里 phases_executor 的
    react_timeout 事件就是这种形态）。
    """
    p = _write(tmp_path, [
        _ev("enqueued", "a"), _ev("dispatched", "a"),
        _ev("started", "a"), _ev("finished", "a"),
        _ev("skipped", None, detail={"reason": "react_timeout", "kind": "react_dive"}),
    ])
    ok, out = reconcile(p)
    assert "[PASS] I1" in out, out
    assert "[FAIL] I1" not in out, out


def test_empty_ledger_passes(tmp_path):
    """空账本不报错（扫描刚开始时）。"""
    p = str(tmp_path / "nonexistent.jsonl")
    ok, out = reconcile(p)
    assert ok is True
    assert "事件总数: 0" in out


# ---- 2026-10-24 轨口径回归（真实账本实测抓出的三类缺口）----

def test_finding_track_protocol_none_passes_i5(tmp_path):
    """finding/verify 轨刻意 task_id=None（带 kind 标签 / verify 族）是设计协议，
    I5 不得报警（铁律3：缺 id 显式传 None，不编造）。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"), _ev("dispatched", "a"),
        _ev("started", "a"), _ev("finished", "a"),
        _ev("landed", None, kind="finding"),
        _ev("report_included", None, kind="finding"),
        _ev("verify_pending", None, engine="sqli"),  # verify 族无 kind 也算协议
        _ev("landed", None, kind="verify"),
    ])
    ok, out = reconcile(p)
    assert "[PASS] I5" in out, out
    assert "[FAIL] I5" not in out, out


def test_unowned_task_event_without_kind_fails_i5(tmp_path):
    """任务级事件既无 task_id 又无 kind 标签 => I5 FAIL（疑似调用点漏传）。"""
    p = _write(tmp_path, [
        _ev("skipped", None, engine="react_dive", detail={"reason": "react_timeout"}),
    ])
    ok, out = reconcile(p)
    assert ok is False
    assert "[FAIL] I5" in out, out
    assert "skipped" in out  # 分布里点名 event


def test_i4_four_destinations_pass_and_residual_fails(tmp_path):
    """I4 集合语义：landed 与 (included ∪ pending ∪ dropped) 按三元组去重后比较。

    2026-10-24 R32 修正：原用例按「计数相加」写，但实测 report_pending 是
    report_included 的子集（真实账本 174/174 全重叠），相加必重复计数。
    现改为集合语义，故本用例给每条 finding 唯一 (target,type,param) 身份。
    """
    def _f(ev, t, sev=None, rid=None):
        return _ev(ev, None, kind="finding", target="http://x/" + t,
                   param="p", detail={"type": "T-" + t, "reason": rid} if rid else
                   {"type": "T-" + t})

    p = _write(tmp_path, [
        _f("landed", "a"), _f("landed", "b"), _f("landed", "c"), _f("landed", "d"),
        _f("report_included", "a"),                                    # 去向1
        _f("report_pending", "b"),                                     # 去向2（与 a 不重叠）
        _f("dropped", "c", rid="dedup_key"),                           # 去向3
        _f("dropped", "d", rid="negative_endpoint"),                   # 去向4（设计内）
        _f("dropped", "e", rid="mystery"),                             # 凭空出现（无 landed）
        _ev("report_included", None, kind="finding_summary",
            detail={"count": 1}),                                      # 汇总行不进 I4
    ])
    ok, out = reconcile(p)
    assert "[FAIL] I4" in out, out
    assert "凭空" in out or "差" in out, out
    assert "[PASS] I5" in out, out  # 全部 None 都带 kind：不报警


def test_i4_full_chain_passes(tmp_path):
    """finding 轨 landed 全部落到报告/去重 => I4 PASS。"""
    p = _write(tmp_path, [
        _ev("landed", None, kind="finding"),
        _ev("landed", None, kind="finding"),
        _ev("report_included", None, kind="finding"),
        _ev("dropped", None, kind="finding",
            detail={"reason": "dedup_evidence_identical"}),
    ])
    ok, out = reconcile(p)
    assert "[PASS] I4" in out, out
    assert "[FAIL] I4" not in out, out


def test_per_task_sequence_summary_present(tmp_path):
    """任务书要求：输出每个 task_id 的事件序列摘要。"""
    p = _write(tmp_path, [
        _ev("enqueued", "a"), _ev("dispatched", "a"),
        _ev("enqueued", "b"), _ev("dropped", "b"),
    ])
    ok, out = reconcile(p)
    assert "a: enqueued -> dispatched" in out, out
    assert "b: enqueued -> dropped" in out, out
