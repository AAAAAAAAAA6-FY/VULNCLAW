# -*- coding: utf-8 -*-
"""tests/test_queue_admission_freeze.py —— 收尾窗口准入闸门（2026-11-19）

缺陷（实测，非推测）
-------------------
testasp 2400s 墙钟、SCAN_COMPLETENESS_MODE=1 drain 模式下：scan 阶段 812s 内
pending 从 48 **涨到** 99 —— 联邦入队 / 实时补测 / 链式跟进在消费的同时不断
生产新任务，drain 永远追不上，verify 只分到几十秒 ⇒ 召回 0/1；
而同一目标在预算充足时是 100%。

⇒ 收尾窗口必须停止接新活（先软关只放行高分任务，再硬关只放行受保护/哨兵），
  并且被拒的每一条都要留账本，不能静默丢弃。
"""

import asyncio
import logging
import time

import pytest

from vulnclaw.ai.orchestration import smart_queue as sq
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

logging.disable(logging.INFO)

_SEQ = {"n": 0}


def _task(**kw):
    _SEQ["n"] += 1
    td = {"engine": "xss", "target": "http://t/", "param": f"p{_SEQ['n']}"}
    td.update(kw)
    return td


def _add(q, prio, **kw):
    """add_task 返回空串 == 被拒收（与 budget_insufficient 同一协议）。"""
    return asyncio.run(q.add_task(_task(**kw), priority=prio))


def test_gate_open_by_default():
    q = SmartTaskQueue(max_size=100)
    assert q.admission_state()["closed"] is False
    assert _add(q, 1) != "", "未关闸时最低优先级任务也必须能入队（零行为回归）"


def test_soft_close_rejects_low_priority_only():
    q = SmartTaskQueue(max_size=100)
    q.close_admission("wall_tail_soft", min_priority=7)
    assert _add(q, 5) == "", "低于门槛的新任务必须被拒收"
    assert q.admission_state()["rejected"] == 1
    assert _add(q, 8) != "", "高于门槛的任务仍要放行（复核/高价值跟进不能被掐死）"


def test_gate_only_tightens_never_reopens():
    q = SmartTaskQueue(max_size=100)
    q.close_admission("soft", min_priority=7)
    q.close_admission("soft-again", min_priority=5)  # 更松 ⇒ 必须被忽略
    assert q.admission_state()["min_priority"] == 7, "闸门只能收紧，重复调用不得放宽"
    q.close_admission("hard", min_priority=99)
    assert q.admission_state()["min_priority"] == 99
    assert _add(q, 9) == "", "硬关后连 9 分任务也要拒收"


def test_protected_and_sentinel_survive_hard_close():
    q = SmartTaskQueue(max_size=100)
    q.close_admission("wall_tail_hard", min_priority=99)
    # 受保护来源（实时补测）必须穿透闸门，否则现场发现的新面永远测不到
    assert _add(q, 1, source="live:intake") != ""
    assert _add(q, 1, source="param_mining") != ""
    # 哨兵是收尾信号本身，被拒会让 drain 永远等不到结束
    assert _add(q, 1, __done_sentinel__=True) != ""


def test_rejection_is_ledgered(monkeypatch):
    captured = []
    # 真实签名是 ledger_emit(event, task_id, **fields)，调用点用关键字 task_id=None
    monkeypatch.setattr(sq, "ledger_emit", lambda ev, task_id=None, **f: captured.append((ev, task_id, f)))
    q = SmartTaskQueue(max_size=100)
    q.close_admission("wall_tail_soft", min_priority=7)
    _add(q, 5)
    assert captured, "被拒任务必须产生账本事件（否则就是静默丢弃）"
    ev, tid, fields = captured[0]
    assert ev == "dropped" and tid is None, "入队前拒收按既有协议记 dropped + NO_TASK_ID"
    assert "admission_closed:wall_tail_soft" in str(fields), fields


def test_maybe_close_admission_two_stage():
    from vulnclaw.ai.orchestration.phases.phases_executor import _maybe_close_admission

    class _Q:
        def __init__(self):
            self.calls = []

        def close_admission(self, reason, min_priority=99):
            self.calls.append((reason, min_priority))

    class _Orch:
        pass

    o = _Orch()
    o.task_queue = _Q()
    o._wall_tail_s = 50.0

    o._wall_deadline_ts = time.time() + 200  # 远离收尾 ⇒ 不动
    _maybe_close_admission(o)
    assert o.task_queue.calls == []

    o._wall_deadline_ts = time.time() + 40  # 进入 tail ⇒ 软关
    _maybe_close_admission(o)
    assert o.task_queue.calls[-1][0] == "wall_tail_soft"

    o._wall_deadline_ts = time.time() + 5  # 收尾尾声 ⇒ 硬关
    _maybe_close_admission(o)
    assert o.task_queue.calls[-1][0] == "wall_tail_hard"


def test_no_wall_clock_means_no_gate():
    from vulnclaw.ai.orchestration.phases.phases_executor import _maybe_close_admission

    class _Q:
        def __init__(self):
            self.calls = []

        def close_admission(self, reason, min_priority=99):
            self.calls.append(reason)

    class _Orch:
        _wall_deadline_ts = 0.0
        _wall_tail_s = 600.0

    o = _Orch()
    o.task_queue = _Q()
    _maybe_close_admission(o)
    assert o.task_queue.calls == [], "不限墙钟时闸门必须完全不动（逐位保持旧行为）"

def test_admission_watchdog_is_wired_into_executor():
    """闸门必须真的挂在执行循环里 —— 只有单元测试通过不算接线（本项目历史教训）。"""
    import ast
    from pathlib import Path

    src = Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
    text = src.read_text(encoding="utf-8")
    tree = ast.parse(text)
    calls = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        and n.func.id == "_maybe_close_admission"
    ]
    assert calls, "_maybe_close_admission 必须在执行循环里被调用，否则闸门永远不开"
    assert any(len(c.args) == 1 for c in calls), "调用点必须传入 orchestrator（self）"