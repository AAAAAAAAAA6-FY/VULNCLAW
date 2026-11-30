# -*- coding: utf-8 -*-
"""per-host 请求预算耗尽 => 全局收尾 + 如实记账（C 项守卫，2026-10-20）。

## 缺陷本体

预算耗尽时 executor 派发循环**不退出**：剩余任务继续被领走、继续打引擎，
扫描在一个已经打爆 per-host 预算的目标上空转；coverage.json / 报告里也
没有任何「这些任务是被预算吃掉的」记录 => 运维看报告以为全部跑完。

## 契约（本文件锁死）

1. `phases_executor._execute_with_limiting` 派发循环：`_budget_exhausted_global`
   置位后 => 退出派发（不再领任务、不再发起引擎调用），并对剩余未领取任务逐个
   `record_skipped(reason 含 budget_exhausted)`。
2. **只有 budget** 能触发收尾：dedup / breaker / killswitch / egress 全部
   不得置位全局旗（`_mark_budget_exhausted` 只认 `_STARVE_BUDGET`）。
3. 报告 `coverage_gaps` 来自 coverage ledger 的 skipped 行，且带
   engine / reason / target 身份；`confirmation_funnel_summary`
   `failure_reasons.budget_exhausted` 如实从 0 变成实际条数；且 STATUS_SKIPPED
   行能经 `CoverageLedger.write()` 落盘到 coverage.json。
4. `orchestrator._funnel_bump` 缺口：`phases_executor.py` 每次入
   `_pending_verify` 都必须 bump `queued_for_verify`，否则
   `_gap = hits - published - queued` 恒负、永不告警。

## 纪律

红一次：先写本文件看到红，再动实现。红跑证据：
把 phases_executor 里 budget 分支的 `return` 改回 `pass` => 派发用例变红
（实跑 4 个任务而非 1 个）；删除 report 侧 `targets` 键 => 报告用例变红。
"""
from __future__ import annotations

import asyncio
import json
import pathlib
import sys
from types import MethodType

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator as _OrchCls  # noqa: E402
from vulnclaw.ai.orchestration.phases import phases_executor as _pe  # noqa: E402
from vulnclaw.core import coverage as _cov  # noqa: E402
from vulnclaw.runners import scan_runner as _sr  # noqa: E402

_TARGET = "https://fb2.example.com/"
_SWEEP_REASON = _pe._BUDGET_EXHAUSTED_REASON


# ---------------------------------------------------------------------------
# 替身：只提供 `_execute_with_limiting` 真会读的面（生产方法按同一套函数绑定）
# ---------------------------------------------------------------------------
class _FakeQueue:
    """SmartTaskQueue 的最小替身：够 `_execute_with_limiting` 跑完一轮派发。"""

    _DONE = "__done_sentinel__"

    def __init__(self, tasks):
        self._items = [dict(t) for t in tasks]
        self._idx = 0
        self.completed = []
        self.claimed = []
        self.production_done = False

    def pending_count(self):
        return max(0, len(self._items) - self._idx)

    async def get_next_full(self):
        if self._idx >= len(self._items):
            if self.production_done:
                return (self._DONE, {"__done_sentinel__": True})
            return None
        task = self._items[self._idx]
        self._idx += 1
        self.claimed.append(str(task.get("id") or ""))
        return (str(task.get("id") or ""), task)

    async def complete_task(self, task_id, success=True):
        self.completed.append((str(task_id), bool(success)))

    async def is_drained(self):
        return self._idx >= len(self._items)

    async def mark_production_done(self, num_consumers=1):
        self.production_done = True


class _DispatchStub:
    """只提供 `_execute_with_limiting` 真会读的属性；方法用生产同一套函数绑定。

    与 tests/test_check_only_global_fallback.py::_DispatchStub 同一范式：
    `_mark_budget_exhausted` / `_sweep_budget_exhausted_tasks` 按生产路径
    （phases/__init__.py::bind_phase_methods）以 MethodType 绑定。
    """

    def __init__(self, queue, on_task=None):
        self.task_queue = queue
        self.target = _TARGET
        self.targets = [_TARGET]
        self.rate_limiter = None
        self.scan_concurrency = 1
        self.scan_adaptive = False
        self._phase_budgets = {}
        self._dbg_workers = {}
        self._ai_reshuffle_enabled = False
        self._pending_verify = []
        self.findings = []
        self._on_task = on_task
        self.engine_calls = []
        self._budget_exhausted_global = False
        self._budget_swept = False
        self._budget_skipped_tasks = 0

    async def _run_one_task(self, task, task_id, execute_semaphore):
        self.engine_calls.append(task_id)
        if self._on_task is None:
            return None
        return await self._on_task(self, task, task_id)

    def _record_engine_metric(self, *a, **kw):
        return None

    def _funnel_bump(self, kind, n=1, reason=""):
        return _OrchCls._funnel_bump(self, kind, n=n, reason=reason)


def _bind_wrap_up(orch):
    """按生产路径（phases/__init__.py::bind_phase_methods）把新方法绑到替身上。"""
    for _name in ("_mark_budget_exhausted", "_sweep_budget_exhausted_tasks"):
        setattr(orch, _name, MethodType(getattr(_pe, _name), orch))
    return orch


class _FakeLedger:
    """内存 coverage ledger：record_skipped 落 snapshot()['rows']。"""

    def __init__(self, target=""):
        self.target = target
        self.rows = []

    def record_skipped(self, target, engine, reason):
        self.rows.append({"status": "skipped", "target": str(target),
                          "engine": str(engine), "reason": str(reason)})

    def snapshot(self):
        return {"target": self.target, "rows": list(self.rows)}


class _BucketMap(dict):

    """按 target 分桶的台账注册表：缺键时自动建桶（测试里可以裸下标）。"""

    def __missing__(self, key):
        self[key] = _FakeLedger(str(key))
        return self[key]


@pytest.fixture
def ledger_registry(monkeypatch):
    """把 get_coverage_ledger 换成按 target 分桶的内存台账（自动恢复）。

    生产代码在函数体内 `from vulnclaw.core.coverage import get_coverage_ledger`，
    所以必须 patch 模块对象上的符号（而非 phases_executor 的命名空间）。
    """
    saved = dict(getattr(_cov, "_LEDGER", {}) or {})
    buckets = _BucketMap()

    def _fake_get(target=""):
        key = str(target or "")
        if key not in buckets:
            buckets[key] = _FakeLedger(key)
        return buckets[key]

    monkeypatch.setattr(_cov, "get_coverage_ledger", _fake_get)
    yield buckets
    try:
        _cov._LEDGER.clear()
        _cov._LEDGER.update(saved)
    except Exception:  # noqa: BLE001 - 恢复失败不影响其它测试
        pass


def _patch_env(monkeypatch):
    """关掉作用域闸门 / 背压，容量探测换成常量（绝不起真线程）。"""
    from vulnclaw.config.settings import settings
    from vulnclaw.core import target_capacity_probe as tcp

    monkeypatch.setattr(settings, "engine_target_scope_enforce", False, raising=False)
    monkeypatch.setattr(settings, "backpressure_enabled", False, raising=False)
    monkeypatch.setattr(tcp, "get_safe_concurrency", lambda *a, **kw: 1)
    monkeypatch.setattr(tcp, "compute_adaptive_budget", lambda *a, **kw: 300.0)
    monkeypatch.setattr(tcp, "get_capacity", lambda *a, **kw: None)


def _tasks(n=3):
    return [{"id": "t%d" % i, "target": _TARGET, "engine": "engine_%d" % i}
            for i in range(n)]


def _dispatch(monkeypatch, on_task, n=4, ledger=None):
    """真的跑 `_execute_with_limiting`（真派发循环），返回 (orch, queue, ledger, ran)。"""
    queue = _FakeQueue(_tasks(n))
    ran = []

    async def _on(orch, task, task_id):
        ran.append(task_id)
        if on_task is None:
            return None
        return await on_task(orch, task, task_id)

    orch = _bind_wrap_up(_DispatchStub(queue, _on))
    asyncio.run(_pe._execute_with_limiting(orch))
    if ledger is None:
        ledger = _FakeLedger()
    return orch, queue, ledger, ran


# ---------------------------------------------------------------------------
# 1) 派发循环真的退出，且不再发起引擎调用
# ---------------------------------------------------------------------------
def test_worker_breaks_after_budget_exhausted(monkeypatch, ledger_registry):
    """预算耗尽 => 只跑 1 个任务即退出派发循环，第二个任务不得再被领取。"""
    _patch_env(monkeypatch)

    async def _on(orch, task, task_id):
        orch._mark_budget_exhausted(_pe._STARVE_BUDGET)
        return None

    orch, queue, led, ran = _dispatch(monkeypatch, _on, n=4,
                                     ledger=ledger_registry[_TARGET])

    assert orch._budget_exhausted_global is True
    assert ran == ["t0"], f"预算耗尽后仍继续派发剩余任务（实跑 {ran}）"
    # 剩余 3 个任务只被收尾 sweep 领取并记 skipped，不得再进 ran（引擎调用）
    assert len(led.rows) == 3, led.rows
    # 剩余 3 个任务由收尾 sweep 领取（claimed 含 t1-t3），但一律不再进 ran（引擎调用）
    assert set(queue.claimed) == {"t0", "t1", "t2", "t3"}, queue.claimed


def test_remaining_tasks_recorded_skipped_with_budget_reason(monkeypatch, ledger_registry):
    """剩余未领取任务逐个 record_skipped(reason 含 budget_exhausted)。"""
    _patch_env(monkeypatch)

    async def _on(orch, task, task_id):
        orch._mark_budget_exhausted(_pe._STARVE_BUDGET)
        return None

    orch, queue, led, _ran = _dispatch(monkeypatch, _on, n=4,
                                       ledger=ledger_registry[_TARGET])

    skipped = [r for r in led.rows if r["status"] == "skipped"]
    assert len(skipped) == 3, f"剩余 3 个任务必须记 skipped(budget_exhausted)，实收 {led.rows}"
    for row in skipped:
        assert "budget_exhausted" in row["reason"], row
    assert {r["engine"] for r in skipped} == {"engine_1", "engine_2", "engine_3"}
    assert all(r["target"] == _TARGET for r in skipped)
    assert orch._budget_skipped_tasks == 3, orch._budget_skipped_tasks
    assert ("t1", False) in queue.completed, queue.completed
    assert ("t2", False) in queue.completed, queue.completed
    assert ("t3", False) in queue.completed, queue.completed


def test_sweep_is_idempotent(monkeypatch, ledger_registry):
    """多 worker 同时命中标志 => 只扫一次，不重复记账。"""
    _patch_env(monkeypatch)
    led = ledger_registry[_TARGET]
    orch = _bind_wrap_up(_DispatchStub(_FakeQueue(_tasks(2)), None))
    n1 = asyncio.run(orch._sweep_budget_exhausted_tasks())
    n2 = asyncio.run(orch._sweep_budget_exhausted_tasks())
    assert (n1, n2) == (2, 0), f"幂等扫描失败：{n1} / {n2}"
    assert len(led.rows) == 2, led.rows
    assert all("budget_exhausted" in r["reason"] for r in led.rows)


def test_healthy_target_does_not_stop(monkeypatch, ledger_registry):
    """健康目标不得提前收尾：4 个任务全部派发、零 skipped。"""
    _patch_env(monkeypatch)
    orch, queue, led, ran = _dispatch(monkeypatch, None, n=4,
                                       ledger=ledger_registry[_TARGET])
    assert orch._budget_exhausted_global is False
    assert len(ran) == 4, f"健康目标不得提前收尾（实跑 {ran}）"
    assert led.rows == [], f"健康目标不得写 skipped，实收 {led.rows}"


# ---------------------------------------------------------------------------
# 2) 只有 budget 能触发收尾（dedup / breaker / killswitch / egress 不行）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("starve,label", [
    (_pe._STARVE_BREAKER, "breaker"),
    (_pe._STARVE_KILLSWITCH, "killswitch"),
    (_pe._STARVE_EGRESS, "egress"),
    ("", "healthy"),
    (None, "none"),
    ("dedup:same-param", "dedup"),
])
def test_non_budget_starve_never_sets_global_flag(ledger_registry, starve, label):
    """瞬时哨兵不得置位全局旗（防误收尾）。"""
    orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))
    assert orch._mark_budget_exhausted(starve) is False, label
    assert orch._budget_exhausted_global is False, label


def test_mark_budget_exhausted_accepts_only_budget(ledger_registry):
    orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))
    assert orch._mark_budget_exhausted(_pe._STARVE_BUDGET) is True
    assert orch._budget_exhausted_global is True
    assert orch._mark_budget_exhausted(_pe._STARVE_BUDGET) is False, "幂等"


def test_non_budget_starve_keeps_dispatching(monkeypatch, ledger_registry):
    """breaker / killswitch / egress 只跳过本任务，绝不收尾整个派发循环。"""
    _patch_env(monkeypatch)
    for starve in (_pe._STARVE_BREAKER, _pe._STARVE_KILLSWITCH, _pe._STARVE_EGRESS):
        buckets = {}

        def _fake_get(target=""):
            key = str(target or "")
            if key not in buckets:
                buckets[key] = _FakeLedger(key)
            return buckets[key]

        monkeypatch.setattr(_cov, "get_coverage_ledger", _fake_get)

        async def _on(orch, task, task_id, _s=starve):
            orch._mark_budget_exhausted(_s)
            return None

        orch, queue, _led, ran = _dispatch(monkeypatch, _on, n=4)
        assert orch._budget_exhausted_global is False, starve
        assert len(ran) == 4, f"{starve} 是瞬时拦截，不得提前收尾（实跑 {ran}）"
        _led_row = buckets.get(_TARGET)
        assert _led_row is None or _led_row.rows == [], f"{starve} 不得写 skipped（{_led_row}）"


def test_evidence_starve_reason_order(monkeypatch):
    """预算优先于 body 前缀；dedup 根本不是饥饿原因。"""
    monkeypatch.setattr(_pe, "http_budget_exhausted", lambda url: False)
    monkeypatch.setattr(_pe, "http_breaker_tripped", lambda url: False)
    assert _pe._evidence_starve_reason(_TARGET) == ""
    resp = {"status_code": 200, "text": "[REQUEST-BUDGET] exceeded"}
    assert _pe._evidence_starve_reason(_TARGET, resp) == _pe._STARVE_BUDGET
    resp2 = {"status_code": 200, "text": "[REQUEST-BREAKER] open"}
    assert _pe._evidence_starve_reason(_TARGET, resp2) == _pe._STARVE_BREAKER
    resp3 = {"status_code": 200, "text": "[REQUEST-KILLSWITCH] hit"}
    assert _pe._evidence_starve_reason(_TARGET, resp3) == _pe._STARVE_KILLSWITCH
    resp4 = {"status_code": 200, "text": "Blocked by egress/proxy: 10.0.0.1:7890"}
    assert _pe._evidence_starve_reason(_TARGET, resp4) == _pe._STARVE_EGRESS
    dedup = {"status_code": 200, "text": "[REQUEST-DEDUPLICATED] same-param"}
    assert _pe._evidence_starve_reason(_TARGET, dedup) == "", "dedup 不是饥饿原因"


def test_starve_constants_are_distinct():
    """四个饥饿原因互不相同，且只有 budget 那条带 budget 字样。"""
    reasons = {_pe._STARVE_BUDGET, _pe._STARVE_BREAKER,
               _pe._STARVE_KILLSWITCH, _pe._STARVE_EGRESS}
    assert len(reasons) == 4
    assert "budget" in _pe._STARVE_BUDGET
    for _r in (_pe._STARVE_BREAKER, _pe._STARVE_KILLSWITCH, _pe._STARVE_EGRESS):
        assert "budget" not in _r, _r


def test_budget_exhausted_reason_carries_token():
    """sweep 写入账本的 reason 必须同时含 budget_exhausted 与 budget 两个 token。"""
    assert "budget_exhausted" in _SWEEP_REASON
    assert "budget" in _SWEEP_REASON.lower()


# ---------------------------------------------------------------------------
# 3) 报告 coverage_gaps + funnel 记账
# ---------------------------------------------------------------------------
def test_coverage_gaps_matches_ledger_skipped_rows():
    """只统计 budget 型 skipped；带 engine / reason / target 三种身份。"""
    rows = [
        {"status": "skipped", "target": "https://a.example/", "engine": "sqli",
         "reason": _SWEEP_REASON},
        {"status": "skipped", "target": "https://b.example/", "engine": "xss",
         "reason": _SWEEP_REASON},
        {"status": "done", "target": "https://a.example/", "engine": "nmap",
         "reason": ""},
        {"status": "skipped", "target": "https://a.example/", "engine": "nmap",
         "reason": "no_route"},
        {"garbage": True},
        None,
    ]
    gaps = _sr._coverage_gaps_from_rows(rows)
    assert isinstance(gaps, dict)
    assert gaps["exhausted"] is True
    assert gaps["skipped_task_count"] == 2
    assert gaps["reason_counts"] == {_SWEEP_REASON: 2}
    assert sorted(gaps["engines"]) == ["sqli", "xss"]
    assert sorted(gaps["targets"]) == ["https://a.example/", "https://b.example/"]
    assert gaps["source"] == "coverage_ledger"


def test_apply_coverage_gaps_writes_report_and_funnel():
    """报告带 coverage_gaps；funnel.budget_exhausted 只数 budget 桶。"""
    report = {"target": _TARGET, "confirmation_funnel_summary": {"failure_reasons": {}}}
    rows = [
        {"status": "skipped", "target": _TARGET, "engine": "sqli",
         "reason": _SWEEP_REASON},
        {"status": "skipped", "target": _TARGET, "engine": "rce",
         "reason": _SWEEP_REASON},
        {"status": "skipped", "target": _TARGET, "engine": "nmap",
         "reason": "no_route"},
    ]
    out = _sr._apply_coverage_gaps(report, rows)
    gaps = report["coverage_gaps"]
    assert gaps["skipped_task_count"] == 2
    assert sorted(gaps["engines"]) == ["rce", "sqli"]
    assert sorted(gaps["targets"]) == [_TARGET]
    assert gaps["reason_counts"] == {_SWEEP_REASON: 2}
    assert out["skipped_task_count"] == 2, "返回值即 gaps dict"
    fr = report["confirmation_funnel_summary"]["failure_reasons"]
    assert fr["budget_exhausted"] == 2, fr
    assert "no_route" not in json.dumps(fr)


def test_apply_coverage_gaps_no_budget_rows_stays_quiet():
    """没有 budget 型 skipped => exhausted False、funnel 不涨。"""
    report = {"confirmation_funnel_summary": {"failure_reasons": {"budget_exhausted": 0}}}
    rows = [{"status": "skipped", "target": _TARGET, "engine": "nmap", "reason": "no_route"}]
    _sr._apply_coverage_gaps(report, rows)
    assert report["coverage_gaps"]["exhausted"] is False
    assert report["confirmation_funnel_summary"]["failure_reasons"]["budget_exhausted"] == 0


def test_apply_coverage_gaps_backward_compatible_without_funnel():
    """老报告无 confirmation_funnel_summary => 只加 coverage_gaps，不新建漏斗键。"""
    report = {"target": _TARGET}
    rows = [{"status": "skipped", "target": _TARGET, "engine": "sqli",
             "reason": _SWEEP_REASON}]
    _sr._apply_coverage_gaps(report, rows)
    assert "confirmation_funnel_summary" not in report
    assert report["coverage_gaps"]["exhausted"] is True


def test_apply_coverage_gaps_tolerates_garbage():
    """垃圾入参不得让报告侧炸（fail-open）。"""
    report = {"confirmation_funnel_summary": {"failure_reasons": {}}}
    _sr._apply_coverage_gaps(report, None)
    _sr._apply_coverage_gaps(report, [None, 1, "x", {"status": "skipped"}])
    _sr._apply_coverage_gaps("not a dict", [{"status": "skipped", "reason": "budget"}])
    assert report["coverage_gaps"]["exhausted"] is False


def test_funnel_budget_exhausted_goes_from_zero_to_real_count():
    """端到端：ledger skipped 行 -> 报告 funnel（不读任何网络/磁盘指标）。"""
    led = _FakeLedger(_TARGET)
    for i in range(4):
        led.record_skipped(_TARGET, "engine_%d" % i, _SWEEP_REASON)
    report = {"target": _TARGET,
              "confirmation_funnel_summary": {
                  "failure_reasons": {k: 0 for k in _cov.CONFIRMATION_FAILURE_REASONS}}}
    before = report["confirmation_funnel_summary"]["failure_reasons"]["budget_exhausted"]
    assert before == 0, "起点必须是 0（否则本次修复无法证明）"
    _sr._apply_coverage_gaps(report, led.snapshot()["rows"])
    fr = report["confirmation_funnel_summary"]["failure_reasons"]
    assert fr["budget_exhausted"] == 4, fr
    assert report["coverage_gaps"]["skipped_task_count"] == 4


def test_budget_exhausted_is_a_registered_funnel_reason():
    """漏斗原因枚举里必须有 budget_exhausted（否则记账无处可去）。"""
    assert "budget_exhausted" in _cov.CONFIRMATION_FAILURE_REASONS


def test_skipped_rows_flush_to_coverage_json(tmp_path):
    """STATUS_SKIPPED 行必须能落盘到 coverage.json（不只是内存 _rows）。"""
    out = tmp_path / "coverage.json"
    led = _cov.CoverageLedger(target=_TARGET)
    led.record_skipped(_TARGET, "sqli", _SWEEP_REASON)
    led.write(out_path=str(out), engine_fullset=["sqli"], complete=True)
    data = json.loads(out.read_text(encoding="utf-8"))
    rows = data.get("rows") or []
    hit = [r for r in rows if r.get("status") == "skipped"]
    assert hit, data
    assert hit[0]["reason"] == _SWEEP_REASON
    assert hit[0]["engine"] == "sqli"
    assert hit[0]["asset"] == _TARGET
    gaps = data.get("gaps") or {}
    if isinstance(gaps, dict):
        assert gaps.get("never_ran") == [], gaps
    else:
        assert gaps == [] or all(g != "sqli" for g in gaps), gaps


def test_report_ledger_write_happens_before_atomic_write():
    """静态契约：scan_runner 必须在落盘报告**之前**把 coverage.json 写出去。"""
    src = (_ROOT / "src/vulnclaw/runners/scan_runner.py").read_text(
        encoding="utf-8", errors="replace")
    assert "_apply_coverage_gaps(" in src, "报告侧必须调用 _apply_coverage_gaps"
    assert ".write(" in src and "coverage.json" in src, \
        "coverage.json 必须由 ledger.write() 落盘"
    _i_gaps = src.find("_apply_coverage_gaps(")
    _i_write = src.find("coverage.json")
    assert 0 < _i_gaps < _i_write, \
        "coverage_gaps 必须先生成、后写报告（否则报告永远缺这个字段）"


# ---------------------------------------------------------------------------
# 4) funnel bump 缺口：每次入 _pending_verify 都必须 bump queued_for_verify
# ---------------------------------------------------------------------------
def test_funnel_bump_kinds():
    orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))
    f = {"engine_hits": 0, "queued_for_verify": 0, "published": 0, "dropped": {}}
    orch._funnel = f
    orch._funnel_bump("engine_hits")
    orch._funnel_bump("queued_for_verify", 2)
    orch._funnel_bump("published")
    orch._funnel_bump("dropped", 1, "dedup")
    orch._funnel_bump("dropped", 1, "dedup")
    orch._funnel_bump("unknown_kind", 5)
    assert f["engine_hits"] == 1
    assert f["queued_for_verify"] == 2
    assert f["published"] == 1
    assert f["dropped"] == {"dedup": 2}
    assert f.get("unknown_kind") is None, "未知 kind 不得建新键"


def test_funnel_bump_new_named_kinds_are_counted_but_unknown_still_rejected():
    """2026-11-05 FIX_3：`dedup_dropped` / `stream_verified` 必须是**有名有姓**的合法 key。

    背景：`_add_finding` 的证据级去重打的是 `_funnel_bump("dedup_dropped", 1,
    "evidence_identical")`，收尾阶段打的是 `stream_verified`。这两个 kind 原先不在
    默认字典里 ⇒ 被 `isinstance(f.get(kind), int)` 判为未知 ⇒ **静默吞掉**，
    账本上表现为「引擎命中 - 入库 - 丢弃」算不平的残差，排查时只能猜。

    同时这条测试守住反面：**未知 kind 依然不得建新键** —— 否则任何拼写错误都会
    在账本里长出一个没人读的字段，比吞掉更难发现。
    """
    orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))
    orch._funnel = None          # 关键：走默认字典初始化路径
    orch._funnel_bump("dedup_dropped", 3, "evidence_identical")
    orch._funnel_bump("stream_verified", 2)
    orch._funnel_bump("unknown_kind", 5)
    f = orch._funnel
    assert f["dedup_dropped"] == 3, f
    assert f["stream_verified"] == 2, f
    assert f.get("unknown_kind") is None, "未知 kind 不得建新键"
    # 另外三个既有 key 必须仍在（默认字典换过，别把老的丢了）
    for k in ("engine_hits", "queued_for_verify", "published"):
        assert f[k] == 0, (k, f)
    assert f["dropped"] == {}, f


def test_funnel_summary_does_not_overwrite_runtime_engine_hits(monkeypatch):
    """2026-11-05 FIX_3：`_funnel_summary` 不得用 coverage 账本**覆盖**运行期加计。

    原实现 `f["engine_hits"] = <coverage findings_total>` 是覆盖式赋值：运行期
    `_funnel_bump("engine_hits", N)` 攒下的量会被直接抹平，于是「命中 11 条 =
    入库 3 + 超时 5 + 重复 1，还剩 2 条无解释」这类残差无法判断是真丢失还是
    记账被覆盖。改成取两者较大值。

    ⚠️ 双向断言，防止空过：只断言「小口径不覆盖」的话，代码里把整个 coverage
    读取删掉也能绿（照样是 11）。所以另测一次**大口径必须被采纳**，
    证明覆盖账本这条通路真的被执行到了。
    """
    import vulnclaw.core.coverage as _cov_mod

    for ledger_hits, expected in ((4, 11), (99, 99)):
        orch = _bind_wrap_up(_DispatchStub(_FakeQueue([]), None))
        orch._funnel = {"engine_hits": 11, "queued_for_verify": 0, "published": 3,
                        "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
        orch._pending_review = []
        orch._ledger_appended = {}
        orch.findings = []
        # ⚠️ `_funnel_summary` 整段包在 `try/except Exception: pass` 里：替身上少任何一个
        # 方法（这里是 `_collect_runtime_review_gaps`，它在最开头被调）都会让整个函数
        # 静默空转 —— 而「静默空转」恰好让第一段断言（11 保持 11）**假绿**。
        # 这就是为什么必须有上面那条「大口径必须被采纳」的反向断言。
        orch._collect_runtime_review_gaps = lambda: None

        class _Ledger:
            def __init__(self, hits):
                self._hits = hits

            def snapshot(self):
                return {"stats": {"findings_total": self._hits}}

        # 生产代码在函数体内 `from vulnclaw.core.coverage import get_coverage_ledger`
        # ⇒ 必须 patch 源模块上的符号（与上面 ledger_registry fixture 同一坑）。
        monkeypatch.setattr(_cov_mod, "get_coverage_ledger",
                            lambda *_a, **_k: _Ledger(ledger_hits))
        MethodType(_OrchCls._funnel_summary, orch)()

        assert orch._funnel["engine_hits"] == expected, (
            f"覆盖账本={ledger_hits}、运行期=11 ⇒ 应为 {expected}，实际 {orch._funnel}")


def test_executor_source_bumps_every_pending_verify_append():
    """静态契约：phases_executor.py 里每次 _pending_verify.append 都要有 bump。

    这守住 orchestrator.py:1455 的 gap 告警 —— 少一处 bump 就让 gap 算成负数、
    永不告警（本次修的就是 phases_executor.py 直接入队那条漏账）。
    """
    src = (_ROOT / "src/vulnclaw/ai/orchestration/phases/phases_executor.py").read_text(
        encoding="utf-8", errors="replace")
    lines = src.splitlines()
    appends = [i for i, ln in enumerate(lines) if "_pending_verify.append(" in ln]
    assert appends, "找不到 _pending_verify.append —— 该契约可能已被重构，请复查本测试"
    missing = []
    for i in appends:
        window = "\n".join(lines[max(0, i - 12): i + 13])
        if "_funnel_bump(" not in window:
            missing.append(i + 1)
    assert not missing, "缺 _funnel_bump 的 _pending_verify.append 行号: %s" % missing


def test_wrap_up_helpers_are_registered_in_all():
    """注册 != 接线：不进 __all__ => bind_phase_methods 不绑定 => self.xxx 不存在。"""
    for _name in ("_mark_budget_exhausted", "_sweep_budget_exhausted_tasks"):
        assert _name in _pe.__all__, f"{_name} 未登记 __all__（生产上会 AttributeError）"
