# -*- coding: utf-8 -*-
"""全局扫描（global_scan / 目标级引擎）finding 必须进验证队列 —— 红绿守卫（2026-10-21）。

## 缺陷本体

`_execute_global_scan`（phases_executor.py:2422）是**目标级**引擎（`engine.scan`）的唯一
执行入口：SCA / 依赖清单 / 组件 CVE / business_logic / api_version_diff / request_smuggling
/ http2_ws / cache_poison 等引擎全部走这条路径（ground-truth 中 38/72 属此类）。

原实现在 `for r in results:` 里只做 `self._add_finding(r, engine_name)` 就收工 ——
**从不** `self._pending_verify.append(r)`。而 `ai_verdict` 只由验证队列消费产生
（orchestrator_stream 的增量验证 / `_verify_all_findings`），因此：

    目标级 finding → 无 ai_verdict → 终稿门（phases_verify.py:2700-2701）必判"存疑"
    → pending_review 恒为 100% → 检出也进不了终稿。

参数级路径 `_execute_engine_check`（:3196/:3208/:3219）三处都做了
`_pending_verify.append` + `_funnel_bump("queued_for_verify")` + `_stream_notify_pending(1)`，
两相对照即可确认目标级路径是**遗漏的入队**，而非有意为之的过滤（唯一的"有意为之"
只有饥饿判据 `_g_starve` 与 (url,type) 去重这两条旁路）。

## 本文件覆盖

不打网络、用替身引擎驱动**真的** `_execute_global_scan`：

- 单条 / 多条 finding 全部入队（含 funnel 与 stream 唤醒，与参数级同形）；
- check()-only 兜底路径产出的 finding 同样入队；
- 饥饿判据为真时**不**入队（有意为之的旁路，不得被回归成"照单全收"）；
- (url,type) 去重命中时**不**入队（只记 dropped）；
- 源码级静态守卫：入队语句必须存在于 `_execute_global_scan` 体内且位于 `_add_finding` 之后。
"""
from __future__ import annotations

import asyncio
import inspect
import pathlib
import sys


_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

from vulnclaw.engines.base import BaseEngine  # noqa: E402 - 需先补 src 路径

_TARGET = "https://fb.example.com/"
_ENGINE = "fake_global_engine"


class _StubOrch:
    """最小替身 orchestrator：只提供 `_execute_global_scan` 会碰到的属性。

    `_pending_verify` / `_stream_notify_pending` 与真实 orchestrator 同构
    （orchestrator.py:280 / orchestrator_stream.py:114）。替身缺它们会被实现里的
    try/except 静默吞掉「入队失败」⇒ 本用例将无从断言，故**必须**保留。
    """

    def __init__(self, target, brief):
        self.target = target
        self.targets = [target]
        self.session = None
        self._recon_brief = brief
        self._incremental_scanned = set()
        self._resume_skip_done = False
        self._checkpoint = None
        self._seen_ut = set()
        self._findings = []
        self._business_findings = 0
        self._api_version_findings = 0
        self._smuggling_findings = 0
        self._http2_ws_findings = 0
        self._cache_poison_findings = 0
        self._total_engine_calls = 0
        self.metrics = []
        self.funnel = []
        # P0-1 守卫用：入队断言的落点
        self._pending_verify = []
        self._notify_calls = []

    def _dedup_key(self, r):
        return (r.get("url"), r.get("type"))

    def _add_finding(self, r, engine_name=None):
        self._findings.append((engine_name, r))

    async def _stream_notify_pending(self, just_added: int = 1) -> None:
        self._notify_calls.append(just_added)

    def _funnel_bump(self, *args, **kwargs):
        self.funnel.append((args, kwargs))

    def _record_engine_metric(self, engine_name, elapsed, hit=False, error=False):
        self.metrics.append((engine_name, bool(hit), bool(error)))


class _FakeLedger:
    def __init__(self):
        self.runs = []
        self.failed = []
        self.skipped = []

    def record_run(self, target, engine, findings=0, duration=0.0):
        self.runs.append((target, engine, findings))

    def record_failed(self, target, engine, reason):
        self.failed.append((target, engine, reason))

    def record_skipped(self, target, engine, reason):
        self.skipped.append((target, engine, reason))


class _ScanEngine(BaseEngine):
    """目标级替身引擎：走 `engine.scan(target, ...)` 分支，产出 N 条 finding。"""

    def __init__(self, calls, results):
        super().__init__()
        self._calls = calls
        self._results = results

    async def check(self, **kw):  # noqa: ANN001,ANN003 - 抽象方法空实现（本替身走 scan 分支）
        return None

    async def scan(self, target, session=None, **kwargs):
        self._calls.append(("scan", str(target)))
        return list(self._results)


def _drive(monkeypatch, *, results, brief=None, orch=None, starve=None):
    """用**真的** `_execute_global_scan` 跑一轮；替换外部依赖，不打网络。"""
    from vulnclaw.ai.orchestration.phases import phases_executor as ex
    from vulnclaw.core import coverage as coverage_mod

    orch = orch or _StubOrch(_TARGET, brief or {"crawled_endpoints": [_TARGET + "search?q=1"]})
    ledger = _FakeLedger()
    calls = []

    engine = _ScanEngine(calls, results)
    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine)

    async def _no_network(*a, **kw):
        raise RuntimeError("test: no network")

    monkeypatch.setattr(ex, "safe_request", _no_network, raising=False)
    monkeypatch.setattr(coverage_mod, "get_coverage_ledger", lambda target=None: ledger)
    if starve is not None:
        monkeypatch.setattr(ex, "_evidence_starve_reason",
                            lambda *a, **kw: starve, raising=False)

    asyncio.run(ex._execute_global_scan(orch, {"engine": _ENGINE, "target": _TARGET}))
    return orch, ledger, calls


def _scan_result(i=0):
    return {"url": _TARGET, "type": f"sca_component_cve_{i}",
            "engine": _ENGINE, "evidence": "stub"}


def _queued_bumps(orch):
    return [a for a, _k in orch.funnel if a and a[0] == "queued_for_verify"]


class TestGlobalFindingEnqueued:
    """核心交付：目标级引擎产出的 finding 必须进 `_pending_verify`。"""

    def test_single_finding_is_enqueued(self, monkeypatch):
        """修复前：_add_finding 后无 append ⇒ `_pending_verify` 恒空（红）。"""
        from vulnclaw.ai.orchestration.phases import phases_executor as ex
        from vulnclaw.core import coverage as coverage_mod

        result = _scan_result(0)
        orch = _StubOrch(_TARGET, {"crawled_endpoints": [_TARGET + "search?q=1"]})
        ledger = _FakeLedger()
        calls = []
        engine = _ScanEngine(calls, [result])
        monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine)

        async def _no_network(*a, **kw):
            raise RuntimeError("test: no network")

        monkeypatch.setattr(ex, "safe_request", _no_network, raising=False)
        monkeypatch.setattr(coverage_mod, "get_coverage_ledger", lambda target=None: ledger)

        asyncio.run(ex._execute_global_scan(orch, {"engine": _ENGINE, "target": _TARGET}))

        assert calls == [("scan", _TARGET)], f"必须走 scan 分支，实收 {calls}"
        assert len(orch._findings) == 1, f"finding 必须入库，实收 {orch._findings}"
        assert orch._pending_verify == [result], (
            "目标级 finding 必须进验证队列（否则永远没有 ai_verdict → 终稿门必判存疑），"
            f"实收 {orch._pending_verify}")
        assert orch._notify_calls == [1], (
            "入队必须唤醒 stream 验证（与参数级 _execute_engine_check 同形），"
            f"实收 {orch._notify_calls}")
        assert len(_queued_bumps(orch)) == 1, f"必须记 queued_for_verify 漏斗，实收 {orch.funnel}"

    def test_every_finding_is_enqueued(self, monkeypatch):
        """多条 finding 逐条入队，不做抽样。"""
        results = [_scan_result(0), _scan_result(1), _scan_result(2)]
        orch, ledger, calls = _drive(monkeypatch, results=results)

        assert len(orch._findings) == 3, f"实收 {orch._findings}"
        assert orch._pending_verify == results, (
            f"3 条 finding 必须全部入队，实收 {len(orch._pending_verify)} 条")
        assert orch._notify_calls == [1, 1, 1], f"实收 {orch._notify_calls}"
        assert len(_queued_bumps(orch)) == 3, f"实收 {orch.funnel}"
        # 2026-12-11 R10.9：结果级补行只补**与基址 path 不同**的端点（基址 path
        # 已由基址行覆盖，同点双记账被禁）。3 条 finding url 全为 target ⇒ path==基址
        # ⇒ 只有一行基址汇总 record_run(findings=3)。
        assert ledger.runs == [(_TARGET, _ENGINE, 3)], (
            f"实收 {ledger.runs}")

    def test_check_only_fallback_findings_are_enqueued(self, monkeypatch):
        """check()-only 兜底路径（无 scan 覆写）产出的 finding 同样必须入队。"""
        from vulnclaw.ai.orchestration.phases import phases_executor as ex
        from vulnclaw.core import coverage as coverage_mod

        class _CheckOnly(BaseEngine):
            def __init__(self, calls):
                super().__init__()
                self._calls = calls

            async def check(self, *, url, param, normal_resp=None,
                            parsed_query="", session=None):
                self._calls.append(("check", url, param))
                return {"url": url, "type": f"fb_{param}", "parameter": param,
                        "engine": _ENGINE}

        url_q = _TARGET + "search?q=1&page=2"
        orch = _StubOrch(_TARGET, {"crawled_endpoints": [url_q]})
        ledger = _FakeLedger()
        calls = []
        engine = _CheckOnly(calls)
        monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine)

        async def _no_network(*a, **kw):
            raise RuntimeError("test: no network")

        monkeypatch.setattr(ex, "safe_request", _no_network, raising=False)
        monkeypatch.setattr(coverage_mod, "get_coverage_ledger", lambda target=None: ledger)

        asyncio.run(ex._execute_global_scan(orch, {"engine": _ENGINE, "target": _TARGET}))

        assert len(orch._findings) == 2, f"兜底路径应产出 2 条，实收 {orch._findings}"
        assert len(orch._pending_verify) == 2, (
            f"兜底路径的 finding 也必须入队，实收 {len(orch._pending_verify)} 条")
        assert orch._notify_calls == [1, 1], f"实收 {orch._notify_calls}"


class TestGlobalEnqueueSidepaths:
    """两条**有意为之**的旁路：不得被回归成"照单全收"。"""

    def test_starved_baseline_is_not_enqueued(self, monkeypatch):
        """饥饿判据为真（基线是控制面哨兵正文）⇒ 不排队，但 finding 仍入库。"""
        result = _scan_result(0)
        orch, ledger, _calls = _drive(monkeypatch, results=[result], starve="stub-starve")

        assert len(orch._findings) == 1, "饥饿不得影响 finding 入库"
        assert orch._pending_verify == [], (
            "饥饿路径不得入队（基线无效力，账本已 record_skipped ⇒ 下轮重扫），"
            f"实收 {orch._pending_verify}")
        assert orch._notify_calls == [], f"实收 {orch._notify_calls}"

    def test_dedup_hit_is_not_enqueued(self, monkeypatch):
        """(url,type) 已在 _seen_ut 中 ⇒ 只记 dropped，不重复入库也不重复入队。

        替身的 `_add_finding` 不维护 `_seen_ut`（真实实现在 orchestrator.py:1691 的
        `_add_finding` 里加），故这里显式预置，复现第二轮命中同一 (url,type) 的情形。
        """
        dup = _scan_result(0)
        orch = _StubOrch(_TARGET, {"crawled_endpoints": [_TARGET + "search?q=1"]})
        orch._seen_ut.add(orch._dedup_key(dup))  # 预置：首轮已入库
        orch, ledger, _calls = _drive(monkeypatch, results=[dict(dup)], orch=orch)

        assert orch._findings == [], f"命中 _seen_ut 的 finding 不得重复入库，实收 {orch._findings}"
        assert orch._pending_verify == [], (
            f"去重命中不得入队，实收 {len(orch._pending_verify)} 条")
        assert orch._notify_calls == [], f"去重命中不得唤醒 stream，实收 {orch._notify_calls}"
        assert ("dropped", 1, "dedup_seen_ut") in [a for a, _k in orch.funnel], (
            f"去重必须记 dropped，实收 {orch.funnel}")


class TestGlobalEnqueueSourceGuard:
    """源码级静态守卫：防止入队语句被后续重构整块删掉（历史事故：整段静默丢失）。"""

    def test_enqueue_present_after_add_finding(self):
        from vulnclaw.ai.orchestration.phases import phases_executor as ex

        src = inspect.getsource(ex._execute_global_scan)
        i_add = src.find("self._add_finding(r, engine_name)")
        i_q = src.find("self._pending_verify.append(r)")
        assert i_add != -1, "_execute_global_scan 必须保留 _add_finding(r, engine_name)"
        assert i_q != -1, (
            "_execute_global_scan 必须保留 _pending_verify.append(r)"
            "（目标级 finding 的唯一入队点）")
        assert i_add < i_q, "入队必须发生在 _add_finding 之后"
        assert "queued_for_verify" in src, "入队必须带 queued_for_verify 漏斗记账"
