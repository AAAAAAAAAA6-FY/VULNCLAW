# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

# tests/test_phase_timeboxed.py
"""
SH17.1 阶段预算（per-phase wall-clock 超时）单元测试。

覆盖：默认配置存在 / 预算内正常执行 / 超时只中断本阶段（跳过继续）/
未配置预算直接透传 / settings 默认值与覆盖。
零外网依赖：全部用本地协程 + monkeypatch，不启动扫描。
"""
import asyncio
import inspect
import types

import pytest

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
from vulnclaw.config.settings import settings


# --------------------------------------------------------------------------- 
# 1) 默认配置
# --------------------------------------------------------------------------- 
def test_phase_timeout_defaults_present():
    for name in V100Orchestrator._STAGES:
        assert getattr(settings, "phase_timeout_%s_s" % name, 0) > 0, name
    assert settings.phase_timeout_fallback_s > 0


def test_phase_timeout_env_override(monkeypatch):
    monkeypatch.setattr(settings, "phase_timeout_scan_s", 0)
    assert settings.phase_timeout_scan_s == 0


# --------------------------------------------------------------------------- 
# 2) timeboxed 行为（轻量对象绑定方法，避免实例化重型 orchestrator）
# --------------------------------------------------------------------------- 
def _fake_orch(budgets):
    f = types.SimpleNamespace()
    f._phase_budgets = dict(budgets)
    f._phase_timeouts_hit = []

    def _recompute(self, name):
        # 测试聚焦 timebox 行为本身：预算由调用方给定，不做动态重算
        return self._phase_budgets.get(name, 0)

    f._recompute_phase_budget = _recompute.__get__(f)
    # 2026-09-30 补齐：超时路径会调用 `self._pending_review_add(...)`（orchestrator.py:1175
    # 的"统一待复核台账"入口，真实 orchestrator 上必然存在）。本桩是 SimpleNamespace
    # 假对象，缺该方法 ⇒ 超时一旦发生就 AttributeError（实测 2 个用例全红）。
    # 台账与 timebox 行为无关，这里桩成 no-op。
    f._pending_review_add = lambda *a, **k: None
    return f


def test_timebox_within_budget_returns_result():
    orch = _fake_orch({"recon": 10})

    async def _work():
        await asyncio.sleep(0.02)
        return "ok"

    async def _main():
        return await V100Orchestrator._run_phase_timeboxed(orch, "recon", _work())

    assert asyncio.run(_main()) == "ok"
    assert orch._phase_timeouts_hit == []


def test_timebox_exceeded_returns_none_and_records():
    orch = _fake_orch({"recon": 1})

    async def _slow():
        await asyncio.sleep(60)  # 远超预算，被 wait_for 取消
        return "late"

    async def _main():
        return await V100Orchestrator._run_phase_timeboxed(orch, "recon", _slow())

    out = asyncio.run(_main())
    assert out is None
    assert orch._phase_timeouts_hit == ["recon"]


def test_timebox_no_budget_passthrough():
    orch = _fake_orch({})  # 未配置任何预算（如全部显式置 0）

    async def _work():
        return 42

    async def _main():
        return await V100Orchestrator._run_phase_timeboxed(orch, "unknown_stage", _work())

    assert asyncio.run(_main()) == 42
    assert orch._phase_timeouts_hit == []


def test_timebox_does_not_leak_to_next_phase():
    """单阶段超时不污染后续阶段：后续 phase 仍被各自预算监管。"""
    orch = _fake_orch({"scan": 1, "verify": 10})

    async def _slow():
        await asyncio.sleep(60)

    async def _fast():
        await asyncio.sleep(0.01)
        return "verify-ok"

    async def _main():
        a = await V100Orchestrator._run_phase_timeboxed(orch, "scan", _slow())
        b = await V100Orchestrator._run_phase_timeboxed(orch, "verify", _fast())
        return a, b

    a, b = asyncio.run(_main())
    assert a is None
    assert b == "verify-ok"
    assert orch._phase_timeouts_hit == ["scan"]


# --------------------------------------------------------------------------- 
# 3) 阶段清单与 run() 包装完整性（防止新增阶段漏包装）
# --------------------------------------------------------------------------- 
def test_run_uses_timeboxed_for_all_stages():
    import vulnclaw.ai.orchestration.orchestrator as _mod

    run_src = inspect.getsource(_mod.V100Orchestrator.run)
    for name in V100Orchestrator._STAGES:
        assert ("_run_phase_timeboxed(%r," % name) in run_src or (
            f"_run_phase_timeboxed(\"{name}\"" in run_src), name


# ---------------------------------------------------------------------------
# 4) 2026-11-11 超时根治：scan 完整性模式 drain 语义（值级，打真方法）
#    防作弊：不改 benchmark GT / 评分器 / 负样本，只钉阶段编排行为。
#    变异自证：A/B/C 三组对同一真方法、同一工作量、同一预算，唯一变量是
#    _scan_drain_mode / cap。A 组（旧行为）必须被截断且 return None；若生产码
#    退回旧「到点丢弃」实现，B 组的 counter==n 断言会立刻红 ⇒ 量具不是恒绿。
# ---------------------------------------------------------------------------
def _drain_fake_orch(budget, drain_mode):
    f = types.SimpleNamespace()
    f._phase_budgets = {"scan": float(budget)}
    f._phase_timeouts_hit = []
    f._scan_drain_mode = drain_mode
    f._gap_rows = []

    def _recompute(self, name):
        return 0  # 预置预算，不做动态重算

    f._recompute_phase_budget = _recompute.__get__(f)
    f._pending_review_add = lambda *a, **k: f._gap_rows.append((a, k))
    return f


def _drain_workload(n, counter, per_task=0.02):
    async def _work():
        for _ in range(n):
            await asyncio.sleep(per_task)
            counter[0] += 1
        return counter[0]
    return _work()


def test_scan_drain_completeness_runs_full_queue(monkeypatch):
    """B 新 drain（cap<=0）：旧墙钟只给 0.3s，大队列仍必须全部跑完。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod
    monkeypatch.setattr(_mod.settings, "scan_drain_hard_cap_s", 0)
    n = 30
    counter = [0]
    orch = _drain_fake_orch(0.3, True)
    out = asyncio.run(
        V100Orchestrator._run_phase_timeboxed(orch, "scan", _drain_workload(n, counter))
    )
    assert counter[0] == n, "完整性模式必须 drain 到空（实测 %d/%d）" % (counter[0], n)
    assert out == n
    assert orch._phase_timeouts_hit == [], "drain 模式不得记阶段超时"


def test_scan_old_wall_clock_still_truncates_as_positive_control(monkeypatch):
    """A 旧丢弃式墙钟（阳性对照 / 变异自证）：同预算必须截断且 return None。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod
    monkeypatch.setattr(_mod.settings, "scan_drain_hard_cap_s", 0)
    n = 30
    counter = [0]
    orch = _drain_fake_orch(0.3, False)
    out = asyncio.run(
        V100Orchestrator._run_phase_timeboxed(orch, "scan", _drain_workload(n, counter))
    )
    assert out is None
    assert counter[0] < n, "阳性对照失效：旧墙钟没截断，量具坏了"
    assert orch._phase_timeouts_hit == ["scan"]


def test_scan_drain_hard_cap_still_bounds_and_records_gap(monkeypatch):
    """C 可选硬上限 cap>0：仍限时，且必须记 gap(phase_timeout) 台账（补盲区①）。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod
    monkeypatch.setattr(_mod.settings, "scan_drain_hard_cap_s", 0.3)
    n = 30
    counter = [0]
    orch = _drain_fake_orch(9999, True)
    out = asyncio.run(
        V100Orchestrator._run_phase_timeboxed(orch, "scan", _drain_workload(n, counter))
    )
    assert out is None
    assert counter[0] < n
    assert "scan" in orch._phase_timeouts_hit
    assert any(
        k.get("kind") == "gap" and k.get("reason") == "phase_timeout"
        for _a, k in orch._gap_rows
    ), "阶段超时必须落 gap(phase_timeout) 待复核台账"


def test_scan_budget_is_wired_to_max_scan_time(monkeypatch):
    """盲区②：_recompute_phase_budget('scan') 必须真实接住 max_scan_time。
    打真函数（不手抄算术）：小 max_scan 被 cap 压住，大 max_scan + 完整性给足剩余。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod

    def _probe_fake():
        f = types.SimpleNamespace()
        f._budget_epoch_ts = 0.0
        f._recon_budget_ceiling_s = None
        f.task_queue = types.SimpleNamespace(pending_count=lambda: 10)
        f.findings = []
        f.targets = ["http://t"]
        f.target = "http://t"
        return f

    monkeypatch.setattr(_mod.settings, "scan_completeness_mode", True)
    monkeypatch.setattr(_mod.settings, "max_scan_time", 200)
    b_small = V100Orchestrator._recompute_phase_budget(_probe_fake(), "scan")
    monkeypatch.setattr(_mod.settings, "max_scan_time", 99999)
    b_big = V100Orchestrator._recompute_phase_budget(_probe_fake(), "scan")
    monkeypatch.setattr(_mod.settings, "scan_completeness_mode", False)
    b_noc = V100Orchestrator._recompute_phase_budget(_probe_fake(), "scan")
    assert b_small <= 281.0, "小 max_scan 必须把预算压住（实测 %.1f）" % b_small
    assert b_big > 90000.0, "大 max_scan + 完整性必须给足剩余（实测 %.1f）" % b_big
    assert b_big > b_small * 10
    assert b_noc < b_big, "关掉完整性模式不得再吃全局剩余时间"


def test_partial_snapshot_no_active_orchestrator_is_empty():
    """partial 兜底：无活跃扫描返回 []（error stub 守卫保持绿的契约）。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod
    old = _mod._ACTIVE_ORCHESTRATOR
    try:
        _mod._ACTIVE_ORCHESTRATOR = None
        assert _mod.snapshot_partial_findings() == []
    finally:
        _mod._ACTIVE_ORCHESTRATOR = old


def test_partial_snapshot_dedupes_active_findings():
    """partial 兜底：活跃扫描 findings + _pending_verify 去重快照。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod
    old = _mod._ACTIVE_ORCHESTRATOR
    try:
        f = types.SimpleNamespace()
        f.findings = [
            {"url": "http://t/a", "type": "XSS", "parameter": "q"},
            {"url": "http://t/a", "type": "XSS", "parameter": "q"},
        ]
        f._pending_verify = [{"url": "http://t/b", "type": "SQLi", "parameter": "id"}]
        _mod._ACTIVE_ORCHESTRATOR = f
        snap = _mod.snapshot_partial_findings()
        assert len(snap) == 2
        assert {x["url"] for x in snap} == {"http://t/a", "http://t/b"}
    finally:
        _mod._ACTIVE_ORCHESTRATOR = old


def test_partial_snapshot_writes_and_stops_after_full_landed(tmp_path, monkeypatch):
    """partial 兜底：force 快照落文件；完整报告已落盘后不再写 partial。"""
    import json as _json
    from vulnclaw.runners import scan_runner as sr
    from vulnclaw.ai.orchestration import orchestrator as _mod
    monkeypatch.setattr(sr, "REPORT_DIR", tmp_path)
    st = {"last_ts": 0.0, "full_landed": False, "target": "http://t", "registered": True}
    monkeypatch.setattr(sr, "_partial_state", lambda: st)
    f = types.SimpleNamespace()
    f.findings = [{"url": "http://t/a", "type": "XSS", "parameter": "q"}]
    f._pending_verify = []
    old = _mod._ACTIVE_ORCHESTRATOR
    try:
        _mod._ACTIVE_ORCHESTRATOR = f
        assert sr.write_partial_snapshot("unit", force=True) is True
        p = sr._partial_report_path("http://t")
        assert p.exists()
        data = _json.loads(p.read_text(encoding="utf-8"))
        assert data["partial"] is True
        assert len(data["vulnerabilities"]) == 1
        st["full_landed"] = True
        st["last_ts"] = 0.0
        assert sr.write_partial_snapshot("unit", force=True) is False
    finally:
        _mod._ACTIVE_ORCHESTRATOR = old


def test_snapshot_funnel_ledger_states():
    """partial 账本快照：无活跃/无账本 → None；活跃有账本 → 含 partial_snapshot 标记。"""
    from vulnclaw.ai.orchestration import orchestrator as _mod
    old = _mod._ACTIVE_ORCHESTRATOR
    try:
        _mod._ACTIVE_ORCHESTRATOR = None
        assert _mod.snapshot_funnel_ledger() is None
        f = types.SimpleNamespace()
        f.target = "http://t"
        f._funnel = {"engine_hits": 5, "dropped": {"dedup_seen_ut": 1}}
        _mod._ACTIVE_ORCHESTRATOR = f
        row = _mod.snapshot_funnel_ledger()
        assert isinstance(row, dict)
        assert row["engine_hits"] == 5 and row["partial_snapshot"] is True
        assert row["dropped"] == {"dedup_seen_ut": 1}
        f2 = types.SimpleNamespace()
        f2.target = "http://t2"
        f2._funnel = None
        _mod._ACTIVE_ORCHESTRATOR = f2
        assert _mod.snapshot_funnel_ledger() is None
    finally:
        _mod._ACTIVE_ORCHESTRATOR = old


def test_partial_snapshot_appends_funnel_ledger(tmp_path, monkeypatch):
    """SIGKILL 账本兜底（Round86）：partial 落盘顺带 append 漏斗账本行（partial_snapshot=True）。"""
    import json as _json
    from vulnclaw.runners import scan_runner as sr
    from vulnclaw.ai.orchestration import orchestrator as _mod
    monkeypatch.setattr(sr, "REPORT_DIR", tmp_path)
    metrics_dir = tmp_path / "metrics"
    metrics_dir.mkdir()
    ledger = metrics_dir / "finding_funnel.jsonl"
    ledger.write_text("", encoding="utf-8")
    monkeypatch.setattr(sr, "PROJECT_CACHE_DIR", tmp_path)
    st = {"last_ts": 0.0, "full_landed": False, "target": "http://t", "registered": True}
    monkeypatch.setattr(sr, "_partial_state", lambda: st)
    f = types.SimpleNamespace()
    f.target = "http://t"
    f.findings = [{"url": "http://t/a", "type": "XSS", "parameter": "q"}]
    f._pending_verify = []
    f._funnel = {"engine_hits": 3, "published": 1, "dropped": {}}
    f._pending_review = []
    old = _mod._ACTIVE_ORCHESTRATOR
    try:
        _mod._ACTIVE_ORCHESTRATOR = f
        assert sr.write_partial_snapshot("unit", force=True) is True
        rows = [ln for ln in ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(rows) == 1, f"账本应恰有 1 行, 实际 {len(rows)}"
        row = _json.loads(rows[0])
        assert row["engine_hits"] == 3 and row["partial_snapshot"] is True
        assert row["target"] == "http://t"
    finally:
        _mod._ACTIVE_ORCHESTRATOR = old

if __name__ == "__main__":
    pytest.main([__file__, "-q", "--no-header"])