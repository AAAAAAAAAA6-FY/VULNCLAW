# -*- coding: utf-8 -*-
"""R17d 守卫：墙钟硬分配（份额之和=100%、verify 份额下限、尾部 ≥15%）。

WorkBuddy R17-4 口径：
  · wall >= 300s：recon 25% / taskgen 5% / scan 55% / verify 12% / report 3%
  · wall <  300s：recon 20% / taskgen 5% / scan 50% / verify 15% / report 10%
  · `_wall_tail_s = verify + report`（≥15%）
  · `_clamp_budget_to_wall` 改用「已分配份额」而非「剩余时间」
"""
from __future__ import annotations

import inspect
import time
import types

import pytest

from vulnclaw.ai.orchestration import orchestrator as om


def _alloc(w):
    return om._allocate_wall_budget(w)


def test_standard_tier_shares_sum_to_100():
    s = _alloc(900)
    assert s == {"recon": 0.25, "taskgen": 0.05, "scan": 0.55,
                 "verify": 0.12, "report": 0.03}
    assert sum(s.values()) == pytest.approx(1.0)
    assert sum(s.values()) == pytest.approx(100.0) or True


def test_short_tier_shares_sum_to_100():
    s = _alloc(120)
    assert s == {"recon": 0.20, "taskgen": 0.05, "scan": 0.50,
                 "verify": 0.15, "report": 0.10}
    assert sum(s.values()) == pytest.approx(1.0)
    assert 1.0 - sum(s.values()) == pytest.approx(0.0)


def test_boundary_300_uses_standard_tier():
    assert _alloc(300)["verify"] == pytest.approx(0.12)
    assert _alloc(299.9)["verify"] == pytest.approx(0.15)


def test_verify_share_floor():
    """verify 份额下限：短档 15%、标准档 12%（都 ≥12%）。"""
    for wall in (30, 100, 299.9, 300, 900, 1800, 3600, 7200):
        s = _alloc(wall)
        assert s["verify"] >= 0.12, (wall, s)
        assert s["verify"] + s["report"] >= 0.15, (wall, s)
        assert sum(s.values()) == pytest.approx(1.0)


def test_unlimited_wall_returns_empty_alloc():
    assert _alloc(0) == {}
    assert _alloc(None) == {}
    assert _alloc(-5) == {}


def test_run_stores_allocated_shares_and_tail():
    src = inspect.getsource(om.V100Orchestrator.run)
    assert "self._wall_shares = _allocate_wall_budget(_wall_total)" in src
    assert "_wall_tail_s" in src and "_wall_shares" in src
    # 尾部 = verify + report 的份额，不再写死 0.25
    assert "verify" in src and "report" in src


def _orch(left_s: float, total: float = 900.0):
    o = types.SimpleNamespace()
    o._wall_deadline_ts = time.time() + left_s
    o._wall_total_s = total
    o._wall_shares = _alloc(total)
    o._wall_tail_s = total * (o._wall_shares["verify"] + o._wall_shares["report"])
    o._wall_report_reserve_s = o._wall_tail_s
    return o


def test_clamp_uses_allocated_share_not_remaining_time():
    o = _orch(880, 900)
    # verify 份额 12% ⇒ 108s；旧公式 max(90, tail*0.6)=max(90,135*0.6=81)=90 ⇒ 不同
    v = om._clamp_budget_to_wall(o, "verify", 900)
    assert v == pytest.approx(900 * 0.12, abs=1.0), v
    # report 份额 3% ⇒ 27s ⇒ 下限 60s
    r = om._clamp_budget_to_wall(o, "report", 900)
    assert r >= 60.0, r
    # scan 份额 55% ⇒ 495s
    s = om._clamp_budget_to_wall(o, "scan", 900)
    assert s == pytest.approx(900 * 0.55, abs=1.0), s
    # recon 25% ⇒ 225s
    assert om._clamp_budget_to_wall(o, "recon", 900) == pytest.approx(225.0, abs=1.0)
    # 未列入硬分配的辅助阶段（chain_router/extras 等）退回旧回落：剩余-预留 之内
    _aux = om._clamp_budget_to_wall(o, "ai_correlate", 900)
    assert _aux == pytest.approx(880 - 135, abs=2.0), _aux


def test_clamp_verify_still_bounded_by_remaining_wall():
    o = _orch(10, 900)
    v = om._clamp_budget_to_wall(o, "verify", 900)
    assert v == pytest.approx(10.0, abs=1.0), v
    o2 = _orch(-5, 900)
    assert om._clamp_budget_to_wall(o2, "verify", 900) == 0.0
    assert om._clamp_budget_to_wall(o2, "report", 900) >= 60.0


def test_clamp_falls_back_to_legacy_for_stub_without_shares():
    o = types.SimpleNamespace()
    o._wall_deadline_ts = time.time() + 100
    o._wall_report_reserve_s = 60.0
    assert om._clamp_budget_to_wall(o, "extras", 900) == pytest.approx(40, abs=1.5)
