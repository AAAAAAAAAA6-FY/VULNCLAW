# -*- coding: utf-8 -*-
"""tests/test_recon_wall_share.py —— recon 份额随墙钟缩放（2026-11-19）

缺陷（实测）
-----------
固定 40% 时：testasp 墙钟 2400s ⇒ recon 960s、scan 只剩 812s，队列跑不完 ⇒ 召回 0/1；
而 1834s/2053s 那两轮（recon 份额更小、scan 更宽裕）是 100%（1/1）。
⇒ 前置阶段占比必须随墙钟**缩短**而下降，且两端都钉死、单调不减。
"""

import pytest

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator


def _f(w):
    return V100Orchestrator._recon_wall_share(w)


def test_long_wall_keeps_legacy_share():
    assert _f(7200) == pytest.approx(0.40), "长跑保持既有 40%（零行为回归）"
    assert _f(5400) == pytest.approx(0.40)


def test_short_wall_is_capped_low():
    assert _f(1200) == pytest.approx(0.22)
    assert _f(300) == pytest.approx(0.22), "极短墙钟不得低于 0.22"
    assert _f(0) == pytest.approx(0.40), "无墙钟时按旧行为"


def test_interpolation_at_measured_regression_point():
    # 实测回归点：2400s 墙钟时旧 40%（960s）把 scan 挤到 812s ⇒ 召回 0
    v = _f(2400)
    assert v == pytest.approx(0.22 + 900.0 * (0.18 / 3900.0))
    assert v < 0.30, "2400s 墙钟下 recon 份额必须显著低于 40%"
    # 2400 * 0.2685 ≈ 644s，scan 能拿到约 1240s（旧值 960/812）
    assert 2400 * v < 700


def test_monotonic_non_decreasing():
    wall = [300, 900, 1500, 2000, 2400, 3000, 4200, 5400, 7200, 14400]
    vals = [_f(x) for x in wall]
    assert vals == sorted(vals), f"份额必须随墙钟单调不减，实测 {vals}"
    assert all(0.0 < v <= 0.40 for v in vals), vals


def test_taskgen_share_unchanged_and_other_phases_unbounded():
    import ast
    from pathlib import Path

    src = Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    found = None
    for node in ast.walk(tree):
        # 2026-11-19：逻辑下沉到模块级 _clamp_budget_to_wall（桩对象也能复用），
        # 类方法只留薄壳 ⇒ 断言必须指向真正含分配逻辑的那个函数。
        if isinstance(node, ast.FunctionDef) and node.name == "_clamp_budget_to_wall":
            found = node
    assert found is not None
    text = ast.get_source_segment(src.read_text(encoding="utf-8"), found) or ""
    assert "_recon_wall_share(_total)" in text, "recon 份额必须走缩放函数，不能写死 0.40"
    assert "elif name == \"taskgen\":" in text and "_share = 0.15" in text
    assert "{\"recon\": 0.40" not in text, "旧的固定 40% 字面量不得残留"

# ---------------------------------------------------------------------------
# 2026-12-08（R132 破案）：超短档墙钟预算挤兑链——recon 21s 被 SH17.1 掐死 ⇒
# sqli/xss/lfi 全零（R132 实证）；以及 clamp=0 被预置静态 floor 绕过（R130 recon
# 51s 漏网）。三守卫锁死。


def test_ultra_short_wall_share_boosted():
    assert _f(150) == pytest.approx(0.40), "超短档(<300s) recon 份额必须 0.40"
    assert _f(100) == pytest.approx(0.40)
    assert _f(299) == pytest.approx(0.40)
    assert _f(300) == pytest.approx(0.22), "300s 整档维持 0.22 不回归"


def test_ultra_short_wall_tail_reserve_scales_down():
    import ast
    from pathlib import Path

    src = Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    hit = False
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and getattr(node.test, "lineno", 0) > 0:
            seg = ast.get_source_segment(src.read_text(encoding="utf-8"), node) or ""
            if "_wall_total < 300.0" in seg and "max(30.0, _wall_total * 0.2)" in seg:
                hit = True
    assert hit, "超短档收尾预留分支缺失: 0 < _wall_total < 300 ⇒ max(30, total*0.2)"


def test_clamp_zero_clears_preset_budget_and_skips():
    import asyncio
    import time
    import types

    from vulnclaw.ai.orchestration import orchestrator as M

    class FakeOrch:
        def __init__(self):
            self._wall_deadline_ts = time.time() + 10.0
            self._wall_report_reserve_s = 120.0
            self._wall_tail_s = 120.0
            self._wall_total_s = 100.0
            self._phase_budgets = {"recon": 900}
            self._phase_timeouts_hit = []
            self._pending_review = []
            self._budget_epoch_ts = time.time()
            self.targets = ["t"]
            self.findings = []

        def _recompute_phase_budget(self, name):
            return 900.0

        def _pending_review_add(self, **kw):
            self._pending_review.append(kw)

    orch = FakeOrch()
    ran = {"recon": False}

    async def fake_recon():
        ran["recon"] = True
        await asyncio.sleep(0.01)

    asyncio.run(M.V100Orchestrator._run_phase_timeboxed(orch, "recon", fake_recon()))
    assert not ran["recon"], "clamp=0 时阶段不得执行（R130 recon 漏网回归）"
    assert orch._phase_budgets["recon"] == 0, "预置 floor 必须被墙钟判死清零"
    assert orch._pending_review and orch._pending_review[0]["reason"] == "global_wall_clock"