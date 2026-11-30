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