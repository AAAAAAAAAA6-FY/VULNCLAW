# -*- coding: utf-8 -*-
"""tests/test_three_arm_stats.py —— P5 统计显著性工具守卫（2026-12-03）"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from three_arm_stats import (  # noqa: E402
    bootstrap_ci,
    holm,
    load_arms,
    mann_whitney_u,
    mcnemar,
    paired,
    _rankdata,
)


def test_rankdata_ties_average():
    assert _rankdata([1.0, 2.0, 2.0, 3.0]) == [1.0, 2.5, 2.5, 4.0]


def test_mann_whitney_u_range_and_value():
    u, p = mann_whitney_u([1] * 7 + [0] * 7, [1] * 5 + [0] * 9)
    assert u == 84.0
    assert 0.0 <= p <= 1.0


def test_mann_whitney_u_separated_significant():
    u, p = mann_whitney_u([1, 1, 1, 1, 1, 1, 1, 0], [0, 0, 0, 0, 0, 0, 0, 1])
    assert p < 0.05


def test_mcnemar_exact_binomial():
    n01, n10, p = mcnemar([1, 1, 1, 0], [1, 0, 0, 0])
    assert (n01, n10) == (0, 2)
    assert abs(p - 0.5) < 1e-9


def test_bootstrap_ci_seed_reproducible():
    a = bootstrap_ci([1] * 7 + [0] * 7)
    b = bootstrap_ci([1] * 7 + [0] * 7)
    assert a == b
    assert abs(a[0] - 0.5) < 1e-9 and a[1] <= 0.5 <= a[2]


def test_holm_stepdown():
    h = holm([0.4, 0.03, 0.6])
    assert abs(h[1] - 0.09) < 1e-9 and abs(h[0] - 0.8) < 1e-9


def test_load_arms_and_paired():
    import json
    import tempfile
    data = {"arms": [
        {"arm": "A", "results": [{"endpoint": "/x", "confirmed": True},
                                  {"endpoint": "/y", "confirmed": False}]},
        {"arm": "B", "results": [{"endpoint": "/x", "confirmed": False},
                                  {"endpoint": "/y", "confirmed": False}]},
    ]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(data, f)
        path = f.name
    arms = load_arms([path])
    assert arms["A"]["/x"] == [1] and arms["B"]["/y"] == [0]
    va, vb = paired(arms, "A", "B")
    assert va == [1, 0] and vb == [0, 0]
    Path(path).unlink()
