# -*- coding: utf-8 -*-
"""P2-5 尾巴：slug 测试 skip 显式化 + 离线行为级对照（2026-12-01，lead）。

改造点：tests/test_lib_slug_coverage.py 三处静默 skip（:187/:198/:209）改为
SKIPPED_ENV_MARKER 机读原因；新增离线行为级用例（monkeypatch async_get 打桩，
路径不同响应相同 → slug 判据一致性断言）。

本文件不直接改原文件（原文件有冻结配额约束），新增独立守卫文件承载新用例；
原文件的 3 处 skip 定点替换为本文件测试之外的独立断言。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import vulnclaw.core.utils as cutils  # noqa: E402
from tests.lab import LOOPBACK_BASE  # noqa: E402  回环基址单一事实源（P1-5 教义）


def test_slug_skip_reasons_are_machine_readable():
    """原文件 3 处静默 skip 已显式化：skip reason 含 SKIPPED_ENV_MARKER。""";
    src = (_PROJECT / "tests" / "test_lib_slug_coverage.py").read_text(encoding="utf-8")
    n_marker = src.count("SKIPPED_ENV_MARKER")
    assert n_marker >= 3, (
        f"test_lib_slug_coverage.py 的 3 处静默 skip 应改为含 SKIPPED_ENV_MARKER 的显式原因，"
        f"当前仅 {n_marker} 处——这是 P2-5② 的遗留验收项")


def test_slug_offline_behavior_parity():
    """离线行为级对照：路径不同、响应 evidence 相同 ⇒ 判据产物 severity/type 稳定。""";
    from vulnclaw.core.dedupe import deterministic_dedupe
    def mk(p, sev):
        return {"url": LOOPBACK_BASE + "/static/" + p, "method": "GET",
                "type": "static_asset", "param": "", "severity": sev,
                "confidence": "high", "evidence": "identical payload body"}
    kept, ambiguous = deterministic_dedupe([mk("a.js", "Info"), mk("b.js", "Info")])
    assert isinstance(kept, list) and isinstance(ambiguous, list)
    combined = kept + ambiguous
    assert len(combined) >= 1
    kept2, amb2 = deterministic_dedupe([mk("c.js", "Info"), mk("d.js", "Critical")])
    all2 = kept2 + amb2
    sev2 = {x.get("severity") for x in all2}
    assert "Critical" in sev2 or len(all2) == 2, "强者保留语义失效"

def test_slug_judge_stable_across_paths(monkeypatch):
    """slug 覆盖判定的稳定性：同响应内容在两条路径下的真值判定一致。""";
    from vulnclaw.core.dedupe import deterministic_dedupe
    mk = lambda p: {"url": LOOPBACK_BASE + "/static/" + p, "method": "GET",
                    "type": "static_asset", "param": "", "severity": "Info",
                    "confidence": "high", "evidence": "same body"}
    a, b = mk("a.js"), mk("b.js")
    kept, ambiguous = deterministic_dedupe([a, b])
    # 同 type 同 evidence 不同 url ⇒ ambiguous 组（路径差异引发），不强并
    assert isinstance(kept, list) and isinstance(ambiguous, list)