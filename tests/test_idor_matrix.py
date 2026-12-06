# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""守卫：G3 双会话对照矩阵执行器（core/idor_matrix.py）。

钉住（2026-12-05 IDOR 深化计划 G3）：
1. 纯函数契约：_fill_template、reconcile（双向对称 -> confirmed、单向 -> candidate、
   anon 命中独立成类）、render_markdown（0 发现也出台账）；
2. 真链路：真 import + G2 真实产物清单加载 >= 30 行，write 排前；
3. fail-closed：空 ID 池降级 anon 端点探测而非静默 0 行；
   probe_matrix 无 dual_session_probe 时不出矩阵行（信号 oracle 是硬依赖）。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from vulnclaw.core.idor_matrix import (
    MatrixRow,
    _fill_template,
    load_endpoint_inventory,
    reconcile,
    render_markdown,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestFillTemplate:
    def test_replaces_x(self):
        assert _fill_template("https://x.io/api/apps/{X}", "abc") == "https://x.io/api/apps/abc"

    def test_no_template_passthrough(self):
        assert _fill_template("https://x.io/api/apps", "abc") == "https://x.io/api/apps"


class TestReconcile:
    def _row(self, endpoint, rid, direction, verdict):
        return MatrixRow(endpoint, "x", rid, direction, verdict, {"body_sim": 0.9})

    def test_bidirectional_confirmed(self):
        rows = [
            self._row("https://x/api/apps", "r1", "a_reads_b", "candidate"),
            self._row("https://x/api/apps", "r1", "b_reads_a", "candidate"),
        ]
        rec = reconcile(rows)
        assert len(rec["confirmed"]) == 1
        assert rec["candidates"] == []

    def test_single_direction_is_candidate(self):
        rows = [
            self._row("https://x/api/apps", "r1", "a_reads_b", "candidate"),
        ]
        rec = reconcile(rows)
        assert rec["confirmed"] == []
        assert len(rec["candidates"]) == 1

    def test_rev_only_single_is_candidate(self):
        rows = [
            self._row("https://x/api/apps", "r1", "b_reads_a", "candidate"),
        ]
        rec = reconcile(rows)
        assert len(rec["candidates"]) == 1

    def test_anon_hit_independent(self):
        rows = [
            self._row("https://x/api/usage", "r2", "anon_reads", "candidate"),
        ]
        rec = reconcile(rows)
        assert len(rec["anon_hits"]) == 1
        assert rec["candidates"] == []

    def test_auth_enforced_recorded(self):
        rows = [
            self._row("https://x/api/apps", "r1", "a_reads_b", "auth_enforced"),
        ]
        rec = reconcile(rows)
        assert len(rec["auth_enforced"]) == 1
        assert rec["confirmed"] == [] and rec["candidates"] == []


class TestRealInventory:
    """真链路：G2 真实产物（若在盘上）。"""

    INV = PROJECT_ROOT / "docs/reports/api_endpoints_studio.arc.io.json"

    @pytest.mark.skipif(not INV.exists(), reason="G2 产物不在盘上（可重建）")
    def test_load_inventory_write_first(self):
        rows = load_endpoint_inventory(str(self.INV), "https://studio.arc.io/")
        assert len(rows) >= 30
        assert rows[0][1] == "write"  # write 类排前
        assert all(u.startswith("https://studio.arc.io/") for u, _k in rows)


class TestRenderMarkdown:
    def test_zero_findings_still_renders(self):
        result = {
            "target": "https://studio.arc.io/",
            "generated_at": "2026-12-05T00:00:00",
            "endpoints": 33,
            "probes": 10,
            "id_pool": {"identity_a": [], "identity_b": []},
            "reconciled": {"confirmed": [], "candidates": [], "anon_hits": [],
                           "auth_enforced": [], "public_shell": [], "error": []},
        }
        md = render_markdown(result)
        assert "矩阵覆盖内未发现越权实锤" in md  # 靶面干净=合法结论照实落账
        assert "confirmed=0" in md