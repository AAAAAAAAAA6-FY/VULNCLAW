# -*- coding: utf-8 -*-
"""守卫：能力审计报表可重建且不变式成立（2026-12-06 fast 扩容收口配套）。"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "capability_audit.py"
JSON_RPT = ROOT / "docs" / "reports" / "capability_audit.json"
MD_RPT = ROOT / "docs" / "reports" / "capability_audit.md"

# 与 tests/test_engine_priority_registration.py 的 _EXPLICIT_NON_STANDARD 对齐
# 2026-12-11 R10.10：schema_fuzz 移出豁免清单（R10 已登记 PRIORITY_P1 +
# FAST_COVERAGE，不再 unlisted）。
EXPECTED_UNLISTED = {
    "authz_idor", "graphql_introspection", "iac_misconfig",
    "mobile_static", "re_static", "symbolic_logic",
}


def test_audit_script_runs_and_regenerates_reports(tmp_path):
    r = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120, cwd=str(ROOT),
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    assert r.returncode == 0, r.stderr[-500:]
    assert "AUDIT_OK" in r.stdout
    assert JSON_RPT.exists() and MD_RPT.exists()


def test_audit_invariants():
    data = json.loads(JSON_RPT.read_text(encoding="utf-8"))
    c = data["counts"]
    assert c["registry_total"] >= 101
    assert c["fast_total"] >= 78, "fast 扩容三批不得回退"
    assert c["fast_no_cost"] == 0, "fast 档不允许缺 cost 登记的引擎"
    unlisted = {r["engine"] for r in data["engines"] if r["priority"] == "unlisted"}
    assert unlisted == EXPECTED_UNLISTED, f"豁免名单漂移: {unlisted ^ EXPECTED_UNLISTED}"


def test_audit_markdown_reflects_json():
    data = json.loads(JSON_RPT.read_text(encoding="utf-8"))
    md = MD_RPT.read_text(encoding="utf-8")
    for r in data["engines"]:
        if r["in_fast"]:
            assert f"`{r['engine']}`" in md, f"MD 缺 fast 引擎 {r['engine']}"