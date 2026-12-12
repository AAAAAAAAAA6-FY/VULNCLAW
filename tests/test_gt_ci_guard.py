# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later

# GT coverage reconcile CI guard (construction-6, 2026-12-09).
#
# Two layers:
# 1. Static guards -- scan_runner must wire the reconcile (this repo's #1 defect
#    family is "written but never called"); executor must record endpoint-level
#    asset rows (bare-base rows blind the endpoint audit).
# 2. Contract guards -- reconcile() semantics (blocked never counts as reached;
#    finding URL hit counts as confirmed).
# All offline; no network / lab needed.
import pathlib


def test_scan_runner_wires_gt_reconcile():
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
           / "runners" / "scan_runner.py").read_text(encoding="utf-8")
    assert "from vulnclaw.core.gt_reconcile import" in src, (
        "scan_runner missing GT reconcile wiring -- missed-finding regressions go unseen")
    assert "gt_reconcile.json" in src, "reconcile result must land next to the report"


def test_taskgen_wires_a32_gt_exemption():
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
           / "ai" / "orchestration" / "phases" / "phases_taskgen.py").read_text(encoding="utf-8")
    assert "gt_has_endpoints" in src, (
        "A3.2 missing GT exemption -- known-missed endpoints skipped forever")


def test_engine_plan_exempts_fingerprint_invisible():
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
           / "core" / "engine_plan.py").read_text(encoding="utf-8")
    assert "FINGERPRINT_INVISIBLE_ENGINES" in src


def test_executor_records_endpoint_level_assets():
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
           / "ai" / "orchestration" / "phases" / "phases_executor.py").read_text(encoding="utf-8")
    assert "_seen_ep" in src, (
        "executor missing endpoint-level rows -- GT reconcile reached stays falsely low")


def test_reconcile_blocked_never_counts_as_reached():
    from vulnclaw.core.gt_reconcile import reconcile
    manifest = {"target": "http://t", "endpoints": {
        "/sqli?id=1": {"expect": ["SQL注入"]}}}
    rows = [{"asset": "http://t/sqli", "engine": "sqli", "status": "blocked"}]
    out = reconcile(manifest, rows, [])
    assert out["endpoints"][0]["reached"] is False
    assert out["summary"]["missed"] == ["/sqli"]


def test_reconcile_confirmed_via_finding_url():
    from vulnclaw.core.gt_reconcile import reconcile
    manifest = {"target": "http://t", "endpoints": {
        "/xss?q=": {"expect": ["XSS"]}}}
    out = reconcile(manifest, [], [{"url": "http://t/xss?q=<script>"}])
    assert out["endpoints"][0]["confirmed"] is True
