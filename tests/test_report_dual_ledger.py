"""P2-2 dual ledger + scan diff guard (2026-10-25).

Why two ledgers: budget ledger answers "how long / was budget enough";
coverage ledger answers "what was tested / what was not".
Mixing them into one detection-rate number causes two misreadings:
  (1) budget not spent read as "tested less";
  (2) a phase that was killed (not "no vuln") read as "no vuln".

Guard pins: disjoint keys, explicit missing-baseline, correct diff counts,
and that dual_ledger actually lands in the report (declared-but-unwired guard).
"""

import json

from vulnclaw.core.report_generator import (
    _dual_ledger, _scan_diff_vs_baseline, enrich_report,
)


def _rd(**kw):
    base = {
        "elapsed_seconds": 100, "total_tasks": 10, "processed_tasks": 9,
        "total_engine_calls": 20, "phase_timeouts": ["recon"],
        "crawled_endpoints": [{"url": "http://t/a"}], "js_endpoints": [],
        "found_dirs": [], "open_ports": [], "alive_assets": [],
        "vulnerabilities": [{"url": "http://t/a", "type": "XSS"}],
        "pending_review": [],
    }
    base.update(kw)
    return base


def test_two_ledgers_have_disjoint_keys():
    """Core assertion: the two ledgers must NOT share keys."""
    dl = _dual_ledger(_rd())
    bk = set(dl["budget_ledger"].keys())
    ck = set(dl["coverage_ledger"].keys())
    assert bk and ck
    overlap = bk & ck
    assert not overlap, overlap


def test_dual_ledger_actually_in_report():
    """Declared-but-unwired guard: dual_ledger must land in report_data."""
    d = _rd()
    enrich_report(d)
    assert "dual_ledger" in d
    assert "budget_ledger" in d["dual_ledger"]
    assert "coverage_ledger" in d["dual_ledger"]


def test_missing_baseline_is_explicit():
    """Missing baseline must be stated explicitly, never silently skipped."""
    r = _scan_diff_vs_baseline(_rd(), "")
    assert r["available"] is False
    assert r["reason"]
    r2 = _scan_diff_vs_baseline(_rd(), "/nonexistent/xx.json")
    assert r2["available"] is False
    assert r2["reason"]


def test_scan_diff_counts(tmp_path):
    """Diff counts must be right."""
    base = _rd(crawled_endpoints=[{"url": "http://t/a"}],
                    vulnerabilities=[{"url": "http://t/a", "type": "XSS"}])
    p = str(tmp_path / "base.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(base, f)
    cur = _rd(crawled_endpoints=[{"url": "http://t/a"}, {"url": "http://t/b"}],
                vulnerabilities=[{"url": "http://t/a", "type": "XSS"},
                             {"url": "http://t/b", "type": "SQLi"}])
    r = _scan_diff_vs_baseline(cur, p)
    assert r["available"] is True
    assert r["endpoints_new"] == 1
    assert r["endpoints_lost"] == 0
    assert r["findings_new"] == 1
    assert r["findings_lost"] == 0


def test_red_dual_ledger_did_not_exist():
    """RED comparison: prove dual_ledger is new this round."""
    d = _rd()
    assert "dual_ledger" not in d
    enrich_report(d)
    assert "dual_ledger" in d
