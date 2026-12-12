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
import os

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


def test_render_blocks_read_report_view_for_enrich_keys():
    """Round44 (2026-12-07): enrich_report writes dual_ledger/scan_version_diff/
    scope_ledger onto the report_view copy inside render_html; the three render
    calls must read report_view, not the original enhanced_report object.
    Regression: reading enhanced_report left all three cards permanently empty.
    """
    from pathlib import Path

    src = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "report_generator.py"
    code = src.read_text(encoding="utf-8")

    for call in (
        "_render_dual_ledger_block(report_view)",
        "_render_version_diff_block(report_view)",
        "_render_scope_exemption_note(report_view)",
    ):
        assert call in code, f"render call must read report_view (enrich target): {call}"

    # The old buggy form must not come back:
    for bad in (
        "_render_dual_ledger_block(enhanced_report)",
        "_render_version_diff_block(enhanced_report)",
        "_render_scope_exemption_note(enhanced_report)",
    ):
        assert bad not in code, f"regressed to reading original object: {bad}"

def test_ledger_rotation_creates_shard(tmp_path, monkeypatch):
    """Round45 (2026-12-07): ledger must rotate the main file at the size cap
    (rename to task_events.<epoch_ms>.jsonl) and keep appending afterwards.
    """
    import importlib

    import vulnclaw.core.task_ledger as tl

    monkeypatch.setenv("VULNCLAW_LEDGER_DIR", str(tmp_path))
    importlib.reload(tl)
    try:
        tl._MAX_BYTES = 1024
        for i in range(100):
            tl.ledger_emit("enqueued", task_id=f"t{i}", engine="sqli")
        assert os.path.exists(tl.LEDGER_PATH)
        tl._MAX_BYTES = 1
        tl._rotate_if_needed()
        shards = [f for f in os.listdir(str(tmp_path)) if f.startswith("task_events.") and f.endswith(".jsonl")]
        assert len(shards) == 1, f"expected one rotated shard, got {shards}"
        assert shards[0].split(".")[1].isdigit()
        # emit after rotation must rebuild the main file
        tl.ledger_emit("enqueued", task_id="post", engine="sqli")
        assert os.path.exists(tl.LEDGER_PATH)
    finally:
        monkeypatch.delenv("VULNCLAW_LEDGER_DIR", raising=False)
        importlib.reload(tl)


def test_read_ledger_events_merges_mechanical_shards_only(tmp_path):
    """Round45: shard collection must merge only mechanical rotation shards
    (task_events.<digits>.jsonl); manually archived files (historical/testdata/
    etc.) must stay excluded, and events across shard+main must all be read.
    """
    from vulnclaw.core.report_generator import _read_task_ledger_events

    main = tmp_path / "task_events.jsonl"
    mech = tmp_path / "task_events.1700000000000.jsonl"
    arch = tmp_path / "task_events.historical.123.jsonl"
    main.write_text(json.dumps({"ts": 100.0, "event": "started", "task_id": "m1"}) + "\n", encoding="utf-8")
    mech.write_text(json.dumps({"ts": 50.0, "event": "enqueued", "task_id": "s1"}) + "\n", encoding="utf-8")
    arch.write_text(json.dumps({"ts": 1.0, "event": "failed", "task_id": "old"}) + "\n", encoding="utf-8")
    rows = _read_task_ledger_events(ledger_path=str(main))
    ids = {r.get("task_id") for r in rows}
    assert ids == {"m1", "s1"}, f"mechanical shard must merge, archive excluded: {ids}"


def test_dual_ledger_window_filters_pre_scan_events(tmp_path):
    """Round45: the dual-ledger budget side must window the ledger on this
    scan (scan_time anchor) instead of accumulating every historical round.
    """
    import datetime as dt

    from vulnclaw.core.report_generator import build_schedule_budget_ledger

    ledger = tmp_path / "task_events.jsonl"
    old_ts = dt.datetime(2020, 1, 1).timestamp()
    ledger.write_text(
        json.dumps({"ts": old_ts, "event": "skipped", "task_id": "old",
                    "detail": {"reason": "waf_deferred", "kind": "dispatch"}}) + "\n"
        + json.dumps({"ts": dt.datetime.now().timestamp(), "event": "skipped", "task_id": "new",
                      "detail": {"reason": "waf_deferred", "kind": "dispatch"}}) + "\n",
        encoding="utf-8")
    rd = {"scan_time": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "elapsed_seconds": 30}
    import datetime as _dt2
    _since = _dt2.datetime.strptime(str(rd["scan_time"]), "%Y-%m-%d %H:%M:%S").timestamp() - float(rd["elapsed_seconds"]) - 300.0
    led = build_schedule_budget_ledger(rd, ledger_path=str(ledger), since_ts=_since)
    ne = led.get("schedule_not_executed") or {}
    assert ne.get("schedule_waf_deferred") == 1, f"old-round event must be windowed out: {ne}"

def test_dual_ledger_enrich_report_windows_on_scan_time(tmp_path, monkeypatch):
    """Round45 real wiring guard: enrich_report -> _dual_ledger must derive
    since_ts from report_data scan_time (not just accept an explicit arg),
    so historical-round ledger events never inflate this round's budget card.
    """
    import datetime as dt
    import importlib
    import shutil as _sh

    import vulnclaw.core.task_ledger as tl

    led_dir = tmp_path / "ledger"
    led_dir.mkdir()
    monkeypatch.setenv("VULNCLAW_LEDGER_DIR", str(led_dir))
    importlib.reload(tl)
    try:
        old_ts = dt.datetime(2020, 1, 1).timestamp()
        now_ts = dt.datetime.now().timestamp()
        for tid, ts, eng in (("old", old_ts, "dirsearch"), ("new", now_ts, "dirsearch")):
            tl.ledger_emit("skipped", task_id=tid, engine=eng,
                           detail={"reason": "waf_deferred", "kind": "dispatch"})
            # rewrite ts in place is not possible (append-only); emit with real ts
            # so instead craft the file directly for precise ts control:
        import json as _json
        rows = [
            {"ts": old_ts, "event": "skipped", "task_id": "old", "engine": "dirsearch",
             "detail": {"reason": "waf_deferred", "kind": "dispatch"}},
            {"ts": now_ts, "event": "skipped", "task_id": "new", "engine": "dirsearch",
             "detail": {"reason": "waf_deferred", "kind": "dispatch"}},
        ]
        (led_dir / "task_events.jsonl").write_text(
            "\n".join(_json.dumps(r) for r in rows) + "\n", encoding="utf-8")

        from vulnclaw.core.report_generator import enrich_report

        rd = {
            "vulnerabilities": [],
            "scan_time": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "elapsed_seconds": 60,
        }
        enrich_report(rd)
        ne = ((rd.get("dual_ledger") or {}).get("budget_ledger") or {}).get("schedule_not_executed") or {}
        assert ne.get("schedule_waf_deferred") == 1, (
            f"_dual_ledger window wiring failed: historical event leaked into this round: {ne}")
    finally:
        monkeypatch.delenv("VULNCLAW_LEDGER_DIR", raising=False)
        importlib.reload(tl)