# -*- coding: utf-8 -*-
"""R17e guards: funnel accounting identity.

WorkBuddy R17-5: ``engine_hits`` was permanently 0 (the bump never fired). Now
``_add_finding`` bumps it once per call and every terminal path bumps exactly
one counter, so the identity holds:

    engine_hits == published + dedup_dropped + sum(dropped)

The report ``funnel`` block must mirror the runtime counters.
"""
from __future__ import annotations

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator


def _stub_orch():
    o = object.__new__(V100Orchestrator)
    o.findings = []
    o._finding_keys = set()
    o._seen_ut = set()
    o._ledger_appended = {}
    o._bandit = None
    o._checkpoint = None
    return o


def _finding(n=1, param="id"):
    return {"type": "SQL注入", "url": "http://fixture.local/f%d" % n, "parameter": param,
            "severity": "High", "payload": "1'", "evidence": "SQL syntax error"}


def _identity(f):
    return int(f.get("engine_hits", 0)) == (int(f.get("published", 0))
                                            + int(f.get("dedup_dropped", 0))
                                            + sum((f.get("dropped") or {}).values()))


def test_engine_hits_bumped_and_identity_holds_on_publish():
    o = _stub_orch()
    o._add_finding(_finding(1))
    f = o._funnel
    assert f["engine_hits"] == 1 and f["published"] == 1, f
    assert _identity(f), f


def test_evidence_identical_dedup_counts_into_identity():
    o = _stub_orch()
    a = _finding(2)
    o._add_finding(a)
    o._add_finding(dict(a))
    f = o._funnel
    assert f["engine_hits"] == 2 and f["published"] == 1, f
    assert f["dedup_dropped"] == 1, f
    assert _identity(f), f


def test_dedup_key_drop_counts_into_identity():
    o = _stub_orch()
    a = _finding(3, param="q")
    b = dict(_finding(3, param="q"))
    b["evidence"] = "different evidence text entirely"
    o._add_finding(a)
    o._add_finding(b)
    f = o._funnel
    assert f["engine_hits"] == 2 and f["published"] == 1, f
    assert f["dropped"].get("dedup_key") == 1, f
    assert _identity(f), f


def test_report_funnel_mirrors_runtime_funnel():
    from vulnclaw.ai.orchestration.phases import phases_report as pr

    class _O:
        _funnel = {"engine_hits": 7, "queued_for_verify": 4, "published": 5,
                   "dedup_dropped": 1, "stream_verified": 0,
                   "dropped": {"negative_endpoint": 1}}
        _starved_engine_skips = 2

    report = {"vulnerabilities": [], "pending_review": [],
              "total_tasks": 9, "processed_tasks": 8}
    out = pr._finalize_report_sections(_O(), report)
    fun = out["funnel"]
    assert fun["engine_hits"] == 7 and fun["queued_verify"] == 4, fun
    assert fun["dropped_top"][0] == {"reason": "negative_endpoint", "count": 1}
    assert fun["skipped_top"] == [{"reason": "engine_starved", "count": 2}]
