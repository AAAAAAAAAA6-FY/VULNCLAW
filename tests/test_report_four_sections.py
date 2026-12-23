# -*- coding: utf-8 -*-
"""R17e guards: report four sections (confirmed / pending_review / advisories / uncovered).

WorkBuddy R17-5 contract:
  - ``phases_report._generate_report`` (via ``_finalize_report_sections``) produces
    ``sections`` / ``confirmed_vulnerabilities`` / ``funnel`` / ``confirmation_stats``;
  - legacy ``vulnerabilities`` list is kept untouched (compat);
  - every confirmed finding carries ``evidence_bundle``;
  - every pending entry carries ``missing_checks``;
  - HTML first screen shows the confirmed count + one-line funnel;
  - uncovered surfaces render as a table only when rows exist.
"""
from __future__ import annotations

from vulnclaw.ai.orchestration.phases import phases_report as pr
from vulnclaw.core.report_generator import render_html


# Exact member of finding_schema.ADVISORY_TYPES ("缺安全头" is NOT an advisory type).
ADVISORY_TYPE = "Server 头版本泄露"


def _confirm_finding():
    return {"type": "SQL注入", "url": "http://fixture.local/a", "parameter": "id",
            "severity": "High", "verdict": "confirm", "evidence": "SQL syntax error",
            "payload": "1'", "exploited": True}


def _advisory_finding():
    return {"type": ADVISORY_TYPE, "url": "http://fixture.local/b", "severity": "Low",
            "verdict": "suspicious", "evidence": "Server: nginx/1.14"}


def _pending_finding():
    return {"type": "XSS", "url": "http://fixture.local/c", "parameter": "q",
            "severity": "Medium", "verdict": "pending_review",
            "ai_verdict": "待人工复核（AI 不可用）", "evidence": "reflected"}


def _report(vulns, pending=None, uncovered=None):
    return {
        "target": "http://fixture.local/",
        "total_tasks": 12,
        "processed_tasks": 10,
        "vulnerabilities": list(vulns),
        "pending_review": list(pending or []),
        "unreachable_business_surfaces": uncovered or {},
        "ai_token_ledger": {"calls": 7},
    }


class _Orch:
    _funnel = {"engine_hits": 3, "queued_for_verify": 2, "published": 3,
               "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
    _starved_engine_skips = 0


def test_four_sections_keys_present():
    out = pr._finalize_report_sections(_Orch(), _report([_confirm_finding()]))
    assert set(out["sections"].keys()) == {
        "confirmed", "pending_review", "advisories", "uncovered"}
    assert out["confirmed_vulnerabilities"] == out["sections"]["confirmed"]
    assert {"tasks_generated", "tasks_executed", "engine_hits", "queued_verify",
            "confirmed", "pending", "dropped_top", "skipped_top"} <= set(out["funnel"].keys())
    assert {"safe_verify_executed", "ai_calls", "ai_dissent",
            "by_family"} <= set(out["confirmation_stats"].keys())


def test_confirm_finding_lands_in_confirmed_with_bundle():
    out = pr._finalize_report_sections(_Orch(), _report([_confirm_finding()]))
    assert len(out["sections"]["confirmed"]) == 1
    assert out["funnel"]["confirmed"] == 1
    bundle = out["sections"]["confirmed"][0].get("evidence_bundle")
    assert isinstance(bundle, dict) and bundle.get("sha256")


def test_advisory_not_in_confirmed_but_in_advisories():
    out = pr._finalize_report_sections(_Orch(), _report([_advisory_finding()]))
    assert out["sections"]["confirmed"] == []
    assert [v["type"] for v in out["sections"]["advisories"]] == [ADVISORY_TYPE]


def test_pending_entries_get_missing_checks():
    pending = [{"kind": "finding", "reason": "verify_unconfirmed",
                "finding": {"type": "XSS", "url": "http://fixture.local/c"}}]
    out = pr._finalize_report_sections(_Orch(), _report([_pending_finding()], pending=pending))
    rows = out["sections"]["pending_review"]
    assert rows and all(isinstance(r.get("missing_checks"), list) for r in rows)
    assert any(r.get("missing_checks") for r in rows)
    assert out["funnel"]["pending"] == len(rows)


def test_uncovered_rows_from_unreachable_surfaces():
    uncovered = {"auth_gated": [{"endpoint": "GET http://fixture.local/admin",
                                 "status": 401, "url": "http://fixture.local/admin"}],
                 "rate_limited": [], "server_error": [], "no_response": []}
    out = pr._finalize_report_sections(_Orch(), _report([], uncovered=uncovered))
    rows = out["sections"]["uncovered"]
    assert rows and rows[0]["reason"] == "auth_gated" and rows[0]["status"] == 401


def test_vulnerabilities_list_order_untouched():
    vulns = [_confirm_finding(), _advisory_finding()]
    out = pr._finalize_report_sections(_Orch(), _report(vulns))
    assert [v["type"] for v in out["vulnerabilities"]] == [v["type"] for v in vulns]


def test_funnel_mirrors_runtime_counters():
    out = pr._finalize_report_sections(_Orch(), _report([_confirm_finding()]))
    assert out["funnel"]["engine_hits"] == _Orch._funnel["engine_hits"]
    assert out["funnel"]["queued_verify"] == _Orch._funnel["queued_for_verify"]
    assert out["funnel"]["tasks_generated"] == 12
    assert out["funnel"]["tasks_executed"] == 10


def test_html_first_screen_shows_confirmed_and_funnel():
    out = pr._finalize_report_sections(_Orch(), _report([_confirm_finding()]))
    html = render_html(out, detail="full")
    assert 'id="funnel-line"' in html
    assert "已确认" in html


def test_html_uncovered_rendered_only_with_rows():
    uncovered = {"auth_gated": [{"endpoint": "GET http://fixture.local/admin",
                                 "status": 401}], "rate_limited": [],
                 "server_error": [], "no_response": []}
    out = pr._finalize_report_sections(_Orch(), _report([], uncovered=uncovered))
    html = render_html(out, detail="full")
    assert 'id="uncovered"' in html
    empty = render_html({"target": "t", "vulnerabilities": []}, detail="full")
    assert 'id="uncovered"' not in empty
    assert 'funnel-line' not in empty
