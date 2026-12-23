# -*- coding: utf-8 -*-
"""R17e guards: evidence_bundle schema on confirmed findings.

``core.confirmation.build_evidence_bundle`` produces a reproducible evidence
package (request / payload / evidence / checks / verdict / sha256). Every
confirmed finding must carry one, and render_html must surface it.
"""
from __future__ import annotations

from vulnclaw.ai.orchestration.phases import phases_report as pr
from vulnclaw.core.confirmation import build_evidence_bundle


REQUIRED_KEYS = {"url", "parameter", "payload", "evidence", "curl_command",
                 "checks", "verdict", "sha256"}


def _confirm_finding():
    return {"type": "SQL注入", "url": "http://fixture.local/a", "parameter": "id",
            "method": "GET", "severity": "High", "verdict": "confirm",
            "evidence": "SQL syntax error", "payload": "1'", "exploited": True}


class _O:
    _funnel = {}
    _starved_engine_skips = 0


def test_bundle_schema_keys_and_sha256():
    b = build_evidence_bundle(_confirm_finding())
    assert REQUIRED_KEYS <= set(b.keys())
    assert isinstance(b["checks"], dict) and b["checks"].get("exploited") is True
    assert b["verdict"] == "confirm"
    assert len(b["sha256"]) == 64


def test_bundle_sha256_is_deterministic():
    a = build_evidence_bundle(_confirm_finding())
    c = build_evidence_bundle(dict(_confirm_finding()))
    assert a["sha256"] == c["sha256"]


def test_confirmed_findings_carry_bundle_in_report():
    out = pr._finalize_report_sections(_O(), {"vulnerabilities": [_confirm_finding()],
                                              "pending_review": []})
    conf = out["confirmed_vulnerabilities"]
    assert len(conf) == 1
    b = conf[0].get("evidence_bundle")
    assert isinstance(b, dict) and b.get("sha256")
    assert REQUIRED_KEYS <= set(b.keys())


def test_unconfirmed_findings_do_not_carry_bundle():
    finding = dict(_confirm_finding())
    finding["verdict"] = "pending_review"
    out = pr._finalize_report_sections(_O(), {"vulnerabilities": [finding],
                                              "pending_review": []})
    assert out["confirmed_vulnerabilities"] == []
    assert "evidence_bundle" not in out["vulnerabilities"][0]


def test_bundle_rendered_in_html_details():
    from vulnclaw.core.report_generator import render_html

    out = pr._finalize_report_sections(_O(), {"vulnerabilities": [_confirm_finding()],
                                              "pending_review": []})
    html = render_html(out, detail="full")
    assert "evidence_bundle" in html
    assert out["confirmed_vulnerabilities"][0]["evidence_bundle"]["sha256"] in html
