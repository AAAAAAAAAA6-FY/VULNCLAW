# -*- coding: utf-8 -*-
"""HCS-3 guards: confirmed actionable list convergence (dedupe + report sections + HTML + partial)."""
from __future__ import annotations

import json

from vulnclaw.ai.orchestration.phases import phases_report as pr
from vulnclaw.core.dedupe import ACTIONABLE_RULE, converge_confirmed_actionable
from vulnclaw.core.report_generator import render_html


def _confirm(url="http://h1.example.com/a", ftype="SQL注入", param="id",
             sev="High", confidence="high", **extra):
    d = {"type": ftype, "url": url, "parameter": param, "method": "GET",
         "severity": sev, "verdict": "confirm", "confidence": confidence,
         "evidence": "SQL syntax error", "payload": "1'", "exploited": True}
    d.update(extra)
    return d


class _Orch:
    _funnel = {"engine_hits": 5, "queued_for_verify": 4, "published": 4,
               "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
    _starved_engine_skips = 0


def _four_confirmed():
    return [
        _confirm(url="http://h1.example.com/p1", sev="High", confidence="high"),
        _confirm(url="http://h1.example.com/p2", sev="Medium", confidence="medium"),
        _confirm(url="http://h1.example.com/p3", sev="Low", confidence="low"),
        _confirm(url="http://h1.example.com/p4", sev="Medium", confidence="medium"),
    ]


def test_converge_sorts_by_severity_and_ranks():
    items = [
        _confirm(url="http://h1.example.com/a", ftype="SQL注入", sev="High"),
        _confirm(url="http://h2.example.com/b", ftype="XSS", sev="Critical"),
        _confirm(url="http://h3.example.com/c", ftype="文件上传", sev="Medium"),
    ]
    out, clusters = converge_confirmed_actionable(items)
    assert [v["severity"] for v in out] == ["Critical", "High", "Medium"]
    assert [v["action_rank"] for v in out] == [1, 2, 3]
    assert clusters == []
    assert ACTIONABLE_RULE["rule"] == "confirmed_actionable_v1"


def test_converge_tiebreak_is_deterministic():
    a = _confirm(url="http://h1.example.com/a", param="id")
    b = _confirm(url="http://h2.example.com/b", param="id")
    out1, _ = converge_confirmed_actionable([b, a])
    out2, _ = converge_confirmed_actionable([a, b])
    assert [v["url"] for v in out1] == [v["url"] for v in out2]
    assert out1[0]["url"] == "http://h1.example.com/a"


def test_converge_folds_same_host_type_param_cluster():
    items = [
        _confirm(url="http://h1.example.com/p2", sev="Medium", confidence="medium"),
        _confirm(url="http://h1.example.com/p1", sev="High", confidence="high"),
        _confirm(url="http://h1.example.com/p3", sev="Low", confidence="low"),
        _confirm(url="http://h1.example.com/p4", sev="Medium", confidence="medium"),
    ]
    out, clusters = converge_confirmed_actionable(items)
    assert len(out) == 1
    rep = out[0]
    assert rep["cluster_count"] == 4
    assert rep["cluster_folded"] is True
    assert len(rep["cluster_members"]) == 4
    assert rep["url"].endswith("/p1")
    assert rep["action_rank"] == 1
    assert len(clusters) == 1 and clusters[0]["count"] == 4
    assert clusters[0]["representative"]["url"].endswith("/p1")
    assert all("action_rank" not in f for f in items)
    assert all("cluster_count" not in f for f in items)


def test_converge_small_cluster_not_folded():
    items = [_confirm(url="http://h1.example.com/p1"), _confirm(url="http://h1.example.com/p2")]
    out, clusters = converge_confirmed_actionable(items)
    assert len(out) == 2
    assert clusters == []
    for it in out:
        assert it["cluster_count"] == 1
        assert it["cluster_folded"] is False
        assert "cluster_members" not in it


def test_converge_dir_discovery_types_share_family():
    items = [_confirm(url="http://h1.example.com" + p, ftype="发现目录: " + p, param="")
             for p in ("/a", "/b", "/c")]
    out, clusters = converge_confirmed_actionable(items)
    assert len(out) == 1
    assert out[0]["cluster_key"] == "h1.example.com|发现目录|"
    assert out[0]["cluster_count"] == 3
    assert len(clusters) == 1


def test_converge_empty_and_non_dict_inputs():
    assert converge_confirmed_actionable([]) == ([], [])
    assert converge_confirmed_actionable([None, "x", 3]) == ([], [])


def _actionable_report():
    return {
        "target": "http://h1.example.com/",
        "total_tasks": 12,
        "processed_tasks": 10,
        "vulnerabilities": _four_confirmed() + [
            {"type": "XSS", "url": "http://h1.example.com/c", "parameter": "q",
             "severity": "Medium", "verdict": "pending_review",
             "ai_verdict": "待人工复核（AI 不可用）", "evidence": "reflected"},
            {"type": "Server 头版本泄露", "url": "http://h1.example.com/b",
             "severity": "Low", "verdict": "suspicious", "evidence": "Server: nginx/1.14"},
        ],
        "pending_review": [],
    }


def test_finalize_sections_exposes_actionable_fields():
    report = _actionable_report()
    original_types = [v["type"] for v in report["vulnerabilities"]]
    out = pr._finalize_report_sections(_Orch(), report)
    assert set(out["sections"].keys()) == {"confirmed", "pending_review", "advisories", "uncovered"}
    assert len(out["sections"]["confirmed"]) == 1
    assert out["confirmed_vulnerabilities"] == out["sections"]["confirmed"]
    assert out["confirmed_raw_count"] == 4
    assert out["actionable_confirmed_count"] == 1
    assert out["actionable_folded_count"] == 3
    assert out["funnel"]["confirmed"] == 4
    assert out["funnel"]["confirmed_actionable"] == 1
    assert out["actionable_rule"]["rule"] == "confirmed_actionable_v1"
    assert {"sort", "cluster_key", "min_cluster"} <= set(out["actionable_rule"])
    assert len(out["actionable_clusters"]) == 1
    assert out["actionable_clusters"][0]["count"] == 4
    assert [v["type"] for v in out["vulnerabilities"]] == original_types
    assert all("action_rank" not in v for v in out["vulnerabilities"])
    rep = out["sections"]["confirmed"][0]
    assert rep["action_rank"] == 1
    assert rep["cluster_count"] == 4
    assert rep["cluster_folded"] is True
    assert len(rep["cluster_members"]) == 4
    sha = rep["evidence_bundle"]["sha256"]
    assert isinstance(sha, str) and len(sha) == 64


def test_finalize_single_confirm_backcompat():
    report = {"vulnerabilities": [_confirm()], "pending_review": []}
    out = pr._finalize_report_sections(_Orch(), report)
    assert len(out["sections"]["confirmed"]) == 1
    assert out["funnel"]["confirmed"] == 1
    assert out["funnel"]["confirmed_actionable"] == 1
    assert out["confirmed_raw_count"] == 1
    assert out["actionable_clusters"] == []


def test_html_renders_actionable_section_and_funnel_actionable():
    out = pr._finalize_report_sections(_Orch(), _actionable_report())
    html = render_html(out, detail="full")
    assert 'id="funnel-line"' in html
    assert "已确认 4（可行动 1）" in html
    assert 'id="actionable-confirmed"' in html
    assert out["sections"]["confirmed"][0]["evidence_bundle"]["sha256"] in html
    assert "http://h1.example.com/p4" in html


def test_html_omits_actionable_section_without_confirmed():
    html = render_html({"target": "t", "vulnerabilities": []}, detail="full")
    assert 'id="actionable-confirmed"' not in html
    assert 'funnel-line' not in html


def _stub_partial(monkeypatch, findings):
    import vulnclaw.runners.scan_runner as sr
    monkeypatch.setattr(sr, "_partial_findings_for_stub", lambda: findings)
    monkeypatch.setattr(sr, "_partial_state",
                        lambda: {"full_landed": False, "last_ts": 0.0,
                                 "target": "127.0.0.1:1", "registered": False})
    return sr


def test_write_partial_snapshot_includes_actionable_sections(tmp_path, monkeypatch):
    findings = [
        _confirm(url="http://127.0.0.1:1/a%d" % i, description="desc-%d" % i)
        for i in range(4)
    ] + [
        {"type": "发现目录: /dir%d" % i, "url": "http://127.0.0.1:1/dir%d" % i,
         "source": "ffuf", "severity": "Info", "confidence": "High",
         "verdict": "suspicious"}
        for i in range(25)
    ]
    sr = _stub_partial(monkeypatch, findings)
    monkeypatch.setattr(sr, "REPORT_DIR", tmp_path)
    ok = sr.write_partial_snapshot("unit_test", force=True)
    assert ok is True
    files = list(tmp_path.glob("report_*_partial.json"))
    assert files
    payload = json.loads(files[0].read_text(encoding="utf-8"))
    assert set(payload["sections"].keys()) == {"confirmed", "pending_review", "advisories", "uncovered"}
    assert len(payload["sections"]["confirmed"]) == 1
    assert payload["confirmed_vulnerabilities"] == payload["sections"]["confirmed"]
    assert payload["confirmed_raw_count"] == 4
    assert payload["funnel"]["confirmed"] == 4
    assert payload["funnel"]["confirmed_actionable"] == 1
    assert payload["actionable_rule"]["rule"] == "confirmed_actionable_v1"
    vulns = payload["vulnerabilities"]
    assert len(vulns) == 5
    dirs = [v for v in vulns if str(v.get("type", "")).startswith("发现目录")]
    assert len(dirs) == 1


def test_partial_snapshot_failsoft_when_finalize_raises(tmp_path, monkeypatch):
    from vulnclaw.ai.orchestration.phases import phases_report as _pr_mod

    def _boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(_pr_mod, "_finalize_report_sections", _boom)
    findings = [_confirm(url="http://127.0.0.1:1/a%d" % i, description="desc-%d" % i)
                for i in range(2)]
    sr = _stub_partial(monkeypatch, findings)
    monkeypatch.setattr(sr, "REPORT_DIR", tmp_path)
    ok = sr.write_partial_snapshot("unit_test", force=True)
    assert ok is True
    files = list(tmp_path.glob("report_*_partial.json"))
    payload = json.loads(files[0].read_text(encoding="utf-8"))
    assert payload.get("vulnerabilities")


def test_partial_snapshot_tail_flush_after_burst(tmp_path, monkeypatch):
    import time
    import vulnclaw.runners.scan_runner as sr
    state = {"full_landed": False, "last_ts": 0.0,
             "target": "127.0.0.1:1", "registered": False}
    monkeypatch.setattr(sr, "_partial_state", lambda: state)
    monkeypatch.setattr(sr, "REPORT_DIR", tmp_path)
    monkeypatch.setattr(sr, "_PARTIAL_SNAPSHOT_MIN_INTERVAL_S", 0.3)
    batch = [_confirm(url="http://127.0.0.1:1/a%d" % i, description="d%d" % i)
             for i in range(2)]
    monkeypatch.setattr(sr, "_partial_findings_for_stub", lambda: batch)
    assert sr.write_partial_snapshot("unit_test", force=True) is True
    batch2 = batch + [_confirm(url="http://127.0.0.1:1/b", description="d9")]
    monkeypatch.setattr(sr, "_partial_findings_for_stub", lambda: batch2)
    assert sr.write_partial_snapshot("finding_landed") is False
    deadline = time.time() + 3.0
    payload = {}
    while time.time() < deadline:
        files = list(tmp_path.glob("report_*_partial.json"))
        if files:
            payload = json.loads(files[0].read_text(encoding="utf-8"))
            if len(payload.get("vulnerabilities") or []) == 3:
                break
        time.sleep(0.05)
    assert len(payload.get("vulnerabilities") or []) == 3
