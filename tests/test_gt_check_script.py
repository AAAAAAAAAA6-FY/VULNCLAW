# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""Guards for scripts/gt_check.py -- the ground-truth acceptance scorer.

Why this exists:
  scripts/gt_check.py is the number behind "did the scanner find the real
  vulnerabilities". If it silently scores everything as matched (or crashes on
  a report without the GT type), every acceptance claim becomes fiction. These
  tests pin the two failure modes: miss detection and no-false-match.
"""
import json
import os
import sys

import pytest

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_REPO_ROOT, "scripts"))

import gt_check  # noqa: E402


def _report(*vulns):
    return {"target": "http://t.local", "vulnerabilities": list(vulns)}


def test_payload_carries_judge_provenance_when_present(capsys):
    """验收口径要能回答「这些结论是工具下的还是自研猜的」——召回单独看会误导。"""
    rep = _report(_vuln("存储型XSS"))
    rep["judge_provenance"] = {"total": 4, "tool": 3, "builtin": 1, "unknown": 0,
                               "tool_share": 0.75, "by_tool": {"nuclei": 3}}
    gt_check.score(rep, _GT, min_recall=0.0, as_json=True)
    payload = gt_check._last_payload["payload"]
    jp = payload["judge_provenance"]
    assert (jp["tool"], jp["builtin"], jp["tool_share"]) == (3, 1, 0.75), jp
    assert jp["by_tool"] == {"nuclei": 3}


def test_payload_omits_judge_provenance_when_absent():
    """老报告没有该字段 ⇒ 不得凭空写入 0（会把「没统计」读成「全是自研」）。"""
    gt_check.score(_report(_vuln("存储型XSS")), _GT, min_recall=0.0, as_json=True)
    assert "judge_provenance" not in gt_check._last_payload["payload"]


def _vuln(type_name, severity="High", url="http://t.local/a", param="p"):
    return {"type": type_name, "severity": severity, "url": url, "parameter": param}


_GT = {
    "target": "http://t.local",
    "expected": [
        {"id": "A", "type": "存储型XSS", "url_contains": "Comments.aspx", "param": "tbComment"},
        {"id": "B", "type": "认证绕过(表单SQL注入)", "url_contains": "login.aspx", "param": "tbUsername",
         "severity_min": "High"},
    ],
}


def test_recall_is_zero_when_gt_types_are_absent(capsys):
    rc = gt_check.score(_report(_vuln("安全头缺失", "Low")), _GT, min_recall=1.0)
    out = capsys.readouterr().out
    assert rc == 1, "missing every expected finding must fail the gate"
    assert "recall: 0.0%" in out


def test_partial_recall_reports_the_real_miss(capsys):
    rep = _report(
        _vuln("存储型XSS(表单POST回写)", "High", "http://t.local/Comments.aspx?id=0", "tbComment"),
        _vuln("XSS-疑似(基础script标签)", "Low"),
    )
    rc = gt_check.score(rep, _GT, min_recall=1.0)
    out = capsys.readouterr().out
    assert rc == 1
    assert "recall: 50.0%" in out
    assert "[MISS] B" in out


def test_full_recall_passes_and_counts_probe_noise():
    rep = _report(
        _vuln("存储型XSS(表单POST回写)", "High", "http://t.local/Comments.aspx?id=0", "tbComment"),
        _vuln("认证绕过(表单SQL注入)", "High", "http://t.local/login.aspx", "tbUsername"),
        _vuln("XSS-疑似(基础script标签)", "Low"),
        _vuln("SSRF-OOB盲打待确认(DNS/HTTP外带)", "Medium"),
    )
    summary = {}
    rc = gt_check.score(rep, _GT, min_recall=1.0, as_json=True)
    assert rc == 0
    # as_json prints to stdout; recompute the counters the same way the script does
    summary["probe"] = sum(1 for v in rep["vulnerabilities"] if gt_check._classify(v) == "probe")
    assert summary["probe"] == 2, "probe-family findings must be counted separately, not as GT hits"


def test_severity_min_is_enforced():
    """A Low finding must not satisfy a High expectation."""
    rep = _report(_vuln("认证绕过(表单SQL注入)", "Low", "http://t.local/login.aspx", "tbUsername"))
    hit = gt_check._match_one(_GT["expected"][1], rep["vulnerabilities"])
    assert hit is None
