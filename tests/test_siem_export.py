# -*- coding: utf-8 -*-
"""守卫：SIEM 导出旁路出口（scripts/export_siem.py + core/siem_export.py）。

覆盖：CSV 列对齐 SCHEMA_MAP、行数一致；JSONL 逐行可解析 + export_meta +
round-trip；CEF 结构与 severity 映射；judged_by 原样透传；空 findings 合法
空产物；evidence 截断 500；缺字段容错；STIX bundle 结构 +
stix2.parse 回读；CLI stix smoke。
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from vulnclaw.core.siem_export import (  # noqa: E402
    EVIDENCE_MAX,
    SCHEMA_MAP,
    export_cef,
    export_csv,
    export_jsonl,
    export_stix,
)

FINDINGS = [
    {"finding_id": "f1-0123456789abcdef", "url": "http://t/a", "type": "SQLi",
     "severity": "High", "confidence": "high", "status": "verified",
     "parameter": "id", "judged_by": "tool:nuclei", "evidence": "E" * 600},
    {"url": "http://t/b", "type": "XSS", "severity": "Medium",
     "judged_by": "builtin:web_xss_engines", "evidence": "<script>1</script>"},
]


def _jsonl_lines(path: Path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def test_csv_header_and_rows(tmp_path):
    out = export_csv(FINDINGS, tmp_path / "o.csv")
    with open(out, encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == list(SCHEMA_MAP.values())
    assert len(rows) - 1 == len(FINDINGS)


def test_csv_evidence_truncated_and_missing_fields_blank(tmp_path):
    out = export_csv(FINDINGS, tmp_path / "o.csv")
    with open(out, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows[0]["evidence"]) == EVIDENCE_MAX
    assert rows[0]["judged_by"] == "tool:nuclei"  # 原样透传
    assert rows[1]["finding_id"] == ""  # 缺字段兜底空串
    assert rows[1]["confidence"] == ""


def test_jsonl_lines_parseable_with_meta(tmp_path):
    out = export_jsonl(FINDINGS, tmp_path / "o.jsonl", source="r.json")
    lines = _jsonl_lines(out)
    assert len(lines) == 2
    assert lines[0]["export_meta"]["row"] == 1
    assert lines[1]["export_meta"]["source"] == "r.json"
    assert lines[0]["export_meta"]["exported_at"]


def test_jsonl_roundtrip_keys(tmp_path):
    out = export_jsonl(FINDINGS, tmp_path / "o.jsonl")
    lines = _jsonl_lines(out)
    for src, line in zip(FINDINGS, lines):
        assert set(src.keys()) <= set(line.keys())


def test_cef_structure_and_severity_mapping(tmp_path):
    out = export_cef(FINDINGS, tmp_path / "o.cef")
    rows = out.read_text(encoding="utf-8").splitlines()
    assert rows[0].startswith("CEF:0|")
    assert len(rows[0].split("|")) >= 8
    assert rows[0].split("|")[6] == "9"  # High -> 9
    assert rows[1].split("|")[6] == "5"  # Medium -> 5
    assert "judged_by" in rows[0]


def test_empty_findings_valid_artifacts(tmp_path):
    c = export_csv([], tmp_path / "c.csv")
    j = export_jsonl([], tmp_path / "j.jsonl")
    e = export_cef([], tmp_path / "e.cef")
    with open(c, encoding="utf-8", newline="") as fh:
        assert len(list(csv.reader(fh))) == 1  # 仅表头
    assert j.read_text(encoding="utf-8") == ""
    assert e.read_text(encoding="utf-8") == ""


def test_cli_jsonl_smoke(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"vulnerabilities": FINDINGS}), encoding="utf-8")
    out = tmp_path / "o.jsonl"
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "export_siem.py"),
         "--report", str(report), "--format", "jsonl", "--out", str(out)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(REPO_ROOT), timeout=120, stdin=subprocess.DEVNULL)
    assert proc.returncode == 0, proc.stderr[:400]
    assert _jsonl_lines(out)[0]["type"] == "SQLi"


def test_cli_missing_report_exit_2(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "export_siem.py"),
         "--report", str(tmp_path / "nope.json"), "--format", "csv", "--out", str(tmp_path / "o.csv")],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(REPO_ROOT), timeout=120, stdin=subprocess.DEVNULL)
    assert proc.returncode == 2


def test_stix_bundle_structure_and_labels(tmp_path):
    pytest.importorskip("stix2")
    out = export_stix(FINDINGS, tmp_path / "o.stix.json")
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == len(FINDINGS)
    for obj, src in zip(bundle["objects"], FINDINGS):
        assert obj["type"] == "indicator"
        assert obj["pattern"].startswith("[network-traffic:dst_ref.value = '")
        assert obj["pattern_type"] == "stix"
        assert obj["labels"] == [src["type"], src["severity"]]
        assert obj["x_judged_by"] == src["judged_by"]
        assert obj["description"] == src["evidence"][:EVIDENCE_MAX]


def test_stix_pattern_url_plus_parameter_mapping(tmp_path):
    pytest.importorskip("stix2")
    out = export_stix(FINDINGS, tmp_path / "o.stix.json")
    objects = json.loads(out.read_text(encoding="utf-8"))["objects"]
    # url+parameter 组成一个值；无 parameter 时仅 url（stix2 校验器实测接受的语法）
    assert objects[0]["pattern"] == "[network-traffic:dst_ref.value = 'http://t/a?id']"
    assert objects[1]["pattern"] == "[network-traffic:dst_ref.value = 'http://t/b']"


def test_stix_parse_roundtrip_with_stix2(tmp_path):
    stix2 = pytest.importorskip("stix2")
    out = export_stix(FINDINGS, tmp_path / "o.stix.json")
    parsed = stix2.parse(out.read_text(encoding="utf-8"), allow_custom=True)
    assert len(parsed.objects) == len(FINDINGS)
    assert all(obj.type == "indicator" for obj in parsed.objects)
    assert getattr(parsed.objects[0], "x_judged_by") == "tool:nuclei"


def test_cli_stix_smoke(tmp_path):
    pytest.importorskip("stix2")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"vulnerabilities": FINDINGS}), encoding="utf-8")
    out = tmp_path / "o.stix.json"
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "export_siem.py"),
         "--report", str(report), "--format", "stix", "--out", str(out)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(REPO_ROOT), timeout=120, stdin=subprocess.DEVNULL)
    assert proc.returncode == 0, proc.stderr[:400]
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == len(FINDINGS)
