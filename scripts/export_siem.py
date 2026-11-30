#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""export_siem.py — findings SIEM 导出 CLI（csv/jsonl/cef/stix 四格式）。

用法：
  venv/Scripts/python.exe scripts/export_siem.py --report report.json --format jsonl --out out.jsonl

退出码：0=成功；2=输入文件缺失/不可读/不可解析或结构不符。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.core.siem_export import export_cef, export_csv, export_jsonl, export_stix  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="export_siem",
        description="把扫描报告的 vulnerabilities 导出为 SIEM 摄取格式（csv/jsonl/cef/stix）",
    )
    parser.add_argument("--report", required=True, help="扫描报告 JSON（含 vulnerabilities 键）")
    parser.add_argument("--format", required=True, choices=["csv", "jsonl", "cef", "stix"])
    parser.add_argument("--out", required=True, help="导出文件路径")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    report_path = Path(args.report)
    if not report_path.is_file():
        print("[export_siem] ERROR 输入文件缺失: %s" % report_path, file=sys.stderr)
        return 2
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("[export_siem] ERROR 输入不可读/不可解析: %s" % exc, file=sys.stderr)
        return 2
    findings = report.get("vulnerabilities") if isinstance(report, dict) else None
    if not isinstance(findings, list):
        print("[export_siem] ERROR 报告无 vulnerabilities 列表", file=sys.stderr)
        return 2
    if args.format == "csv":
        out = export_csv(findings, args.out)
    elif args.format == "jsonl":
        out = export_jsonl(findings, args.out, source=str(report_path))
    elif args.format == "stix":
        out = export_stix(findings, args.out)
    else:
        out = export_cef(findings, args.out)
    print("[export_siem] rows=%d format=%s out=%s" % (len(findings), args.format, out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
