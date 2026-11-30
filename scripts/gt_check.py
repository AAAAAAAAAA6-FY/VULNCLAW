#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Ground-truth acceptance scorer for a finished scan report.

Why this exists:
  A scan report that lists 31 findings tells you nothing about whether the
  scanner actually found the vulnerabilities that are known to exist. This
  script compares a finished report against a hand-verified GT fixture and
  prints Recall plus a noise breakdown, so "did it get better" is a number,
  not a feeling.

GT fixture schema (JSON):
  {
    "target": "http://host",
    "expected": [
      {"id": "A", "type": "<substring of finding type>",
       "url_contains": "<optional>", "param": "<optional>",
       "severity_min": "Medium|High|Low|Info"}
    ],
    "excluded": [ {"id": "C", "type": "...", "reason": "why it is NOT a vuln"} ]
  }

Recall accounting:
  - expected item matched by ANY finding of the report => TP
  - expected item with no match                    => FN (real miss)
  - Recall = TP / (TP + FN); exit code 1 when below --min-recall.

Noise accounting (never mixed into recall):
  - probe-only families (type contains 疑似 / 待确认 / OOB_blind) are counted
    separately; they are lead-generation output, not confirmed findings
  - info-class families (security headers, version/stack disclosure)
  - everything else is listed as "other" for manual triage

Usage (repo root):
    python scripts/gt_check.py --report _runtime_cache/reports/report_x.json \
        --gt scripts/gt/testaspnet.json
    python scripts/gt_check.py ... --json --min-recall 1.0
"""
import sys as _sys

# Layout guard (tests/test_layout_guard.py) forbids __pycache__ in scripts/.
_sys.dont_write_bytecode = True

import argparse  # noqa: E402
import collections  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Last scored payload (used by the CLI's --json-out / --max-noise gates and by
#: scripts/gt_matrix.py when it imports this module). Not a global cache: only
#: the most recent score() call is retained.
_last_payload: dict = {}

_PROBE_MARKERS = ("疑似", "待确认", "发现候选", "blind")
_INFO_MARKERS = (
    "安全头", "security headers", "版本泄露", "技术栈", "x-powered-by",
    "cache-control", "cors", "cookie",
)


def _sev_rank(value) -> int:
    return _SEV_ORDER.get(str(value or "").strip().lower(), 0)


def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _match_one(exp: dict, vulns: list):
    """Return the first finding matching the expectation, else None."""
    type_sub = str(exp.get("type") or "")
    url_sub = str(exp.get("url_contains") or "")
    param = str(exp.get("param") or "")
    want_sev = _sev_rank(exp.get("severity_min")) if exp.get("severity_min") else 0
    for vuln in vulns:
        if type_sub and type_sub not in str(vuln.get("type") or ""):
            continue
        if url_sub and url_sub.lower() not in str(vuln.get("url") or "").lower():
            continue
        if param and param != str(vuln.get("parameter") or ""):
            continue
        if want_sev and _sev_rank(vuln.get("severity")) < want_sev:
            continue
        return vuln
    return None


def _classify(vuln: dict) -> str:
    blob = (str(vuln.get("type") or "") + " " + str(vuln.get("type_name") or "")).lower()
    if any(m in blob for m in _PROBE_MARKERS):
        return "probe"
    if any(m in blob for m in _INFO_MARKERS):
        return "info"
    return "other"


def _noise_bucket(type_name: str) -> str:
    """Collapse volatile suffixes (markers, ids) so the breakdown is readable."""
    name = re.sub(r"\([^)]*\)$", "(…)", str(type_name or ""))
    return name.strip() or "<no type>"


def score(report: dict, gt: dict, min_recall: float = 1.0, as_json: bool = False) -> int:
    vulns = report.get("vulnerabilities") or []
    expected = gt.get("expected") or []

    matched, missing = [], []
    matched_ids = set()
    for exp in expected:
        hit = _match_one(exp, vulns)
        if hit is None:
            missing.append(exp)
            continue
        matched.append((exp, hit))
        matched_ids.add(id(hit))

    tp, fn = len(matched), len(missing)
    recall = 1.0 if not expected else tp / float(tp + fn)

    buckets = collections.Counter()
    for vuln in vulns:
        if id(vuln) in matched_ids:
            continue
        buckets[_classify(vuln)] += 1

    others = collections.Counter()
    for vuln in vulns:
        if id(vuln) in matched_ids:
            continue
        if _classify(vuln) == "other":
            others[_noise_bucket(vuln.get("type"))] += 1

    payload = {
        "target": report.get("target") or gt.get("target") or "",
        "report": os.path.basename(getattr(score, "_report_path", "") or ""),
        "total_findings": len(vulns),
        "expected": len(expected),
        "tp": tp,
        "fn": fn,
        "recall": round(recall, 4),
        "matched": [
            {"id": e.get("id"), "type": e.get("type"),
             "hit_type": h.get("type"), "severity": h.get("severity"),
             "url": h.get("url")}
            for e, h in matched
        ],
        "missing": [{"id": e.get("id"), "type": e.get("type"),
                     "url_contains": e.get("url_contains")} for e in missing],
        "noise": {k: buckets.get(k, 0) for k in ("probe", "info", "other")},
        "other_types": dict(others.most_common(20)),
        "min_recall": min_recall,
    }
    # 2026-11-19：结论出处（工具 vs 自研判据）。召回只回答"有没有找到"，
    # 出处回答"是工具下的还是自研猜的"——两者必须一起看，否则"召回涨了"
    # 可能是自研误报堆出来的。缺失（老报告）就不写字段，不冒充 0。
    _jp = report.get("judge_provenance") if isinstance(report, dict) else None
    if isinstance(_jp, dict) and _jp.get("total"):
        payload["judge_provenance"] = {
            "tool": int(_jp.get("tool") or 0),
            "builtin": int(_jp.get("builtin") or 0),
            "unknown": int(_jp.get("unknown") or 0),
            "tool_share": float(_jp.get("tool_share") or 0.0),
            "by_tool": dict(_jp.get("by_tool") or {}),
        }

    _last_payload["payload"] = payload

    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"target          : {payload['target']}")
        print(f"total findings  : {len(vulns)}")
        print(f"expected (GT)   : {len(expected)}")
        print(f"matched         : {tp}   missing: {fn}   recall: {recall:.1%}")
        for row in payload["matched"]:
            print(f"  [OK] {row['id']} {row['type']} -> {row['hit_type']} ({row['severity']}) @ {row['url']}")
        for row in payload["missing"]:
            print(f"  [MISS] {row['id']} {row['type']} (url~{row['url_contains']})")
        print(f"non-GT findings : probe={payload['noise']['probe']} "
              f"info={payload['noise']['info']} other={payload['noise']['other']}")
        _jpd = payload.get("judge_provenance")
        if _jpd:
            print(f"judge provenance: tool={_jpd['tool']} builtin={_jpd['builtin']} "
                  f"unknown={_jpd['unknown']} tool_share={_jpd['tool_share']:.0%} "
                  f"by_tool={_jpd['by_tool'] or '{}'}")
        if others:
            print("other types:")
            for name, cnt in others.most_common(20):
                print(f"  {cnt:3d} x {name}")

    return 0 if recall >= min_recall else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score a scan report against a GT fixture")
    ap.add_argument("--report", required=True, help="finished report JSON")
    ap.add_argument("--gt", required=True, help="ground-truth fixture JSON")
    ap.add_argument("--min-recall", type=float, default=1.0,
                    help="exit non-zero when recall is below this (default 1.0)")
    ap.add_argument("--max-noise", type=int, default=-1,
                    help="exit 2 when (probe+other) non-GT findings exceed this "
                         "budget; -1 disables the gate (default: disabled)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--json-out", default="",
                    help="also write the scoring payload to this path "
                         "(used by scripts/gt_matrix.py aggregation)")
    args = ap.parse_args(argv)

    report = _load(args.report)
    gt = _load(args.gt)
    score._report_path = args.report
    rc = score(report, gt, min_recall=args.min_recall, as_json=args.json)
    # Noise gate (separate from recall): lead-generation output (疑似/OOB) and
    # unclassified rows are allowed, but only within a budget. Recall says
    # "did we find it"; this says "how much noise came with it".
    payload = _last_payload.get("payload")
    if payload is not None and args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)) or ".", exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
    if payload is not None and args.max_noise >= 0:
        noise_total = int(payload["noise"]["probe"]) + int(payload["noise"]["other"])
        payload["noise_total"] = noise_total
        payload["max_noise"] = int(args.max_noise)
        if noise_total > int(args.max_noise):
            print(f"NOISE GATE FAILED: {noise_total} > --max-noise {args.max_noise}",
                  file=_sys.stderr)
            return 2
        if rc == 0:
            print(f"noise gate ok   : {noise_total} <= --max-noise {args.max_noise}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
