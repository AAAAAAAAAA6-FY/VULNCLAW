#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""赏金平台报告导出 + 提交通道脚手架（goal 步骤④）。

用法: python scripts/bounty_export.py <report.json> [--out DIR]

读报告 JSON -> finding_schema.to_schema_v1_many 规范化 -> 过滤 confirmed/loose
-> hackerone/bugcrowd 两份 Markdown 草稿 -> 检测 h1 CLI / HACKERONE_API_TOKEN。
不自动提交，草稿产出即边界。
"""
from __future__ import annotations

import argparse, json, os, shutil, sys
from datetime import datetime
from pathlib import Path

_SRC = str((Path(__file__).resolve().parent.parent / "src").resolve())
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vulnclaw.core.finding_schema import to_schema_v1_many  # noqa: E402

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_FENCE = "`" * 3


def _conf_num(raw):
    """字符串档位 -> 数值（与 ctf_benchmark.score 同口径）。"""
    s = str(raw or "").strip().lower()
    tiers = {"high": 0.9, "medium": 0.6, "中": 0.6, "low": 0.3, "低": 0.3, "信息": 0.2, "info": 0.2}
    for k, v in tiers.items():
        if s.startswith(k):
            return v
    try:
        return float(raw)
    except (TypeError, ValueError):
        return 0.0


def _is_review_pending(f):
    verdict = str(f.get("verdict") or "")
    ai = str(f.get("ai_verdict") or f.get("ai_review") or "")
    bad = ("待人工复核", "待复核", "已跳过验证", "预算已满")
    return verdict == "pending_review" or any(k in ai for k in bad)


def load_findings(report_path):
    data = json.loads(report_path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        findings = data.get("findings")
        if findings is None:
            findings = data.get("items")  # handoff 格式兼容
        if findings is None:
            findings = data.get("vulnerabilities")  # 正式扫描报告格式
        if findings is None:
            raise SystemExit("报告里没有 findings/items 数组: %s" % report_path)
    elif isinstance(data, list):
        findings = data
    else:
        raise SystemExit("不认识的报告结构: %s" % report_path)
    if not isinstance(findings, list):
        raise SystemExit("findings/items 不是数组: %s" % report_path)
    norm = to_schema_v1_many(findings)
    confirmed, loose, dropped = [], [], 0
    for f in norm:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "").lower()
        if _conf_num(f.get("confidence")) >= 0.8 and not _is_review_pending(f):
            confirmed.append(f)
        elif sev in ("high", "critical"):
            loose.append(f)
        else:
            dropped += 1
    confirmed.sort(key=lambda x: _SEV_ORDER.get(str(x.get("severity") or "").lower(), 9))
    loose.sort(key=lambda x: _SEV_ORDER.get(str(x.get("severity") or "").lower(), 9))
    return confirmed, loose, dropped


def _code_block(text, limit):
    """code fence 行独立构造，绝不进 f-string。"""
    return "\n".join([_FENCE, str(text)[:limit], _FENCE])


def _f_section(f, idx):
    lines = [
        "### [%d] %s" % (idx, f.get("type") or f.get("title") or "未命名发现"),
        "- **严重程度**: %s" % str(f.get("severity") or "info").upper(),
        "- **URL**: %s" % (f.get("url") or "-"),
        "- **参数**: %s" % (f.get("param") or "-"),
    ]
    payload = f.get("payload") or f.get("attack_payload")
    if payload:
        lines.append("- **Payload**:")
        lines.append(_code_block(payload, 500))
    ev = f.get("evidence") or f.get("confirm_evidence") or ""
    if ev:
        lines.append("- **证据**:")
        lines.append(_code_block(ev, 1200))
    repro = f.get("reproduction") or {}
    steps = repro.get("steps") if isinstance(repro, dict) else None
    if steps:
        lines.append("- **复现步骤**:")
        for s in steps[:6]:
            lines.append("  1. %s" % s)
    rec = f.get("recommendation") or f.get("remediation")
    if rec:
        lines.append("- **修复建议**: %s" % str(rec)[:400])
    lines.append("- **source**: %s | finding_id: %s" % (f.get("source") or "engine", f.get("id") or "-"))
    return "\n".join(lines)


def render_markdown(confirmed, loose, meta):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    head = [
        "# 漏洞报告草稿（%s 格式）" % meta["platform"],
        "",
        "- 生成时间: %s" % now,
        "- 目标: %s" % meta["target"],
        "- 来源报告: %s" % meta["report"],
        "- 统计: confirmed=%d loose(高危待复核)=%d" % (len(confirmed), len(loose)),
        "",
    ]
    body = ["## Confirmed（%d 条）" % len(confirmed)]
    body += [_f_section(f, i + 1) for i, f in enumerate(confirmed)] or ["（无）"]
    body.append("")
    body.append("## Loose / 高危待复核（%d 条）" % len(loose))
    body += [_f_section(f, i + 1) for i, f in enumerate(loose)] or ["（无）"]
    return "\n".join(head + body)


def submission_channel():
    h1_cli = shutil.which("h1")
    token = os.environ.get("HACKERONE_API_TOKEN", "")
    lines = ["## 提交通道状态", ""]
    lines.append("- h1 CLI: %s" % (("OK " + h1_cli) if h1_cli else "MISSING（需安装 h1 CLI 或走网页表单）"))
    lines.append("- HACKERONE_API_TOKEN: %s" % ("OK 已配置" if token else "MISSING（导出保持 DRAFT，不自动提交）"))
    if h1_cli and token:
        lines.append("")
        lines.append("提交命令（确认草稿后手工执行）:")
        lines.append(_code_block("h1 report create --file <本草稿路径> --program <PROGRAM_HANDLE>", 200))
    lines.append("")
    lines.append("- bugcrowd 网页表单提交入口: https://bugcrowd.com/submissions （草稿内容粘贴，占位符 <TARGET> / <PAYLOAD> / <EVIDENCE> 已在正文就位）")
    lines.append("")
    lines.append("> 本脚手架只做导出与通道检测；提交动作显式留给人。")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report", type=Path)
    ap.add_argument("--out", type=Path, default=Path("_runtime_cache/bounty"))
    args = ap.parse_args()
    confirmed, loose, dropped = load_findings(args.report)
    data = json.loads(args.report.read_text(encoding="utf-8"))
    meta = {
        "target": (data.get("target") if isinstance(data, dict) else None) or "-",
        "report": str(args.report),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    stem = args.report.stem
    written = []
    for plat in ("hackerone", "bugcrowd"):
        p = args.out / ("%s_%s.md" % (stem, plat))
        p.write_text(render_markdown(confirmed, loose, dict(meta, platform=plat)) + "\n\n" + submission_channel(),
                     encoding="utf-8")
        written.append(str(p))
    print("BOUNTY_EXPORT_OK confirmed=%d loose=%d dropped=%d" % (len(confirmed), len(loose), dropped))
    for w in written:
        print("  wrote: %s" % w)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
