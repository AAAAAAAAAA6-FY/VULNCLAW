# -*- coding: utf-8 -*-
"""人工误报标记入口（suppress-audit P0 修复，2026-11-22）。

用法：
    python scripts/mark_fp.py --report findings.jsonl --type "XSS反射" --param q
    python scripts/mark_fp.py --report findings.jsonl --type "XSS反射" --all   # 该 type 全部

把报告里的 finding 以 verdict="fp" 回流进 growth 账本；同一 (vuln_type, 归一化参数)
累计 >= min_shadow(2) 条后，下次扫描同签名自动抑制（suppress_findings）。
这就是"标记一次误报，下次不再报"的闭环入口（此前审计：全仓无写 fp 的用户入口）。
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vulnclaw.growth.feedback_ledger import get_feedback_ledger  # noqa: E402


def _load_findings(report: str):
    p = Path(report)
    if not p.exists():
        print(f"报告不存在: {report}")
        return []
    rows = []
    text = p.read_text(encoding="utf-8", errors="replace")
    if p.suffix == ".jsonl" or text.lstrip().startswith("{"):
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    else:
        try:
            data = json.loads(text)
            rows = (data.get("vulnerabilities") or data.get("findings")
                    or (data if isinstance(data, list) else []))
        except json.JSONDecodeError:
            rows = []
    return [r for r in rows if isinstance(r, dict)]


def main() -> int:
    ap = argparse.ArgumentParser(description="人工误报标记：把报告 finding 回流为 fp")
    ap.add_argument("--report", required=True, help="JSONL 或 JSON 报告路径")
    ap.add_argument("--type", required=True, help="vuln_type（finding 的 type 字段）")
    ap.add_argument("--param", default="", help="参数名（可选；缺省匹配该 type 全部）")
    args = ap.parse_args()

    findings = _load_findings(args.report)
    picked = [f for f in findings
              if str(f.get("type") or "") == args.type
              and (not args.param or str(f.get("parameter") or "") == args.param)]
    if not picked:
        print(f"未匹配 finding：type={args.type} param={args.param or '(全部)'}")
        return 1
    ledger = get_feedback_ledger()
    n = 0
    for f in picked:
        # absorb_finding 返回 None（落盘即成功），verdict=fp 为人工标记
        ledger.absorb_finding(f, verdict="fp")
        n += 1
    print(f"已回流 {n} 条 fp（type={args.type}）；同签名累计达 2 条后自动抑制")
    return 0


if __name__ == "__main__":
    sys.exit(main())