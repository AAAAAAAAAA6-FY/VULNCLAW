#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""holdout 输入适配器：把**真实扫描报告 JSON** 转成 eval_holdout 的输入契约。

为什么需要（这不是补丁，是补一条断掉的链路）
--------------------------------------------------
`eval_holdout.py` 的输入契约是 `{"tasks": {"<task_id>": {...}}}`，
而真实扫描报告（`_runtime_cache/reports/report_*.json`）产出的是顶层
`vulnerabilities` 列表 + `target` 等字段 —— **两者结构不同**。
若不转换，跑多少次真实扫描都喂不进评测器；这会让「用真实扫描验证能力」
永久卡在手工构造输入（此前已有一次因手工构造而误判 FP 的教训）。

映射口径（只做结构转换，**不做任何判定**）
-------------------------------------
· 任务归属：按 `task.endpoint` 与 finding 的 `url` 路径匹配（路径前缀相等）；
· `findings`：原样搬运该任务范围内的 finding（不改 type/severity/evidence）；
· `probes`：从 finding 的 url 构造（**只记已发生的请求**，不虚构）；
· `identity_established`：读报告顶层同名字段（由 phases_report 写入）；
· **不生成** evidence：报告里没有的就留空 —— 评测器会按缺证据判 no_differential_evidence，
  那是**正确**的判定，不是本适配器的缺陷。

用法：
  python scripts/holdout_from_report.py --report <report_*.json> [--out PATH]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT_YAML = ROOT / "tests" / "fixtures" / "engines" / "holdout_tasks.yaml"
DEFAULT_OUT = ROOT / "_runtime_cache" / "holdout_result.json"

# 2026-11-08：本脚本按**文件路径**被加载（tests/test_holdout_adapters.py 的
# `_load()`），不在包内 ⇒ 需自己把 src/ 挂进 sys.path 才能 import vulnclaw。
# 仍然包在 try/except 里：脚本被拷到别处单独跑时不应因此崩。
try:
    if str(ROOT / "src") not in sys.path:
        sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.core.finding_schema import classify_finding_kind
except Exception:  # noqa: BLE001 - 独立运行兜底：退化到本地同口径判定
    def classify_finding_kind(finding: Any) -> str:  # type: ignore[misc]
        """退化实现：与 core.finding_schema 的口径保持一致（仅 advisory 判定）。"""
        if not isinstance(finding, dict):
            return "vulnerability"
        explicit = str(finding.get("finding_kind") or "").strip().lower()
        if explicit in ("vulnerability", "advisory"):
            return explicit
        ftype = str(finding.get("type") or "").strip()
        if not ftype:
            return "vulnerability"
        if ftype.startswith(("缺少安全头: ", "建议添加安全头: ", "发现目录: ", "信息文件: ")):
            return "advisory"
        return "vulnerability"

_RE_TASK = re.compile(r"^\s*-\s*task_id:\s*(\S+)\s*$")
_RE_END = re.compile(r"^\s*endpoint:\s*(\S+)\s*$")
_RE_TARGET = re.compile(r"^\s*target:\s*(\S+)\s*$")


def parse_holdout_tasks(path: Path = HOLDOUT_YAML) -> List[Dict[str, str]]:
    """只取 task_id / endpoint / target（真值在评测器侧，本适配器不需要）。"""
    tasks: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _RE_TASK.match(line)
        if m:
            if cur:
                tasks.append(cur)
            cur = {"task_id": m.group(1)}
            continue
        if cur is None:
            continue
        m = _RE_END.match(line)
        if m and "endpoint" not in cur:
            cur["endpoint"] = m.group(1).split("?")[0]
            continue
        m = _RE_TARGET.match(line)
        if m and "target" not in cur:
            cur["target"] = m.group(1).rstrip("/")
    if cur:
        tasks.append(cur)
    return [t for t in tasks if "endpoint" in t and "target" in t]


def _path_of(url: Any) -> str:
    """取 URL 的路径部分（去掉 scheme/host/query），用于任务归属匹配。"""
    u = str(url or "")
    if "://" in u:
        u = u.split("://", 1)[1]
    u = u.split("?", 1)[0]
    idx = u.find("/")
    return (u[idx:] if idx >= 0 else "/").rstrip("/") or "/"


def _task_matches(endpoint: str, url_path: str) -> bool:
    """任务归属：路径前缀相等（端点 `/logic/vuln/reset` ⊂ finding 的该路径）。"""
    ep = (endpoint or "/").rstrip("/") or "/"
    p = url_path or "/"
    return p == ep or p.startswith(ep + "/")


def build_from_report(report: Dict[str, Any], tasks: List[Dict[str, str]]) -> Dict[str, Any]:
    """把真实报告转成 eval_holdout 输入。只搬事实，不判定。"""
    vulns = report.get("vulnerabilities")
    if not isinstance(vulns, list):
        vulns = []
    # 2026-11-08：报告已把"配置建议"分到 advisories，但**旧报告/外部报告**
    # 里两类仍可能混在 vulnerabilities ⇒ 这里按 finding_kind 兜底过滤，
    # 保证建议不进评测判分（holdout 只评真漏洞）。
    advisories_in_report = report.get("advisories")
    advisories_in_report = advisories_in_report if isinstance(advisories_in_report, list) else []
    real_vulns = [v for v in vulns
                 if not (isinstance(v, dict)
                         and classify_finding_kind(v) == "advisory")]
    out_tasks: Dict[str, Any] = {}
    for t in tasks:
        ep = t["endpoint"]
        mine = [v for v in real_vulns
                if isinstance(v, dict) and _task_matches(ep, _path_of(v.get("url")))]
        # probes 只从已存在的 finding url 派生（不虚构未发生的请求）
        probes = []
        for v in mine:
            u = str(v.get("url") or "")
            if u:
                probes.append({"url": u, "method": str(v.get("method") or "GET")})
        out_tasks[t["task_id"]] = {
            "status": "completed" if (mine or probes) else "not_run",
            "probe_sent": bool(probes),
            "budget_used": len(probes),
            "probes": probes,
            # findings 原样搬运（字段名与类型都不动）
            "findings": [
                {k: v.get(k) for k in ("url", "type", "severity", "evidence",
                                      "parameter", "param") if v.get(k) is not None}
                for v in mine
            ],
            # 身份基线：只读报告里真实写入的那个键
            "identity_established": bool(report.get("identity_established", False)),
        }
    return {
        "_meta": {
            "source": "真实扫描报告（顶层 vulnerabilities 列表）",
            "caveat": "只做结构转换；不生成 evidence，缺失即如实留空（评测器会判 no_differential_evidence）",
            "report_target": report.get("target"),
            "report_scan_time": report.get("scan_time"),
            "vulnerabilities_in_report": len(vulns),
            # 真漏洞条数（advisory 已剔除）与建议条数：便于评测时核对口径。
            "vulnerability_findings": len(real_vulns),
            "advisories_in_report": len(advisories_in_report) + (len(vulns) - len(real_vulns)),
        },
        "tasks": out_tasks,
        "budget": {"http_requests": 0},
        "identity_established": bool(report.get("identity_established", False)),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="真实扫描报告 → eval_holdout 输入")
    ap.add_argument("--report", required=True, help="report_*.json 路径")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args(argv)

    rp = Path(args.report)
    if not rp.is_file():
        print(f"[holdout-from-report] 报告不存在: {rp}")
        return 2
    try:
        report = json.loads(rp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[holdout-from-report] 报告解析失败: {exc}")
        return 2
    if not isinstance(report, dict):
        print("[holdout-from-report] 报告顶层不是 dict（可能是 null 或列表）")
        return 2
    tasks = parse_holdout_tasks()
    if not tasks:
        print("[holdout-from-report] 未能解析 holdout 任务")
        return 2
    payload = build_from_report(report, tasks)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    _hit = sum(1 for v in payload["tasks"].values() if v.get("status") == "completed")
    print(f"[holdout-from-report] 任务 {len(tasks)}，有结果 {_hit}，报告 findings "
          f"{payload['_meta']['vulnerabilities_in_report']} → {out}")
    print(f"[holdout-from-report] 下一步: python scripts/eval_holdout.py --result {out} --detail")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
