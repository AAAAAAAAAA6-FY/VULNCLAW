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
· 任务归属：host-aware —— finding 的 host 必须与 task.target 的 host 一致，再按
  `task.endpoint` 与 finding 的 `url` 路径前缀匹配。（P2-7 复盘修复：修复前不分宿主，
  8092 的 /static ≈147 条发现泄漏进 8091 侧负例任务，机制见
  _runtime_cache/holdout_eval_result.md §4）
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
    """取 URL 的路径部分（去掉 scheme/host/query），仅用于路径前缀比对。

    注意：路径相等不代表任务归属成立——host 比对由 _host_of/_task_matches 负责。
    """
    u = str(url or "")
    if "://" in u:
        u = u.split("://", 1)[1]
    u = u.split("?", 1)[0]
    idx = u.find("/")
    return (u[idx:] if idx >= 0 else "/").rstrip("/") or "/"


def _host_of(url: Any) -> str:
    """取 URL 的 host（如 127.0.0.1:8091）；无 scheme 时返回空串。

    P2-7 复盘新增：任务归属必须 host-aware——8091 与 8092 是两个独立靶场，
    只按路径匹配会把 A 靶的发现灌进 B 靶的任务（负例 FP 泄漏主因，
    机制见 _runtime_cache/holdout_eval_result.md §4）。
    """
    u = str(url or "").strip().lower()
    if "://" in u:
        u = u.split("://", 1)[1]
    host = u.split("/", 1)[0].split("?", 1)[0].split("@")[-1].strip()
    return host.rstrip(".")


def _path_matches(endpoint: str, url_path: str) -> bool:
    """路径归属：前缀相等（端点 `/logic/vuln/reset` ⊂ finding 的该路径）。

    2026-12-01 根路径语义钉死（fp-gate follow-up，遗留 1）：端点 "/"
    只吃根路径发现。修复前该语义只是表达式形状的**巧合**（ep="/" 时
    `p.startswith(ep + "/")` 恒 False），无任何测试钉住；本行把它变成
    显式规则。venv 探针实证（归档 finding 形态）：旧表达式对 /.env、
    /pom.xml 等深层路径本就返回 False——t08/t40 吃到的 .env/上传发现
    url 形态本就是根路径（"127.0.0.1" 裸主机 / "http://127.0.0.1:8092"），
    实弹负例拦截由引擎侧 G4 泄露取证门完成（fp_gate_report.md §2）。
    本收窄保证**未来**任何深层路径发现（/.env、/upload…）都不会落到
    "/" 任务；其余端点前缀匹配不变（/login 仍吃 /login/xxx）。
    """
    ep = (endpoint or "/").rstrip("/") or "/"
    p = url_path or "/"
    if ep == "/":
        return p == "/"
    return p == ep or p.startswith(ep + "/")


def _task_matches(target: Any, endpoint: str, url_path: str, url_host: str) -> bool:
    """任务归属（host-aware）：宿主一致 + 路径前缀相等。

    url_host 由调用方推断：无 scheme 的 url（相对路径、nuclei 裸主机名
    `127.0.0.1` 等）一律按报告 target 的 host 归属——单靶报告内所有发现
    天然同源于该次扫描的 target，是事实口径不是猜测。url_host 仍为空
    （报告也无 target）时保守放行，与评测器侧 _filter_cross_host_findings
    的剔除口径互补：合并输入里裸主机名无法标定来源时，评测器按跨宿主剔除。
    """
    if not _path_matches(endpoint, url_path):
        return False
    t_host = _host_of(target)
    if not url_host or not t_host:
        return True
    return url_host == t_host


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
    # P2-7 复盘修复：任务归属 host-aware（跨宿主发现不计入该任务；
    # 泄漏机制见 _runtime_cache/holdout_eval_result.md §4）。统计仅供核对口径。
    # no-scheme 发现的 host 按报告 target 推定（单靶报告内发现同源于该次扫描）。
    report_host = _host_of(report.get("target"))
    # 2026-12-01 probe 口径（probe-caliber）：报告顶层 processed_tasks（由
    # phases_report.py 写入，queue_stats.total_processed）是「该靶场确实被扫描
    # 处理过」的唯一信号；缺键/0/非整数一律按 0 处理（保守：不虚构探针事实）。
    try:
        report_processed = int(report.get("processed_tasks") or 0)
    except (TypeError, ValueError):
        report_processed = 0
    host_stats = {"matched_same_host": 0, "cross_host_filtered": 0,
                  "host_inferred_from_report": 0}
    out_tasks: Dict[str, Any] = {}
    for t in tasks:
        ep = t["endpoint"]
        t_host = _host_of(t.get("target"))
        mine: List[Dict[str, Any]] = []
        for v in real_vulns:
            if not isinstance(v, dict):
                continue
            raw_url = str(v.get("url") or "")
            url_path = _path_of(raw_url)
            schemeless = "://" not in raw_url
            if schemeless:
                # 无 scheme 的 url（相对路径 / nuclei 裸主机名 `127.0.0.1` 等）
                # 不是完整 URL：单靶报告内所有发现天然同源于该次扫描的
                # report.target，按报告归属是事实口径，不是猜测。
                url_host = report_host
            else:
                url_host = _host_of(raw_url)
            if not _path_matches(ep, url_path):
                continue
            if schemeless and url_host:
                host_stats["host_inferred_from_report"] += 1
            if url_host and t_host and url_host != t_host:
                host_stats["cross_host_filtered"] += 1
                continue
            host_stats["matched_same_host"] += 1
            mine.append(v)
        # probes 只从已存在的 finding url 派生（不虚构未发生的请求）
        probes = []
        for v in mine:
            u = str(v.get("url") or "")
            if u:
                probes.append({"url": u, "method": str(v.get("method") or "GET")})
        # 2026-12-01 probe 口径修复（probe-caliber）：报告 processed_tasks>0 且报告
        # target 与任务 target 同宿主时，扫描确实处理过该靶场——零 finding 的任务
        # 不得标 not_run/probe_sent=false（那会被评测器归因为 no_probe_sent，
        # 把「扫过但没发现」伪装成「根本没扫」）。归因口径：probe_sent=true +
        # probe_source='report_processed' + budget_used=1（该轮任务的确认/排除面）。
        # 有 finding 的任务保持原路径（budget=探针数=派生事实）；probe_source 只在
        # 报告信号路径写入，评测器（eval_holdout.py 判分零改动）按兼容口径读新字段。
        report_processed_signal = (report_processed > 0
                                   and bool(t_host) and bool(report_host)
                                   and t_host == report_host)
        probe_source: Optional[str] = None
        if not probes and not mine and report_processed_signal:
            probe_source = "report_processed"
        out_tasks[t["task_id"]] = {
            "status": "completed" if (mine or probes or probe_source) else "not_run",
            "probe_sent": bool(probes) or probe_source is not None,
            "budget_used": len(probes) if (mine or probes) else (1 if probe_source else 0),
            **({"probe_source": probe_source} if probe_source else {}),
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
            "host_check_stats": host_stats,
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
