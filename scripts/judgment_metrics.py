#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""判断力度量：5 个指标（2026-10-17，依据 Opus 咨询定稿口径）。

WHY：finding 数量是产出量指标，不能区分"噪音多"和"信号强"。本脚本只算
判断力指标，全部可从已有产物离线重算（不跑扫描、不发请求）。

指标（公式与行业基线见各函数 docstring）：
  1. Confirm Precision     人工确认真漏洞 / 总 finding
  2. Severity Recall       检出高危 / 靶场预置高危（需 --expected）
  3. Evidence Completeness 含完整最小证据集 / 总 finding
  4. FP Concentration      Top-3 规则触发数 / 总 finding
  5. Severity Drift        人工改级数 / 复核总数（需 adjudications.jsonl）

用法（仓库根目录）：
  python scripts/judgment_metrics.py                    # 读 reports_archive.zip
  python scripts/judgment_metrics.py --json             # 机器可读
  python scripts/judgment_metrics.py --report PATH      # 单个报告
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys
import zipfile
from typing import Any, Dict, List

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "src"))

REPORTS = os.path.join(_ROOT, "_runtime_cache", "reports")
ARCHIVE = os.path.join(REPORTS, "reports_archive.zip")
ADJUDICATIONS = os.path.join(_ROOT, "_runtime_cache", "audit", "adjudications.jsonl")

CRIT_HIGH = ("critical", "high")


def _norm_sev(v: Any) -> str:
    s = str(v or "").strip().lower()
    return s if s in ("critical", "high", "medium", "low", "info") else "info"


def load_findings(report_path: str = "") -> List[Dict[str, Any]]:
    """从单个报告或归档 zip 读出全部 vulnerabilities（去重前缀副本）。"""
    out: List[Dict[str, Any]] = []
    if report_path:
        with open(report_path, "r", encoding="utf-8", errors="replace") as fh:
            d = json.load(fh)
        return list(d.get("vulnerabilities") or [])
    if not os.path.isfile(ARCHIVE):
        return out
    with zipfile.ZipFile(ARCHIVE) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            if name.split("_")[0].isdigit():
                continue  # 时间戳前缀副本，跳过
            try:
                d = json.loads(zf.read(name).decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001 - [parse_toler] zip 内单个 JSON 坏了只跳过该成员
                continue
            # 与 scripts/detect_regression.py 同源：归档里实测存在内容是 JSON `null`
            # 的成员（报告写入被截断），`d.get` 会抛 AttributeError 打断整条统计。
            if not isinstance(d, dict):
                continue
            out.extend(list(d.get("vulnerabilities") or []))
    return out


def confirm_precision(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """CP = 人工确认为真 / 总 finding。

    基线：成熟商业扫描器在已知靶场 15-40%，企业真实环境 5-15%。
    注意：这里用 verdict==confirm 作为"人工确认"的**代理**；真正的 CP 必须用
    裁决队列的最终 verdict（adjudications.jsonl），否则是自评。
    """
    total = len(findings)
    confirmed = sum(1 for f in findings if str(f.get("verdict") or "") == "confirm")
    return {
        "value": round(confirmed / total, 4) if total else None,
        "numerator": confirmed,
        "denominator": total,
        "baseline": "靶场 15-40% / 企业 5-15%",
        "caveat": "用 verdict=confirm 代理人工确认；严格口径需读 adjudications.jsonl",
    }


def evidence_completeness(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """ECR = 含完整最小证据集的 finding / 总数。

    可重建 = 裁决层 build_evidence_package 的 reconstructable
    （CRITICAL_RECONSTRUCTABILITY_FIELDS = url + type + observed_evidence 齐全）。
    其余字段（含类型专属项）不否定可重建性，单独进 gap 分布供采集侧修。

    WHY 不再自己拼字段集：本脚本原先"关键 3 项 + 两个类型专属项"算完整，
    实测 n=564 得 82.98%，而裁决层权威 reconstructable 是 99.65% —— 同一个
    概念两套答案，且脚本这版既不是"全 9 项齐全"(0.00%) 也不是裁决层口径。
    ECR 必须就是裁决层的 reconstructable，否则"用分数看回归"是假的。

    基线：可被独立复核要求 >= 90%。
    """
    complete = 0
    gap = collections.Counter()
    # 2026-10-18: ECR 直接取裁决层结论，本脚本不再自带任何一套字段集/类型判据。
    # WHY（实测 n=564，三套口径三个答案）：
    #   · 脚本自造"关键 3 项 + 两个类型专属项" ⇒ 82.98%
    #   · 全 9 项适用集齐全                    ⇒ 0.00%
    #   · 裁决层 reconstructable（CRITICAL 3 项）⇒ 99.65%  ← 权威
    # 前两者都不是裁决层口径，却都叫"证据完整率"。ECR 必须是裁决层的
    # reconstructable，否则用这个分数看回归是假的。
    # 代价（显式接受）：评测脚本与核心判据强耦合，核心改判据后历史分数不可比。
    try:
        from vulnclaw.core.adjudication import build_evidence_package
    except Exception:  # 评测脚本不得因核心不可导入而崩  # noqa: BLE001 - [default_val] 可选依赖缺失时置 None（能力关闭）
        build_evidence_package = None

    for f in findings:
        if build_evidence_package is not None:
            pkg = build_evidence_package(f)
            if pkg.get("reconstructable"):
                complete += 1
            # 采集侧待办：类型适用集里的缺口（不影响可重建性，但复核者要能补）
            for k in (pkg.get("missing") or []):
                gap[k] += 1
        else:  # 核心不可导入时退化为最保守的本地口径
            ok = all(str(f.get(k) or "") for k in ("url", "type", "observed_evidence"))
            complete += 1 if ok else 0
            for k in ("url", "type", "observed_evidence"):
                if not str(f.get(k) or ""):
                    gap[k] += 1
    total = len(findings)
    return {
        "value": round(complete / total, 4) if total else None,
        "numerator": complete,
        "denominator": total,
        "gap_top": dict(gap.most_common(8)),
        "baseline": ">= 90%",
        "note": "value=裁决层 reconstructable；gap_top=采集侧待补字段（不影响可重建）",
    }


def fp_concentration(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """FPCI = Top-3 规则触发数 / 总 finding。

    诊断用：> 0.6 说明噪音集中在少数规则（可快速修）；
    < 0.3 说明是系统性问题。健康基线 < 0.4。
    """
    total = len(findings)
    c = collections.Counter(str(f.get("type") or "unknown") for f in findings)
    top3 = sum(n for _, n in c.most_common(3))
    return {
        "value": round(top3 / total, 4) if total else None,
        "top3": c.most_common(3),
        "denominator": total,
        "baseline": "< 0.4",
    }


def severity_distribution(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """severity 分布 + Info 占比（Opus 指出的"用 Info 灌水"诊断）。"""
    c = collections.Counter(_norm_sev(f.get("severity")) for f in findings)
    total = len(findings)
    info = c.get("info", 0)
    ch = sum(c.get(k, 0) for k in CRIT_HIGH)
    return {
        "counts": dict(c),
        "info_ratio": round(info / total, 4) if total else None,
        "crit_high_ratio": round(ch / total, 4) if total else None,
        "crit_high_count": ch,
        "denominator": total,
        "baseline": "Info 占比健康值待定；Crit+High 成熟扫描器通常 5-15%",
    }


def severity_drift() -> Dict[str, Any]:
    """SDR = 人工改级数 / 复核总数（需 adjudications.jsonl）。

    基线 < 20%；> 40% 说明分级逻辑要重写而非微调。
    """
    if not os.path.isfile(ADJUDICATIONS):
        return {"value": None, "reason": "adjudications.jsonl 不存在（尚无人工复核记录）",
                "baseline": "< 20%"}
    rows = []
    try:
        with open(ADJUDICATIONS, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ln = ln.strip()
                if ln:
                    try:
                        rows.append(json.loads(ln))
                    except Exception:  # noqa: BLE001 - [parse_toler] 单行 JSONL 坏了只跳过该行
                        pass
    except Exception:  # noqa: BLE001 - [best_effort] 指标文件读失败即视为无数据，不中断统计
        pass
    changed = sum(1 for r in rows if str(r.get("severity_changed") or "") in ("true", "1"))
    return {"value": round(changed / len(rows), 4) if rows else None,
            "numerator": changed, "denominator": len(rows), "baseline": "< 20%"}


def build(report_path: str = "") -> Dict[str, Any]:
    findings = load_findings(report_path)
    return {
        "source": report_path or ARCHIVE,
        "findings": len(findings),
        "1_confirm_precision": confirm_precision(findings),
        "2_evidence_completeness": evidence_completeness(findings),
        "3_fp_concentration": fp_concentration(findings),
        "4_severity_distribution": severity_distribution(findings),
        "5_severity_drift": severity_drift(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report", default="", help="单个报告 JSON 路径（缺省读归档 zip）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    res = build(a.report)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    print(f"数据源: {res['source']}")
    print(f"finding 总数: {res['findings']}")
    print()
    cp = res["1_confirm_precision"]
    print(f"[1] Confirm Precision   = {cp['value']}  ({cp['numerator']}/{cp['denominator']})  基线 {cp['baseline']}")
    ec = res["2_evidence_completeness"]
    print(f"[2] Evidence Complete   = {ec['value']}  ({ec['numerator']}/{ec['denominator']})  基线 {ec['baseline']}")
    print(f"    缺失 Top: {ec['missing_top']}")
    fp = res["3_fp_concentration"]
    print(f"[3] FP Concentration    = {fp['value']}  Top3 {fp['top3']}  基线 {fp['baseline']}")
    sd = res["4_severity_distribution"]
    print(f"[4] Severity 分布       = {sd['counts']}")
    print(f"    Info 占比 {sd['info_ratio']} | Crit+High {sd['crit_high_ratio']} ({sd['crit_high_count']})")
    dr = res["5_severity_drift"]
    print(f"[5] Severity Drift      = {dr['value']}  {dr.get('reason', '')}  基线 {dr['baseline']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
