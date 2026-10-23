#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""J.2 失败根因 / 稳定性统计（只读报告，不重扫）。

任务清单 v2 组 J：评审关注「LLM 调用失败率/Tool 失败率」但无量化。本脚本读取最新
扫描报告（兼容 list 或 {"findings":[...]} 两种形态），输出：
  1. finding 总量与按 severity 分布；
  2. 按 type 的 Top 分布（定位重复/集中面）；
  3. 低置信度 finding（confidence != high 或 engine_confidence 非「高」）——稳定性风险点；
  4. 疑似重复（type+url 相同）数量——去重是否生效的探针。

同时输出一行 `STABILITY` 指标便于趋势对比（JSONL 追加到 _runtime_cache 供后续画图）。

用法：
    python scripts/failure_rootcause_audit.py
    python scripts/failure_rootcause_audit.py --report <path>
输出：
    控制台表格 + 追加 _runtime_cache/stability_metrics.jsonl
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "_runtime_cache" / "reports"
METRICS = ROOT / "_runtime_cache" / "stability_metrics.jsonl"


def _latest_report() -> str | None:
    """最新**扫描**报告。

    ⚠️ 必须收窄到 `report_*.json`（2026-10-05 实测）：归档轮转把冷 `report_*`
    全量收进 `reports_archive.zip` 后，活目录里只剩 `coverage.json` /
    `needs_review_*.json` 等**非报告** JSON；原先用 `*.json` 会把它们当成
    "最新扫描报告"选中，于是统计的是一份根本不是扫描报告的产物。
    """
    files = sorted(glob.glob(str(REPORTS / "report_*.json")))
    return files[-1] if files else None


def _load(path: str) -> list[dict]:
    """读取报告。**读不到必须响亮失败**。

    原实现是 `except Exception: return []`，于是"路径不存在 / 不可读 / JSON 损坏"
    与"报告里 0 条 finding"**完全不可区分**，而本脚本唯一职责就是失败根因分析
    ⇒ 会把"什么都没读到"输出成 `FINDINGS=0` + `STABILITY={...0...}` + exit 0，
    读者/下游会理解成"本轮扫描无异常"（2026-10-05 实测：传一个不存在的路径，
    输出 `REPORT=exist.json FINDINGS=0`，退出码 0）。
    对照实现：`scripts/detect_regression.py:106` 同场景 `raise FileNotFoundError`。
    """
    data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        # ⚠️ `vulnerabilities` 必须在列（2026-10-05 外部交叉验证发现，已实测复现）：
        # 扫描器主报告把 finding 列表写在 **`vulnerabilities`** 下，而本函数原先只认
        # `findings` / `results` ⇒ 一份含 **117 条** finding 的**真实报告**被读成 **0 条**，
        # 仍输出 `FINDINGS=0` + exit 0。即：上面那轮"读不到就响亮失败"的修复
        # **并没有堵住主路径的静默零** —— 正是铁律 12「只修第一处＝假闭环」。
        # 键顺序与 `detect_regression.py` / `engine_audit.py` 对齐（均 `vulnerabilities` 优先）。
        return (data.get("vulnerabilities") or data.get("findings")
                or data.get("results") or [])
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default="", help="报告 JSON 路径（默认最新）")
    args = ap.parse_args()

    rp = args.report or _latest_report()
    if not rp:
        print("NO_REPORT_FILE (先跑一次扫描以产生报告)")
        return 0

    try:
        findings = _load(rp)
    except Exception as exc:  # noqa: BLE001 - 响亮失败：读不到的报告绝不静默成 0
        print(f"LOAD_FAILED {rp}: {type(exc).__name__}: {exc}")
        return 2
    total = len(findings)
    by_sev: dict[str, int] = {}
    by_type: dict[str, int] = {}
    low_conf = 0
    seen = set()
    dups = 0
    for f in findings:
        sev = str(f.get("severity", "Unknown"))
        by_sev[sev] = by_sev.get(sev, 0) + 1
        t = str(f.get("type", f.get("title", "Unknown")))
        by_type[t] = by_type.get(t, 0) + 1
        conf = str(f.get("confidence", "")).lower()
        eng_conf = str(f.get("engine_confidence", "")).strip()
        if conf and conf != "high":
            low_conf += 1
        elif eng_conf and eng_conf not in ("高", "high"):
            low_conf += 1
        key = (t, str(f.get("url", "")))
        if key in seen:
            dups += 1
        else:
            seen.add(key)

    print(f"REPORT={Path(rp).name} FINDINGS={total}")
    print("| severity | count |")
    print("|---|---|")
    for k in ("Critical", "High", "Medium", "Low", "Unknown"):
        if by_sev.get(k):
            print(f"| {k} | {by_sev[k]} |")
    print("| type | count |")
    print("|---|---|")
    for t, c in sorted(by_type.items(), key=lambda x: -x[1])[:12]:
        print(f"| `{t}` | {c} |")
    print(f"LOW_CONF={low_conf} DUPLICATE={dups}")
    stability = {
        "findings": total,
        "critical": by_sev.get("Critical", 0),
        "high": by_sev.get("High", 0),
        "low_conf": low_conf,
        "duplicate": dups,
    }
    print(f"STABILITY={json.dumps(stability, ensure_ascii=False)}")

    try:
        METRICS.parent.mkdir(parents=True, exist_ok=True)
        with open(METRICS, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"report": Path(rp).name, **stability},
                                 ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
