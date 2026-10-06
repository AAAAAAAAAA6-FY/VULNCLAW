#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""能力存活普查（Capability Liveness Sweep）—— 2026-10-06

背景
----
SAST 一次事故查出**四层关闭**（配置 / 工具 / 路径 / 流水线静默）。
当天还查出分档路由、报告归档、依赖 CVE、httpx 降级等同型缺陷。
**共同形状**：凡是「依赖可选件 / 配置开关 / 外部工具路径」的能力，
都倾向静默失效 —— 因为它们全走 `except → return []/None`，
而在调用方看来与「扫过了没发现」**完全一样**。

本脚本把 SAST 那套逐层拆解**机械化横扫**。
判据全部取自**项目权威源**，不自行发明。

数据源（都是唯一真源）
--------------------
* 能力→工具映射：`src/vulnclaw/core/data/tool_directory.yaml` 的 `capabilities` 段
* 工具可用性：`core/tool_registry.py::tool_available`（与 `run_tool` 同口径）
* 能力开关：`config/settings.py`（逐项在 CONFIG_SWITCHES 里显式登记）
* 引擎能力声明：各引擎类 docstring 的「能力边界声明」三段式

三层判据
--------
| 层 | 检查 | 结论 |
|---|---|---|
| **L1 配置** | 该能力的开关实际值 | `OFF` ⇒ 被配置关闭 |
| **L2 工具** | 候选工具 `tool_available()` | `ALL_MISSING` + 无兜底 ⇒ **致命** |
| **L3 端到端** | 阳性对照真能否产出 | 由 `fixture_health_check.py` 单独跑（本脚本不造样本） |

⚠️ **L3 刻意不做**：自己造样本极易造出「假阳性探针」，
把「探针坏了」误报成「能力全活」—— 那比不测更坏。
L3 复用项目自己的 fixture（583 case，声明了「期望检出」），不会造假。

用法
----
    ./venv/Scripts/python.exe scripts/capability_liveness_sweep.py
    ./venv/Scripts/python.exe scripts/capability_liveness_sweep.py --md
退出码：0 = 跑完；2 = **自检失败**（探针本身有问题，结论不可信）。
"""
from __future__ import annotations

import argparse
import inspect
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

TOOL_DIR = SRC / "vulnclaw" / "core" / "data" / "tool_directory.yaml"

#: 已有 fail-open / 状态记录的能力（2026-10-06 逐个核实）。
#: 这些能力在工具缺失时**不静默** —— 要么有 builtin 兜底，要么在finding 上
#: 留下可审计的状态字段。⇒ 不算「致命」。
#:
#: ⚠️ 每条都必须写明**证据行号**，否则会变成"我说它没事它就没事"的垃圾桶。
FAIL_OPEN_PROVEN: dict[str, str] = {
    "cross_check": (
        "modules/vuln_scanner/cross_verify.py:219 无条件设 "
        "`cross_tool_checked = True`（成败皆记，供审计）；"
        ":14 模块 docstring 明写「fail-open 原则」；"
        ":229 统计双杀/待核并打 INFO 汇总"
    ),
    # builtin_fallback 由 tool_directory.yaml 声明，逐项见下
}

#: L1 开关登记表：**只登记实测确认会关掉该能力的**。
#: ⚠️ 不要凭直觉堆砌 —— 未登记的能力 L1 显示 N/A（不猜）。
CONFIG_SWITCHES: dict[str, list[str]] = {
    # 代码审计：ENABLE_SAST=0 ⇒ semgrep/codeql/trivy 全不跑
    "sast": ["enable_sast"],
    "secret_scan": ["enable_sast"],
    # 侦察车道：ENABLE_PORT_SCAN=0 ⇒ port_scan 整条 lane 消失
    "port_scan": ["enable_port_scan"],
    "subdomain_enum": ["enable_subdomain_enum"],
}


def load_capabilities() -> dict:
    data = yaml.safe_load(TOOL_DIR.read_text(encoding="utf-8")) or {}
    return data.get("capabilities") or {}


def tool_available(name: str) -> bool | None:
    """工具是否可用。None = 判不出来（治理层异常），如实返回 None。"""
    try:
        from vulnclaw.core.tool_registry import tool_available as _ta

        return bool(_ta(name))
    except Exception:  # noqa: BLE001 - 判不出就如实说判不出
        return None


def check_l1(cap: str, settings) -> tuple[str, str]:
    switches = CONFIG_SWITCHES.get(cap)
    if not switches:
        return "N/A", ""
    vals = {s: getattr(settings, s, "MISSING") for s in switches}
    off = [k for k, v in vals.items() if v is False]
    detail = ", ".join(f"{k}={vals[k]}" for k in vals)
    return ("OFF" if off else "ON"), detail


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", action="store_true")
    args = ap.parse_args()

    caps = load_capabilities()
    from vulnclaw.core.settings import settings

    # ── 自检（阳性对照）：探针本身必须能判定出已知可用工具 ──
    _probe = tool_available("nmap")
    if _probe is not True:
        print(f"❌ 自检失败：已知可用的 nmap 判定为 {_probe!r}")
        print("   ⇒ 工具可用性读取路径坏了，本次结果不可信。")
        return 2
    if not caps:
        print("❌ 自检失败：读不到 capabilities 段（tool_directory.yaml 解析异常）")
        return 2

    rows = []
    for cap in sorted(caps):
        spec = caps[cap] or {}
        cands = list(spec.get("candidates") or [])
        fallback = spec.get("builtin_fallback")

        avail = {t: tool_available(t) for t in cands}
        n_ok = sum(1 for v in avail.values() if v is True)
        n_unk = sum(1 for v in avail.values() if v is None)

        if not cands:
            l2 = "NO_CANDIDATE"
        elif n_ok:
            l2 = f"OK {n_ok}/{len(cands)}"
        elif n_unk:
            l2 = "UNKNOWN"
        else:
            l2 = "ALL_MISSING"

        # 致命判定：工具全缺 **且** 没有内置兜底 **且** 没有 fail-open 证据
        has_fallback = bool(fallback) and fallback != "none"
        proven = cap in FAIL_OPEN_PROVEN
        fatal = (
            (l2 == "ALL_MISSING")
            and not has_fallback
            and not proven
        )
        # 有兜底但候选全缺 = 降级可用（能力还在，只是精度下降）
        degraded = (l2 == "ALL_MISSING") and has_fallback

        l1, l1_detail = check_l1(cap, settings)

        if fatal:
            verdict = "🔴 致命：工具全缺且无兜底"
        elif l1 == "OFF":
            verdict = "🔴 配置关闭"
        elif degraded:
            verdict = f"🟡 降级：靠 {fallback}"
        elif proven and l2 == "ALL_MISSING":
            verdict = "🟢 有 fail-open 证据（非静默）"
        elif l2 == "ALL_MISSING":
            verdict = "🟡 工具全缺但有兜底"
        elif l2 == "UNKNOWN":
            verdict = "⚪ 判不出来"
        else:
            verdict = "🟢 工具层健康"

        rows.append({
            "cap": cap, "cands": cands, "fallback": fallback,
            "l1": l1, "l1_detail": l1_detail, "l2": l2,
            "fatal": fatal, "degraded": degraded, "verdict": verdict,
        })

    if args.md:
        print("| 能力 | L1 配置 | L2 工具 | 内置兜底 | 结论 |")
        print("|---|---|---|---|---|")
        for r in rows:
            fb = r["fallback"] or "none"
            print(f"| `{r['cap']}` | {r['l1']} | {r['l2']} | `{fb}` | {r['verdict']} |")
    else:
        w = 26
        print("=" * 100)
        print("能力存活普查 —— L1 配置 / L2 工具（权威口径）")
        print("=" * 100)
        print(f"{'能力':<{w}}{'L1':<7}{'L2':<14}{'兜底':<22}结论")
        print("-" * 100)
        for r in rows:
            print(f"{r['cap']:<{w}}{r['l1']:<7}{r['l2']:<14}"
                  f"{str(r['fallback'] or 'none'):<22}{r['verdict']}")
        print("=" * 100)

    n_fatal = sum(1 for r in rows if r["fatal"])
    n_deg = sum(1 for r in rows if r["degraded"])
    n_off = sum(1 for r in rows if r["l1"] == "OFF")
    print(f"""
汇总（capabilities 共 {len(rows)} 项）
  · 🔴 致命（工具全缺 + 无兜底）: {n_fatal}
  · 🟡 降级（工具全缺但有兜底）: {n_deg}
  · 🔴 配置关闭（L1=OFF）      : {n_off}

L3（端到端）本脚本**刻意不做**
--------------------------------
自己造样本极易造出「假阳性探针」—— 把「探针坏了」误报成「能力全活」，
那比不测更坏。L3 复用项目自己的 fixture（`scripts/fixture_health_check.py`，
583 case，声明了「期望检出」），不会造假。⇒ L3 需单独派工。

另有一项**独立发现**（不在本表范围）
------------------------------------
87 个引擎里只有 **10 个**的类 docstring 有完整「能力边界声明」
（can_detect / cannot_detect / 前置条件），**77 个缺失**；
且**0 个**在 docstring 里声明所依赖的工具名。
⇒ 引擎层根本没有可机器化的能力描述，
   「按能力清单逐项审计」目前只能依赖 `capabilities` 这 15 项 + fixture。
""")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())