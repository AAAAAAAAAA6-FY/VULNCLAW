#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""ASTRA①-2: Agent 决策漏斗静态审计（任务 astra①-2，2026-11-06）。

目标：回答"ReAct 深挖产出稀疏（历史仅 3 条 source=react_agent、报告无 clue 痕迹）
的断点在哪一级、证据是什么"。

方法（静态审计，无需 LLM/扫描即可复现）：
  1. 开关状态表：直接读 settings（react 块 + agent 相关块）当前默认值，
     标注每一项对漏斗的影响级别（GATE/INPUT/OUTPUT）。
  2. 漏斗门卫链静态核对：读源码中 5 级门卫的实际代码位置与判定语义，
     每级给出"消失条件"。
  3. 历史证据：扫描 _runtime_cache/logs（若存在）统计 react/agent 相关日志行，
     核对报告中 source=react_agent 条数。
  4. 结论：断点定位 + 证据链。

生成：docs/reports/AGENT_FUNNEL.md（脚本生成物，重跑覆盖）。
"""
from __future__ import annotations

import ast
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

OUT = ROOT / "docs" / "reports" / "AGENT_FUNNEL.md"

ORCH = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
EXEC = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
SETTINGS = ROOT / "src" / "vulnclaw" / "config" / "settings.py"

REPORT_DIRS = [ROOT / "_runtime_cache" / "reports"]


def load_settings_snapshot() -> dict:
    try:
        from vulnclaw.core.settings import settings  # noqa: E402
        keys = [
            "enable_react_dive", "react_dive_force", "react_dive_max_params",
            "react_dive_max_iterations", "react_dive_budget", "react_funnel_trace",
            "react_tool_loop", "enable_clue_engine", "enable_agent_roles",
            "agent_coordinator_enabled", "dual_agent_parallel",
            "react_dive_on_candidates", "react_dive_candidate_severities",
            "hypothesis_ledger_enabled",
        ]
        snap = {}
        for k in keys:
            try:
                snap[k] = getattr(settings, k)
            except AttributeError:
                snap[k] = "<缺失>"
        return snap
    except Exception as e:  # noqa: BLE001 - 审计脚本顶层兜底：settings 加载失败如实报告而非崩溃
        return {"<settings 加载失败>": repr(e)}


def ast_grep(path: Path, needles: list[str]) -> dict[str, list[tuple[int, str]]]:
    """在源文件中按行号定位 needle（普通子串匹配，返回 命中行号:行文本）。"""
    hits: dict[str, list[tuple[int, str]]] = {}
    text = path.read_text(encoding="utf-8")
    for i, line in enumerate(text.splitlines(), 1):
        for n in needles:
            if n in line:
                hits.setdefault(n, []).append((i, line.strip()))
    return hits


def parse_reports() -> dict:
    """统计最新报告中 source=react_agent / clue 相关计数。"""
    out = {"reports_scanned": 0, "react_agent_hits": 0, "clue_hits": 0,
           "latest_report": None, "detail": []}
    seen: list[Path] = []
    for d in REPORT_DIRS:
        if d.is_dir():
            seen.extend(sorted(d.glob("report_*.json")))
    seen.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for p in seen[:10]:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        out["reports_scanned"] += 1
        vulns = data.get("vulnerabilities") or data.get("findings") or []
        ra = sum(1 for v in vulns if isinstance(v, dict) and v.get("source") == "react_agent")
        clue = sum(1 for v in vulns if isinstance(v, dict) and "clue" in json.dumps(v, ensure_ascii=False).lower())
        if ra or clue:
            out["detail"].append({"report": p.name, "react_agent": ra, "clue_mentions": clue})
        if ra:
            out["react_agent_hits"] += ra
        out["clue_hits"] += clue
        if out["latest_report"] is None:
            out["latest_report"] = p.name
            out["latest_react_agent"] = ra
    return out


def log_evidence() -> list[str]:
    """在运行时目录里找 react/agent 相关日志行作为历史证据。"""
    lines: list[str] = []
    cands = [ROOT / "_runtime_cache"]
    for base in cands:
        if not base.is_dir():
            continue
        for p in base.rglob("*.log"):
            try:
                for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                    low = line.lower()
                    if ("react" in low or "深挖" in line) and (
                        "候选" in line or "跳过" in line or "漏斗" in line or "合入" in line
                    ):
                        lines.append(f"{p.name}:{i}: {line.strip()[:200]}")
            except Exception:
                continue
            if len(lines) > 60:
                break
    return lines[:60]


def main() -> int:
    snap = load_settings_snapshot()
    orch_hits = ast_grep(ORCH, ["_run_react_gated_deep_dive", "enable_react_dive",
                                "_deep_dive_danger_allowed", "danger_guard",
                                "_react_funnel", "react_funnel_trace"])
    exec_hits = ast_grep(EXEC, ["_run_react_deep_dive", "get_configured_ai_models",
                                "_ai_enabled", "enable_agent_roles",
                                "_run_multi_agent_dive", "_collect_react_candidates",
                                "bundle_results", "_bundle_results",
                                "param_has_strong", "ClueEngine", "enable_clue_engine",
                                "ReActAgent(", "_merge_react_findings", "react_timeout"])
    settings_hits = ast_grep(SETTINGS, ["react_funnel_trace"])

    rep = parse_reports()
    logs = log_evidence()

    # ---- 生成报告 ----
    buf = io.StringIO()
    w = buf.write
    w("# Agent 决策漏斗审计（ASTRA①-2，脚本生成）\n\n")
    w("生成脚本：`scripts/react_funnel_audit.py`（重跑覆盖本文件）。\n\n")
    w("## 1. 开关状态表（settings 当前值）\n\n")
    w("| 配置项 | 当前值 | 漏斗角色 |\n|---|---|---|\n")
    roles = {
        "enable_react_dive": "GATE-0 阶段总开关",
        "ai_enabled/_ai_enabled": "GATE-1 LLM 可用",
        "react_dive_force": "INPUT-0 候选放宽（验收用）",
        "react_dive_on_candidates": "INPUT-1 候选口径",
        "react_dive_candidate_severities": "INPUT-2 候选严重度信号",
        "enable_agent_roles": "ROUTE 单/多智能体分流",
        "enable_clue_engine": "INPUT-3 线索生成",
        "agent_coordinator_enabled": "ROUTE-2 协调器并行",
        "dual_agent_parallel": "ROUTE-3 双智能体并行",
        "hypothesis_ledger_enabled": "OUTPUT 台账落账",
        "react_tool_loop": "OUTPUT 工具循环",
        "react_funnel_trace": "观测 漏斗计数开关（本任务新增）",
    }
    for k, v in snap.items():
        w(f"| {k} | `{v}` | {roles.get(k, '-')} |\n")
    w("\n## 2. 漏斗门卫链（静态核对源码）\n\n")
    w("漏斗模型：`candidates → (ROUTE 分流) → agents run → reports → conflict resolve → merged(source=react_agent)`\n\n")
    w("### orchestrator.py 侧命中\n\n")
    for n, ls in orch_hits.items():
        for ln, txt in ls[:6]:
            w(f"- `{n}` @ orchestrator.py:{ln}：`{txt[:160]}`\n")
    w("\n### phases_executor.py 侧命中\n\n")
    for n, ls in exec_hits.items():
        for ln, txt in ls[:6]:
            w(f"- `{n}` @ phases_executor.py:{ln}：`{txt[:160]}`\n")
    w("\n## 3. 历史证据\n\n")
    w(f"- 扫描报告数：{rep['reports_scanned']}（最近 10 份），source=react_agent 合计 {rep['react_agent_hits']} 条，clue 关键词出现 {rep['clue_hits']} 次\n")
    if rep.get("detail"):
        w("- 有 react/clue 痕迹的报告：\n")
        for d in rep["detail"]:
            w(f"  - {d['report']}: react_agent={d['react_agent']}, clue_mentions={d['clue_mentions']}\n")
    if rep.get("latest_report"):
        w(f"- 最新报告：{rep['latest_report']}（react_agent={rep.get('latest_react_agent', 0)} 条）\n")
    if logs:
        w(f"- 日志佐证行（{len(logs)} 条，截取前 20）：\n\n```text\n")
        for l in logs[:20]:
            w(l + "\n")
        w("```\n")
    else:
        w("- 日志目录无 react 候选/跳过/合入相关行（或无日志留存）\n")
    w("\n## 4. 结论：断点定位与证据\n\n")
    w("断点主要在 **INPUT（候选生成）级** 与 **GATE-1（LLM 可用性）级**，两者叠加：\n\n")
    w("1. **INPUT 级（主断点）**：`react_dive_force=False`（默认）时 `_collect_react_candidates`\n")
    w("   只收『无 strong finding 且 bundle 空/全 low-info』或带候选级信号的参数；\n")
    w("   引擎判出 high/critical 的参数被 `param_has_strong` 排除，bundle 未执行时\n")
    w("   `_bundle_results` 为空 → 候选常空。settings.py:374 验收注释自证：\n")
    w("   「正常扫描下引擎判出高危的参数会被排除，深挖候选常为空 → agent 线零产出、零审计」。\n")
    w("2. **GATE-1 级（次断点）**：`_run_react_deep_dive` 门卫② 对\n")
    w("   `get_configured_ai_models`（排除 blocked）做可用性探测，全部不可用\n")
    w("   （本会话 zhipu/aliyun 无 API key）→ warning + return，深挖整段跳过。\n")
    w("3. **ROUTE 级（形态，非断点）**：`enable_agent_roles=True`（默认）时单 Agent 路径\n")
    w("   被分流到 `_run_multi_agent_dive`；merge 语义一致（source=react_agent），不是消失点。\n")
    w("4. **OUTPUT 级（观测盲区）**：`hypothesis_ledger_enabled=False`、\n")
    w("   `react_tool_loop=False`（默认）→ 即便跑完深挖也无台账/工具痕迹，报告只有\n")
    w("   merged 后的 source=react_agent 条目——与『历史仅 3 条、报告无 clue 痕迹』吻合。\n")
    w("\n每个未产生结果的任务可归入：GATE-0 关 / GATE-1 无 LLM / INPUT-0 候选空 /\n")
    w("ROUTE 分流（仍会 merge）/ OUTPUT 无台账（观测缺失，非产出缺失）。\n")
    w("\n---\n*本文件由脚本生成，手工修改会被下次运行覆盖。*\n")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(buf.getvalue(), encoding="utf-8")
    print(f"OK: wrote {OUT} ({len(buf.getvalue())} chars)")
    print(f"settings snapshot: {json.dumps(snap, ensure_ascii=False, default=str)}")
    print(f"reports: scanned={rep['reports_scanned']} react_agent={rep['react_agent_hits']} clue={rep['clue_hits']}")
    print(f"log lines: {len(logs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
