"""非 DAG 路径三段埋点守卫（2026-10-06 P0-3）。

**为什么要补**（端到端实测打脸）
────────────────────────────────────
第一次真跑出报告时，四阶段是：

    total=489.0  ai_orchestrate=490.44  recon=0.0  verify=0.0  report=0.0
    unmeasured_phases = ["recon","verify","report"]   fully_attributed = false

⇒ 台账**诚实**地承认"这三段没测到"，但**没测全**
⇒ 那三项配置的 A/B 仍缺前提。

真因（不是"忘了埋点"，是**数据已存在但没接上**）：
`V100Orchestrator._phase_timings` **本来就**逐阶段记了真实耗时
（`recon`/`scan`/`report` 由各阶段埋点写入），但
  ① `verify` 走 `_run_phase_timeboxed` 却**从不写** `_phase_timings`；
  ② `_phase_timings` 只落`metrics_*.json`，**不在报告里**
     ⇒ `scan_runner` 的台账根本读不到。

本守卫锁住修复后的三条：
  ① `verify` 必须记账；
  ② `_phase_timings` 必须进报告；
  ③ `scan_runner` 必须调用 `absorb_phase_timings`。
"""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "orchestrator.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "phases" / "phases_report.py"
RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"
TIMER = ROOT / "src" / "vulnclaw" / "core" / "phase_timer.py"


def _load_timer():
    spec = importlib.util.spec_from_file_location("_pt", TIMER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ============================================================
# ① `verify` 必须记账（它曾是唯一漏记的阶段）
# ============================================================
def test_verify_phase_timing_is_recorded():
    """⛔⛔ `verify` 必须写 `_phase_timings['verify']`。

    实测缺陷：它走 `_run_phase_timeboxed("verify", ...)`，
    而 recon/scan/report 都有 `_phase_timings[...] = ...` 埋点，
    **唯独 verify 没有** ⇒ 台账里 verify 恒 0。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    stores = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Assign)
        for t in n.targets
        if isinstance(t, ast.Subscript)
        and isinstance(t.value, ast.Attribute)
        and t.value.attr == "_phase_timings"
        and isinstance(t.slice, ast.Constant)
        and t.slice.value in ("recon", "verify", "report")
    ]
    got = sorted({s.targets[0].slice.value for s in stores})
    assert "verify" in got, (
        f"`_phase_timings` 记了 {got}，但**缺 verify**"
        " ⇒ verify 阶段耗时恒为 0，台账答不出'验证花了多久'"
    )


def test_verify_timing_is_in_finally_block():
    """⛔ verify 计时必须在 `finally` 里（异常/超时时也要记）。

    否则 verify 一超时/抛异常 → 该段耗时**彻底消失**
    ⇒ 与"未执行伪装成已执行"同型：读起来是0，实际是"没测出来"。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    found = False
    for n in ast.walk(tree):
        if not isinstance(n, ast.Try) or not n.finalbody:
            continue
        seg = ast.unparse(n.finalbody)
        if "_phase_timings['verify']" in seg or '_phase_timings["verify"]' in seg:
            found = True
            break
    assert found, (
        "verify 计时不在 finally 里 ⇒ 异常/超时路径下该段耗时会彻底丢失"
    )


# ============================================================
# ② `_phase_timings` 必须进报告（否则台账读不到）
# ============================================================
def test_phase_timings_exposed_in_report():
    """⛔⛔ 报告里必须有 `phase_timings`（AST 判定）。

    实测缺陷：它只落 `metrics_*.json`（另一个文件）
    ⇒ `scan_runner` 的阶段台账**根本读不到** ⇒ 三段恒 0。
    """
    tree = ast.parse(REPORT.read_text(encoding="utf-8"))
    found = False
    for n in ast.walk(tree):
        if isinstance(n, ast.Dict):
            for k in n.keys:
                if isinstance(k, ast.Constant) and k.value == "phase_timings":
                    found = True
    assert found, (
        "phases_report 里没有 `phase_timings` 字段"
        " ⇒ 编排层的真实分阶段耗时没进报告 ⇒ 台账读不到"
    )


# ============================================================
# ③ `scan_runner` 必须真的折算（AST 接线判定）
# ============================================================
def test_scan_runner_calls_absorb_phase_timings():
    """⛔⛔ `main_async` 必须调用 `absorb_phase_timings`（AST 判定）。

    ⚠️ 用 AST 而非文本：源码注释里就写着这个名字 ⇒ 文本匹配会假绿。
    """
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body
              if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async")
    calls = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "absorb_phase_timings"
    ]
    assert calls, (
        "main_async 里没有 `absorb_phase_timings(...)` 调用"
        " ⇒ 非 DAG 路径 recon/verify/report 仍恒 0"
        " ⇒ 报告里 unmeasured_phases 仍含这三项"
    )


# ============================================================
# ④ 折算行为正确性（**跑起来验行为**，不只查名字）
# ============================================================
def test_absorb_maps_all_three_missing_phases():
    """⛔⛔ 真实 `phase_timings` 形态必须能把三段都填上。"""
    mod = _load_timer()
    t = mod.PhaseTimer()
    # 编排层实测形态：recon/scan/report + verify（修复后）
    n = t.absorb_phase_timings({
        "recon": 30.0, "taskgen": 5.0, "scan": 300.0,
        "extras": 10.0, "verify": 40.0, "report": 8.0,
    })
    assert n >= 4, f"应至少折算 4 个阶段，实际 {n}"
    snap = t.snapshot(total_seconds=400.0)
    ph = snap["phases"]
    assert ph["recon"]["duration_seconds"] == 30.0
    assert ph["verify"]["duration_seconds"] == 40.0
    assert ph["report"]["duration_seconds"] == 8.0
    assert snap["unmeasured_phases"] == [], (
        f"三段仍被视为未计时：{snap['unmeasured_phases']}"
        " ⇒ P0-3 未生效"
    )


def test_absorb_does_not_double_count_attack_stages():
    """⛔⛔ 攻击段**取最大而非相加**（相加会虚高覆盖率）。

    `taskgen`/`scan`/`extras` 都映射到 `ai_orchestrate`，
    它们之间是**串行**的，相加是对的时间；
    但 `scan` 可能**包含**其它段 ⇒ 相加会**重复计入同一段时间**。
    ⇒ 口径：取最大值。
    """
    mod = _load_timer()
    t = mod.PhaseTimer()
    t.absorb_phase_timings({"taskgen": 5.0, "scan": 300.0, "extras": 10.0})
    ao = t.snapshot(total_seconds=400.0)["phases"]["ai_orchestrate"]["duration_seconds"]
    assert ao == 300.0, (
        f"攻击段应取最大值 300.0，实际 {ao}"
        " ⇒ 相加会把同一段时间重复计入（虚高覆盖率）"
    )


def test_absorb_never_raises_on_garbage():
    """⛔ 折算绝不能抛（台账不该让扫描失败）。"""
    mod = _load_timer()
    t = mod.PhaseTimer()
    for bad in (None, [], "x", 123, {"recon": "abc"}, {"recon": None},
                {"recon": -5}, {"recon": [1]}):
        t.absorb_phase_timings(bad)
    assert t.snapshot(total_seconds=10.0)["timer_errors"] == []


import pytest  # noqa: E402,F401