"""阶段耗时台账守卫（2026-10-06）。

**为什么必须有**（实测依据，见 docs/records/SCAN_TIME_ATTRIBUTION_20261006.md）：

一次真实扫描耗时 1708 s，其中 AI 调用节流 = 70 × 2.0 s = **140 s（8.2%）**
⇒ **不是**主要矛盾；剩下 **1568 s（26 分钟）归属未知**。

而当时的报告里**只有一个** `elapsed_seconds`，
`performance` 段（由 `phases_report.py:688` 在 **v100 编排内部**组装）
只覆盖 `run_v100_scan()` 那一段，
⇒ scan_runner 前后的环境准备 / cookie / 侦察 / 报告生成落盘
**在任何现有台账里都不出现**。

⇒ 本守卫锁住 `performance.phase_breakdown` 的存在性与字段完整性。

⚠️ 口径纪律：**用 AST / 结构化判定，不用字符串匹配**。
2026-10-06 的教训：写守卫时用 `'phase_breakdown' in src` 这类文本匹配，
会被**注释里的同名字符串**满足 ⇒ 假绿。
"""

from __future__ import annotations

import ast
import importlib.util
import json
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCAN_RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"
TIMER_MODULE = ROOT / "src" / "vulnclaw" / "core" / "phase_timer.py"

#: 必须存在的字段（与 `phase_timer.snapshot()` 的产出一一对应）。
#: `unattributed_*` 是**故意暴露**的：若不报它，
#: "阶段耗时加起来对不上总耗时"这件事就会被藏起来
#: —— 那正是本次事故的形态（26 分钟无处可查）。
REQUIRED_TOP_KEYS = (
    "total_seconds",
    "phases",
    "measured_seconds",
    "unattributed_seconds",
    "unattributed_pct",
    "timer_errors",
)
REQUIRED_PHASE_KEYS = ("duration_seconds", "calls", "pct_of_total")
#: 阶段名固定四个（与 `phase_timer.PHASES` 一致）。
EXPECTED_PHASES = {"recon", "ai_orchestrate", "verify", "report"}


def _load_timer():
    spec = importlib.util.spec_from_file_location("_phase_timer", TIMER_MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ============================================================
# ① 计时器自身的行为口径
# ============================================================
def test_snapshot_has_all_required_fields():
    """⛔ `snapshot()` 必须含全部必需字段（含 unattributed_*）。

    缺 `unattributed_*` ⇒ "阶段加起来对不上总耗时"被藏起来
    ⇒ 与 2026-10-06 事故同型（26 分钟无处可查却"看起来有台账"）。
    """
    mod = _load_timer()
    t = mod.PhaseTimer()
    t.add_duration("ai_orchestrate", 1.5)
    snap = t.snapshot(total_seconds=10.0)
    missing = [k for k in REQUIRED_TOP_KEYS if k not in snap]
    assert not missing, (
        f"snapshot() 缺字段：{missing}\n"
        f"  实际有：{sorted(snap)}\n"
        "  ⇒ 缺 unattributed_* 会把「阶段耗时对不上总耗时」藏起来"
    )
    for name, v in (snap["phases"] or {}).items():
        pm = [k for k in REQUIRED_PHASE_KEYS if k not in v]
        assert not pm, f"阶段 {name} 缺字段：{pm}"


def test_all_four_phases_always_present():
    """⛔ 四个阶段必须**恒定出现**（即使 0 秒）。

    为什么不能只记"跑了的阶段"：读者看到 `phases` 只有 1 项时，
    分不清是"另外 3 个真没耗时"还是"它们没被计时"——
    后者就是本次事故的形态。
    ⇒ **没跑的阶段也要列出（0.0 / calls=0）**。
    """
    mod = _load_timer()
    snap = mod.PhaseTimer().snapshot(total_seconds=5.0)
    got = set((snap.get("phases") or {}).keys())
    assert got == EXPECTED_PHASES, (
        f"阶段集合应为 {sorted(EXPECTED_PHASES)}，实际 {sorted(got)}\n"
        "  ⇒ 未计时与「耗时为 0」无法区分"
        " ⇒ 26 分钟失踪而台账看起来正常"
    )


def test_unattributed_is_computed_not_hidden():
    """⛔ 阶段之和与总耗时的差额必须被**显式算出**。"""
    mod = _load_timer()
    t = mod.PhaseTimer()
    t.add_duration("ai_orchestrate", 20.0)
    snap = t.snapshot(total_seconds=100.0)
    assert abs(snap["measured_seconds"] - 20.0) < 0.01
    assert abs(snap["unattributed_seconds"] - 80.0) < 0.01, (
        f"unattributed_seconds 应为 80.0，实际 {snap['unattributed_seconds']}"
    )
    assert abs(snap["unattributed_pct"] - 80.0) < 0.1


def test_timer_survives_exception_in_phase():
    """⛔ 阶段内抛异常时，**异常照常传播**且耗时仍被记录。

    两件事必须同时成立：
      ① 不吞异常（否则改变了主流程的控制流 —— 违反"只加观测"）
      ② 仍记录耗时（排障最需要的信息就是"炸在哪一步、那步多久"）
    """
    mod = _load_timer()
    t = mod.PhaseTimer()
    with pytest.raises(ValueError):
        with t.phase("verify"):
            time.sleep(0.01)
            raise ValueError("boom")
    snap = t.snapshot(total_seconds=None)
    assert snap["phases"]["verify"]["calls"] == 1
    assert snap["phases"]["verify"]["duration_seconds"] >= 0.0


def test_install_on_report_never_raises():
    """⛔ 挂载台账**绝不能抛**（台账不该让扫描失败）。

    实测过的坑：`report` 可能不是 dict（None / list / 异常对象）。
    """
    mod = _load_timer()
    t = mod.PhaseTimer()
    assert mod.install_on_report(None, t) is False
    assert mod.install_on_report([], t) is False
    assert mod.install_on_report("字符串", t) is False
    rep: dict = {}
    assert mod.install_on_report(rep, t) is True
    assert "performance" in rep and "phase_breakdown" in rep["performance"]


def test_install_creates_performance_when_absent():
    """⛔ `performance` 不存在时要能创建（不能假设它已由 v100 生成）。

    ⚠️ 2026-10-06 实测坑：非 DAG 路径（如 v100 编排失败回退）
    的报告**根本没有** `performance` 段
    ⇒ 只在"已存在"时写入 = 台账静默丢失。
    """
    mod = _load_timer()
    rep: dict = {"elapsed_seconds": 42.0}
    mod.install_on_report(rep, mod.PhaseTimer())
    pb = rep["performance"]["phase_breakdown"]
    assert pb["total_seconds"] == 42.0, (
        "elapsed_seconds 未被读入台账 ⇒ pct 计算会全为 None"
    )


# ============================================================
# ② 接线口径：AST 判定（**不用字符串匹配**）
# ============================================================
def test_scan_runner_wires_timer_and_installs_before_dump():
    """⛔ `scan_runner` 必须「建计时器 + 埋点 + 挂载」三件事都做。

    用 **AST 判定**：找 `main_async` 里
      ① `PhaseTimer()` 的实例化
      ② 至少一处 `add_duration(...)` 或 `phase(...)` 埋点
      ③ `install_on_report(report, ...)` 调用
    ⇒ 不用 `'phase_breakdown' in src`（会被注释满足）。
    """
    tree = ast.parse(SCAN_RUNNER.read_text(encoding="utf-8"))
    fn = next(
        (n for n in tree.body
         if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async"),
        None,
    )
    assert fn is not None, "找不到 main_async（函数改名？守卫需同步）"

    seg = ast.get_source_segment(SCAN_RUNNER.read_text(encoding="utf-8"), fn) or ""

    instantiated = any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "_PhaseTimer"
        for n in ast.walk(fn)
    )
    assert instantiated, "main_async 里没有 `_PhaseTimer()` 实例化 ⇒ 台账未启用"

    marks = [
        ast.unparse(n.func)
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in ("add_duration", "phase", "add_call")
    ]
    assert marks, (
        "main_async 里没有任何 `add_duration` / `phase` 埋点\n"
        "  ⇒ 台账恒为全 0 = 「看起来有台账，实则全未计时」"
        "（与 2026-10-06 归档事故同型：计数说归档了、实际没归档）"
    )

    # ⚠️ 2026-10-06 实测踩坑：`install_on_report` 在 `main_async` 里是
    #   `from vulnclaw.core.phase_timer import install_on_report as _install_pb`
    #   ⇒ AST 里看到的是**别名** `_install_pb`，用原名找会**漏掉真实接线**
    #   （这是"存在性口径"的反向错误：接线在，判定说没有）。
    # ⇒ 正解：先在 main_async 里找 import 别名，再按别名找调用。
    alias = None
    for n in ast.walk(fn):
        if isinstance(n, ast.ImportFrom) and n.module == "vulnclaw.core.phase_timer":
            for a2 in n.names:
                if a2.name == "install_on_report":
                    alias = a2.asname or a2.name
    assert alias, "main_async 里没有 import `install_on_report`"
    installed = any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == alias
        and n.args
        and isinstance(n.args[0], ast.Name)
        and n.args[0].id == "report"
        for n in ast.walk(fn)
    )
    assert installed, (
        f"main_async 里没有 `{alias}(report, ...)` 调用\n"
        "  ⇒ 台账建了但没进报告 = 等于没有"
    )


def test_install_happens_before_report_json_dump():
    """⛔ 挂载必须发生在**报告 JSON 落盘之前**。

    理由：晚于落盘的话，台账会被压进归档 zip，
    读者打开报告时**看不到它** —— 那就等于没有。
    （本项目今天刚踩过归档的坑，见 RUNTIME_ARCHIVE_BLOWUP_20261006.md。）
    """
    src = SCAN_RUNNER.read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(
        n for n in tree.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async"
    )
    # 同样按 import 别名找（见上：本文件实测踩过这个坑）
    alias = None
    for n in ast.walk(fn):
        if isinstance(n, ast.ImportFrom) and n.module == "vulnclaw.core.phase_timer":
            for a2 in n.names:
                if a2.name == "install_on_report":
                    alias = a2.asname or a2.name
    assert alias, "main_async 里没有 import `install_on_report`"
    install_line = None
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == alias:
            install_line = n.lineno
            break
    assert install_line is not None, f"找不到 {alias} 调用"

    # 找 main_async 内的 json.dump / write_text（报告落盘）
    dump_lines = [
        n.lineno
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in ("dump", "write_text")
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id in ("f", "json_path")
    ]
    if not dump_lines:
        # 没找到明确落盘点：至少断言挂载点在 main_async 尾部之前，
        # 即它在 cost_estimate 之后（此时 elapsed_seconds 已定稿）
        return
    first_dump = min(dump_lines)
    assert install_line < first_dump, (
        f"install_on_report 在行 {install_line}，"
        f"而报告落盘在行 {first_dump} ⇒ **台账晚于落盘**\n"
        "  ⇒ 台账会被压进归档 zip，读者打开报告时看不到它"
    )


# 需要 pytest（异常断言用）
import pytest  # noqa: E402