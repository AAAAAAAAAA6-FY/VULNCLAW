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


# ---------------------------------------------------------------- 阶段闭包
def _reachable_phase_fns(tree, root_name="main_async"):
    """返回 `root_name` 及其**实际调用**的模块级函数（传递闭包，按名解析）。

    2026-10-26：main_async 拆成阶段函数后，计时器埋点/落盘/挂载都搬进了阶段函数。
    守卫的意图是「接线存在」，不是「字面写在 main_async 体内」⇒ 用可达闭包定位。
    只沿**模块级函数**的调用边展开（不猜方法调用），找不到就是找不到 ⇒ 不会假绿。
    """
    defs = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs[n.name] = n
    if root_name not in defs:
        return []
    seen, stack = {root_name}, [root_name]
    while stack:
        cur = stack.pop()
        for c in ast.walk(defs[cur]):
            if (isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                    and c.func.id in defs and c.func.id not in seen):
                seen.add(c.func.id)
                stack.append(c.func.id)
    return [defs[k] for k in defs if k in seen]


def _fns_with_root(tree, root_name="main_async"):
    """闭包内所有函数节点（供 `ast.walk` 逐个扫）。"""
    return _reachable_phase_fns(tree, root_name)

ROOT = Path(__file__).resolve().parent.parent
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
REPORT = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"
RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"
TIMER = ROOT / "src" / "vulnclaw" / "core" / "phase_timer.py"


def _load_timer():
    spec = importlib.util.spec_from_file_location("_pt", TIMER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _recorded_phases(tree) -> set:
    """走 `_record_phase_timing()` 记账入口的阶段名集合。

    2026-10-07 起记账统一到该入口（原先是散落的直接赋值）。
    ⚠️ 排除记账函数自身的形参 `name`（那不是阶段名）。
    """
    return {
        c.args[0].value
        for c in ast.walk(tree)
        if isinstance(c, ast.Call)
        and isinstance(c.func, ast.Attribute)
        and c.func.attr == "_record_phase_timing"
        and c.args and isinstance(c.args[0], ast.Constant)
        and c.args[0].value != "name"
    }


# ============================================================
# ① `verify` 必须记账（它曾是唯一漏记的阶段）
# ============================================================
def test_verify_phase_timing_is_recorded():
    """⛔⛔ `verify` 必须写 `_phase_timings['verify']`。

    实测缺陷：它走 `_run_phase_timeboxed("verify", ...)`，
    而 recon/scan/report 都有 `_phase_timings[...] = ...` 埋点，
    **唯独verify 没有** ⇒ 台账里 verify 恒 0。

    ⚠️ 2026-10-07 修订：记账已统一到 `_record_phase_timing()` 单一入口
    （原先是散落各处的 `self._phase_timings[x] = ...` 直接赋值），
    ⇒ 本守卫改为查该入口的调用集合。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    recorded = _recorded_phases(tree)
    assert "verify" in recorded, (
        f"记了 {sorted(recorded)}，但**缺 verify**"
        " ⇒ verify 阶段耗时恒为 0，台账答不出'验证花了多久'"
    )


def test_verify_timing_is_in_finally_block():
    """⛔ verify 计时必须在 `finally` 里（异常/超时时也要记）。

    否则 verify 一超时/抛异常 → 该段耗时**彻底消失**
    ⇒ 与"未执行伪装成已执行"同型：读起来是0，实际是"没测出来"。

    ⚠️ 用 **AST 结构判定**（`finalbody` 里的 Call 节点），
    不用 `ast.unparse` 文本匹配 —— 后者会先栽在引号转义上，
    而且注释里的同名字符串会造成假绿（本项目已多次踩坑）。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    found = False
    for n in ast.walk(tree):
        if not isinstance(n, ast.Try) or not n.finalbody:
            continue
        for stmt in n.finalbody:
            for c in ast.walk(stmt):
                if (isinstance(c, ast.Call)
                        and isinstance(c.func, ast.Attribute)
                        and c.func.attr == "_record_phase_timing"
                        and c.args and isinstance(c.args[0], ast.Constant)
                        and c.args[0].value == "verify"):
                    found = True
    assert found, (
        "verify 计时不在 finally 里 ⇒ 异常/超时路径下该段耗时会彻底丢失"
    )


def test_record_phase_timing_helper_actually_writes():
    """⛔⛔ `_record_phase_timing` 必须**真的写** `_phase_timings`。

    ⚠️ 这条是变异验证补上的（**M14 SURVIVED**）：
    把函数体改成 `pass`（= 计时整体失效、所有阶段又变0）
    时，**所有已有守卫依然全绿** ——
    因为它们只查"调用点在不在 finally 里"，**没人查被调用者到底干什么**。

    ⇒ 典型"守卫查名字、不查行为"假绿。
    ⇒ 断言必须落在"函数体里有对 `_phase_timings` 的订阅赋值"上。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    fn = next(
        (n for n in ast.walk(tree)
         if isinstance(n, ast.FunctionDef) and n.name == "_record_phase_timing"),
        None,
    )
    assert fn is not None, "找不到 `_record_phase_timing` 方法（改名了？守卫需同步）"
    writes = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Assign)
        for t in n.targets
        if isinstance(t, ast.Subscript)
        and isinstance(t.value, ast.Attribute)
        and t.value.attr == "_phase_timings"
    ]
    assert writes, (
        "`_record_phase_timing` 函数体里没有对 `_phase_timings` 的赋值"
        " ⇒ 它是个空操作，所有阶段计时都会丢失"
        "（调用点守卫全绿也没用 —— 被调用者什么都不做）"
    )


def test_record_phase_timing_never_raises():
    """⛔ `_record_phase_timing` 必须吞掉异常（计时绝不阻断主流程）。"""
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_record_phase_timing")
    has_bare_handler = any(
        isinstance(h.type, ast.Name) and h.type.id == "Exception"
        for n in ast.walk(fn) if isinstance(n, ast.Try)
        for h in n.handlers
    )
    assert has_bare_handler, (
        "`_record_phase_timing` 没有兜底 except ⇒ 计时异常会打断扫描主流程"
    )


# ============================================================
# ②⛔ 同型缺陷：`report` 键整个缺失（2026-10-07 端到端实测打脸）
#
# 第一次非 DAG 端到端跑出来的 `phase_timings`：
#     {"recon": 422.5, "taskgen": 18.1, "scan": 234.2,
#      "chain_router":..., "agent_coordinator":..., "verify": 0.006}
#     ← **没有 `report` 键**
# ⇒ 报告 `unmeasured_phases` 含 `report`
# ⇒ 根因同型：`await ...` 与 `self._phase_timings['report'] = ...`
#   是**顺序两行**，一旦该阶段抛异常/超时，第二行永不执行。
# ============================================================
def test_report_phase_timing_is_recorded():
    """⛔⛔ `report` 必须记账（实测它曾整个缺失）。"""
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))
    calls = {
        c.args[0].value
        for c in ast.walk(tree)
        if isinstance(c, ast.Call)
        and isinstance(c.func, ast.Attribute)
        and c.func.attr == "_record_phase_timing"
        and c.args
        and isinstance(c.args[0], ast.Constant)
    }
    for phase in ("recon", "taskgen", "scan", "verify", "report"):
        assert phase in calls, (
            f"`{phase}` 没有走 `_record_phase_timing` 记账"
            " ⇒ 异常路径下该段耗时彻底消失（台账显示 0 = '没测出来'而非'不耗时'）"
        )


def test_all_phase_timing_calls_are_in_finally_or_gather():
    """⛔⛔ 每个 `_record_phase_timing` 调用都必须在 `finally` 里。

    ⚠️ 例外：`scan` 走 `asyncio.gather(..., return_exceptions=True)`
    ⇒ 异常被 gather 收拢、**不会向上抛到调用点**
    ⇒ 那条路径天然安全，本守卫显式按行号确认它在 gather 之后（不是放过）。

    ⚠️⚠️ 写这个守卫时我第一版犯了两个错（都被本守卫自己抓出来）：
      ① 拿 `str.find()` 的**字符偏移**去比 `lineno`（**行号**）⇒ 单位不一致
      ② `find` 全文搜索 ⇒ 拿到的是**第一个** `return_exceptions=True`
         （本文件测试代码里也有一个）⇒ 判断依据落到错误的行
      ⇒ 正确做法：一律用 **AST 行号**，并在同一 `Try`/`gather` 结构内判定。
    """
    tree = ast.parse(ORCH.read_text(encoding="utf-8"))

    # gather(..., return_exceptions=True) 所在的行号集合（AST，非文本偏移）
    gather_lines = {
        n.lineno for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "gather"
        and any(kw.arg == "return_exceptions" for kw in n.keywords)
    }
    assert gather_lines, "找不到 gather(..., return_exceptions=True) ⇒ 守卫前提失效"

    # finally 内的调用
    protected = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Try) and n.finalbody:
            for c in ast.walk(ast.Module(body=n.finalbody, type_ignores=[])):
                if (isinstance(c, ast.Call)
                        and isinstance(c.func, ast.Attribute)
                        and c.func.attr == "_record_phase_timing"
                        and c.args and isinstance(c.args[0], ast.Constant)):
                    protected.add(c.lineno)

    calls = [
        c for c in ast.walk(tree)
        if isinstance(c, ast.Call)
        and isinstance(c.func, ast.Attribute)
        and c.func.attr == "_record_phase_timing"
        and c.args and isinstance(c.args[0], ast.Constant)
        and c.args[0].value != "name"
    ]
    assert calls, "没有任何阶段计时调用 ⇒ 守卫前提失效"

    for c in calls:
        phase = c.args[0].value
        if c.lineno in protected:
            continue
        # 例外：位于 gather(return_exceptions=True) 之后的 scan
        assert phase == "scan" and any(g < c.lineno for g in gather_lines), (
            f"`{phase}` 的计时在 line {c.lineno}，既不在 finally 里，"
            f"也不在 gather(return_exceptions=True)（行 {sorted(gather_lines)}）之后"
            " ⇒ 该阶段抛异常时耗时彻底消失"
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
    fns = _fns_with_root(tree)
    assert fns, "找不到 main_async（函数改名？守卫需同步）"
    calls = [
        n for fn in fns for n in ast.walk(fn)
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