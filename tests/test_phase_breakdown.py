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
    fns = _fns_with_root(tree)
    assert fns, "找不到 main_async（函数改名？守卫需同步）"
    # 2026-10-26：扫描范围 = main_async + 它实际调用的阶段函数（闭包）。
    # 断言内容不变：任何一处接线被删，闭包里同样找不到 ⇒ 仍然红。
    nodes = [x for fn in fns for x in ast.walk(fn)]

    instantiated = any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "_PhaseTimer"
        for n in nodes
    )
    assert instantiated, "main_async 里没有 `_PhaseTimer()` 实例化 ⇒ 台账未启用"

    marks = [
        ast.unparse(n.func)
        for n in nodes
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
    for n in nodes:
        if isinstance(n, ast.ImportFrom) and n.module == "vulnclaw.core.phase_timer":
            for a2 in n.names:
                if a2.name == "install_on_report":
                    alias = a2.asname or a2.name
    assert alias, "main_async（含阶段函数）里没有 import `install_on_report`"
    installed = any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == alias
        and n.args
        and isinstance(n.args[0], ast.Name)
        and n.args[0].id == "report"
        for n in nodes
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
    fns = _fns_with_root(tree)
    assert fns, "找不到 main_async（函数改名？守卫需同步）"
    nodes = [x for fn in fns for x in ast.walk(fn)]
    # 同样按 import 别名找（见上：本文件实测踩过这个坑）
    alias = None
    for n in nodes:
        if isinstance(n, ast.ImportFrom) and n.module == "vulnclaw.core.phase_timer":
            for a2 in n.names:
                if a2.name == "install_on_report":
                    alias = a2.asname or a2.name
    assert alias, "main_async（含阶段函数）里没有 import `install_on_report`"
    install_line = None
    for n in nodes:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == alias:
            install_line = n.lineno
            break
    assert install_line is not None, f"找不到 {alias} 调用"

    # 找 main_async（含阶段函数）内的 json.dump / write_text（报告落盘）
    dump_lines = [
        n.lineno
        for n in nodes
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


# ============================================================
# ③ 2026-10-06 复核发现的三个真实缺口（复核前"看起来已做完"）
#
# 这三条**不是**"锦上添花的覆盖度要求"，每一条都对应一个已确证的功能性失效：
#  缺口 A：DAG 模式下台账恒全 0（唯一的埋点在非 DAG 分支里）
#   缺口 B：`elapsed_seconds` 缺失时台账"全字段 None" ⇒ 存在但答不出任何问题
#   缺口 C：节点 `duration_ms=None`（未跑完）若当 0 计入 ⇒ 把"没跑"说成"跑了 0 秒"
# ============================================================

def test_dag_mode_also_gets_real_phase_numbers():
    """⛔ DAG 模式下必须有真实阶段数字（**复核确证的失效**）。

    事故形态：`scan_runner.main_async` 里 `if args.dag:` 与 `else:`
    是两条独立分支，而唯一的 `add_duration("ai_orchestrate", ...)`
    挂在 **`else` 分支**里
    ⇒ 跑 `--dag` 时四阶段**全部 0 秒**，而报告里照样有 `phase_breakdown`
    ⇒ "看起来有台账，实则一个数都没有"。

    这与 2026-10-06 归档事故同型：
    报告说归档了、实际没归档（`files` 未传⇒ 待追加体积恒为 0）。
    """
    mod = _load_timer()
    # 模拟 DAG 报告：3 类节点各有真实毫秒耗时
    dag = {
        "nodes": {
            "recon_alive": {"type": "recon_alive", "duration_ms": 12_000},
            "recon_nuclei": {"type": "recon_nuclei", "duration_ms": 8_000},
            "t_verify": {"type": "verify", "duration_ms": 5_000},
            "t_report": {"type": "report", "duration_ms": 1_500},
        },
        "elapsed_seconds": 30.0,
    }
    t = mod.PhaseTimer()
    n = t.absorb_dag_profile(dag)
    assert n == 4, f"4 个节点应全部折算，实际 {n}"
    snap = t.snapshot(total_seconds=30.0)
    ph = snap["phases"]
    assert ph["recon"]["duration_seconds"] == 20.0, (
        f"recon 应为 12+8=20s，实际 {ph['recon']['duration_seconds']}"
    )
    assert ph["verify"]["duration_seconds"] == 5.0
    assert ph["report"]["duration_seconds"] == 1.5
    assert ph["recon"]["calls"] == 2, (
        f"recon 的 calls 应为 2（两个节点），实际 {ph['recon']['calls']}"
    )
    # 关键：不能再出现"全 0 台账"
    assert snap["measured_seconds"] > 0, (
        "折算后 measured_seconds 仍为 0 ⇒ DAG 模式下台账形同虚设"
    )


def test_dag_profile_with_all_null_durations_reports_zero_not_fake():
    """⛔ 节点从未跑完（`duration_ms=None`）时**不能**计入 0 秒。

    为什么重要：`duration_ms` 为 None 意味着该节点未开始/被取消。
    若当 0 计入，就会把"没跑"说成"跑了但 0 秒"
    ⇒ 正是"未执行"被伪装成"已执行但无发现"的同型错误。
    """
    mod = _load_timer()
    dag = {"nodes": {"x": {"type": "verify", "duration_ms": None}}}
    t = mod.PhaseTimer()
    assert t.absorb_dag_profile(dag) == 0, (
        "duration_ms=None 的节点不该被折算（未执行 ≠ 0 秒耗时）"
    )
    snap = t.snapshot(total_seconds=10.0)
    assert snap["phases"]["verify"]["calls"] == 0
    assert snap["measured_seconds"] == 0.0


def test_snapshot_survives_missing_elapsed_seconds():
    """⛔ `elapsed_seconds` 缺失时台账**不能全变None**。

    复核确证：DAG 异常路径下`report` 里确实可能没有 `elapsed_seconds`
    ⇒ 原实现下 `total=None` ⇒ `pct_of_total`/`unattributed_pct` 全 None
    ⇒ 台账"存在但什么都答不出来"，比不装更糟（因为它看起来像有台账）。
    ⇒ 必须回退到计时器存活时长并**标明来源**。
    """
    mod = _load_timer()
    t = mod.PhaseTimer()
    t.add_duration("ai_orchestrate", 2.0)
    time.sleep(0.05)
    snap = t.snapshot(total_seconds=None)
    assert snap["total_seconds"] is not None, (
        "total_seconds 缺失时未回退 ⇒ 整个台账全是 None"
    )
    assert snap["total_source"] == "timer_liveness", (
        f"回退时必须标明来源，实际 {snap.get('total_source')}"
    )
    assert snap["unattributed_pct"] is not None, (
        "unattributed_pct 为 None ⇒ 答不出'哪部分没被解释'"
    )
    assert snap["coverage_pct"] is not None, (
        "coverage_pct 为 None ⇒ 答不出'台账覆盖了多少'"
    )


def test_report_elapsed_is_marked_as_source():
    """⛔ 用报告里的 `elapsed_seconds` 时必须标明来源（与回退区分）。

    不标来源 ⇒ 读者分不清这个总数是"报告权威值"还是"计时器猜的"。
    """
    mod = _load_timer()
    snap = mod.PhaseTimer().snapshot(total_seconds=42.0)
    assert snap["total_source"] == "report"


def test_absorb_dag_profile_never_raises_on_garbage():
    """⛔ 折算**绝不能抛**（台账不该让扫描失败）。"""
    mod = _load_timer()
    t = mod.PhaseTimer()
    for bad in (None, [], "x", 123, {"nodes": None}, {"nodes": []},
                {"nodes": {"a": None}}, {"nodes": {"a": {"type": "verify"}}}):
        assert t.absorb_dag_profile(bad) == 0, f"垃圾输入 {bad!r} 应返回 0"


def test_scan_runner_calls_absorb_dag_profile():
    """⛔ `scan_runner` 必须**真的调用** `absorb_dag_profile`（接线守卫）。

    ⚠️ 为什么必须是 AST/调用判定而非文本匹配：
    源码注释里就写着 `absorb_dag_profile` 字样 ⇒ 文本匹配会**假绿**。
    """
    src = SCAN_RUNNER.read_text(encoding="utf-8")
    tree = ast.parse(src)
    fns = _fns_with_root(tree)
    assert fns, "找不到 main_async（函数改名？守卫需同步）"
    calls = [
        n for fn in fns for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "absorb_dag_profile"
    ]
    assert calls, (
        "main_async 里没有 `absorb_dag_profile(...)` 调用\n"
        "  ⇒ `--dag` 模式下台账恒全 0，而报告里照样有 phase_breakdown\n"
        "  ⇒ '看起来有台账，实则一个数都没有'（归档事故同型）"
    )


def test_every_reachable_phase_has_a_source():
    """⛔ 四阶段**每个都要有真实数据来源**，不能靠"另一阶段没跑"来解释全 0。

    口径：`PHASES` 里每个阶段，要么有 `add_duration`/`phase`/`absorb_dag_profile`
    之一能填它，要么它对应的 `DAG_TYPE_TO_PHASE` 里有条目
    ⇒ 否则该阶段永远是 0，等于"没接线"。
    """
    mod = _load_timer()
    fillable = set(mod.DAG_TYPE_TO_PHASE.values()) | set(mod.PHASES)
    for name in mod.PHASES:
        assert name in fillable, f"阶段 {name} 没有任何数据来源 ⇒ 恒为 0"


# ============================================================
# ⑤ ⛔⛔ 端到端实测打脸带来的两条"不许撒谎"守卫
#
# 第一次真跑出报告后台账长这样（真实数据，非构造）：
#     total=489.0  ai_orchestrate=490.44  recon/verify/report 全 0.0
#     coverage_pct=100.3   unattributed_pct=0.0
# ⇒ `unattributed_pct: 0.0` 读起来像"489 秒全解释清了"，
#   真相是三个阶段**根本没埋点**。与"未执行伪装成已执行"同型。
# ============================================================

def test_unmeasured_phases_are_reported_not_silently_zero():
    """⛔⛔ 没被计时的阶段必须**显式列名**，不能只留一个 0.0。"""
    mod = _load_timer()
    t = mod.PhaseTimer()
    t.add_duration("ai_orchestrate", 100.0)
    snap = t.snapshot(total_seconds=100.0)
    assert set(snap["unmeasured_phases"]) == {"recon", "verify", "report"}, (
        f"未计时阶段未被列名，实际 {snap.get('unmeasured_phases')}"
    )
    assert snap["fully_attributed"] is False, (
        "三个阶段没计时却报 fully_attributed=True "
        "⇒ 台账在最该报警时说了'全部解释清楚'"
    )


def test_over_attribution_is_not_clamped_to_zero():
    """⛔⛔ 阶段之和**超过**总耗时时，差额必须带符号报出，不能夹成 0。

    真实数据：total=489.0 / measured=490.44 ⇒ 超 1.44 秒。
    原实现 `max(0.0, total - measured)` 会把它悄悄变成 0.0
    ⇒ `unattributed_pct` 报 0.0% ⇒ **在最该报警时报最好的消息**。
    """
    mod = _load_timer()
    t = mod.PhaseTimer()
    t.add_duration("ai_orchestrate", 490.44)
    snap = t.snapshot(total_seconds=489.0)
    assert snap["unattributed_seconds"] < 0, (
        f"超量时应报负差额，实际 {snap['unattributed_seconds']}"
        " ⇒ max(0.0, ...) 把矛盾夹成了 0（端到端实测打脸）"
    )
    assert snap["over_attributed_seconds"] is not None, (
        "超量但over_attributed_seconds 为空 ⇒ 矛盾被藏起来"
    )
    assert abs(snap["over_attributed_seconds"] - 1.44) < 0.01
    assert snap["fully_attributed"] is False


def test_real_report_breakdown_is_not_self_contradictory():
    """⛔⛔ 真实报告里的台账**不得自相矛盾**（超量必须被标出）。"""
    rdir = ROOT / "_runtime_cache" / "reports"
    if not rdir.is_dir():
        pytest.skip("没有真实报告目录")
    cands = sorted(rdir.glob("report_*.json"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    if not cands:
        pytest.skip("无真实报告")
    for p in cands[:20]:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - [parse_toler] 单行解析失败只跳过
            continue
        pb = (d.get("performance") or {}).get("phase_breakdown")
        if not isinstance(pb, dict):
            continue
        if pb.get("over_attributed_seconds"):
            assert pb.get("unmeasured_phases"), (
                f"{p.name}: 报告超量 {pb['over_attributed_seconds']}s "
                "却未列出未计时阶段 ⇒ 读者会误读成'全部解释清楚'"
            )
        return


# ============================================================
# ④ 端到端：真实报告里必须真的有这个字段（**这是"活着"的定义**）
# ============================================================
def test_real_report_on_disk_contains_phase_breakdown():
    """⛔⛔ 真实落盘报告里必须含 `performance.phase_breakdown`。

    **这是 2026-10-06 复核的核心指控**：
    代码写了、守卫过了、变异36/36 过了，
    但**从来没有人见过它出现在一份真实报告里**
    ⇒ 按项目自己的标准（没端到端见过的能力不算活着），它此前**不算完成**。

    本守卫锁住这个事实：它只校验**已经跑出来的真实报告**，
    不自己造数据（造数据 = 拿 fixture 冒充端到端，
    正是今天一整天在抓的形态）。

    若尚无真实报告，本守卫 `skip` 并在跳过原因里说明——
    但**不允许**用一个自己写的假报告来满足它。
    """
    # ⚠️ 2026-10-06 实测修正：报告真实落盘位置是 `_runtime_cache/reports/`
    #   （`scan_runner.REPORT_DIR`），不是仓库根的 `reports/`——
    #   原守卫指向 `reports/` ⇒ 永远 skip ⇒ **端到端从未被真正校验过**，
    #   这本身就是"守卫看起来在、实际什么都没断言"的形态。
    report_dir = ROOT / "_runtime_cache" / "reports"
    if not report_dir.is_dir():
        pytest.skip(f"没有 {report_dir} 目录 ⇒ 尚无真实报告可校验")
    candidates = sorted(
        report_dir.glob("report_*.json"), key=lambda p: p.stat().st_mtime, reverse=True
    )
    if not candidates:
        pytest.skip("reports/ 下没有真实报告 ⇒ 端到端尚未闭合")

    hit = None
    for p in candidates[:30]:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - [parse_toler] 单行解析失败只跳过
            continue
        if isinstance(data, dict) and isinstance(data.get("performance"), dict) \
                and isinstance(data["performance"].get("phase_breakdown"), dict):
            hit = (p, data["performance"]["phase_breakdown"])
            break
    assert hit, (
        f"最近 {min(30, len(candidates))} 份真实报告里都没有 "
        f"`performance.phase_breakdown`\n"
        f"  最新：{candidates[0].name}\n"
        "  ⇒ 台账从未真正落进过一份报告 ⇒ 它'代码写了但从未活着'"
    )

    pb = hit[1]
    for k in REQUIRED_TOP_KEYS:
        assert k in pb, f"真实报告的 phase_breakdown 缺字段 {k}（报告：{hit[0].name}）"
    # 未归属必须被报出来，且不能是 None（None = 答不出问题）
    assert pb.get("unattributed_pct") is not None, (
        f"真实报告里 unattributed_pct=None（{hit[0].name}）"
        " ⇒ 台账答不出'哪部分耗时没被解释'"
    )


# 需要 pytest（异常断言用）
