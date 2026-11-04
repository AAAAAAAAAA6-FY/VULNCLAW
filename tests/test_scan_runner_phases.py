# -*- coding: utf-8 -*-
"""`scan_runner.main_async` 阶段拆分的等价性守卫（2026-10-26）。

**为什么必须有**
────────────────
`main_async` 原本是 **1930 行**（AST 实测 1389..3318）的单体函数：一个 1072 行的
`try`、里面一条 947 行的 `if args.dag:`。拆分本身不产生功能，但**拆错会产生静默
的功能失效**，而项目里已有多个「测试全绿但功能从未生效」的历史缺陷
（见 AGENTS.md 四、`tests/test_phase_breakdown.py` 的事故记录）。

因此这里不测"代码长什么样"，只钉四件**会真出事**的事实：

  (a) `main_async` 行数 ≤ 400（AST `end_lineno - lineno + 1`）。
      不钉住 ⇒ 下一次"顺手加两行"会把骨架重新养成单体函数，拆分收益归零。
  (b) 每个阶段函数存在、是**模块级** `async def`、且被 `main_async` **实际调用**
      （AST 遍历 Call 节点 + 沿调用边求可达闭包，**不是**文本 grep）。
      只查存在性会漏掉"函数写了但没人调"——那等于没拆。
  (c) 阶段调用**顺序**（AST 里 Call 的出现顺序 == 预期列表）。
      顺序错乱会让 `_phase_persist_json` 拿到未赋值的 `report`，或让
      `_phase_print_summary` 在落盘前跑 ⇒ 报告缺失却"看起来跑完了"。
  (d) **RED 对照**：把某个 phase 调用注释掉 ⇒ (b)(c) 必须变红。
      这是本文件唯一能证明"守卫不是恒真"的手段，见 `test_red_control_*`。

⚠️ 口径纪律（本项目踩过的坑，照抄 `test_phase_breakdown.py` 的教训）：
  用 **AST / 结构化判定**，不用 `'_phase_dag_scan' in src` 这类文本匹配 ——
  源码注释与 docstring 里就写着这些名字，文本匹配会**假绿**。

⚠️ 另一个已实测的坑（2026-10-26 本次拆分当场踩到）：
  阶段函数是 `async def`，调用点**必须 `await`**。漏了 `await` 时语法完全合法、
  import 完全成功、AST 里也有 Call 节点 ⇒ (b)(c) 全绿，但协程**从不执行**，
  整个扫描变成空转。所以 `test_every_phase_call_is_awaited` 是独立一条硬断言。
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCAN_RUNNER = ROOT / "src" / "vulnclaw" / "runners" / "scan_runner.py"

#: `main_async` 的行数上限（任务书硬指标：1930 → ≤400）。
MAX_MAIN_ASYNC_LINES = 400

#: 必须存在的阶段函数，**按 `main_async` 里的调用顺序**排列。
#: 顺序即语义：自检 → 指标 → 网络预检 → 目标归一 → Cookie → 横幅 → 会话
#:            → 执行（DAG / v100 二选一）→ 落盘 → 出报告 → 收尾摘要
EXPECTED_PHASES = [
    "_phase_startup_selfcheck",
    "_phase_metrics_and_http2",
    "_phase_network_preflight",
    "_phase_resolve_target",
    "_phase_prepare_cookies",
    "_phase_print_banner",
    "_phase_select_session",
    "_phase_dag_scan",
    "_phase_v100_scan",
    "_phase_persist_json",
    "_phase_render_reports",
    "_phase_print_summary",
]


# ============================================================
# AST 小工具
# ============================================================
def _tree() -> ast.Module:
    return ast.parse(SCAN_RUNNER.read_text(encoding="utf-8"))


def _module_defs(tree: ast.Module) -> dict[str, ast.AST]:
    return {
        n.name: n
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _main_async(tree: ast.Module) -> ast.AsyncFunctionDef:
    fn = next(
        (n for n in tree.body
         if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async"),
        None,
    )
    assert fn is not None, (
        "找不到模块级 `main_async`（函数改名 / 被搬走？）—— 本守卫需同步更新"
    )
    return fn


def _phase_calls_in_order(fn: ast.AST) -> list[str]:
    """`fn` 体内**按行号顺序**出现的阶段函数调用名（只认直接 `Call`）。"""
    hits = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        name = None
        if isinstance(node.func, ast.Name):
            name = node.func.id
        if name and name in EXPECTED_PHASES:
            hits.append((node.lineno, name))
    return [name for _lineno, name in sorted(hits)]


def _reachable_from_main(tree: ast.Module) -> set[str]:
    """从 `main_async` 沿**模块级函数**调用边可达的函数名集合（含自身）。"""
    defs = _module_defs(tree)
    main = _main_async(tree)
    seen, stack = {"main_async"}, [main]
    while stack:
        cur = stack.pop()
        for node in ast.walk(cur):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in defs and node.func.id not in seen):
                seen.add(node.func.id)
                stack.append(defs[node.func.id])
    return seen


# ============================================================
# (a) 行数上限
# ============================================================
def test_main_async_is_at_most_400_lines():
    """⛔ `main_async` ≤ 400 行（AST 口径，含函数头与 docstring）。

    不钉住 ⇒ "顺手加两行"会把骨架重新养成单体函数，拆分收益归零。
    """
    fn = _main_async(_tree())
    n = fn.end_lineno - fn.lineno + 1
    assert n <= MAX_MAIN_ASYNC_LINES, (
        f"main_async 现有 {n} 行（{fn.lineno}..{fn.end_lineno}），"
        f"超过上限 {MAX_MAIN_ASYNC_LINES} 行\n"
        "  ⇒ 请把新逻辑放进对应的 `_phase_*` 阶段函数，不要往骨架里加"
    )


# ============================================================
# (b) 阶段函数存在 / 是 async / 真被调用
# ============================================================
@pytest.mark.parametrize("name", EXPECTED_PHASES)
def test_phase_exists_as_module_level_async_def(name):
    """⛔ 每个阶段必须是**模块级** `async def`（不是嵌套函数、不是同步函数）。

    嵌套函数会让守卫的"实际调用"判定失效，且无法单独测试/复用。
    """
    defs = _module_defs(_tree())
    assert name in defs, (
        f"模块顶层找不到 `{name}` —— 阶段函数被删/改名/搬进别的函数了？"
    )
    assert isinstance(defs[name], ast.AsyncFunctionDef), (
        f"`{name}` 必须是 `async def`（它 await 了网络/编排层）"
    )


@pytest.mark.parametrize("name", EXPECTED_PHASES)
def test_phase_is_actually_called_from_main_async(name):
    """⛔ 每个阶段必须被 `main_async` **实际调用**（AST Call 节点）。

    只查"函数存在"会漏掉"写了但没人调"——那等于没拆，而且更难发现。
    """
    tree = _tree()
    called = set(_phase_calls_in_order(_main_async(tree)))
    assert name in called, (
        f"`main_async` 里没有调用 `{name}`\n"
        f"  实际调用：{sorted(called)}\n"
        "  ⇒ 阶段函数写了却没人调 = 那段逻辑从未执行（本项目历史缺陷同型）"
    )
    # 再做一次"可达性"交叉验证：防止调用被写在别的函数里而 main_async 到不了。
    assert name in _reachable_from_main(tree), (
        f"`{name}` 从 main_async 不可达（调用点被搬进了不可达分支？）"
    )


def test_every_phase_call_is_awaited():
    """⛔ 阶段调用**必须带 `await`**（2026-10-26 本次拆分当场踩到的坑）。

    事故形态：阶段函数是 `async def`，调用点漏写 `await` ⇒
      * 语法合法、import 成功、AST 里也有 Call 节点 ⇒ (b)(c) 全绿；
      * 但协程对象从未被驱动 ⇒ **整段扫描逻辑空转**，报告照样"生成"（空报告）。
    这正是本项目反复出现的"测试全绿但功能从未生效"。
    """
    fn = _main_async(_tree())
    awaited = set()
    bare = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.id if isinstance(node.func, ast.Name) else None
        if name not in EXPECTED_PHASES:
            continue
        bare.append((node.lineno, name))
    for node in ast.walk(fn):
        if isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
            inner = node.value.func
            if isinstance(inner, ast.Name) and inner.id in EXPECTED_PHASES:
                awaited.add(inner.id)
    missing = [n for _ln, n in bare if n not in awaited]
    assert not missing, (
        f"这些阶段调用没有 `await`：{sorted(set(missing))}\n"
        "  ⇒ 协程从不执行，扫描空转但一切「看起来正常」"
    )


# ============================================================
# (c) 调用顺序
# ============================================================
def test_phase_call_order_matches_expected():
    """⛔ 阶段调用顺序必须与 `EXPECTED_PHASES` 一致（AST 行号顺序）。

    顺序错乱的后果是**静默**的：
      * `_phase_persist_json` 跑在 `_phase_v100_scan` 之前 ⇒ `report` 还是 None，
        落盘出空报告（而 `except` 分支还会"看起来正常"）；
      * `_phase_print_summary` 跑在落盘之前 ⇒ 终端说"完成"，盘上没有文件。
    """
    got = _phase_calls_in_order(_main_async(_tree()))
    assert got == EXPECTED_PHASES, (
        "阶段调用顺序与预期不符\n"
        f"  期望：{EXPECTED_PHASES}\n"
        f"  实际：{got}\n"
        "  ⇒ 顺序即语义（report 赋值 / 落盘 / 收尾都依赖前一步）"
    )


# ============================================================
# 铁律 2：不新增 module-level 可变全局
# ============================================================
def test_no_new_mutable_module_globals():
    """⛔ 拆分不得新增 module-level 可变全局（跨阶段一律参数 + 返回值）。

    允许的模块级名字 = 拆分前的白名单。新增任何一个可变容器/实例都算违规：
    那会把"显式数据流"退化成隐式全局，正是本仓库 48 个待还全局债的成因。
    """
    tree = _tree()
    allowed = {"COOKIE_DIR", "REPORT_DIR", "_BUDGET_SKIP_TOKEN"}
    found = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    found.add(t.id)
    extra = found - allowed
    assert not extra, (
        f"新增了 module-level 全局：{sorted(extra)}\n"
        "  ⇒ 跨阶段变量请用「显式参数传入 + 返回值传出」"
    )


# ============================================================
# 铁律 3：try/except/finally 边界归属（固定选择，不允许一半一半）
# ============================================================
def test_try_boundary_stays_in_main_async():
    """⛔ 原 1748 行那个 `try` 连同两个 except + finally **留在 main_async**。

    本仓库固定选择：**try 留在骨架里，只把 body 换成阶段调用**。
    理由：这样"哪个 try 包住哪几行"与拆分前逐行等价，
    `except KeyboardInterrupt` 的 stub 兜底 / `finally` 的资源收口
    仍然覆盖两个执行分支（DAG 与 v100）。

    若把 try 搬进阶段函数，`report` 的 stub 与 finally 收口就会分裂成两份，
    与 `tests/test_output_persist_guards.py` 里那三条事故守卫直接冲突。
    """
    fn = _main_async(_tree())
    tries = [n for n in fn.body if isinstance(n, ast.Try)]
    assert tries, "main_async 骨架里没有 try —— 异常边界被搬走了？"
    # 必须同时有 KeyboardInterrupt 与 Exception 两个 handler + 非空 finally
    ki = any(
        isinstance(h.type, ast.Name) and h.type.id == "KeyboardInterrupt"
        for t in tries for h in t.handlers
    )
    ex = any(
        isinstance(h.type, ast.Name) and h.type.id == "Exception"
        for t in tries for h in t.handlers
    )
    fin = any(bool(t.finalbody) for t in tries)
    assert ki, "`except KeyboardInterrupt` 不在 main_async 的 try 上（Ctrl+C 出报告的路径断了）"
    assert ex, "`except Exception` 不在 main_async 的 try 上"
    assert fin, "`finally` 不在 main_async 的 try 上（资源收口会漏）"


def test_dag_and_v100_phases_are_inside_the_same_try():
    """⛔ DAG / v100 两个分支的阶段调用必须被**同一个 try** 包住。

    这是 `test_try_boundary_stays_in_main_async` 的补充：只看"有 try"不够，
    还要确认两个执行分支**都在**它里面（否则 `report` stub 只覆盖一条路径）。
    """
    fn = _main_async(_tree())
    try_node = next((n for n in fn.body if isinstance(n, ast.Try)), None)
    assert try_node is not None, "main_async 里没有 try"

    def _names_in(node):
        return {n.func.id for n in ast.walk(node)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}

    inside = _names_in(try_node)
    for phase in ("_phase_dag_scan", "_phase_v100_scan"):
        assert phase in inside, (
            f"`{phase}` 不在 main_async 的 try 体内\n"
            "  ⇒ 该分支的异常不会被 except/finally 兜住（Ctrl+C 拿不到报告）"
        )


# ============================================================
# 铁律 4：早退分支的显式返回值（逐处核对）
# ============================================================
def test_resolve_target_early_exit_is_explicit():
    """⛔ `_phase_resolve_target` 必须用返回值表达"原实现 return"。

    原 1517-1525：`if not target: print(...); return`。
    抽成函数后必须**返回 None**，由 main_async 立刻 `return`；
    若改成 `raise` 或静默吞掉，控制流就与原来不等价。
    """
    defs = _module_defs(_tree())
    fn = defs.get("_phase_resolve_target")
    assert isinstance(fn, ast.AsyncFunctionDef)
    rets = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    assert rets, "`_phase_resolve_target` 里没有 return（早退语义丢了）"
    assert any(r.value is None for r in rets), (
        "早退分支没有 `return None` ⇒ main_async 无法区分「缺目标」与「有目标」"
    )
    # main_async 必须对 None 做立即 return
    main = _main_async(_tree())
    guards = [
        n for n in ast.walk(main)
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.Compare)
        and isinstance(n.test.left, ast.Name)
        and n.test.left.id == "target"
        and any(isinstance(op, ast.Is) for op in n.test.ops)
        and any(isinstance(c, ast.Constant) and c.value is None for c in n.test.comparators)
    ]
    assert guards, "main_async 里没有 `if target is None: return` 守卫"
    assert any(isinstance(s, ast.Return) for g in guards for s in g.body), (
        "`if target is None` 分支里没有 return ⇒ 会带着 None 继续扫"
    )


def test_code_audit_early_exit_preserves_return_value():
    """⛔ `_phase_select_session` 必须把 `run_code_audit` 的**返回值**带回 main_async。

    原 1700-1704：`elif args.code is not False and args.code is not None:
                     return await run_code_audit(args)`
    `main_async` 的返回值就是 `run_code_audit` 的返回值 —— 抽函数后必须仍是
    "原样返回该值"，不能变成 `return None`（那会让 CLI 拿不到退出码/结果）。
    """
    defs = _module_defs(_tree())
    fn = defs.get("_phase_select_session")
    assert isinstance(fn, ast.AsyncFunctionDef)
    has_audit_await = any(
        isinstance(n, ast.Await)
        and isinstance(n.value, ast.Call)
        and isinstance(n.value.func, ast.Name)
        and n.value.func.id == "run_code_audit"
        for n in ast.walk(fn)
    )
    assert has_audit_await, (
        "`_phase_select_session` 里没有 `await run_code_audit(...)` —— "
        "代码审计分支被删掉了？"
    )
    # 必须被 return 出去（作为元组元素），而不是丢弃
    returned = [
        n for n in ast.walk(fn)
        if isinstance(n, ast.Return) and n.value is not None
    ]
    assert any(
        isinstance(r.value, ast.Tuple)
        and any(isinstance(e, ast.Await) for e in r.value.elts)
        for r in returned
    ), (
        "`run_code_audit` 的结果没有被 return 出去 ⇒ main_async 拿不到审计结果，"
        "CLI 返回值与拆分前不一致"
    )


def test_dag_phase_early_exits_are_explicit():
    """⛔ `_phase_dag_scan` 的两处原 `return`（1811 / 1835）必须显式返回。

    原实现：
      1811  `except: print(读取目标列表失败); return`
      1835  `if not targets: print(无有效目); return`
    抽成函数后两者都必须让 main_async **立刻 return**（且 finally 照常执行）。
    这里钉住"存在早退返回值"，并钉住 main_async 对它的判断。
    """
    defs = _module_defs(_tree())
    fn = defs.get("_phase_dag_scan")
    assert isinstance(fn, ast.AsyncFunctionDef)
    rets = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    assert len(rets) >= 2, (
        f"`_phase_dag_scan` 里只有 {len(rets)} 处 return —— "
        "原实现的 1811 / 1835 两处早退有一处丢了（会带着空 targets 继续跑）"
    )
    main = _main_async(_tree())
    # main_async 必须检查早退标志并 return
    ok = False
    for node in ast.walk(main):
        if isinstance(node, ast.If) and any(
            isinstance(s, ast.Return) for s in node.body
        ):
            names = {n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)}
            if names & {"_dag_early", "_code_audit_ran"}:
                ok = True
    assert ok, (
        "main_async 没有对阶段函数的早退标志做 `if <flag>: return`\n"
        "  ⇒ DAG 读列表失败 / 无有效目标时不会退出，会继续用空 targets 跑"
    )


# ============================================================
# (d) RED 对照：证明守卫不是恒真
# ============================================================
def _mutate(src: str, phase: str) -> str:
    """把 `await <phase>(...)` 那一行注释掉（模拟"拆分时漏了一行"）。"""
    out = []
    hit = False
    for line in src.splitlines(keepends=True):
        if (not hit) and f"await {phase}(" in line and not line.lstrip().startswith("#"):
            indent = line[:len(line) - len(line.lstrip())]
            out.append(f"{indent}# [RED-CONTROL] {line.lstrip()}")
            hit = True
            continue
        out.append(line)
    assert hit, f"RED 对照失败：源码里找不到 `await {phase}(`"
    return "".join(out)


@pytest.mark.parametrize("phase", ["_phase_dag_scan", "_phase_persist_json"])
def test_red_control_missing_phase_call_turns_guards_red(phase, tmp_path, monkeypatch):
    """⛔ RED 对照：注释掉一个 phase 调用 ⇒ (b)(c) 必须红。

    这是本文件唯一能证明"守卫不是恒真"的手段。
    做法：把源码复制到 tmp、注释掉一行、让守卫模块读这份副本，
    然后**在测试里直接复用守卫的判定函数**，断言它确实报错。

    （不用 `pytest` 嵌套跑自己的原因：那会递归执行整个文件、成本高且易假绿。）
    """
    src = SCAN_RUNNER.read_text(encoding="utf-8")
    mutated = _mutate(src, phase)
    tree = ast.parse(mutated)
    main = _main_async(tree)

    got = _phase_calls_in_order(main)
    assert phase not in got, (
        f"RED 对照无效：注释掉 `await {phase}(` 后调用列表里仍有它\n"
        f"  实际：{got}"
    )
    assert got != EXPECTED_PHASES, (
        "RED 对照无效：注释掉一个阶段调用后，顺序断言**依然**与预期相等 —— "
        "说明 (c) 是恒真的，守卫没有价值"
    )


def test_red_control_missing_await_turns_guard_red():
    """⛔ RED 对照：把 `await` 去掉 ⇒ await 守卫必须红。

    这条对应 2026-10-26 本次拆分**真实踩到**的缺陷（生成器漏写 await，
    语法/import/AST 全绿，协程从不执行）。
    """
    src = SCAN_RUNNER.read_text(encoding="utf-8")
    mutated = src.replace(
        "await _phase_persist_json(args, target, report, _ptimer)",
        "_phase_persist_json(args, target, report, _ptimer)",
        1,
    )
    assert mutated != src, "RED 对照失败：源码里找不到该 await 调用"

    tree = ast.parse(mutated)
    main = _main_async(tree)
    awaited = {
        n.value.func.id
        for n in ast.walk(main)
        if isinstance(n, ast.Await) and isinstance(n.value, ast.Call)
        and isinstance(n.value.func, ast.Name)
    }
    called = {
        n.func.id for n in ast.walk(main)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        and n.func.id in EXPECTED_PHASES
    }
    assert "_phase_persist_json" in called, "RED 对照无效：调用点都不见了"
    assert "_phase_persist_json" not in awaited, (
        "RED 对照无效：去掉 await 后仍被判定为 awaited ⇒ await 守卫是恒真的"
    )
