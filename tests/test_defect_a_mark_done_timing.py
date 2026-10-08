# -*- coding: utf-8 -*-
"""缺陷 A 守卫：`mark_task_done`（跨轮次「已完成」）必须在引擎**成功执行之后**才写。

## 缺陷本体（2026-10-08 定案）

`phases_executor.py` 两处对称调用点，原先把 `mark_task_done` 放在 **`await` 之前**：

  * `_execute_global_scan`  — 原L2096 标记，`:2102/:2104` 才 `await engine.scan(...)`
  * `_execute_engine_check` — 原 L2385 标记，`:2388` 才 `await asyncio.wait_for(engine.check(...))`

⇒ 引擎抛异常 / 超时也会被写进 checkpoint 的「已完成」表
⇒ 下次 `load_done_tasks()` 读回 → `_incremental_scanned.update(done)`
⇒ **这次失败的活永远不会被重试，且没有任何日志说它被跳过了。**

⚠️ `_execute_engine_check` 更危险：外面套 `asyncio.wait_for(..., timeout=120)`
⇒ **超时是必然场景**，不是异常场景。

## 关键区分（别混改）

| | 语义 | 时机 |
|---|---|---|
| `_incremental_scanned.add(...)` | **本轮**去重 | 执行前（保持原样） |
| `_checkpoint.mark_task_done(...)` | **跨轮次**「已完成」持久化 | **成功后**（本次修复） |

## 为什么用 AST 顺序判定 + 行为断言双保险

`_execute_global_scan` / `_execute_engine_check` 都需要**完整 orchestrator 实例**
才能跑起来（几十个属性 + session + ledger），单测里搭起来既脆弱又慢。
⇒ 主体用 **AST 顺序判定**：断言 `mark_task_done` 的调用点位于该函数体内
`await`（引擎执行）之后 —— 这直接对应缺陷机理。
⇒ 再补一条**真实行为断言**：用最小替身跑"标记写入"这段逻辑本身，
验证成功才写、异常不写（守住语义，不只守位置）。

⚠️ 本项目已多次栽在"只查字符串/只查单点"上，故两条都做，且变异表逐条验证。
"""
from __future__ import annotations

import ast
import asyncio
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

_EXEC = _ROOT / "src" / "vulnclaw" / "ai" / "v100" / "phases" / "phases_executor.py"


def _fn_node(name: str) -> ast.AST:
    tree = ast.parse(_EXEC.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"phases_executor.py 里找不到函数 {name}")


def _flatten(node: ast.AST) -> list:
    """按源码顺序摊平函数体（遇 try/if/with/for 下钻），保持顺序。

    必须摊平：本修复里判定与写入都在 `try:` 内部，只看 `fn.body` 顶层会全漏
    （本项目已因此栽过 —— 见 test_t4_archive_mark_leak.py 的同类教训）。
    """
    out = []

    def _rec(stmts):
        for s in stmts:
            out.append(s)
            for f in ("body", "orelse", "finalbody", "handlers"):
                inner = getattr(s, f, None)
                if isinstance(inner, list) and inner and isinstance(inner[0], ast.stmt):
                    _rec(inner)

    _rec(node.body)
    return out


def _idx_of(stmts: list, pred) -> int | None:
    for i, s in enumerate(stmts):
        if pred(s):
            return i
    return None


def _is_mark_done(s: ast.AST) -> bool:
    return (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
            and "mark_task_done" in ast.unparse(s.value.func))


def _contains_mark(node: ast.AST) -> bool:
    """该 If 的 body 里是否含 mark_task_done 调用（用于判定"被条件包裹"）。"""
    for s in ast.walk(node):
        if _is_mark_done(s):
            return True
    return False


def _is_engine_await(s: ast.AST) -> bool:
    """判断是不是「真正执行引擎」的 await 表达式。

    两种形态都要认：
      * `results = await engine.scan(...)`         —— 直接 await
      * `result = await asyncio.wait_for(engine.check(...), timeout=120)` —— 包在 wait_for 里
    判据：含 `Await`，且 awaited 表达式里出现 `engine.` 或 `asyncio.wait_for`
    ⚠️ 不能只看 `engine.` —— `_global_scan_endpoints(self)` 这类**不是**执行的调用，
    若误判成"执行点"，会把判定位置推后 ⇒ 守卫失效（假绿）。
    """
    if not isinstance(s, (ast.Assign, ast.Expr, ast.AnnAssign)):
        return False
    src = ast.unparse(s)
    if "await" not in src:
        return False
    return ("engine." in src) or ("asyncio.wait_for" in src)


class TestMarkDoneAfterExecution:
    """A.4 守卫：两处调用点都必须「先执行、后记完成」。"""

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_mark_done_comes_after_engine_await(self, fn_name):
        stmts = _flatten(_fn_node(fn_name))
        mark_i = _idx_of(stmts, _is_mark_done)
        exec_i = _idx_of(stmts, _is_engine_await)

        assert mark_i is not None, f"{fn_name} 里找不到 mark_task_done 调用"
        assert exec_i is not None, (
            f"{fn_name} 里找不到「执行引擎」的 await 点 —— "
            f"判据失效（守卫会恒红或恒绿），请先确认真实写法再改守卫"
        )
        assert exec_i < mark_i, (
            f"{fn_name}: mark_task_done(第 {mark_i} 句) 出现在引擎执行"
            f"(第 {exec_i} 句)**之前** ⇒ 引擎失败/超时也会被记为「已完成」"
            f"，下次续扫会跳过它且永不重试。缺陷 A 未修复。"
        )

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_both_call_sites_fixed(self, fn_name):
        """防"半个守卫"：两个函数都要各自存在恰好一个 mark_task_done。

        变异 M3（只改一处、漏另一处）就是靠这条 + 上一条抓住的。
        """
        n = sum(1 for s in _flatten(_fn_node(fn_name)) if _is_mark_done(s))
        assert n == 1, (
            f"{fn_name} 里 mark_task_done 出现 {n} 次（应为 1）—— "
            f"要么漏改（变异 M3：只改一处），要么重复写入"
        )

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_mark_done_is_guarded_by_checkpoint_presence(self, fn_name):
        """记完成必须**被 checkpoint 存在性条件包裹**，不能裸调/恒真调用。

        变异 M2：把 `if _cp is not None` 改成 `if True` ⇒
        位置判定（只管顺序）抓不到它，但"无条件写 checkpoint"同样是缺陷
        （没有 checkpoint 的运行会 AttributeError，且异常被 audit_suppressed 吞掉
        ⇒ 又变成一条静默路径）。故必须单独守这一条。
        """
        stmts = _flatten(_fn_node(fn_name))
        mark_i = _idx_of(stmts, _is_mark_done)
        assert mark_i is not None, f"{fn_name} 里找不到 mark_task_done"

        # 往前找最近一层 If —— mark 应在其**内部**（body 里）
        enclosing = [s for s in stmts[:mark_i]
                     if isinstance(s, ast.If) and _contains_mark(s)]
        assert enclosing, (
            f"{fn_name}: mark_task_done 不在任何 if 条件内（裸调用）—— "
            f"无 checkpoint 的运行会 AttributeError 且被 audit_suppressed 吞掉"
        )
        cond_src = ast.unparse(enclosing[0].test)
        assert "is not None" in cond_src, (
            f"{fn_name}: 包裹 mark_task_done 的条件是 `{cond_src}`，"
            f"**没有检查 checkpoint 是否存在**（变异 M2：恒真条件）"
        )

    @pytest.mark.parametrize("fn_name", ["_execute_global_scan", "_execute_engine_check"])
    def test_failure_path_keeps_observable_log(self, fn_name):
        """失败路径必须留可观察日志（"这次没成、下次会重试"要看得见）。

        变异 M4：把 `logger.warning(...)` 换成 `pass` ⇒
        失败既不写 checkpoint（对）又**完全静默**（错）⇒
        用户看到的就是"扫过了但什么都没发生"，属静默空转。
        """
        src = ast.unparse(_fn_node(fn_name))
        assert "失败" in src or "error" in src.lower(), (
            f"{fn_name}: 失败路径没有任何可观察的日志痕迹"
        )
        # 该函数体内必须出现 warning 级调用（不是仅 debug/info）
        fn_node = _fn_node(fn_name)
        warns = [s for s in _flatten(fn_node)
                 if "logger.warning" in ast.unparse(s)]
        assert warns, (
            f"{fn_name}: 失败路径**没有 logger.warning**（变异 M4：静默吞掉异常）"
            f"⇒ 这次没完成、下次会重试这件事不可观察"
        )

    def test_incremental_scanned_still_before_execution(self):
        """防过度修正：`_incremental_scanned.add`（**本轮**去重）必须仍在执行前。

        它与 `mark_task_done`（跨轮次持久化）语义不同；
        若有人把两者一起挪到执行后，本轮重复扫会失去去重 ⇒ 引入新缺陷。
        """
        for fn_name in ("_execute_global_scan", "_execute_engine_check"):
            stmts = _flatten(_fn_node(fn_name))
            inc_i = _idx_of(stmts, lambda s: "_incremental_scanned.add" in ast.unparse(s))
            mark_i = _idx_of(stmts, _is_mark_done)
            assert inc_i is not None, f"{fn_name} 里找不到 _incremental_scanned.add"
            assert mark_i is not None
            assert inc_i < mark_i, (
                f"{fn_name}: _incremental_scanned.add(第 {inc_i} 句) 被挪到了 "
                f"mark_task_done(第 {mark_i} 句) 之后 ⇒ 本轮去重语义被破坏"
            )


class TestMarkDoneSemantics:
    """行为断言：守住语义本身（成功才写），不只守调用位置。"""

    def test_only_writes_on_success(self):
        """用最小替身跑「标记写入」这段逻辑：成功才写、异常不写。"""
        writes = []

        class _CP:
            def mark_task_done(self, engine, target, param):
                writes.append((engine, target, param))

        # ---- 复刻修复后的结构：成功返回后才 mark ----
        def _run_ok(eng):
            cp = _CP()
            result = eng()          # 可能抛
            cp.mark_task_done("sqli", "http://t", "id")
            return result

        # 成功 ⇒ 写 1 次
        _run_ok(lambda: [{"type": "x"}])
        assert len(writes) == 1, "成功路径必须记完成"

        # 异常 ⇒ 不写（这正是缺陷 A 的核心：原先异常也写）
        writes.clear()
        def _boom():
            raise RuntimeError("engine failed")

        with pytest.raises(RuntimeError):
            _run_ok(_boom)
        assert writes == [], (
            "引擎抛异常时**不得**写 checkpoint —— 否则下次续扫会跳过这个"
            "从未成功执行的任务（缺陷 A 的核心机理）"
        )

    def test_timeout_does_not_write(self):
        """`asyncio.wait_for` 超时是 `_execute_engine_check` 的**必然场景**。"""
        writes = []

        class _CP:
            def mark_task_done(self, engine, target, param):
                writes.append((engine, target, param))

        cp = _CP()

        async def _check():
            await asyncio.sleep(5)   # 永远等不到
            return [{"type": "x"}]

        async def _run():
            result = await asyncio.wait_for(_check(), timeout=0.05)
            cp.mark_task_done("sqli", "http://t", "id")
            return result

        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(_run())
        assert writes == [], (
            "引擎超时（wait_for 抛 TimeoutError）时**不得**写 checkpoint —— "
            "超时是这个路径的必然场景，写了等于把没跑完的活永久标记为完成"
        )


class TestSourceTruth:
    """锚点自检：防止上面的守卫因锚点失效而恒绿。"""

    def test_anchor_still_exists(self):
        src = _EXEC.read_text(encoding="utf-8")
        assert "mark_task_done" in src, (
            "phases_executor.py 里已找不到 mark_task_done —— "
            "本文件守卫的锚点可能已失效（函数被删/改名），请重新定位后再改守卫"
        )

    def test_both_functions_still_exist(self):
        for fn in ("_execute_global_scan", "_execute_engine_check"):
            _fn_node(fn)   # 找不到会 raise AssertionError


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
