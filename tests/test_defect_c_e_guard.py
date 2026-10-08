# -*- coding: utf-8 -*-
"""缺陷 C+E 守卫（第 2 批）。

## C：工具 stdout/stderr 截断必须有**标记**（Medium）

`core/tool_registry.py` 原先把 stdout 砍到 5000、stderr 砍到 500，
**且没有任何"已截断"标记**；而 `output_file` 字段默认又是 False（`:219`）
⇒ 完整输出既不进 stdout（被砍）也不落文件（没开）⇒ **彻底丢失**。

本轮修法是**加字段**（不改既有字段）：`stdout_truncated` / `stdout_full_len`
/ `stderr_truncated` / `stderr_full_len`。
⇒ 消费者至少能**识别**残片（落盘与否是另一项独立决策，未动）。

## E：单 case 异常**不得**被吞成「未检出」，且错误不得被 `--quiet` 静默（Medium）

`benchmark.py::_run_case` 原先把异常 `print` 一下就 `return []`
⇒ 对 `expect=negative` 用例：吞异常 → `hit=False` → 不判假负例 → **算健康（假绿）**。
而 `fixture_health_check.py:86` 那段 `except` 因此**永不触发** ⇒ 死守卫。
`--quiet` 的 `redirect_stdout` 还会把那句 print 一起吞掉 ⇒ 异常完全不可观察。

修法：① `_run_case` 用 `logger.error`（写 stderr）+ **重新抛出**
      ② 健康检查把「运行异常」一律判为**不健康**（不进 known）
      ③ `--quiet` 只静默正常输出（`redirect_stdout` 影响不到 stderr）

## 守卫分工
  * C：行为断言（>5000 ⇒ 标记为截断且长度正确；≤5000 ⇒ 不标记）
  * E：行为断言（异常 case ⇒ 判为不健康；`--quiet` 下错误仍可见）
"""
from __future__ import annotations

import io
import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))


# ============================================================
# 缺陷 C
# ============================================================
class TestTruncationIsMarked:
    """工具输出被截断时，必须留下可判定的标记。"""

    @staticmethod
    def _mk_result(stdout_text: str, stderr_text: str = "") -> dict:
        """**真实调用** `tool_registry._truncate_with_marks`（不是复刻、不是文本匹配）。

        ⚠️ 第 2 批变异 M9（删掉 `stdout_truncated` 字段）第一版 SURVIVED，
        根因就是本类原先靠"复刻逻辑 + 源码文本匹配" —— 文本匹配拦不住删字段
        （变量名 `_stdout_truncated` 还在 ⇒ 字符串仍命中）。
        改为直接调用后，删字段会让本类**立刻**红。
        """
        from vulnclaw.core.tool_registry import _truncate_with_marks
        return _truncate_with_marks(stdout_text, stderr_text)

    def test_long_output_is_marked_truncated(self):
        """输出 > 5000 ⇒ 必须标记，且 `stdout_full_len` 是**真实**长度。"""
        big = "x" * 12000
        r = self._mk_result(big)
        assert r["stdout_truncated"] is True, (
            "输出超过 5000 却没标记 ⇒ 消费者无法区分「工具只输出这么多」与「被我们砍了」"
        )
        assert r["stdout_full_len"] == 12000, "full_len 必须是截断前的真实长度"
        assert len(r["stdout"]) == 5000, "stdout 本身仍应被截断（行为不变）"

    def test_short_output_not_marked(self):
        """反向断言：输出 ≤ 5000 ⇒ **不得**标记（防过度放宽 / 假标记）。"""
        r = self._mk_result("short output")
        assert r["stdout_truncated"] is False
        assert r["stdout_full_len"] == len("short output")
        assert r["stdout"] == "short output"

    def test_boundary_exactly_5000(self):
        """边界：恰好 5000 ⇒ 不算截断（源码用 `> 5000`）。"""
        assert self._mk_result("y" * 5000)["stdout_truncated"] is False
        assert self._mk_result("y" * 5001)["stdout_truncated"] is True

    def test_stderr_marks_independently(self):
        """stderr 用自己的阈值 500，且判定独立于 stdout。"""
        r = self._mk_result("ok", "e" * 900)
        assert r["stderr_truncated"] is True
        assert r["stderr_full_len"] == 900
        assert r["stdout_truncated"] is False

    def test_all_marker_fields_present(self):
        """**行为断言**：返回的 dict 必须**同时含**这 6 个键。

        变异 M9（删 `stdout_truncated`）必须被这条抓住。
        ⚠️ 用 `issubset` 而不是"源码里有没有这个字符串" ——
        后者会被变量名残留骗过（第 2 批 M9 第一版 SURVIVED 的根因）。
        """
        r = self._mk_result("x" * 6000, "e" * 900)
        required = {"stdout", "stderr", "stdout_truncated", "stdout_full_len",
                    "stderr_truncated", "stderr_full_len"}
        missing = required - set(r.keys())
        assert not missing, (
            f"截断标记字段缺失: {sorted(missing)} —— "
            f"消费者无法识别残片（缺陷 C 未修 / 字段被删）"
        )

    def test_source_calls_the_helper(self):
        """钉住 `run_tool` **真的调用**了它（不是只定义没人用）。

        ⚠️ 这是防「定义了却从不调用」—— 本项目已多次栽在
        「声明≠接线」上（`get_tool_stats()` 零消费者就是同型）。
        """
        src = (_ROOT / "src" / "vulnclaw" / "core" / "tool_registry.py").read_text(
            encoding="utf-8")
        assert "_truncate_with_marks(stdout_text, stderr_text)" in src, (
            "`run_tool` 不再调用 `_truncate_with_marks` ⇒ "
            "截断标记定义了却没接线（声明≠接线）"
        )


# ============================================================
# 缺陷 E
# ============================================================
class TestRunCaseErrorNotSwallowed:
    """单 case 异常不得被吞成「未检出」，且错误在 `--quiet` 下仍可见。"""

    def test_run_case_raises_instead_of_returning_empty(self):
        """**真实调用** `_run_case`：内部异常必须**抛出**，不得静默返回 `[]`。

        ⚠️ 第一版本条用的是"源码里有没有 `raise`" —— 文本断言拦不住
           M13（把 raise 改回 `return []` 时源码里别处仍有 raise）⇒ SURVIVED。
           现改为**真跑一次**，用必然失败的 spec 触发内部异常。
        """
        import asyncio
        if str(_ROOT / "scripts") not in sys.path:
            sys.path.insert(0, str(_ROOT / "scripts"))
        from benchmark import _run_case

        class _BoomEngine:
            """`check()` 必然抛异常 ⇒ 触发 `_run_case` 内部 try 的 except 分支。

            ⚠️ 第一版用的是"传一个不存在的 module" ⇒ 异常发生在 `setattr(engine, ...)`
               （`try` **之外**）⇒ 变异把 except 改回 `return []` 时本条仍绿 ⇒ M13 SURVIVED。
               必须让异常发生在 **`try` 内部**（即 `engine.check(...)` 里）。
            """
            def check(self, *a, **kw):
                raise RuntimeError("case 内部崩溃（测试构造）")

        loop = asyncio.new_event_loop()
        try:
            spec = {"id": "boom", "method": "check", "responses": {},
                    "url": "http://127.0.0.1:8080", "param": "url"}
            raised = None
            try:
                _run_case(spec, _BoomEngine(), loop)
            except Exception as exc:  # noqa: BLE001
                raised = exc
            assert raised is not None, (
                "`_run_case` 内部异常**没有抛出**（被吞成了空结果 `[]`）⇒ "
                "negative 用例会被算成健康（假绿），缺陷 E 未修"
            )
        finally:
            loop.close()

    def test_error_uses_stderr_not_stdout(self):
        """异常输出必须走 **stderr** —— `--quiet` 只重定向 stdout。

        这是缺陷 E 的第三层：原先用 `print`（stdout）⇒ 被 `redirect_stdout` 静默吞掉。
        """
        src = (_ROOT / "scripts" / "benchmark.py").read_text(encoding="utf-8")
        assert "logger.error" in src, (
            "异常输出仍是 print（stdout）⇒ `--quiet` 会把它静默吞掉"
        )

    def test_health_check_marks_run_error_as_unhealthy(self):
        """运行异常 ⇒ 判为**不健康**（进 `bad`），**不得**进 `known`。

        ⚠️ 第一版用"源码里 `运行异常` 之后是不是 bad.append"的文本切片 ⇒
           M14（bad → known）SURVIVED，因为切片窗口内仍能看到 bad.append。
           现改用 **AST**：定位 `except` 处理器，断言它 body 里最后的 append
           目标是 `bad` 而不是 `known`。
        """
        import ast
        src = (_ROOT / "scripts" / "fixture_health_check.py").read_text(encoding="utf-8")
        tree = ast.parse(src)

        # 找含 "运行异常" 字面量的 except handler
        target = None
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler):
                seg = ast.unparse(node)
                if "运行异常" in seg:
                    target = node
                    break
        assert target is not None, "健康检查里没有『运行异常』的 except 路径"

        # 该 handler 内所有 append 的目标名
        appended = set()
        for n in ast.walk(target):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr == "append"
                    and isinstance(n.func.value, ast.Name)):
                appended.add(n.func.value.id)

        assert appended, "该 except 分支没有任何 append ⇒ 运行异常未被记录"
        assert "known" not in appended, (
            "运行异常被记入 `known`（已知偏差）⇒ 崩溃会被当作可接受的偏差放行 ⇒ 假绿"
        )
        assert "bad" in appended, (
            "运行异常没有记入 `bad` ⇒ 崩溃的 case 会被算成健康（缺陷 E 未修）"
        )

    def test_quiet_does_not_silence_stderr(self):
        """`--quiet` 只重定向 stdout ⇒ 走 stderr 的错误不受影响（**真实实测**）。"""
        from contextlib import redirect_stdout
        from vulnclaw.core.logger import logger
        import logging

        buf_out = io.StringIO()
        captured = {"err": ""}

        class _Cap(logging.Handler):
            def emit(self, record):
                captured["err"] = record.getMessage()

        h = _Cap()
        logger.addHandler(h)
        try:
            with redirect_stdout(buf_out):      # 模拟 --quiet
                print("这行应被静默（正常输出）")
                logger.error("这行错误不应被静默")
        finally:
            logger.removeHandler(h)

        assert "这行应被静默" in buf_out.getvalue(), (
            "redirect_stdout 没生效 ⇒ 本测试的场景构造有误"
        )
        assert captured["err"] == "这行错误不应被静默", (
            "`--quiet` 把 logger.error 也吞了 ⇒ 错误在 quiet 模式下不可观察"
        )

    def test_quiet_uses_only_redirect_stdout(self):
        """AST：`--quiet` 分支**只能**用 `redirect_stdout`，不得用 `redirect_stderr`。

        变异 M15（把 `redirect_stderr` 一起包进去）必须被这条抓住。
        ⚠️ 第一版只靠上面那条"logger 走 stderr"的实测 ⇒ 拦不住源码改法
        （M15 改的是 fixture_health_check 自己，绕过了 logger）。
        """
        import ast
        src = (_ROOT / "scripts" / "fixture_health_check.py").read_text(encoding="utf-8")
        tree = ast.parse(src)

        # 找 `if args.quiet:` 分支下的 with 语句
        quiet_with = None
        for node in ast.walk(tree):
            if isinstance(node, ast.If):
                seg = ast.unparse(node.test)
                if "args.quiet" in seg:
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.With):
                            quiet_with = sub
                            break
                if quiet_with:
                    break
        assert quiet_with is not None, "找不到 `--quiet` 的 with 分支 ⇒ 锚点失效"

        used = set()
        for item in getattr(quiet_with, "items", []):
            ctx = getattr(item, "context_expr", None)
            if isinstance(ctx, ast.Call):
                fn = ctx.func
                name = getattr(fn, "id", None) or getattr(fn, "attr", None)
                if name:
                    used.add(name)

        assert "redirect_stdout" in used, "`--quiet` 不再重定向 stdout ⇒ 行为变了"
        assert "redirect_stderr" not in used, (
            "`--quiet` 把 **stderr 也重定向**了 ⇒ 错误信息被静默 ⇒ "
            "缺陷 E 的第 ④ 点未修"
        )


class TestAnchorCE:
    """锚点自检：防止上面守卫因锚点失效而恒绿。"""

    def test_files_exist(self):
        for rel in ("src/vulnclaw/core/tool_registry.py",
                    "scripts/benchmark.py",
                    "scripts/fixture_health_check.py"):
            assert (_ROOT / rel).exists(), f"{rel} 不存在 ⇒ 守卫锚点失效"

    def test_fixture_imports_run_case_from_benchmark(self):
        """fixture_health_check 用的是 benchmark 的 `_run_case`（不是自己的副本）⇒
        修 benchmark 才能同时修好健康检查。"""
        src = (_ROOT / "scripts" / "fixture_health_check.py").read_text(encoding="utf-8")
        assert "from benchmark import _run_case" in src, (
            "fixture_health_check 不再 import benchmark._run_case —— "
            "若它有自己的副本，修 benchmark 就不够了"
        )
        assert "def _run_case" not in src, (
            "fixture_health_check 里出现了 `_run_case` 定义 ⇒ 存在第二份实现，"
            "benchmark 侧的修复覆盖不到它"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
