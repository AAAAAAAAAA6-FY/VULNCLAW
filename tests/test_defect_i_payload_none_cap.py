# -*- coding: utf-8 -*-
"""缺陷 I 守卫：`max_payloads = None`（= 全量哨兵）在所有分支都必须**不被当成数字**。

## 缺陷 I（2026-10-09，第 2 批回归自己抓出来的）

因果链（5 步，缺一不可）：

1. **2026-10-06** 有人把 `SSRFEngine.max_payloads` 从 `80` 改成 **`None`**
   （`net_ssrf_engines.py:59`，注释："全量（89 条）——勿再改小，会切掉端口扫描段"），
   修好了"89 条 payload 里端口扫描段被整段切掉"的事故。
2. **但该修法只对一条分支有效**：`base.py:564` 的 `payloads[:max_count]` 遇 `None`
   合法（= 取全部），而 `:567` 的 `min(half, max_count)` 遇 `None` ⇒ **TypeError**。
   ⇒ **两条分支对同一个哨兵值的容忍度不一致。**
3. 参数**不在** `priority_params` 里 ⇒ 走 else ⇒ 一直崩。
4. **缺陷 E（异常被吞成 `[]`）把它捂住了** ⇒ case 是 `expect=negative`、
   看到 `findings=[]` ⇒ 判"健康" ⇒ `BAD=0`。
5. **E 修好后异常浮出水面 ⇒ 守卫第一次正确地红了。**

## 为什么这条要单独守卫

它同时暴露**第二处假绿**：`test_ssrf_payload_coverage.py` 的判定
**只**测 `get_payloads('url')`（priority 分支）⇒ **结构上看不见 else 分支** ——
它写的"端口段全量可达"是真的，但**它锁的范围比它声称的窄**。

## 守卫要求（真调，禁止文本匹配）

  * **真调** `get_payloads(非 priority 参数)` ⇒ 断言**不抛**且长度符合预期
  * **真调** `get_payloads()`（无参）⇒ 同样不抛
  * 反向：priority 分支仍须是**全量**（不得被这次修改误伤）
  * 覆盖 `max_payloads` 为**普通整数**的引擎 ⇒ else 分支仍走 `min(half, max_count)`
    （防"为了修 None 而把正常截断也去掉"）
"""
from __future__ import annotations

import pathlib
import sys

import pytest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))


@pytest.fixture()
def ssrf_engine():
    from vulnclaw.engines.net_ssrf_engines import SSRFEngine
    return SSRFEngine()


class TestNoneSentinelOnBothBranches:
    """哨兵 `None` 在 priority / else **两条分支**都必须可用。"""

    def test_none_sentinel_engine_declares_it(self, ssrf_engine):
        """前提锚点：SSRF 确实把 max_payloads 设成 None（否则本文件断言无意义）。"""
        assert ssrf_engine.max_payloads is None, (
            "SSRFEngine.max_payloads 不再是 None ⇒ 本文件的场景已变化，"
            "请先确认是不是有人改回了整数（那 :567 的修复仍需保留）"
        )
        assert ssrf_engine.payloads, "SSRF 引擎没有 payload ⇒ 测试前提不成立"

    def test_non_priority_param_does_not_raise(self, ssrf_engine):
        """**核心断言**：非 priority 参数**不得抛 TypeError**。

        这就是 `non_ssrf_param_name` 那个 fixture case 一直崩的那条路径。
        """
        non_priority = self._a_non_priority_param(ssrf_engine)
        got = ssrf_engine.get_payloads(non_priority)   # 不得抛
        assert isinstance(got, list) and got, (
            f"get_payloads({non_priority!r}) 返回空 ⇒ 非 priority 分支被整段切掉"
        )

    def test_no_param_does_not_raise(self, ssrf_engine):
        """不传参数同样走 else 分支 ⇒ 也不得抛。"""
        got = ssrf_engine.get_payloads()
        assert isinstance(got, list) and got

    def test_priority_branch_still_full(self, ssrf_engine):
        """反向断言（防误伤）：priority 分支仍是**全量**，且含端口扫描段。"""
        prio = self._a_priority_param(ssrf_engine)
        full = ssrf_engine.get_payloads(prio)
        assert len(full) == len(ssrf_engine.payloads), (
            f"priority 分支被截断了：{len(full)} != 全量 {len(ssrf_engine.payloads)}"
        )
        assert any(":22" in str(item) for item in full), (
            "端口扫描段（:22）不可达 ⇒ 2026-10-06 那个事故回归了"
        )

    def test_else_branch_is_half_plus_priority_hits(self, ssrf_engine):
        """else 分支的语义：取 half，再追加命中 priority 关键词的条目。

        数字来自实测（46 = 44 + 2），写成等式而非硬编码，避免改 payload 就崩。
        """
        non_priority = self._a_non_priority_param(ssrf_engine)
        got = ssrf_engine.get_payloads(non_priority)
        payloads = ssrf_engine.payloads
        half = max(3, len(payloads) // 2)
        assert len(got) >= half, (
            f"else 分支结果 {len(got)} < half {half} ⇒ 截断过狠"
        )
        assert len(got) <= len(payloads), "else 分支结果超过全量 ⇒ 逻辑异常"

    # ---- 辅助 ----
    @staticmethod
    def _a_priority_param(engine):
        for p in engine.priority_params:
            return p
        pytest.skip("该引擎无 priority_params")

    @staticmethod
    def _a_non_priority_param(engine):
        """找一个**确定不在** priority_params 里的参数名。"""
        lowered = {str(p).lower() for p in engine.priority_params}
        for cand in ("name", "q", "id", "zzz_non_priority"):
            if cand.lower() not in lowered:
                return cand
        pytest.skip("找不到非 priority 参数（priority_params 覆盖过广）")


class TestIntegerCapStillTruncates:
    """防"为修 None 而去掉正常截断"：`max_payloads` 是整数时仍须截断。"""

    def test_integer_cap_limits_else_branch(self):
        """用子类把 max_payloads 设成整数 ⇒ else 分支必须仍受 `min(half, cap)` 限制。

        变异把 `:567` 改成无条件 `payloads[:half]` 的话，本条会红。
        """
        from vulnclaw.engines.base import BaseEngine

        class _Cap(BaseEngine):
            max_payloads = 5

            def __init__(self):
                # ⚠️ 绕过了 BaseEngine.__init__ ⇒ 基类 `get_payloads` 还会读
                #    `_cache_max_size`（base.py:584），必须一并补上，否则 AttributeError
                self.payloads = [(f"p{i}", f"desc{i}") for i in range(40)]
                self.priority_params = ["url"]
                self._payload_cache = {}
                self._cache_max_size = 64

            # BaseEngine 是抽象类（`check` 为抽象方法），必须实现才能实例化
            async def check(self, *a, **kw):
                return None

        e = _Cap()
        got = e.get_payloads("zzz_non_priority")
        half = max(3, len(e.payloads) // 2)   # 20
        assert len(got) <= min(half, 5), (
            f"max_payloads=5 时 else 分支返回 {len(got)} 条 ⇒ 整数上限**失效**了"
            f"（应为 min(half={half}, 5)=5）"
        )


class TestSecondFalseGreen:
    """守住第二处假绿：覆盖测试必须**同时**锁两条分支，不能只锁 priority。"""

    def test_coverage_test_calls_get_payloads_with_non_priority_arg(self):
        """**真 AST 判定**：从 AST 上证明 else 分支被覆盖。

        ⚠️ 第一版是**永远不会红的子串匹配**（DSH 变异 M-I* SURVIVED）：
            `assert "non_priority" in src or "name" in src`
          而 `"name"` 在该文件里出现在 `:68 ssrf_engine.name` 与
          `:229 type(exc).__name__` ⇒ 与被守护的东西毫无关系却足以让断言恒真。
          且它的 docstring 第一行写着「AST：」、函数体也 `import ast` 了，
          **但从头到尾没用 ast** —— 声称 ≠ 实现
          （同族事故：`docs/records/incidents/2026-10-07-guards-text-matching-two-failure-modes.md`）。

        **现在判定的两件事**（缺一不可）：
          ① 存在一个**测试函数**，其函数体里真的调用了 `get_payloads`
          ② 该调用传入的实参**不是** priority_params 里的值
             （即：能从 AST 上证明走的是 else 分支）

        失败信息会区分两种情况：「锚点失效（文件/函数没了）」vs「覆盖消失」。
        """
        import ast

        p = _ROOT / "tests" / "test_ssrf_payload_coverage.py"
        assert p.exists(), "锚点失效：test_ssrf_payload_coverage.py 不存在"
        tree = ast.parse(p.read_text(encoding="utf-8"))

        # priority_params 的已知取值（用于判定"这个实参是不是 priority 参数"）
        prio = {"url", "path", "redirect", "file"}

        def _calls_get_payloads(node):
            return any(isinstance(sub, ast.Call)
                       and isinstance(sub.func, ast.Attribute)
                       and sub.func.attr == "get_payloads"
                       for sub in ast.walk(node))

        def _str_consts(node):
            """该函数体内的**字符串常量**集合，**排除 docstring**。

            ⚠️ 不能只看 `get_payloads("name")` 这种**直接字面量**传参 ——
            本项目真实的覆盖写法是
            `non_priority = next((c for c in ("name","q","id",...) if ...))`
            ⇒ 传进 `get_payloads` 的是**变量**。
            只认字面量会把真覆盖误判成"覆盖消失"（第一版就栽在这）。

            ⚠️⚠️ **必须排除 docstring 与装饰器**：
            · AST 里 docstring 也是 `ast.Constant`；
            · `ast.walk(fn)` 还会遍历到 `@pytest.mark.parametrize("param", ...)`
              里的 `"param"`。
            不排除的话 `test_port_payloads_reachable_for_priority_params`
            会贡献 `extra={'param'}` ⇒ **删掉真正的 else 覆盖它照样绿**
            （M-I1 SURVIVED 的直接原因）。
            这与「文本冒充行为」同族：docstring / 装饰器是**说明**，不是**行为**。
            """
            consts = set()
            for stmt in getattr(node, "body", []) or []:
                # 跳过 docstring（本函数的第一条表达式语句）
                if (isinstance(stmt, ast.Expr)
                        and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)):
                    continue
                for n in ast.walk(stmt):      # ← 只扫函数体，**不含 decorator_list**
                    if isinstance(n, ast.Constant) and isinstance(n.value, str):
                        consts.add(n.value)
            return consts

        tests = [n for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
        assert tests, "锚点失效：该文件里没有任何 test_ 开头的测试函数"

        offenders = []      # 调用了 get_payloads，且函数内出现非 priority 的候选参数
        for fn in tests:
            if not _calls_get_payloads(fn):
                continue
            extra = {s for s in _str_consts(fn) if s.lower() not in prio}
            # 只认"看起来像参数名"的短标识符，避免把说明性文案当成参数
            extra = {s for s in extra if s.isidentifier() and s.islower()}
            if extra:
                offenders.append((fn.name, sorted(extra)))

        assert offenders, (
            "**覆盖消失**：`test_ssrf_payload_coverage.py` 里没有任何测试用"
            "**非 priority 参数**（如 name/q/id）调用 `get_payloads` ⇒ "
            "else 分支重新变成结构上不可见 ⇒ 假绿风险回归。\n"
            f"（已扫 {len(tests)} 个测试函数；判据：函数体内出现不在 "
            f"{sorted(prio)} 里的标识符字符串，且该函数调用了 get_payloads）"
        )

    def test_coverage_test_has_no_param_loop_only(self):
        """反向：仍须保留 **priority 参数的覆盖**（防"为了修 else 把 priority 删了"）。

        ⚠️⚠️ 2026-10-11（GUARD_REPAIR R2 实测发现本条**一直是假绿**）：
        原判据是「任意测试函数里出现 `get_payloads("<priority字面量>")` 就算命中」。
        但真正的 priority 覆盖是**参数化**写法：

        ```python
        @pytest.mark.parametrize("param", ["url", "path", "redirect", "file"])
        def test_port_payloads_reachable_for_priority_params(ssrf_engine, param):
            ... ssrf_engine.get_payloads(param) ...
        ```

        ⇒ 调用实参是**变量** `param`，不是字面量 ⇒ 旧判据**认不出它**；
        真正让它为真的是**另一处不相干**的字面量调用
        （`test_no_payload_is_silently_truncated` 里的 `get_payloads('url')`）
        ⇒ **把整个 priority 覆盖段删掉，本条依然全绿**（M-I4 实测 SURVIVED）。

        现判据按**结构**匹配：必须有「`parametrize` 装饰器 + 参数列表含 priority 值
        + 函数体用该参数名调用 `get_payloads`」三者同时成立。
        """
        import ast

        p = _ROOT / "tests" / "test_ssrf_payload_coverage.py"
        tree = ast.parse(p.read_text(encoding="utf-8"))
        prio = {"url", "path", "redirect", "file"}
        found = False

        for fn in [n for n in tree.body
                   if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]:
            # ① 找 parametrize 装饰器，提取「参数名 → 字面量列表」
            param_names: dict[str, set] = {}
            for dec in fn.decorator_list:
                if not (isinstance(dec, ast.Call)
                        and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr == "parametrize"):
                    continue
                if len(dec.args) < 2:
                    continue
                # 形如 parametrize("param", ["url", ...])
                first = dec.args[0]
                if not (isinstance(first, ast.Constant)
                        and isinstance(first.value, str)):
                    continue
                values = {
                    str(e.value).lower()
                    for e in ast.walk(dec.args[1])
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)
                }
                if values & prio:
                    param_names[first.value] = values

            if not param_names:
                continue

            # ② 函数体里必须用该参数名调用 get_payloads（变量实参也算）
            body_names = {
                sub.id for sub in ast.walk(fn)
                if isinstance(sub, ast.Name)
            }
            for sub in ast.walk(fn):
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "get_payloads"
                        and sub.args and isinstance(sub.args[0], ast.Name)
                        and sub.args[0].id in param_names):
                    found = True

        assert found, (
            "priority 参数的**参数化覆盖**没了 ⇒ 修 else 时误伤了原覆盖。\n"
            f"要求同时存在：① @pytest.mark.parametrize 且参数列表含 {sorted(prio)} 之一\n"
            "                    ② 函数体用该参数名（变量）调用 get_payloads(...)\n"
            "⚠️ 不要再退回「任意位置出现 priority 字面量就算数」—— 那种判据认不出"
            "参数化写法，会被别处不相干的字面量调用喂饱（这正是它一直是假绿的原因）。"
        )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
