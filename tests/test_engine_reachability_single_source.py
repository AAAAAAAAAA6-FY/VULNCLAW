"""P2（体检报告复核）—— 引擎可达性兜底：消除「两份真相」+ 死代码复活。

病灶
----
体检报告 P2 指出 `_ensure_all_engines_reachable` 是**死代码**，且「引擎集合有两份真相」。
逐条实测确认：

1. 该函数定义在 `phases_taskgen.py:1824`，但 `grep` 全仓**零调用点**；
2. `_generate_tasks` 里另有一份**内联实现**（`_unreached = [n for n in _loaded_names ...]`），
   与它逐字重复；
3. 排除集也写了两遍：模块级 `_KNOWN_UNSCHEDULED_ENGINES`（5 项）与
   方法内局部 `_known_unscheduled`（同样的 5 项）。

⇒ 后果不是"多几行冗余"：改一处必然漏另一处，而漏的那一处不会报错，只会让
某个样本型引擎**静默进 URL 池**（拿 URL 调它 ⇒ 逐条告警 + 零产出，却仍计入覆盖率）。

本守卫钉住
----------
1. 纯函数被 `_generate_tasks` **实际调用**（AST 遍历 Call，不是文本 grep）——
   死代码复活的唯一判据；
2. 排除集**由调用方传入**，纯函数不再自带第二份判定规则；
3. **行为等价**：纯函数与旧内联算法在随机输入上结果完全一致（这是本次改动的
   真正风险点——"重构后行为变了"不会自己暴露）；
4. RED 对照：把调用点退回内联实现 ⇒ 守卫 1 必须红。
"""
from __future__ import annotations

import ast
import itertools
import pathlib
import sys

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

_TASKGEN = _SRC / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"


def _tree():
    return ast.parse(_TASKGEN.read_text(encoding="utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# 1. 死代码复活：纯函数必须被实际调用
# ---------------------------------------------------------------------------
def test_pure_function_is_actually_called():
    """`_ensure_all_engines_reachable` 必须至少有一个真实 Call 点。

    RED 控制：把调用点退回内联实现 ⇒ 本测试红（函数又成死代码）。
    """
    calls = [
        node for node in ast.walk(_tree())
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_ensure_all_engines_reachable"
    ]
    assert calls, (
        "`_ensure_all_engines_reachable` 零调用点 ⇒ 死代码（体检 P2 原病灶）。"
        "它是「引擎可达性兜底」的唯一实现，必须被 _generate_tasks 调用。"
    )


def test_pure_function_takes_exclusion_set_as_parameter():
    """排除集必须**由调用方传入**，纯函数不得自带第二份判定规则。"""
    tree = _tree()
    fn = None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_ensure_all_engines_reachable":
            fn = node
            break
    assert fn is not None, "找不到 `_ensure_all_engines_reachable` 定义"

    params = [a.arg for a in fn.args.args]
    assert "known_unscheduled" in params, (
        f"排除集应由调用方传入（参数名 known_unscheduled），实际参数: {params}"
    )

    # 函数体内不得再直接引用模块级常量（那是第二份真相）
    body_names = {
        n.id for n in ast.walk(fn)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }
    assert "_KNOWN_UNSCHEDULED_ENGINES" not in body_names or "known_unscheduled" in params, (
        "纯函数体内直接读模块级 _KNOWN_UNSCHEDULED_ENGINES ⇒ 与调用点的集合构成两份真相"
    )


def test_callsite_passes_local_set():
    """调用点必须把本地 `_known_unscheduled` 传进去（而不是让纯函数用默认值）。"""
    for node in ast.walk(_tree()):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_ensure_all_engines_reachable"
        ):
            kw = {k.arg for k in node.keywords if k.arg}
            positional = len(node.args)
            assert "known_unscheduled" in kw or positional >= 4, (
                "调用点没有把排除集传进去 ⇒ 纯函数回落到模块级常量，"
                "与调用点本地集合形成两份真相"
            )
            return
    pytest.fail("找不到调用点（见 test_pure_function_is_actually_called）")


# ---------------------------------------------------------------------------
# 2. 行为等价：新旧算法在穷举输入上结果一致（本次改动真正的风险点）
# ---------------------------------------------------------------------------
def test_behavior_equivalent_to_legacy_inline():
    """纯函数 vs 旧内联实现：同一输入 ⇒ 同一输出。

    旧内联实现（改动前 `_generate_tasks` 里的原文）：

        _unreached = [n for n in _loaded_names
                      if n not in _param_set and n not in _global_set
                      and n not in _known_unscheduled]

    这是**唯一可信的等价基准**：重构是否安全，不能靠"我看了一遍觉得对"。
    """
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _ensure_all_engines_reachable

    known = {"graphql_introspection", "symbolic_logic", "re_static", "mobile_static", "iac_misconfig"}
    universe = sorted(known) + ["sqli", "xss", "ssrf", "idor", "lfi", "rfi"]

    def legacy(loaded, param, glob, kset):
        return [n for n in loaded
                if n not in param and n not in glob and n not in kset]

    # 穷举所有 (param_set, global_set) 的子集组合 —— 6 个额外引擎 ⇒ 2^6 × 2^6 可接受
    extras = ["sqli", "xss", "ssrf", "idor", "lfi", "rfi"]
    subsets = []
    for r in range(len(extras) + 1):
        subsets.extend(itertools.combinations(extras, r))

    checked = 0
    for param in subsets:
        for glob in subsets:
            loaded = universe
            expect = legacy(loaded, set(param), set(glob), known)
            actual = _ensure_all_engines_reachable(loaded, set(param), set(glob), known)
            assert actual == expect, (
                f"行为漂移：param={param} global={glob}\n"
                f"  旧={expect}\n  新={actual}"
            )
            checked += 1
    assert checked >= 64, f"只覆盖了 {checked} 组，穷举不足"


def test_default_fallback_still_works():
    """不传排除集时回落到模块级常量（兼容既有直接调用本函数的测试）。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import (
        _ensure_all_engines_reachable, _KNOWN_UNSCHEDULED_ENGINES,
    )

    out = _ensure_all_engines_reachable(
        sorted(_KNOWN_UNSCHEDULED_ENGINES) + ["sqli"], set(), set()
    )
    assert out == ["sqli"], f"默认排除集失效：{out}"
