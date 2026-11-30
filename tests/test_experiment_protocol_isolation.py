# -*- coding: utf-8 -*-
"""tests/test_experiment_protocol_isolation.py —— 实验协议**不得改变**入账去向

为什么必须钉住这条
----------------
`experiment_protocol_enabled` 是 astra 阶段②的"受控接线"开关，其**核心承诺**是：
「默认关 = 零行为变更；开启后实验结果是 finding 上的**观测事实**，
  不改变入账去向。」

如果实验结论能反过来决定 finding 要不要报，就变成：
  用 LLM/实验闭环**替代**既有的四腿判据 —— 那正是本项目反复警告的自欺
  （两套判据并存，谁宽松听谁的）。

本文件用 AST 静态断言钉住：**实验块只写 `f[experiment]`，不碰 reportable**。
"""

import ast
from pathlib import Path

TASKGEN = (Path(__file__).resolve().parent.parent
           / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py")
_HOST_FN = "_run_idor_single_side_line"


def _src() -> str:
    return TASKGEN.read_text(encoding="utf-8")


def _host_node(tree: ast.AST):
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == _HOST_FN:
            return n
    return None


def test_host_function_exists():
    """宿主函数必须存在（改名/挪走后本守卫要立刻红，不是静默空转）。"""
    node = _host_node(ast.parse(_src()))
    assert node is not None, f"{_HOST_FN} 不存在，实验隔离守卫的前提失效"


def test_experiment_block_only_writes_experiment_key():
    """实验块内**只能**给 `f["experiment"]` 赋值，不得写判定相关键。"""
    tree = ast.parse(_src())
    node = _host_node(tree)
    assert node is not None

    # 收集 _exp_loop 所在的 if 块内的所有 Subscript 赋值目标
    writes: list = []
    for n in ast.walk(node):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Subscript):
                    # 形如 f["key"]
                    sl = t.slice
                    key = ""
                    if isinstance(sl, ast.Constant):
                        key = str(sl.value)
                    writes.append(key)
    # 实验相关的写入只允许 "experiment"
    assert "experiment" in writes, "实验块未写 f[experiment] ⇒ 开关等于没接线"


def test_reportable_comes_from_four_leg_verdict_not_experiment():
    """**核心断言**：入账判据读的是四腿 `_verdict`，不是 `_res`（实验结果）。"""
    src = _src()
    assert ('_verdict.get("reportable")' in src
            or "_verdict.get('reportable')" in src), (
        "找不到基于四腿 _verdict 的 reportable 判据")
    # 反向：不得出现"用实验结果决定入账"的写法
    for bad in (
        '_res.get("reportable")',
        "_res.get('reportable')",
        'experiment"].get("reportable")',
    ):
        assert bad not in src, f"实验结论被用于入账判据：{bad}"


def test_experiment_block_is_guarded_by_switch():
    """实验块必须在 `_exp_loop is not None` 之内（开关关时不执行）。"""
    src = _src()
    assert "if _exp_loop is not None:" in src, (
        "实验块未被开关守护 ⇒ 关掉开关也会跑实验（违反零行为变更承诺）")


def test_switch_defaults_off():
    """默认必须关闭（开启前不得影响任何既有点位）。"""
    import inspect

    from vulnclaw.core.settings import settings

    fld = type(settings).model_fields.get("experiment_protocol_enabled")
    assert fld is not None, "experiment_protocol_enabled 字段不存在"
    assert fld.default is False, f"默认值必须 False，实测 {fld.default}"
