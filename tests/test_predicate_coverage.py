#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""T3 守卫：判据原子覆盖工具（scripts/predicate_coverage.py）。

轻量守卫（观测工具，不接 CI，不做覆盖门禁）：
  1. 脚本可导入、无语法错，公共 API 齐全；
  2. 对测试内构造的玩具模块跑原子提取函数，断言 `if x > 0` 与
     `if y and z` 的原子集合被正确识别；
  3. docs/reports/PREDICATE_COVERAGE.md 存在且含 BLIND 统计行。

不做全量断言——报告是观测工具，本轮不接 CI（治理计划 T3 的 CI 化留给后续）。
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

REPORT_PATH = ROOT / "docs" / "reports" / "PREDICATE_COVERAGE.md"


# ---------------------------------------------------------------------------
# 1. 脚本可导入（含全部公共 API）
# ---------------------------------------------------------------------------

def test_predicate_coverage_importable():
    import predicate_coverage as pc  # noqa: PLC0415 - 测试内局部导入

    # 公共 API（守卫重命名/误删导致下游断裂）
    assert hasattr(pc, "PredicateExtractor")
    assert hasattr(pc, "LineTraceCounter")
    assert hasattr(pc, "run_coverage")
    assert hasattr(pc, "write_report")
    assert hasattr(pc, "main")
    assert hasattr(pc, "DEFAULT_ENGINES")
    assert "http_engines" in pc.DEFAULT_ENGINES
    assert "input_business_engines" in pc.DEFAULT_ENGINES
    assert pc.REPORT_PATH.name == "PREDICATE_COVERAGE.md"
    # 源文件可编译（无语法错）——import 成功已证运行面，这里补静态编译证据
    import py_compile  # noqa: PLC0415 - 测试内局部导入

    py_compile.compile(str(SCRIPTS / "predicate_coverage.py"), doraise=True)


# ---------------------------------------------------------------------------
# 2. 玩具模块原子提取：if x > 0 与 if y and z
# ---------------------------------------------------------------------------

TOY_SOURCE = '''\
def simple_compare(v):
    if v > 0:
        return "pos"
    return "neg"


def boolean_and(y, z):
    if y and z:
        return "both"
    return "no"


class ToyEngine:
    def decide(self, a, b):
        if a == 1 and b != 2:
            return "hit"
        return "miss"
'''


def _extract(source: str, target_classes=None, target_funcs=None):
    import predicate_coverage as pc  # noqa: PLC0415

    tree = ast.parse(source)
    ex = pc.PredicateExtractor("toy.py", target_classes=target_classes,
                               target_funcs=target_funcs)
    ex.visit(tree)
    ex.finalize()
    return ex.atoms


def test_toy_simple_compare_atoms():
    atoms = _extract(TOY_SOURCE, target_funcs={"simple_compare"})
    descs = {(a["method"], a["desc"], a["kind"]) for a in atoms}
    # `if v > 0` → 一条 Compare 原子（kind=cmp）
    assert ("simple_compare", "v > 0", "cmp") in descs, descs
    # 没有别的原子混进来（常量/if 测试位裸名不存在于此函数）
    assert all(m == "simple_compare" for m, _, _ in descs)


def test_toy_boolean_and_atoms():
    atoms = _extract(TOY_SOURCE, target_funcs={"boolean_and"})
    descs = {(a["method"], a["desc"], a["kind"]) for a in atoms}
    # `if y and z` → BoolOp 的两个裸名操作数（kind=boolop, op=and）
    assert ("boolean_and", "y", "boolop") in descs, descs
    assert ("boolean_and", "z", "boolop") in descs, descs
    ands = [a for a in atoms if a["method"] == "boolean_and"]
    assert all(a["op"] == "and" for a in ands)
    assert len(ands) == 2, descs


def test_toy_class_method_compound_condition():
    atoms = _extract(TOY_SOURCE, target_classes={"ToyEngine"})
    hit = [a for a in atoms if a["method"] == "decide"]
    descs = {(a["desc"], a["kind"]) for a in hit}
    # `a == 1 and b != 2`：Compare 原子 ×2（带 parent_op=and）
    assert ("a == 1", "cmp") in descs, descs
    assert ("b != 2", "cmp") in descs, descs
    cmps = [a for a in hit if a["kind"] == "cmp"]
    assert all(a["parent_op"] == "and" for a in cmps)
    # 类名登记正确
    assert all(a["class"] == "ToyEngine" for a in hit)


def test_toy_target_filter_excludes_other_functions():
    # target_funcs 只给 simple_compare → boolean_and / ToyEngine 不提取
    atoms = _extract(TOY_SOURCE, target_funcs={"simple_compare"})
    assert {a["method"] for a in atoms} == {"simple_compare"}


# ---------------------------------------------------------------------------
# 3. 报告存在且由脚本生成、含 BLIND 统计行
# ---------------------------------------------------------------------------

def test_report_exists_and_is_generated():
    assert REPORT_PATH.is_file(), f"报告不存在：{REPORT_PATH}（先跑 "
    f"python scripts/predicate_coverage.py --engines http_engines,"
    f"input_business_engines 生成）"
    text = REPORT_PATH.read_text(encoding="utf-8")
    # 头部"由脚本生成，勿手改"声明（项目惯例：docs/reports/ 是脚本领地）
    assert "scripts/predicate_coverage.py 生成" in text
    assert "勿手改" in text
    # BLIND 统计行（任务口径 `<方法>: <原子> [T=×, F=×]`）
    assert "BLIND" in text
    assert "[T=" in text and ", F=" in text
    # 统计表三要素
    assert "原子总数" in text
    assert "双向覆盖" in text
    assert "BLIND（T=0 或 F=0）" in text
    # 竞态判据解读段（2026-11-02 审计语境）
    assert "_scan_race_conditions" in text


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
