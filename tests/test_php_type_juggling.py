# -*- coding: utf-8 -*-
"""族8 守卫: PHP 类型混淆探针接线与判据不回退."""
import ast, pathlib

ENG = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "engines" / "auth_token_engines.py"
src = ENG.read_text(encoding="utf-8")
tree = ast.parse(src)

methods = {}
for node in ast.walk(tree):
    if isinstance(node, ast.ClassDef):
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                methods.setdefault(item.name, node.name + "." + item.name)

def test_probe_method_exists():
    assert "_probe_php_type_juggling" in methods, "探针方法缺失（族8回退）"

def test_extract_juggle_param_exists():
    assert "_extract_juggle_param" in methods, "参数提取方法缺失"

def test_scan_wired():
    assert "await self._probe_php_type_juggling" in src, "scan 未接线探针"

def test_juggle_constants():
    assert "_JUGGLE_SUCCESS_PAT" in src and "_JUGGLE_FAIL_WORDS" in src and "_JUGGLE_WEAK_WORDS" in src, "判据常量缺失"
    assert "9999999" in src, "数字前缀前缀回退（1000000<9311220 不触发）"
    assert "[]=1" in src, "数组化探针形态缺失"

def test_no_closure_leak():
    # 探针方法内不得引用 check() 闭包变量（族4B 同款事故）
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "_probe_php_type_juggling":
            names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            leaked = names & {"_budget_left", "_BUDGET_RESERVE_S"}
            assert not leaked, f"探针方法引用 check 闭包: {leaked}"
