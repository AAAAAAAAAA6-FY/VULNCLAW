# -*- coding: utf-8 -*-
"""族4守卫2：CMDI 通配符子串盲注探针（natas16 cmdi_blind MISS 回归）。"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "src/vulnclaw/engines/web_injection_engines.py"

def test_method_and_call_exist():
    text = P.read_text(encoding="utf-8")
    assert "_probe_wildcard_grep" in text
    assert "_pre_block_lines" in text
    assert "_WILDCARD_MIN_LINES" in text
    # 主循环前调用点存在
    assert "await self._probe_wildcard_grep(" in text

def test_diff_guardrails():
    text = P.read_text(encoding="utf-8")
    # 防误报三闸：基线多行不判 / 任一探针不达阈值不判 / 探针数不足不判
    assert "if len(base_lines) >= self._WILDCARD_MIN_LINES:" in text
    assert "if len(wc_lines) < self._WILDCARD_MIN_LINES:" in text
    assert "if len(wc_counts) < len(wc_probes):" in text
    # 探针无 _budget_left 闭包泄漏（方法在类层，闭包不可见——历史 NameError 回归）
    m = ast.parse(text)
    for node in ast.walk(m):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "_probe_wildcard_grep":
            names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
            assert "_budget_left" not in names, "探针方法引用了 check() 闭包 _budget_left"
            assert "_BUDGET_RESERVE_S" not in names

def test_finding_shape():
    text = P.read_text(encoding="utf-8")
    assert "命令注入-通配符盲注(grep wildcard)" in text
    assert "'wildcard_diff': True" in text
    assert "'cmd_exec': True" in text
