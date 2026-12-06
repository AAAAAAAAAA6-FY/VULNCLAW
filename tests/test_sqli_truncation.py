# -*- coding: utf-8 -*-
# 族10 守卫: SQL truncation 探针 (natas-27 形态)
import ast, io, os
import pytest

SRC = io.open(os.path.join(os.path.dirname(__file__), "..", "src", "vulnclaw", "engines", "web_injection_engines.py"), "r", encoding="utf-8").read()

def test_probe_wired():
    assert "_probe_sqli_truncation" in SRC
    # check 内调用点: 与 auth_bypass 同构接线
    assert "await self._probe_sqli_truncation(url, param, parsed_query, session, _normal_text)" in SRC
    assert "SQL截断认证绕过命中" in SRC

def test_constants_and_finding():
    assert "_TRUNC_CREATE_WORDS" in SRC
    assert "_TRUNC_SUCCESS_WORDS" in SRC
    assert "_TRUNC_FAIL_WORDS" in SRC
    assert "SQL注入-长度截断认证绕过(SQL truncation)" in SRC
    assert '"method": "sqli_truncation"' in SRC

def test_payload_construction():
    # 65B 别名 + 64B 存储值构造
    assert 'pad_need = 64 - len(seed)' in SRC
    assert 'long_alias = seed + " " * pad_need + "x"' in SRC
    assert 'stored_alias = seed + " " * pad_need' in SRC
    assert 'len(long_alias) == 65 and len(stored_alias) == 64' in SRC

def test_random_baseline_user():
    # 基线乱用户必须随机化(防一体表单历史注册污染基线)
    assert '_rnd_user = "zzw" + ("%08x" % _rbase.randrange(1 << 32))' in SRC
    assert 'base_data[user_field] = _rnd_user' in SRC

def test_no_closure_leak():
    # AST 级: 探针方法不得引用 check() 闭包局部名(_budget_left/_BUDGET_RESERVE_S 等历史事故)
    tree = ast.parse(SRC)
    closure_names = {"_budget_left", "_BUDGET_RESERVE_S", "_deadline", "_BUDGET_MIN_VIABLE_S"}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_probe_sqli_truncation":
            used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            leaked = used & closure_names
            assert not leaked, f"探针闭包泄漏: {leaked}"
