# -*- coding: utf-8 -*-
"""族5守卫: SQLiEngine 登录 auth-bypass 业务判据探针 (natas14 MISS 回归)."""
import ast, io
from pathlib import Path

P = Path(__file__).resolve().parents[1] / "src/vulnclaw/engines/web_injection_engines.py"
text = io.open(P, encoding="utf-8").read()

def test_method_wired():
    assert "_probe_auth_bypass_login" in text
    assert "async_post" in text.split("class SQLiEngine")[0], "import async_post 缺失"
    # 插入点必须在 probe_param 门之前
    ab = text.find("族5: 登录表单 auth-bypass 探针")
    pp = text.find("if not await self.probe_param(url, param, parsed_query, session):", ab)
    assert 0 < ab < pp, "探针必须在 probe_param 门之前"

def test_dual_gate():
    # 防误报闸: 基线无失败文案直接放弃
    assert "if not base_fail:" in text and "return None  # 基线无失败文案" in text
    # 双判据: 失败文案消失 AND 成功文案
    assert "if fail_gone and success_hit:" in text
    # payload 池含经典注入
    assert '\'" or 1=1 -- -\'' in text or '"\\" or 1=1 -- -"' in text

def test_no_closure_leak():
    m = ast.parse(text)
    for node in ast.walk(m):
        if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)) and node.name == "_probe_auth_bypass_login":
            names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
            assert "_budget_left" not in names
            assert "_BUDGET_RESERVE_S" not in names
