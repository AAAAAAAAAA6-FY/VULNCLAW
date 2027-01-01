"""HCS-6 守卫测试：run_tool 直通分支 (__ctf_scanner__ / __ctf_fixture__) 的 env 透传。

A. 显式 env 生效（真跑子进程，替换父环境语义）；
B. env=None 行为不变（子进程继承父环境）；
C. AST 守卫，锁死 _run_tool_impl -> _run_passthrough 与 run_tool -> _run_tool_impl 的 env 传参一致。
"""

import ast
import asyncio
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = REPO_ROOT / "src" / "vulnclaw" / "core" / "tool_registry.py"

sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnclaw.core.tool_registry import run_tool  # noqa: E402

PASSTHROUGH_NAMES = ["__ctf_scanner__", "__ctf_fixture__"]


@pytest.mark.parametrize("name", PASSTHROUGH_NAMES)
def test_explicit_env_overrides_parent(monkeypatch, name):
    """显式 env 必须原样生效：父进程 AI_MODE=1，子进程显式 AI_MODE=0 应打印 0。"""
    monkeypatch.setenv("AI_MODE", "1")
    result = asyncio.run(run_tool(
        name,
        args=[sys.executable, "-c", "import os; print(os.environ.get('AI_MODE'))"],
        timeout=60,
        env={**os.environ, "AI_MODE": "0"},
    ))
    assert result["success"] is True
    assert result["returncode"] == 0
    assert result["stdout"].strip() == "0"


def test_env_none_inherits_parent_env(monkeypatch):
    """不传 env 时行为不变：子进程继承父进程环境。"""
    monkeypatch.setenv("VULNCLAW_ENV_INHERIT_PROBE", "inherited")
    result = asyncio.run(run_tool(
        "__ctf_scanner__",
        args=[sys.executable, "-c", "import os; print(os.environ.get('VULNCLAW_ENV_INHERIT_PROBE'))"],
        timeout=60,
    ))
    assert result["success"] is True
    assert result["returncode"] == 0
    assert result["stdout"].strip() == "inherited"


def _find_func(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"function {name} not found")


def _kwarg_value(call, key):
    for kw in call.keywords:
        if kw.arg == key:
            return kw.value
    raise AssertionError(f"keyword {key} not found in call")


def test_ast_guard_env_passthrough_wiring():
    """AST 守卫：直通分支 env=env，且 run_tool 转发 env=env。"""
    source = REGISTRY_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)

    impl = _find_func(tree, "_run_tool_impl")
    passthrough_call = None
    for node in ast.walk(impl):
        if isinstance(node, (ast.If,)):
            test = node.test
            if isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "name":
                consts = [c.value for c in test.comparators if isinstance(c, (ast.Tuple, ast.List)) for c in c.elts if isinstance(c, ast.Constant)]
                if "__ctf_fixture__" in consts and "__ctf_scanner__" in consts:
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "_run_passthrough":
                            passthrough_call = sub
    assert passthrough_call is not None, "passthrough branch call not found"
    env_val = _kwarg_value(passthrough_call, "env")
    assert isinstance(env_val, ast.Name) and env_val.id == "env", \
        f"passthrough env must be plain name 'env', got {ast.dump(env_val)}"

    runner = _find_func(tree, "run_tool")
    impl_call = None
    for node in ast.walk(runner):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_run_tool_impl":
            impl_call = node
    assert impl_call is not None, "_run_tool_impl call not found in run_tool"
    env_val = _kwarg_value(impl_call, "env")
    assert isinstance(env_val, ast.Name) and env_val.id == "env", \
        f"run_tool must forward plain name 'env', got {ast.dump(env_val)}"

    assert 'env=kwargs.get("env")' not in source
