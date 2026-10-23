# -*- coding: utf-8 -*-
"""gau（历史 URL 拉取）显式超时守卫。

事故背景：docs/records/incidents/2026-09-18-archive-tools-silent-empty.md ——
`EndpointCollector._fetch_one_historical` 里 `run_tool(tool, args=args)`（recon.py:2184）
未传 timeout，公网归档不可达时会静默挂死。run_tool 内部的
`timeout = timeout or config.get("timeout", 60)`（tool_registry.py:1361）不足以兜底
所有归档路径（部分 provider 自身卡在 connect 上，60s 兜底也偏长/偏短不可控）。

本文件锁定：该调用点必须**显式**传 timeout。

HIST_TIMEOUT 仍是**模块常量**（调用点不出现魔法数字），其值外置于
settings.py 的 `recon_gau_timeout`（RECON_GAU_TIMEOUT，Field+alias 同风格声明）——
既不会引入幽灵配置（test_core_imports.py :306），也不会引入死配置（recon.py 有真实读取点）。
"""

import ast
import os

import pytest

from vulnclaw.modules import recon

_SRC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src", "vulnclaw", "modules", "recon.py",
)


def _iter_scope(fn_node):
    """遍历函数作用域内所有子节点，跳过嵌套 def/class/lambda（不进内层作用域）。

    必须用 ast.iter_child_nodes 全字段遍历 —— `result = await run_tool(...)` 的
    Call 包在 ast.Await 里，只扫 body 列表会漏。
    """
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield n
        stack.extend(ast.iter_child_nodes(n))


def _find_run_tool_call(target_fn):
    """在 target_fn 的函数体内（不进嵌套作用域）找 run_tool(...) Call 节点。"""
    with open(_SRC, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), _SRC)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == target_fn:
            for n in _iter_scope(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "run_tool":
                    return n
            break
    raise AssertionError(f"未在 {target_fn} 函数体内找到 run_tool(...) 调用")


def _kwarg(call, name):
    for kw in call.keywords:
        if kw.arg == name:
            return kw
    return None


class TestHistoricalGauTimeout:
    @pytest.mark.asyncio
    async def test_gau_run_tool_receives_explicit_timeout(self, monkeypatch):
        """runtime 探针：_fetch_one_historical 调 run_tool 必须显式传 >0 的 timeout。"""
        captured = {}

        async def _fake_run_tool(name, args=None, timeout=None, **kwargs):
            captured["name"] = name
            captured["args"] = args
            captured["timeout"] = timeout
            return {"success": True, "stdout": "https://example.com/a\nhttps://example.com/b\n"}

        monkeypatch.setattr(recon, "run_tool", _fake_run_tool)
        monkeypatch.setattr(recon, "tool_available", lambda _n: True)

        collector = recon.EndpointCollector()
        urls = await collector._fetch_one_historical("gau", "example.com")

        assert captured.get("name") == "gau"
        assert captured.get("timeout") is not None, (
            "recon.py:2184 run_tool(tool, args=args) 未传 timeout —— 公网归档不可达时会静默挂死，"
            "必须显式传 timeout=HIST_TIMEOUT"
        )
        assert isinstance(captured["timeout"], (int, float)) and captured["timeout"] > 0
        assert urls  # 冒烟：桩真的接上了

    @pytest.mark.asyncio
    async def test_gau_timeout_equals_shared_constant(self, monkeypatch):
        """runtime 探针：传给 run_tool 的 timeout 必须就是模块常量 HIST_TIMEOUT（禁魔法数字）。"""
        captured = {}

        async def _fake_run_tool(name, args=None, timeout=None, **kwargs):
            captured["timeout"] = timeout
            return {"success": True, "stdout": ""}

        monkeypatch.setattr(recon, "run_tool", _fake_run_tool)
        monkeypatch.setattr(recon, "tool_available", lambda _n: True)

        collector = recon.EndpointCollector()
        await collector._fetch_one_historical("gau", "example.com")

        assert hasattr(recon, "HIST_TIMEOUT") and isinstance(recon.HIST_TIMEOUT, int) and recon.HIST_TIMEOUT > 0
        assert captured.get("timeout") == recon.HIST_TIMEOUT

    def test_gau_call_site_passes_timeout_kwarg(self):
        """静态探针：调用点源码必须有 timeout= 关键字（防回归改回）。"""
        call = _find_run_tool_call("_fetch_one_historical")
        assert _kwarg(call, "timeout") is not None, (
            "recon.py:2184 run_tool(tool, args=args) 缺少 timeout= 关键字参数"
        )
