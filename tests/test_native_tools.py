# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""A5.3 / A6.1 / A6.2 / A3.3 原生工具与知识库冒烟测试。"""
import os
import shutil

import pytest

from vulnclaw.ai.tools import TOOL_REGISTRY
from vulnclaw.core.sandbox import run_sandboxed, _is_allowed
from vulnclaw.core.knowledge import load_vuln_knowledge, format_knowledge_for_prompt


def test_native_tools_registered():
    for name in ("browser_explore", "auto_login", "shell"):
        assert name in TOOL_REGISTRY, f"{name} 未注册进 TOOL_REGISTRY"
        assert TOOL_REGISTRY[name].get_schema()["name"] == name


def test_sandbox_allowlist_logic():
    # 白名单命令 + 安全参数 -> 通过
    assert _is_allowed("echo", ["hello"]) is True
    assert _is_allowed("curl", ["-sS", "http://example.com"]) is True
    # 危险命令 / 组合 / 重定向 -> 拒绝
    assert _is_allowed("rm", ["-rf", "/"]) is False
    assert _is_allowed("echo", ["a", "&&", "rm", "-rf"]) is False
    assert _is_allowed("cat", [">", "/etc/passwd"]) is False


@pytest.mark.asyncio
async def test_sandbox_exec_allowed():
    # Windows 上 echo/cat 等非独立可执行，跳过端到端执行
    if os.name == "nt" and shutil.which("echo") is None:
        pytest.skip("echo 在 Windows 非独立可执行，跳过端到端执行")
    res = await run_sandboxed("echo", ["hello"])
    # 2026-10-26：本机（DSH 宿主）PATH 里的 echo.EXE 是 msys 二进制，
    # create_subprocess_exec 起进程时 NtCreateDirectoryObject 被拒
    # （0xC0000022 = 拒绝访问）⇒ **不是沙箱策略拒绝，是宿主起不了进程**。
    # 这种环境限制下断言 success=True 会恒假，故按「宿主能否起进程」降级为 skip，
    # 而不是把测试改成永真。判据：blocked 必须是 False（若为 True 说明是策略拦的，
    # 那是真回归，必须红）。
    if (not res.get("success")) and (not res.get("blocked")):
        err = str(res.get("error") or res.get("stderr") or "")
        if "0xC0000022" in err or "NtCreateDirectoryObject" in err:
            pytest.skip("宿主无法启动子进程（Windows 命名对象 ACL 拒绝），非沙箱策略问题")
    assert res["success"] is True
    assert "hello" in res["stdout"]


@pytest.mark.asyncio
async def test_sandbox_exec_blocked():
    res = await run_sandboxed("rm", ["-rf", "/"])
    assert res["success"] is False
    assert res.get("blocked") is True


def test_knowledge_load():
    kb = load_vuln_knowledge()
    assert isinstance(kb, dict)
    assert "Spring" in kb


def test_knowledge_prompt_format():
    out = format_knowledge_for_prompt(["Spring Boot", "Tomcat"])
    assert "Spring" in out


# ============================================================
# A5.3 shell 沙箱：DangerGuard 门禁必须**自带于 execute**
# （2026-10-05 新增；铁律10「新增直连点会静默失守」）
# ============================================================
def test_sandbox_tool_execute_carries_own_guard():
    """`SandboxTool.execute` 源码内必须出现 `require_approval` 调用（纯 AST/文本断言）。

    背景：`execute_tool` 是公共入口，`core/mcp_server.py:1547/1577` 会**直连**它。
    此前 SandboxTool.execute 自身无门禁，安全性完全依赖
    `ai/dispatcher.py:1290` 的 fail-closed 兜底 ⇒ 任何**新增**直调点
    （MCP 工具、旧调用方、第三方插件）都会静默绕过 DangerGuard，
    而 ComplianceGuard 仍显示"一切正常"。这是"看着有门禁、实际可绕过"。

    本用例不依赖运行时环境（不跑真实命令、不改全局 settings），
    因此在闸门内**零副作用**（MEMORY.md 铁律：守卫测试必须零副作用）。
    """
    import inspect

    from vulnclaw.ai.tools import SandboxTool

    src = inspect.getsource(SandboxTool.execute)
    assert "require_approval" in src, (
        "SandboxTool.execute 不再自带 DangerGuard 门禁 —— "
        "直连 execute_tool 的调用点（MCP 等）会静默绕过合规/危险审批")
    assert "guard_denied" in src, (
        "SandboxTool.execute 未返回 guard_denied 标记，调用方无法区分"
        "「被门禁拒绝」与「命令执行失败」")
    # fail-closed：审批异常必须走 except 且**拒绝**，不得放行
    assert "fail-closed" in src or "fail_closed" in src, (
        "SandboxTool.execute 缺少 fail-closed 语义：门卫自身异常时不得放行 shell")


def test_sandbox_shell_maps_to_registered_danger_op():
    """`shell` 必须在 TOOL_DANGER_PROFILES 登记，且映射到已定义的 op。

    这是上一条守卫的**前提**：若别名表里没有 `shell`，`tool_danger_op` 返回 None，
    门禁代码会静默跳过（fail-open）。故把"名字已登记"也钉成断言。
    """
    from vulnclaw.core.danger_guard import DANGEROUS_OPS, TOOL_DANGER_PROFILES, guard

    assert "shell" in TOOL_DANGER_PROFILES, (
        "shell 未登记进 TOOL_DANGER_PROFILES ⇒ tool_danger_op 返回 None "
        "⇒ execute 内的门禁会被静默跳过（fail-open）")
    op = guard.tool_danger_op("shell")
    assert op, "shell 未映射到任何危险 op"
    assert op in DANGEROUS_OPS, (
        f"shell 映射到未定义的 op {op!r} ⇒ require_approval 走 is_dangerous 恒 False "
        "⇒ 门禁形同虚设")
