# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""工具解析能力守卫（2026-10-06 「装了但项目看不见」工具层根因）。

事故
----
`get_tool_path()` 原实现只查三处：
    ① `shutil.which`（依赖 PATH）② 工具名别名 ③ `thirdparty/`
**完全不查 `sys.executable` 所在的 venv `Scripts`/`bin`**。

实测（2026-10-06，本机）：
    venv/Scripts/semgrep.exe        ← pip install 确实装出来了
    get_tool_path('semgrep')        → None     ← 项目看不见
    ⇒ SAST 能力恒为 0，而日志打的是 ✅（「✅ 型静默失能」）

同型受害者：**凡是 `pip install` 装进 venv 的工具**
（pip-audit / ruff / mypy / pytest …），全部不可见。

本守卫锁四件事
--------------
1. **venv 可见性**：`pip install` 装出来的工具必须能被 `get_tool_path` 找到
   （用真实存在于 venv 的 `ruff` 做样本 —— 它在 `[project.optional-dependencies].dev` 里）；
2. **解释器必须指向项目 venv**：`get_tool_path('python')` 不得命中
   PATH 里的**另一个** Python（本机曾命中 workbuddy 的 3.14.3）；
3. **不回归别名路径**：`sqlmapapi` 必须仍走 `thirdparty/sqlmap/sqlmapapi.py`；
4. **不存在就诚实返回 None**：不存在的工具不得被"猜"出一个路径
   （防修复引入"永远认为工具可用"的假阳性 —— 那比返回 None 更危险）。
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core.utils import (  # noqa: E402
    _interpreter_bin_dir,
    get_tool_path,
)


@pytest.fixture(autouse=True)
def _clear_cache():
    """`_TOOL_CACHE` 是模块级缓存，不清会串味。"""
    from vulnclaw.core import utils as _u

    _u._TOOL_CACHE.clear()
    yield
    _u._TOOL_CACHE.clear()


# ============================================================
# 1. venv 可见性（本守卫存在的理由）
# ============================================================
def test_interpreter_bin_dir_is_project_venv():
    """必须识别出项目 venv 的 Scripts/bin 目录。"""
    d = _interpreter_bin_dir()
    assert d, (
        "_interpreter_bin_dir() 返回 None ⇒ 当前解释器不在 venv 里，"
        "或 pyvenv.cfg 判定逻辑失效。本守卫以venv 为前提，"
        "请确认是否在项目 venv 下运行 pytest。"
    )
    assert Path(d).is_dir(), f"返回的目录不存在：{d}"
    assert (Path(d) / "python.exe").exists() or (Path(d) / "python").exists(), (
        f"{d} 下没有 python 可执行文件 ⇒ 判定逻辑有误"
    )


def test_pip_installed_tool_is_visible():
    """⭐ 核心：`pip install` 装进 venv 的工具必须被 `get_tool_path` 找到。

    样本用 `ruff`（在 `[project.optional-dependencies].dev` 里声明）。
    semgrep 未必每台机器都装，故用它做「有则必可见」而非硬性存在性断言。
    """
    scripts = _interpreter_bin_dir()
    assert scripts, "未识别 venv 目录"
    if not any(
        (Path(scripts) / f"ruff{ext}").exists() for ext in (".exe", ".cmd", "")
    ):
        pytest.skip("ruff 未装（dev 依赖非本守卫前提）")

    got = get_tool_path("ruff")
    assert got, (
        f"`ruff` 就在 {scripts} 里（pip 装进来的），"
        f"但 get_tool_path('ruff') 返回 None"
        f" ⇒ venv 可见性缺陷回归（2026-10-06 P0：SAST恒为 0 的工具层根因）"
    )
    assert Path(got).exists(), f"返回的路径不存在：{got}"


def test_semgrep_visible_if_installed_in_venv():
    """semgrep 若装在 venv 则必须可见（SAST 能力直接依赖它）。"""
    scripts = _interpreter_bin_dir()
    if not scripts or not any(
        (Path(scripts) / f"semgrep{ext}").exists() for ext in (".exe", ".cmd", "")
    ):
        pytest.skip("semgrep 未安装到 venv（SAST 走降级路径，属正常）")
    got = get_tool_path("semgrep")
    assert got, "semgrep.exe 在 venv 里但 get_tool_path 返回 None"
    assert Path(got).exists(), f"返回的路径不存在：{got}"


# ============================================================
# 2. 解释器必须指向项目 venv（防误命中另一个环境）
# ============================================================
def test_python_resolves_to_project_venv():
    """`get_tool_path('python')` 必须指向**项目 venv**，不是 PATH 里的别的环境。

    2026-10-06 实测：曾命中
    `C:\\Users\\39624\\.workbuddy\\binaries\\python\\3.14.3\\python.EXE`
    —— 那是另一个环境，site-packages 不同 ⇒ 难以定位的诡异问题。
    """
    got = get_tool_path("python")
    assert got, "get_tool_path('python') 返回 None（不应发生）"
    scripts = _interpreter_bin_dir()
    assert scripts, "未识别 venv 目录"
    assert os.path.normcase(os.path.abspath(got)) == os.path.normcase(
        os.path.abspath(os.path.join(scripts, "python.exe"))
    ) or Path(got).parent == Path(scripts), (
        f"python 解析到了项目 venv 之外：{got}\n"
        f"（期望在 {scripts}）⇒ 会用错Python 环境，site-packages 不同"
    )


def test_non_venv_interpreter_returns_none():
    """非 venv 环境下必须返回 None —— 不得把系统目录当项目工具目录。

    这是「不误判已就绪」的保证：返回 None 时上层会如实报告不可用，
    返回错误路径则会让上层以为工具可用（比不可用更危险）。
    """
    from vulnclaw.core import utils as _u

    real_exe = sys.executable
    try:
        # 模拟"系统 Python"：指向一个没有 pyvenv.cfg 的目录
        sys.executable = r"C:\Windows\System32\python.exe"
        assert _u._interpreter_bin_dir() is None, (
            "系统 Python 下应返回 None，却返回了目录 ⇒ 会误判工具已就绪"
        )
        # POSIX 风格的 bin 也只在 basename 匹配时才认
        sys.executable = "/usr/bin/python3"
        assert _u._interpreter_bin_dir() is None
    finally:
        sys.executable = real_exe


# ============================================================
# 3. 不回归既有路径
# ============================================================
def test_thirdparty_alias_still_works():
    """`sqlmapapi` 必须仍走 `thirdparty/sqlmap/sqlmapapi.py`（别名路径不受影响）。"""
    got = get_tool_path("sqlmapapi")
    if not got:
        pytest.skip("sqlmap 未安装（thirdparty 目录缺失）")
    assert "thirdparty" in got.replace("\\", "/"), (
        f"sqlmapapi 解析到了 {got}，不再是 thirdparty 下的 sqlmapapi.py"
    )


def test_missing_tool_returns_none_not_guess():
    """不存在的工具必须返回 None —— 修复不得引入"永远认为可用"。"""
    got = get_tool_path("definitely_not_a_real_tool_zzz_9f3a")
    assert got is None, f"不存在的工具却解析出路径：{got!r}（假阳性，比不可用更危险）"


# ============================================================
# 4. 守卫自身有效性：确认环境满足前提
# ============================================================
def test_guard_preconditions_hold():
    """守卫自身的前提校验：确保上面的断言真的在测东西。"""
    assert shutil.which is not None
    from vulnclaw.core import utils as _u

    assert hasattr(_u, "_TOOL_CACHE"), "缓存结构变了，autouse fixture 会失效"
    assert isinstance(_u._TOOL_CACHE, dict), "_TOOL_CACHE 类型变了，clear() 可能失效"


def test_no_duplicated_venv_lookup_block():
    """⛔ `get_tool_path` 里不得出现**重复的 venv 补查块**。

    2026-10-06 实测事故：本轮修复时因重写代码不慎留下了**两段完全相同**的
    venv 补查逻辑。后果不是"多查一次"这种无害冗余，而是——
    **变异验证被彻底掩盖**：

        变异「删掉 venv 补查」⇒ 只删掉第一段 ⇒ 第二段仍在
        ⇒ `get_tool_path('ruff')` 照样返回 venv 路径
        ⇒ 守卫全绿 ⇒ 结论是「P0 根因无法被变异杀死」

    而真实情况是：**根因可被杀死，只是那段变异没打中要害**。
    若当时直接接受 "SURVIVED" 结论，就会得出错误判断
    （"守卫无效"），进而可能放弃正确的修复。

    ⇒ 本条把"同一段查找逻辑不得重复出现"钉死。
    """
    import inspect

    from vulnclaw.core import utils as _u

    src = inspect.getsource(_u.get_tool_path)
    marker = "os.path.join(scripts_dir, tool_name + ext)"
    count = src.count(marker)
    assert count == 1, (
        f"`get_tool_path` 源码里出现 {count} 次 venv 补查逻辑（应为 1 次）"
        f" ⇒ 存在重复块，变异验证会失真（删一段另一段仍在 ⇒ 假 SURVIVED）"
    )
    # 同时确认解释器补查也只有一段
    interp = src.count("tool_name.lower() in _INTERPRETER_ALIASES")
    assert interp == 1, (
        f"`get_tool_path` 源码里出现 {interp} 次解释器补查（应为 1 次）"
        f" ⇒ 同样会造成变异验证失真"
    )


class TestKnownInstallDirs:
    """②.5 已知安装目录探测（2026-12-06）：foundryup 装在 ~/.foundry/bin
    且不进 PATH（服务/job 进程 PATH 与交互 shell 不同）⇒ shutil.which 恒 None
    ⇒ 适配器 fail-closed raise ⇒ forge 能力恒 0（2026-10-06 ✅ 型静默失能同型）。
    """

    def test_foundry_bin_hit(self, tmp_path, monkeypatch):
        """~/.foundry/bin/forge.exe 存在 ⇒ get_tool_path('forge') 必须命中。"""
        from vulnclaw.core import utils as _u

        fbin = tmp_path / ".foundry" / "bin"
        fbin.mkdir(parents=True)
        (fbin / "forge.exe").write_bytes(b"MZ")
        monkeypatch.setattr(_u.os.path, "expanduser", lambda p: str(tmp_path))
        assert get_tool_path("forge") == str(fbin / "forge.exe")

    def test_missing_dir_falls_through_to_none(self, tmp_path, monkeypatch):
        """目录不存在 ⇒ 不得伪造命中（fail-closed），诚实返回 None。"""
        from vulnclaw.core import utils as _u

        monkeypatch.setattr(_u.os.path, "expanduser", lambda p: str(tmp_path))
        monkeypatch.setattr(_u.shutil, "which", lambda name: None)
        assert get_tool_path("definitely_not_installed_tool_xyz") is None

    def test_known_dirs_block_count_guard(self):
        """源码里 _known_install_dirs 块必须恰好一段（变异验证防假 SURVIVED）。"""
        import inspect

        from vulnclaw.core import utils as _u

        src = inspect.getsource(_u.get_tool_path)
        # 定义 1 次 + 循环引用 1 次 = 2；多出来的块意味着有人复制了补丁段
        assert src.count("_known_install_dirs") == 2, (
            "`get_tool_path` 源码 _known_install_dirs 引用数异常 ⇒ 补丁块可能被复制粘贴"
        )
