# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""SPA 兜底壳（catch-all）门禁的**覆盖下限**守卫（AST 口径，离线，不触网）。

背景
----
``core.catch_all.is_catch_all`` 是"任意未知路径是否返回同一份兜底页"的唯一权威判定。
历史上三轮系统性误报都靠它收口：

  - 2026-09-21 info_leak：一轮 9 条全误报（SPA 对任意路径返回同一份兜底 HTML）；
  - 2026-09-21 OAuth：一轮 12 条全误报（12 个猜测路径全返回兜底首页）；
  - 同源：密码重置 / 后台暴露分支。

本守卫防的是**有人把这道门删掉/改没了**。

作用域（刻意只做 ⊇，不扩张）
----------------------------
只断言「调用了该判据的 engines 文件集合 **⊇** 已知集合」：

  - 能防：**既有门禁被删除**（改动方必须回来更新本文件）；
  - 防不了：**新增引擎忘了上门**。要防后者就得枚举"以 200 作为存在性证据"的引擎全集，
    而 `is_catch_all` 每次要打基线请求（有成本）且 fail-open，按文件数无脑加门是错的
    ⇒ 按 team-lead 裁定，本文件**只做 ⊇ 版本**。

口径纪律
--------
- 用 **AST** 找调用点（`ast.Call`），不用纯文本正则：正则会把注释/字符串里的同名文本
  当代码（铁律 5），且 `_is_catch_all_safe(` 这类包装名也匹配不上。
- 基线只存**集合**（`frozenset`），不存有序列表、不存行号 —— 行号会漂移（铁律 4）。
"""
import ast
from pathlib import Path

import vulnclaw
from vulnclaw.engines import api_security_engines  # noqa: F401 - 占位：确保 engines 包可导入

#: 已知上了这道门的 engines 文件（2026-10-05 核实；含共享包装器的定义处）
KNOWN_GATED_FILES = frozenset({
    "auth_engines_shared.py",      # 定义 _is_catch_all_safe 包装器并实际调用判据
    "auth_credential_engines.py",  # 密码重置 / 后台暴露分支
    "auth_token_engines.py",       # OAuth authorize / token 端点（两处）
    "input_content_engines.py",    # SENSITIVE_PATHS 单一收口点（所有分支之前）
})

_ENGINES_DIR = Path(vulnclaw.__file__).resolve().parent / "engines"


def _files_calling(name_substr: str) -> frozenset:
    """返回 engines/ 下**真实调用**（AST 调用节点）了含 name_substr 函数的文件集合。

    解析失败的文件会进 `broken` 并由调用方断言为空 —— 静默跳过会让本守卫在
    语法错误时退化成"零命中"，那是最危险的假象。
    """
    found, broken = set(), []
    for path in sorted(_ENGINES_DIR.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError) as exc:  # pragma: no cover - 兜底
            broken.append(f"{path.name}: {exc}")
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            target = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if name_substr in str(target or ""):
                found.add(path.name)
                break
    assert not broken, f"engines/ 下有文件无法 AST 解析（守卫已失效）: {broken}"
    return frozenset(found)


def test_engines_dir_is_reachable():
    assert _ENGINES_DIR.is_dir()


def test_known_catch_all_gates_are_still_called():
    """已知上过这道门的 engines 文件，不得把调用删掉（删了必须回来更新本基线）。"""
    actual = _files_calling("is_catch_all")
    missing = sorted(KNOWN_GATED_FILES - actual)
    assert not missing, (
        f"以下 engines 文件的兜底壳门禁调用消失: {missing}。"
        f"若是有意重构（例如把判据挪到别处或换用其它等价判定），"
        f"请确认新位置仍然生效后更新 KNOWN_GATED_FILES。"
    )


def test_catch_all_authority_is_single_source():
    """权威判据必须仍存在于 core.catch_all（防有人另起一套同名实现）。"""
    from vulnclaw.core import catch_all

    assert callable(getattr(catch_all, "is_catch_all", None))
