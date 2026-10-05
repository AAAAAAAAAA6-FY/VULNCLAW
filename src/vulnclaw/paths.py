# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""路径单源 - 所有运行时路径的唯一出处（防回退核心）。"""
from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

RUNTIME_DIR = PROJECT_ROOT / "_runtime_cache"
REPORT_DIR = RUNTIME_DIR / "reports"
COOKIE_DIR = RUNTIME_DIR / "cookies"
POC_DIR = RUNTIME_DIR / "pocs"
LOG_DIR = RUNTIME_DIR / "logs"
TOOLS_HOME = RUNTIME_DIR / "tools"
ARCHIVE_DIR = RUNTIME_DIR / "archives"
DEBUG_DIR = RUNTIME_DIR / "debug"
THIRDPARTY_DIR = PROJECT_ROOT / "thirdparty"

# ============================================================
# 常量消费现状（2026-10-04 AST + 活体核实；"定义了 ≠ 被用"）
#   · 全仓真正 import 本模块的只有 3 个名字：PROJECT_ROOT(13 处)、
#     RUNTIME_DIR(3 处)、TOOLS_HOME(1 处)，且**无任何 `paths.X` 属性式访问**
#     ⇒ 其余常量只被下方 ensure_runtime_dirs() 消费（即"只负责建目录"）。
#   · RUNTIME_DIR 与 config.settings.PROJECT_CACHE_DIR **恒等**（settings.py:1597
#     反向 import 本模块 PROJECT_ROOT 再拼 _runtime_cache）⇒ 此处 COOKIE_DIR
#     与 core/utils.py:254 / runners/scan_runner.py:36 /
#     core/auth/instruction_auth.py:36 各自重复推导出的值**完全一致**，
#     不存在"写到别的目录"的隐患。
#   ⚠️ COOKIE_DIR 在本模块**只用于建目录**：cookie 的真实读写方是
#     core/utils.py:254（_get_cookie_file_path / _cookie_key_path）。那 3 处
#     重复推导刻意**未统一**为"从本模块 import"（低风险优先，避免跨模块重构）；
#     若将来改推导方式，此处需同步。
#   ⚠️ DEBUG_DIR 是**无消费点的死常量**（不在 ensure_runtime_dirs 列表内、
#     全仓无 import）：真实 debug 目录是 scripts/tools_menu.py:110（仅该脚本自用）。
#   ⚠️ THIRDPARTY_DIR 是**无消费点的死常量**（全仓无 import；保留供 README:447
#     的路径说明对照）：thirdparty 的真实数据源是 settings.thirdparty_dir
#     （settings.py:439，别名 THIRDPARTY_DIR），被 core/utils.py、
#     core/tool_registry.py、core/tool_governance.py 消费。
# ============================================================


def ensure_runtime_dirs() -> None:
    for d in (RUNTIME_DIR, REPORT_DIR, COOKIE_DIR, POC_DIR, LOG_DIR, TOOLS_HOME, ARCHIVE_DIR):
        d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 2026-10-04 追加：上面这个函数**当前没有任何调用点**（AST 核实：全仓引用仅
# 3 处，全在本文件内——定义处 + 两处注释）。经逐个目录核实消费方行为：
#
#   REPORT_DIR   12 处引用，消费方**自己 mkdir**（scan_runner / mcp_server）
#   COOKIE_DIR   16 处引用，4 处自带 mkdir（core/utils.py:258/305 等）
#   TOOLS_HOME    7 处引用，bootstrap.py:20 自带 mkdir
#   LOG_DIR       消费方 core/logger.py:33 **自己推导**了同名常量（不 import 本模块）
#   POC_DIR       **零外部消费**（全仓引用仅本文件 2 处）
#   ARCHIVE_DIR   **零外部消费**（全仓引用仅本文件 2 处）
#
# ⇒ **不接线是安全的**：目录创建责任已由各消费方自行承担，缺了不会 FileNotFoundError。
#
# 为什么**标注而不接线**（2026-10-04 决策）：
#   接线属**行为变更**（会在程序启动时凭空创建 7 个目录），而当前功能收益为零
#   ——每个消费方本来就会建。纯增一处副作用却换不到任何可靠性提升。
#   若将来确要收敛重复 mkdir，推荐接线点为 `cli.py` 的 main()入口（单次、幂等）；
#   在此之前保持"未被调用"，比"看似生效的冗余"更诚实。
#
# POC_DIR / ARCHIVE_DIR 属于**纯死声明**（定义了但无任何消费者），与
# `DEBUG_DIR` / `THIRDPARTY_DIR` 同类；此处只标注不删除，删除属行为变更，
# 且这两个名字作为"路径中枢的完整目录清单"具有文档价值。
