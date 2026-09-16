# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""B 方案: 双会话差分业务逻辑 oracle（专治水平越权）。

- identity_matrix.IdentityMatrix: A/B 双身份矩阵（真实第2角色 → 第二账号文件 → 匿名兜底）
- diff_oracle.dual_session_probe / oracle_verdict: 并发双发差分 + 三态判定（fail-closed）

懒导出（2026-09-17 修复循环导入）
--------------------------------
原实现在包初始化时 **eager import** `diff_oracle`；而 `diff_oracle` 顶层依赖
`engines.auth_engines`，engines 层又反向依赖 `core.biz_oracle.diff_oracle`，形成：

    core.biz_oracle.__init__
      → diff_oracle
        → engines.auth_engines
          → engines.biz_oracle_engines
            → core.biz_oracle.diff_oracle   ← 仍是"部分初始化"的模块 ✗

实测报错：

    ImportError: cannot import name 'dual_session_probe' from partially initialized
    module 'vulnclaw.core.biz_oracle.diff_oracle' (most likely due to a circular import)

触发面很广：**任何** `import vulnclaw.core.biz_oracle.identity_matrix` 的代码
（例如新增的多角色身份枚举测试）都会先执行本 `__init__`，从而踏进这个循环。

解法：保留 `from vulnclaw.core.biz_oracle import X` 的用法**完全不变**，
但把 `diff_oracle` 的两个符号改为**按需加载**（PEP 562 `__getattr__`）——
只有真正取用符号时才 import，从而打破初始化期的循环依赖。
"""
from vulnclaw.core.biz_oracle.identity_matrix import IdentityMatrix

__all__ = ["IdentityMatrix", "dual_session_probe", "oracle_verdict"]

#: 懒加载表：符号名 -> (模块路径, 模块内属性名)
_LAZY_EXPORTS = {
    "dual_session_probe": ("vulnclaw.core.biz_oracle.diff_oracle", "dual_session_probe"),
    "oracle_verdict": ("vulnclaw.core.biz_oracle.diff_oracle", "oracle_verdict"),
}


def __getattr__(name: str):
    """PEP 562：按需加载 diff_oracle 的符号（打破初始化期循环导入）。

    `from vulnclaw.core.biz_oracle import dual_session_probe` 依然可用 ——
    Python 在包属性缺失时会回退到这里。取到后写入 globals() 缓存，后续访问零开销。
    """
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(target[0]), target[1])
    globals()[name] = value
    return value
