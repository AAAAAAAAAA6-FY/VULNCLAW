# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auth_engines_shared.py
"""auth_engines 各拆分模块**共享**的模块级常量/函数（2026-09-30 拆分产物）。

由 auth_engines.py 拆分而来：被 >=2 个新模块引用的模块级名字集中于此，
避免新模块之间互相 import 形成耦合。仅限 engines/ 内部使用。
"""



async def _is_catch_all_safe(url: str, status, text, session=None) -> bool:
    """SPA catch-all 判定薄封装（**fail-open**：任何异常都返回 False，绝不误杀真 finding）。

    背景见 `core/catch_all.py`：SPA 大站对**任意未知路径**都返回 200 + 同一份兜底 HTML，
    导致"按状态码判存在"的端点发现把十几个猜测路径当成真端点（本轮 OAuth 12 条误报的根因）。
    """
    try:
        from vulnclaw.core.catch_all import is_catch_all

        return await is_catch_all(url, status=status, body=text, session=session)
    except Exception:  # noqa: BLE001 - fail-open
        return False


