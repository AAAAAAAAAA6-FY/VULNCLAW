# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/web_engines_shared.py
"""web_engines 各拆分模块**共享**的模块级常量/函数（2026-09-30 拆分产物）。

由 web_engines.py 拆分而来：被 >=2 个新模块引用的模块级名字集中于此，
避免新模块之间互相 import 形成耦合。仅限 engines/ 内部使用。
"""



# P1-15b：同参数被 WAF 阻断（403/406）达到该次数且绕过未成功 → 停止后续 payload。
# 只留一次"换 payload 再试"的余地（防单个 payload 被特定规则拦就误停）。
_WAF_BLOCK_BAIL = 2


