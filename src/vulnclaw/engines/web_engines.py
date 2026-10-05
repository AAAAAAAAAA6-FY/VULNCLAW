# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/web_engines.py
# ruff: noqa: F401, E402  —— 纯 re-export 兼容壳：未用导入（供外部打桩/引用）与导入顺序规则不适用
# ⚠️ 自 2026-09-30 起**只是 re-export 兼容壳**：实现已按漏洞家族拆分到
#   web_xss_engines.py, web_injection_engines.py, web_file_engines.py, web_engines_shared.py
# 保留本文件是为了让既有 import 路径（src 侧 8 处显式 import、全部测试、
# 以及 tests/fixtures/engines/*.yaml 的 `module:` 字段——已同步改写）继续可用。
# ⚠️ 请勿在此添加新逻辑；新引擎请直接写进对应家族模块。
"""合并 Web 漏洞引擎模块
功能：XSS、SQLi、LFI、CMDI、SSTI、NoSQL
修复 v2.1：
1. SQLi 指纹缓存优化
2. 时间盲注阈值增加网络 RTT 基线
3. 清理所有修复注释"""

import re
import asyncio
import time
import random
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (
    build_attack_url, async_get, obfuscate_payload, is_timeout_result,
)
from vulnclaw.engines.base import BaseEngine, _parse_response
from vulnclaw.core.stats import welch_significant, mean_of
from typing import Dict, List, Optional, Tuple


from .web_xss_engines import (  # noqa: F401  兼容再导出
    XSSEngine as XSSEngine,
)
from .web_injection_engines import (  # noqa: F401  兼容再导出
    CMDIEngine as CMDIEngine,
    NoSQLEngine as NoSQLEngine,
    RFIEngine as RFIEngine,
    SQLiEngine as SQLiEngine,
    SSTIEngine as SSTIEngine,
    _FINGERPRINT_UNHELPFUL_BAIL as _FINGERPRINT_UNHELPFUL_BAIL,
    _UNSTABLE_BAIL as _UNSTABLE_BAIL,
)
from .web_file_engines import (  # noqa: F401  兼容再导出
    LFIEngine as LFIEngine,
)
from .web_engines_shared import (  # noqa: F401  兼容再导出
    _WAF_BLOCK_BAIL as _WAF_BLOCK_BAIL,
)

__all__ = [
    'CMDIEngine',
    'LFIEngine',
    'NoSQLEngine',
    'RFIEngine',
    'SQLiEngine',
    'SSTIEngine',
    'XSSEngine',
]
