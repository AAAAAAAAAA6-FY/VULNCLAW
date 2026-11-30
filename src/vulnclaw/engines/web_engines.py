# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/web_engines.py
# ruff: noqa: F401, E402 - pure re-export compatibility shell: unused imports are intentional
# (external stubs/references) and the import order rule does not apply here.
# Since 2026-09-30 this file is ONLY a re-export compatibility shell: the implementation
# was split per vulnerability family into: web_xss_engines.py, web_injection_engines.py, web_file_engines.py, web_engines_shared.py
# It is kept so the existing import paths keep working (8 explicit src-side imports, all
# tests, and the `module:` field of tests/fixtures/engines/*.yaml - already rewritten).
# Do NOT add new logic here; write new engines into the matching family module.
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


from .web_xss_engines import (  # noqa: F401 Compatibility with re-export
    XSSEngine as XSSEngine,
)
from .web_injection_engines import (  # noqa: F401 Compatibility with re-export
    CMDIEngine as CMDIEngine,
    NoSQLEngine as NoSQLEngine,
    RFIEngine as RFIEngine,
    SQLiEngine as SQLiEngine,
    SSTIEngine as SSTIEngine,
    _FINGERPRINT_UNHELPFUL_BAIL as _FINGERPRINT_UNHELPFUL_BAIL,
    _UNSTABLE_BAIL as _UNSTABLE_BAIL,
)
from .web_file_engines import (  # noqa: F401 Compatibility for re-export
    LFIEngine as LFIEngine,
)
from .web_engines_shared import (  # noqa: F401 Compatibility for re-export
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
