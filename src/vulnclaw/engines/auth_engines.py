# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auth_engines.py
# ruff: noqa: F401, E402  —— 纯 re-export 兼容壳：未用导入（供外部打桩/引用）与导入顺序规则不适用
# ⚠️ 自 2026-09-30 起**只是 re-export 兼容壳**：实现已按漏洞家族拆分到
#   auth_idor_engines.py, auth_token_engines.py, auth_credential_engines.py, auth_engines_shared.py
# 保留本文件是为了让既有 import 路径（src 侧 8 处显式 import、全部测试、
# 以及 tests/fixtures/engines/*.yaml 的 `module:` 字段——已同步改写）继续可用。
# ⚠️ 请勿在此添加新逻辑；新引擎请直接写进对应家族模块。
"""合并认证与授权引擎模块
包含：IDOR、JWT、OAuth、Session 四个引擎
修复：
1. IDOREngine.check 返回候选线索（而非恒返回 None）
2. 所有引擎增加 confidence 字段
3. 增加 _get_param_value 辅助方法"""

import re
import json
import asyncio
import time
import uuid
import base64
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from vulnclaw.core.logger import logger
from vulnclaw.core.payload_pool import PayloadPool
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post, clean_ai_json
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple


from .auth_idor_engines import (  # noqa: F401  兼容再导出
    IDOREngine as IDOREngine,
)
from .auth_token_engines import (  # noqa: F401  兼容再导出
    JWTEngine as JWTEngine,
    OAuthEngine as OAuthEngine,
    SessionEngine as SessionEngine,
)
from .auth_credential_engines import (  # noqa: F401  兼容再导出
    PasswordResetEngine as PasswordResetEngine,
    WeakCredentialEngine as WeakCredentialEngine,
)
from .auth_engines_shared import (  # noqa: F401  兼容再导出
    _is_catch_all_safe as _is_catch_all_safe,
)

__all__ = [
    'IDOREngine',
    'JWTEngine',
    'OAuthEngine',
    'PasswordResetEngine',
    'SessionEngine',
    'WeakCredentialEngine',
]
