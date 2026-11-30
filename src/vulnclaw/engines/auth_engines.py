# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auth_engines.py
# ruff: noqa: F401, E402 - pure re-export compatibility shell: unused imports are intentional
# (external stubs/references) and the import order rule does not apply here.
# Since 2026-09-30 this file is ONLY a re-export compatibility shell: the implementation
# was split per vulnerability family into: auth_idor_engines.py, auth_token_engines.py, auth_credential_engines.py, auth_engines_shared.py
# It is kept so the existing import paths keep working (8 explicit src-side imports, all
# tests, and the `module:` field of tests/fixtures/engines/*.yaml - already rewritten).
# Do NOT add new logic here; write new engines into the matching family module.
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


from .auth_idor_engines import (  # noqa: F401 —— Compatible with re-export
    IDOREngine as IDOREngine,
)
from .auth_token_engines import (  # noqa: F401 —— Compatible with re-export
    JWTEngine as JWTEngine,
    OAuthEngine as OAuthEngine,
    SessionEngine as SessionEngine,
)
from .auth_credential_engines import (  # noqa: F401 —— Compatible with re-export
    PasswordResetEngine as PasswordResetEngine,
    WeakCredentialEngine as WeakCredentialEngine,
)
from .auth_engines_shared import (  # noqa: F401 —— Compatible with re-export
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
