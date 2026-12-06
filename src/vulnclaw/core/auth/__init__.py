# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""core/auth 子包：认证与会话能力统一入口。

聚合 auth_helper（Cookie 解析/校验/交互取号）、auto_login（自动登录取 Cookie）、
browser_cookie（浏览器 Cookie 读取）、session_manager（会话管理）、human_in_the_loop（A6.5 人工接管占位，待接线）五组能力。
"""

from .auth_helper import (
    parse_cookie_string,
    verify_cookie_sync,
    get_accounts_interactive,
    auto_login,
)
from .auto_login import auto_login_and_get_cookie, auto_login_multiple_accounts
from .auto_register import auto_register_with_fallback, auto_register_account
from .browser_cookie import get_browser_cookies, get_all_browser_cookies
from .session_manager import CookieManager, SessionManager, get_session_manager
from .human_in_the_loop import (
    detect_challenge,
    request_human_intervention,
    resolve_human_intervention,
    pending_requests,
)

__all__ = [
    "parse_cookie_string",
    "verify_cookie_sync",
    "get_accounts_interactive",
    "auto_login",
    "auto_login_and_get_cookie",
    "auto_login_multiple_accounts",
    "get_browser_cookies",
    "get_all_browser_cookies",
    "CookieManager",
    "SessionManager",
    "get_session_manager",
    "detect_challenge",
    "request_human_intervention",
    "resolve_human_intervention",
    "pending_requests",
]
