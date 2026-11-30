# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/browser_cookie.py
"""
从 Chrome/Edge 浏览器读取 Cookie
"""

import sqlite3
import os
import shutil
import tempfile
from typing import Dict, Optional

from vulnclaw.core.logger import logger


def _make_temp_db() -> str:
    """建临时 Cookie 库文件路径。

    2026-10-03：原用 `tempfile.mktemp()` —— 该 API **不安全（TOCTOU 竞态）且已废弃**，
    改为 `mkstemp()`。注意必须**立即 close(fd)**：Windows 上不关句柄会导致后续
    `shutil.copy` / `os.remove` 抛 `PermissionError`（WinError 32）。
    """
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return path


def _drop_temp_db(temp_path: Optional[str], conn=None) -> None:
    """关闭 sqlite 连接并删除临时 Cookie 库（**顺序不可颠倒**）。

    2026-10-03 安全修复（凭据残留）：原实现把 `conn.close()` 放在 `try` 内、
    `finally` 只 `os.remove` 且 `except: pass`。当 `cursor.execute`/`fetchall` 抛异常
    （Chrome 新版把 value 加密 ⇒ 常见）时 `conn.close()` **永不执行** ⇒
    **Windows 上 sqlite 仍持有文件句柄** ⇒ `os.remove` 抛 `PermissionError`
    ⇒ 又被 `except: pass` 静默吞掉 ⇒ `%TEMP%` 里**永久残留浏览器明文 Cookie 副本**。
    此函数：①先无条件关连接；②再删文件；③删失败**告警而不是静默**
    （残留的是凭据，必须让人知道）。
    """
    if conn is not None:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - Connection close failure does not block subsequent delete attempts
            logger.debug("[browser_cookie] 关闭临时 Cookie 库连接失败")
    if temp_path and os.path.exists(temp_path):
        try:
            os.remove(temp_path)
        except OSError as exc:
            logger.warning(
                f"[browser_cookie] ⚠️ 临时 Cookie 库删除失败（%TEMP% 中可能残留明文凭据）: "
                f"{temp_path}（{exc}）"
            )


def get_browser_cookies(domain: str) -> Optional[Dict[str, str]]:
    """
    从 Chrome 或 Edge 读取指定域名的 Cookie
    domain: 域名（如 neon.tech）
    返回: {"cookie_name": "value", ...} 或 None
    """
    cookie_paths = [
        os.path.expanduser("~/AppData/Local/Google/Chrome/User Data/Default/Network/Cookies"),
        os.path.expanduser("~/AppData/Local/Google/Chrome/User Data/Default/Cookies"),
        os.path.expanduser("~/AppData/Local/Microsoft/Edge/User Data/Default/Network/Cookies"),
        os.path.expanduser("~/AppData/Local/Microsoft/Edge/User Data/Default/Cookies"),
        os.path.expanduser("~/AppData/Local/Google/Chrome/User Data/Profile 1/Network/Cookies"),
        os.path.expanduser("~/AppData/Local/Google/Chrome/User Data/Profile 1/Cookies"),
    ]

    cookie_path = None
    for path in cookie_paths:
        if os.path.exists(path):
            cookie_path = path
            break

    if not cookie_path:
        print("❌ 未找到 Chrome 或 Edge 的 Cookie 数据库")
        return None

    temp_path = _make_temp_db()
    try:
        shutil.copy(cookie_path, temp_path)
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        print(f"❌ 复制 Cookie 文件失败: {e}")
        _drop_temp_db(temp_path)
        return None

    cookies = {}
    conn = None
    try:
        conn = sqlite3.connect(temp_path)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT name, value FROM cookies WHERE host_key LIKE ?",
            (f"%{domain}%",)
        )
        for row in cursor.fetchall():
            cookies[row[0]] = row[1]
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        print(f"❌ 读取 Cookie 失败: {e}")
        return None
    finally:
        _drop_temp_db(temp_path, conn)

    if cookies:
        print(f"🍪 从浏览器读取到 {len(cookies)} 个 Cookie (域名: {domain})")
        return cookies
    else:
        print(f"⚠️ 未从浏览器找到 {domain} 的 Cookie，请先登录")
        return None


def get_all_browser_cookies(domain: str) -> Dict[str, Dict[str, str]]:
    """
    获取浏览器中所有匹配域名的 Cookie，按精确域名分组
    返回: {"domain.com": {"cookie_name": "value", ...}, ...}
    """
    cookie_paths = [
        os.path.expanduser("~/AppData/Local/Google/Chrome/User Data/Default/Cookies"),
        os.path.expanduser("~/AppData/Local/Microsoft/Edge/User Data/Default/Cookies"),
    ]

    cookie_path = None
    for path in cookie_paths:
        if os.path.exists(path):
            cookie_path = path
            break

    if not cookie_path:
        return {}

    temp_path = _make_temp_db()
    try:
        shutil.copy(cookie_path, temp_path)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        _drop_temp_db(temp_path)
        return {}

    result = {}
    conn = None
    try:
        conn = sqlite3.connect(temp_path)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT host_key, name, value FROM cookies WHERE host_key LIKE ?",
            (f"%{domain}%",)
        )
        for row in cursor.fetchall():
            host = row[0].lstrip('.')
            result.setdefault(host, {})[row[1]] = row[2]
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        pass
    finally:
        _drop_temp_db(temp_path, conn)

    return result


# ============================================================
# ============================================================
__all__ = [
    'get_browser_cookies',
    'get_all_browser_cookies'
]
