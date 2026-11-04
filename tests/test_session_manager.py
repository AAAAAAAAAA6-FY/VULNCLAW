# -*- coding: utf-8 -*-
"""会话与 Cookie 管理测试：域名校验 / CookieManager.add_cookies / 后台刷新。

运行: pytest tests/test_session_manager.py -v
"""
import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from vulnclaw.core.auth.session_manager import (  # noqa: E402
    _is_valid_cookie_domain,
    CookieManager,
    SessionManager,
)


class TestIsValidCookieDomain:
    """Cookie 域名有效性校验。"""

    def test_empty(self):
        assert _is_valid_cookie_domain("") is False

    def test_pure_tld(self):
        # 纯 TLD 无点
        assert _is_valid_cookie_domain("com") is False
        assert _is_valid_cookie_domain("org") is False

    def test_no_dot_host(self):
        assert _is_valid_cookie_domain("localhost") is False

    def test_simple_domain(self):
        assert _is_valid_cookie_domain("example.com") is True

    def test_leading_dot(self):
        assert _is_valid_cookie_domain(".example.com") is True

    def test_multi_level_domain(self):
        assert _is_valid_cookie_domain("example.co.uk") is True
        assert _is_valid_cookie_domain("sub.example.com") is True

    def test_ip_like(self):
        assert _is_valid_cookie_domain("192.168.1.1") is True


class TestCookieManager:
    """CookieManager.add_cookies 行为。"""

    @pytest.mark.asyncio
    async def test_add_valid_domain(self):
        cm = CookieManager()
        await cm.add_cookies("example.com", {"session": "abc"})
        assert cm.cookie_map["example.com"] == {"session": "abc"}
        assert cm.cookie_metadata["example.com"]["count"] == 1

    @pytest.mark.asyncio
    async def test_reject_invalid_domain(self):
        cm = CookieManager()
        await cm.add_cookies("com", {"session": "abc"})
        assert cm.cookie_map == {}

    @pytest.mark.asyncio
    async def test_empty_cookies_ignored(self):
        cm = CookieManager()
        await cm.add_cookies("example.com", {})
        assert cm.cookie_map == {}


class TestBackgroundReload:
    """后台 Cookie 文件重载。"""

    @pytest.mark.asyncio
    async def test_file_missing(self, monkeypatch, tmp_path):
        sm = SessionManager()
        missing = tmp_path / "nope.json"
        # 2026-10-27：Burp 移除后不再有全局 burp_cookies.json，reload 改为枚举
        # 每域 Cookie 文件；"文件缺失"在此等价于"枚举为空"。
        monkeypatch.setattr(
            "vulnclaw.core.auth.session_manager._iter_cookie_store_files",
            lambda: [],
        )
        assert await sm._reload_cookies_from_file() is False

    @pytest.mark.asyncio
    async def test_disabled(self, monkeypatch, tmp_path):
        f = tmp_path / "c.json"
        f.write_text("{}", encoding="utf-8")
        # 2026-10-27：reload 改为枚举每域 Cookie 文件；此处直接指定枚举结果，
        # 保证用例仍只针对这一个文件（断言不变）。
        monkeypatch.setattr(
            "vulnclaw.core.auth.session_manager._iter_cookie_store_files",
            lambda: [str(f)],
        )
        sm = SessionManager()
        sm._enabled_reload = False
        assert await sm._reload_cookies_from_file() is False

    @pytest.mark.asyncio
    async def test_same_mtime_skipped(self, monkeypatch, tmp_path):
        f = tmp_path / "c.json"
        f.write_text(json.dumps({"example.com": {"s": "1"}}), encoding="utf-8")
        # 2026-10-27：reload 改为枚举每域 Cookie 文件；此处直接指定枚举结果，
        # 保证用例仍只针对这一个文件（断言不变）。
        monkeypatch.setattr(
            "vulnclaw.core.auth.session_manager._iter_cookie_store_files",
            lambda: [str(f)],
        )
        sm = SessionManager()
        assert await sm._reload_cookies_from_file(force=True) is True
        # mtime 未变化 -> 跳过
        assert await sm._reload_cookies_from_file() is False

    @pytest.mark.asyncio
    async def test_reload_updated(self, monkeypatch, tmp_path):
        f = tmp_path / "c.json"
        f.write_text(json.dumps({"example.com": {"s": "1"}}), encoding="utf-8")
        # 2026-10-27：reload 改为枚举每域 Cookie 文件；此处直接指定枚举结果，
        # 保证用例仍只针对这一个文件（断言不变）。
        monkeypatch.setattr(
            "vulnclaw.core.auth.session_manager._iter_cookie_store_files",
            lambda: [str(f)],
        )
        sm = SessionManager()
        assert await sm._reload_cookies_from_file() is True
        assert sm.cookie_manager.cookie_map["example.com"] == {"s": "1"}

    @pytest.mark.asyncio
    async def test_corrupted_uses_backup(self, monkeypatch, tmp_path):
        f = tmp_path / "c.json"
        f.write_text("{corrupted", encoding="utf-8")
        (tmp_path / "c.json.bak").write_text(
            json.dumps({"example.com": {"s": "1"}}), encoding="utf-8")
        # 2026-10-27：reload 改为枚举每域 Cookie 文件；此处直接指定枚举结果，
        # 保证用例仍只针对这一个文件（断言不变）。
        monkeypatch.setattr(
            "vulnclaw.core.auth.session_manager._iter_cookie_store_files",
            lambda: [str(f)],
        )
        sm = SessionManager()
        assert await sm._reload_cookies_from_file(force=True) is True
        assert sm.cookie_manager.cookie_map["example.com"] == {"s": "1"}

    @pytest.mark.asyncio
    async def test_corrupted_no_backup(self, monkeypatch, tmp_path):
        f = tmp_path / "c.json"
        f.write_text("{corrupted", encoding="utf-8")
        # 2026-10-27：reload 改为枚举每域 Cookie 文件；此处直接指定枚举结果，
        # 保证用例仍只针对这一个文件（断言不变）。
        monkeypatch.setattr(
            "vulnclaw.core.auth.session_manager._iter_cookie_store_files",
            lambda: [str(f)],
        )
        sm = SessionManager()
        assert await sm._reload_cookies_from_file(force=True) is False

    def test_start_background_reload_no_loop(self):
        """无运行中事件循环时启动后台刷新 -> 不抛异常，跳过。"""
        sm = SessionManager()
        sm.start_background_reload()
        assert sm._reload_task is None


