# -*- coding: utf-8 -*-
"""守卫：浏览器 Agent Playwright 浏览器路径自愈。

2026-12-08：HOME/USERPROFILE 钉到 _runtime_cache/tools 后 Playwright 解析
浏览器目录到 _runtime_cache/tools/AppData（空）→ 被动爬虫整段失效。
_fix_playwright_browsers_path() 必须把 PLAYWRIGHT_BROWSERS_PATH 钉回真实安装。
"""
import os

from vulnclaw.core.browser_ai_agent import _fix_playwright_browsers_path


def test_browsers_path_set_to_real_install(monkeypatch, tmp_path):
    """LOCALAPPDATA 存在 chromium 安装时应钉 PLAYWRIGHT_BROWSERS_PATH。"""
    real = tmp_path / "ms-playwright"
    (real / "chromium-1243").mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    _fix_playwright_browsers_path()
    assert os.environ["PLAYWRIGHT_BROWSERS_PATH"] == str(real)


def test_browsers_path_preserves_explicit_setting(monkeypatch):
    """外部已显式设置时绝不覆盖。"""
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "custom-value")
    _fix_playwright_browsers_path()
    assert os.environ["PLAYWRIGHT_BROWSERS_PATH"] == "custom-value"


def test_browsers_path_noop_when_no_install(monkeypatch, tmp_path):
    """无安装目录时保持沉默不炸。"""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "empty"))
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    _fix_playwright_browsers_path()
    assert "PLAYWRIGHT_BROWSERS_PATH" not in os.environ
