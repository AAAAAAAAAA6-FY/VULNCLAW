# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""「默认凭证登录」判定必须带未登录基线（2026-11-18 真实扫描 19 × Critical 假阳性）。

实测（brokencrystals.com，React SPA）：报告里 19 条 Critical「默认凭证登录」，
覆盖 /dashboard、/owa、/wp-login.php、/cpanel …… 这些路径在 SPA 上**都回同一个
index.html**。旧判据里有一条：

    status==200 且正文无错误关键词 且 正文不含 'login'/'sign in'  ⇒ 登录成功

SPA 页面上既不出现 login 字样、也没有 error 字样 ⇒ 一条 URL 撞一次，撞出 19 条 Critical。

修法：调用方先取同一 action_url 的匿名基线；认证后响应若与基线**同标题且长度差 ≤2%**
⇒ 判「登录态未变化」，不算成功。
"""
from __future__ import annotations

from vulnclaw.modules.vuln_scanner.auth_privilege import _is_login_success

_SPA_INDEX = (
    "<html><head><title>Broken Crystals</title></head><body>"
    "<div id=\"root\"></div><script src=\"/main.js\"></script></body></html>"
)


def test_spa_identical_body_is_not_login_success():
    ok, reason = _is_login_success(200, _SPA_INDEX, {}, "https://x/dashboard",
                                   baseline_text=_SPA_INDEX)
    assert ok is False, reason
    assert "基线" in reason or "未变化" in reason, reason


def test_real_login_change_is_still_accepted():
    """真的登录成功：标题从 Sign In 变成后台，长度也变了 ⇒ 必须仍然判成功。"""
    baseline = "<html><head><title>Sign In</title></head><body>login form</body></html>"
    after = ("<html><head><title>Admin Dashboard</title></head><body>"
             "<a href=\"/logout\">Logout</a> Welcome back, admin" + "x" * 400 + "</body></html>")
    ok, reason = _is_login_success(200, after, {}, "https://x/login", baseline_text=baseline)
    assert ok is True, reason


def test_without_baseline_old_behaviour_is_kept():
    """没有基线（调用方拿不到）时退回旧判据，不因新增保护而漏报真登录。"""
    after = "<html><body>Welcome to dashboard</body></html>"
    ok, reason = _is_login_success(200, after, {}, "https://x/login")
    assert ok is True, reason


def test_redirect_to_login_page_still_rejected():
    ok, reason = _is_login_success(302, "", {"Location": "/login?err=1"}, "https://x/login")
    assert ok is False, reason
