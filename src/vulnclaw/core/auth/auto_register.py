# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

# core/auto_register.py
"""
自动注册目标网站账号（Playwright 主链 + HTTP 表单降级），注册成功后
可选自动登录并 seed 登录态 Cookie —— 让"扫描前的账号准备"全自动。

判定纪律（八点承诺收紧版）：
- 无明确成功/失败特征一律 uncertain，绝不"离开注册页=成功"的宽松判定
- uncertain 不进扫描链（闸门在 instruction_auth / orchestrator 侧）
- 防护页（CF challenge）与 CAPTCHA 命中即 blocked 停手，无验证码绕过
- 每步事件写入 _runtime_cache/auth_trace/{domain}.jsonl + 关键步截图
- 密码只在内存传递，trace 中恒为 None
- 浏览器默认 channel=msedge + 本机真实 profile（用户显式开启口径，
  见 browser_session.launch_browser_context）
"""
from __future__ import annotations

import re
from typing import Dict, Optional
from urllib.parse import urljoin

try:
    from playwright.async_api import async_playwright  # noqa: F401
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

# 常见注册表单选择器探测序（首一命中即用）
_USERNAME_PROBES = [
    "#username", "#email", 'input[name="email"]', 'input[name="username"]',
    'input[name="user"]', 'input[name="account"]', 'input[type="email"]',
    'input[name="login"]', 'input[id*="email" i]', 'input[id*="user" i]',
]
_PASSWORD_PROBES = [
    "#password", 'input[name="password"]', 'input[type="password"]',
]
_CONFIRM_PROBES = [
    'input[name="password2"]', 'input[name="confirm"]', 'input[name="password_confirm"]',
    'input[name="confirm_password"]', 'input[name="password-confirmation"]',
]
_SUBMIT_PROBES = [
    "#register-btn", "#signup-btn", 'button[type="submit"]', 'input[type="submit"]',
    'button:has-text("Register")', 'button:has-text("Sign up")',
    'button:has-text("注册")', 'button:has-text("创建")',
]

# 注册失败/已存在特征（命中即判定失败，避免把"账号已存在"当成功）
_FAIL_PATTERNS = [
    re.compile(r"already\s+(?:exist|register|taken|use)", re.I),
    re.compile(r"(?:已存在|已被注册|已被占用|已经注册|请勿重复)"),
    re.compile(r"invalid\s+(?:email|username|password)", re.I),
    re.compile(r"(?:注册失败|创建失败|sign.?up\s+failed)", re.I),
]
# 注册成功特征（URL 或正文出现）——命中才判 success，未命中一律 uncertain
_SUCCESS_PATTERNS = [
    re.compile(r"welcome|dashboard|verify.?your.?email|check.?your.?email|email.?(?:sent|verification)", re.I),
    re.compile(r"(?:欢迎|注册成功|验证邮件|邮箱验证)"),
]
# CAPTCHA 特征（命中即 blocked 停手）
_CAPTCHA_PATTERNS = [
    re.compile(r"recaptcha|hcaptcha|turnstile|funcaptcha|geetest", re.I),
    re.compile(r"(?:验证码|人机验证|安全验证)", re.I),
]
# 防护页特征
_SHIELD_PATTERNS = [
    ("Attention Required", "Cloudflare Attention Required"),
    ("Just a moment", "Cloudflare challenge"),
]


async def _resolve(page, selector: str):
    """page.locator(selector) 且首个可见；失败返回 None。"""
    try:
        loc = page.locator(selector).first
        if await loc.is_visible(timeout=800):
            return loc
    except Exception:  # noqa: BLE001 - 探测路径，元素不存在属常态
        pass
    return None


def _settings_get(key: str, default: str = "") -> str:
    try:
        from vulnclaw.config.settings import settings as _st
        return str(getattr(_st, key, "") or "") or default
    except Exception:  # noqa: BLE001 - settings 缺失走默认值
        return default


def _detect_result(page_content: str, current_url: str) -> Optional[str]:
    """结果判定：success / fail:<原因> / None(不确定)。"""
    for pat in _FAIL_PATTERNS:
        m = pat.search(page_content)
        if m:
            return f"fail:{m.group(0)[:60]}"
    joined = current_url + "\n" + page_content[:4000]
    for pat in _SUCCESS_PATTERNS:
        if pat.search(joined):
            return "success"
    return None


def _detect_shield(title: str, content: str) -> Optional[str]:
    """防护页/CAPTCHA 检测，命中返回人话描述。"""
    for needle, name in _SHIELD_PATTERNS:
        if needle in title:
            return name
    for pat in _CAPTCHA_PATTERNS:
        if pat.search(content[:8000]):
            return f"CAPTCHA 检测（{pat.pattern[:30]}）——无绕过能力，停手"
    return None


async def auto_register_account(
    register_url: str,
    username: str,
    password: str,
    username_selector: str = "",
    password_selector: str = "",
    confirm_password_selector: str = "",
    submit_selector: str = "",
    success_indicator: str = "",
    auto_login_after: bool = True,
    login_url: str = "",
    headless: bool = True,
    timeout: int = 30000,
) -> Dict:
    """自动注册账号并（可选）自动登录提取 Cookie。

    返回 {"status": "registered"|"registered_and_logged_in"|"failed"|"duplicate"
               |"uncertain"|"blocked",
          "cookies": {...}|None, "detail": str}
    """
    from urllib.parse import urlparse
    domain = urlparse(register_url).netloc.replace(":", "_") or "default"

    from vulnclaw.core.auth.browser_session import (
        AuthTracer, BrowserLaunchError, launch_browser_context,
    )
    tr = AuthTracer(domain)
    result: Dict = {"status": "failed", "cookies": None, "detail": ""}
    masked = f"{username[:2]}***"

    if not HAS_PLAYWRIGHT:
        result["detail"] = "Playwright 未安装（pip install playwright && playwright install chromium）"
        tr.event("abort", reason="no_playwright", username=masked)
        return result

    username_selector = (username_selector
                         or _settings_get("register_username_selector")
                         or "")
    password_selector = (password_selector
                         or _settings_get("register_password_selector")
                         or "")
    confirm_password_selector = (confirm_password_selector
                                 or _settings_get("register_confirm_password_selector")
                                 or "")
    submit_selector = (submit_selector
                       or _settings_get("register_submit_selector")
                       or "")
    success_indicator = (success_indicator
                         or _settings_get("register_success_indicator")
                         or "")

    tr.event("start", url=register_url, username=masked, headless=headless)

    try:
        pw, ctx = await launch_browser_context(headless=headless, timeout=timeout)
    except BrowserLaunchError as exc:
        result["status"] = "failed"
        result["detail"] = str(exc)
        tr.event("abort", reason="launch_error", detail=str(exc)[:200])
        return result

    page = ctx.pages[0] if ctx.pages else await ctx.new_page()
    try:
        try:
            await page.goto(register_url, timeout=timeout)
            try:
                await page.wait_for_load_state("networkidle", timeout=timeout)
            except Exception:  # noqa: BLE001 - CF 挑战页不触发 networkidle
                pass

            title = (await page.title()) or ""
            content = await page.content()
            shield = _detect_shield(title, content)
            if shield:
                result["status"] = "blocked"
                result["detail"] = f"防护拦截：{shield}——需 headed/真浏览器或人工过验证"
                tr.event("blocked", shield=shield, title=title[:60])
                await tr.screenshot(page, "blocked")
                return result
            tr.event("page_loaded", title=title[:60], url=page.url[:150])

            u_loc = await _resolve(page, username_selector) if username_selector else None
            if u_loc is None:
                for probe in _USERNAME_PROBES:
                    u_loc = await _resolve(page, probe)
                    if u_loc:
                        break
            tr.event("selector", field="username", hit=bool(u_loc),
                     selector=username_selector or "auto-probe")
            p_loc = await _resolve(page, password_selector) if password_selector else None
            if p_loc is None:
                for probe in _PASSWORD_PROBES:
                    p_loc = await _resolve(page, probe)
                    if p_loc:
                        break
            tr.event("selector", field="password", hit=bool(p_loc),
                     selector=password_selector or "auto-probe")
            c_loc = await _resolve(page, confirm_password_selector) if confirm_password_selector else None
            if c_loc is None:
                for probe in _CONFIRM_PROBES:
                    c_loc = await _resolve(page, probe)
                    if c_loc:
                        break

            if u_loc is None or p_loc is None:
                result["detail"] = "注册表单字段未识别（用户名/密码输入框探测全部落空）"
                tr.event("abort", reason="form_not_found", url=page.url[:150])
                await tr.screenshot(page, "form_not_found")
                return result

            await u_loc.fill(username)
            await p_loc.fill(password)
            if c_loc is not None:
                await c_loc.fill(password)
            tr.event("filled", username=masked, confirm=bool(c_loc))

            s_loc = await _resolve(page, submit_selector) if submit_selector else None
            if s_loc is None:
                for probe in _SUBMIT_PROBES:
                    s_loc = await _resolve(page, probe)
                    if s_loc:
                        break
            if s_loc is None:
                s_loc = (await _resolve(page, 'input[type="submit"]')) or (await _resolve(page, 'button[type="submit"]'))
            if s_loc is None:
                result["detail"] = "提交按钮未识别"
                tr.event("abort", reason="submit_not_found", url=page.url[:150])
                await tr.screenshot(page, "submit_not_found")
                return result

            await s_loc.click()
            tr.event("submitted")
            try:
                await page.wait_for_load_state("networkidle", timeout=timeout)
            except Exception:  # noqa: BLE001 - 部分站点注册后跳转不触发 networkidle
                pass

            content = await page.content()
            current_url = page.url
            verdict = _detect_result(content, current_url)
            if success_indicator and success_indicator in (current_url + content):
                verdict = "success"
            if verdict is None:
                # 八点之4 收紧：无明确成功/失败特征一律 uncertain，
                # 删除"已离开注册页=成功"的宽松判定
                verdict = "uncertain"
            tr.event("verdict", verdict=verdict, url=current_url[:150])

            if verdict.startswith("fail"):
                dup = "exist" in verdict.lower() or "已" in verdict
                result["status"] = "duplicate" if dup else "failed"
                result["detail"] = verdict
                await tr.screenshot(page, "fail")
                return result
            if verdict == "uncertain":
                shot = await tr.screenshot(page, "uncertain")
                result["status"] = "uncertain"
                result["detail"] = (f"注册结果不确定（无明确成功/失败特征）: {current_url[:120]}"
                                    + (f"；截图: {shot}" if shot else ""))
                return result

            result["status"] = "registered"
            result["detail"] = f"注册流程提交成功: {current_url[:120]}"
            await tr.screenshot(page, "registered")
        except Exception as exc:  # noqa: BLE001 - 注册主流程容错，异常转结构化结果
            result["detail"] = f"注册异常: {exc}"
            tr.event("error", detail=str(exc)[:200])
            return result

        # 注册成功 → 可选自动登录 seed 登录态（复用 login 链路，零重复造轮子）
        if auto_login_after:
            try:
                from vulnclaw.core.auth.auto_login import auto_login_and_get_cookie
                login_target = login_url or register_url
                cookies = await auto_login_and_get_cookie(
                    login_target, username, password,
                    success_indicator=success_indicator or "dashboard",
                )
                if cookies:
                    result["status"] = "registered_and_logged_in"
                    result["cookies"] = cookies
                    result["detail"] += " + 自动登录成功（Cookie 已 seed）"
                    tr.event("auto_login", ok=True)
                else:
                    result["detail"] += " + 自动登录未成功（账号可用，登录态需人工确认）"
                    tr.event("auto_login", ok=False)
            except Exception as exc:  # noqa: BLE001 - 登录失败不影响注册结果
                result["detail"] += f" + 自动登录异常: {exc}"
                tr.event("auto_login", ok=False, error=str(exc)[:150])
        return result
    finally:
        try:
            await ctx.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            await pw.stop()
        except Exception:  # noqa: BLE001
            pass


async def _http_form_register(
    register_url: str,
    username: str,
    password: str,
    transport=None,
) -> Optional[Dict]:
    """HTTP 表单注册降级（无 Playwright 时）：解析注册页表单 → 提交 → 判定。

    判定同样收紧：无明确特征=uncertain（删除"离开注册页=成功"宽松判定）。
    """
    try:
        import httpx
    except ImportError:  # pragma: no cover
        return None
    from html.parser import HTMLParser

    class _FormParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.forms: list = []
            self._cur = None

        def handle_starttag(self, tag: str, attrs: list) -> None:
            attr = dict(attrs)
            if tag == "form":
                self._cur = {"action": attr.get("action", ""),
                             "method": (attr.get("method") or "get").lower(),
                             "inputs": []}
                self.forms.append(self._cur)
            elif tag == "input" and self._cur is not None:
                itype = (attr.get("type") or "text").lower()
                if itype not in ("submit", "button", "image", "reset"):
                    self._cur["inputs"].append(
                        {"name": attr.get("name", ""), "type": itype,
                         "value": attr.get("value", "")})

        def handle_endtag(self, tag: str) -> None:
            if tag == "form":
                self._cur = None

    try:
        from vulnclaw.config.settings import settings
        tls_verify = bool(settings.tls_verify)
    except Exception:  # noqa: BLE001
        tls_verify = False

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=15, verify=tls_verify,
        headers={"User-Agent": "Mozilla/5.0 (VULNCLAW)"},
        transport=transport,
    ) as client:
        try:
            resp = await client.get(register_url)
        except Exception as exc:  # noqa: BLE001
            return {"status": "failed", "detail": f"加载注册页失败: {exc}", "cookies": None}
        parser = _FormParser()
        parser.feed(resp.text)
        candidates = [
            f for f in parser.forms
            if any(i["type"] in ("text", "email") for i in f["inputs"])
            and any(i["type"] == "password" for i in f["inputs"])
        ]
        form = candidates[0] if candidates else {"action": "", "method": "post", "inputs": []}
        action = urljoin(str(resp.url), form["action"] or register_url)
        data = {}
        for i in form["inputs"]:
            if not i["name"]:
                continue
            if i["type"] == "password":
                data[i["name"]] = password
            elif i["type"] in ("text", "email"):
                data[i["name"]] = username
            else:
                data[i["name"]] = i.get("value", "")
        try:
            resp2 = await client.post(action, data=data)
        except Exception as exc:  # noqa: BLE001
            return {"status": "failed", "detail": f"注册提交失败: {exc}", "cookies": None}
        verdict = _detect_result(resp2.text, str(resp2.url))
        if verdict == "success":
            return {"status": "registered", "detail": "HTTP 表单注册成功", "cookies": None}
        if verdict and verdict.startswith("fail"):
            return {"status": "duplicate" if ("exist" in verdict or "已" in verdict) else "failed",
                    "detail": verdict, "cookies": None}
        # 收紧：无明确判定一律 uncertain
        return {"status": "uncertain",
                "detail": f"HTTP 注册结果不确定: {str(resp2.url)[:120]}", "cookies": None}


async def auto_register_with_fallback(
    register_url: str,
    username: str,
    password: str,
    **kwargs,
) -> Dict:
    """统一入口：Playwright 可用走主链，否则 HTTP 表单降级。"""
    if HAS_PLAYWRIGHT:
        return await auto_register_account(register_url, username, password, **kwargs)
    return await _http_form_register(register_url, username, password) or {
        "status": "failed", "detail": "Playwright 与 httpx 均不可用", "cookies": None,
    }
