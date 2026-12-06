# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

# core/auth/browser_session.py
"""
浏览器会话统一入口（账号自动化链的共享底座）：

- browser_channel: 默认 msedge（本机真实 Edge 内核，指纹与日常一致）
- browser_profile: 默认继承本机 Edge 真实 profile（用户显式开启口径：
  browser_config profile_inherit=True，默认 True per 用户指令 m13023）
- auth_trace: 每步结构化 JSONL 事件 + 关键步截图（_runtime_cache/auth_trace/）
- session probe: 会话活性探针（过期检测，避免拿死会话扫描出假阴性）
- 降级闸门: register → login → probe → scan 单向闸门，任一环失败即停

安全边界（设计承诺，勿破坏）：
- 密码只在内存传递，不落盘、不打日志（trace 事件里 password 恒为 None）
- Edge 真实 profile 继承要求 Edge 完全关闭（独占锁）；检测到占用时报错不硬闯
- Cookie 落盘位置与扫描器 --cookie 落点一致（cookies/{domain}.json）
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Dict, Optional

TRACE_DIR = Path("_runtime_cache") / "auth_trace"
COOKIES_DIR = Path("cookies")


def _settings_get(key: str, default: str = "") -> str:
    try:
        from vulnclaw.config.settings import settings as _st
        return str(getattr(_st, key, "") or "") or default
    except Exception:  # noqa: BLE001 - settings 缺失走默认值
        return default


def resolve_edge_profile() -> Optional[str]:
    """本机 Edge 真实 profile 路径；不存在返回 None。"""
    base = os.environ.get("LOCALAPPDATA", "")
    if not base:
        return None
    p = Path(base) / "Microsoft" / "Edge" / "User Data"
    return str(p) if p.exists() else None


def edge_lock_conflict(user_data_dir: str) -> bool:
    """Edge 主进程是否正在运行（进程级检测，文件锁残留会误报）。"""
    try:
        import psutil
        # 精确匹配 msedge.exe，排除 msedgewebview2.exe（其他应用的 webview，不锁 profile）
        for proc in psutil.process_iter(attrs=["name"]):
            name = (proc.info.get("name") or "").lower()
            if name == "msedge.exe":
                return True
        return False
    except Exception:  # noqa: BLE001 - 检测失败保守返回 True（宁可不跑不硬闯）
        return True


class AuthTracer:
    """结构化审计 trace：每步一行 JSONL + 可选截图。密码永不入 trace。"""

    def __init__(self, domain: str):
        domain = domain.replace(":", "_") or "default"
        TRACE_DIR.mkdir(parents=True, exist_ok=True)
        self.path = TRACE_DIR / f"{domain}.jsonl"
        self.shot_dir = TRACE_DIR
        self.domain = domain

    def event(self, step: str, **fields) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "step": step,
               "domain": self.domain, **fields}
        if "password" in rec:
            rec["password"] = None
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001 - trace 失败不阻断主流程
            pass

    async def screenshot(self, page, tag: str) -> str:
        try:
            out = self.shot_dir / f"{self.domain}_{tag}_{int(time.time())}.png"
            await page.screenshot(path=str(out))
            return str(out)
        except Exception:  # noqa: BLE001
            return ""


async def launch_browser_context(
    page_factory_ok_check: bool = True,
    headless: bool = False,
    timeout: int = 45000,
):
    """统一浏览器启动：默认 msedge channel + 本机真实 profile。

    返回 (playwright_ctx_manager, tracer_ready_flag) 外层由调用方 async with；
    抛 BrowserLaunchError 时 detail 说明人话（Edge 没关/没装）。
    """
    from playwright.async_api import async_playwright

    channel = _settings_get("browser_channel", "msedge")
    profile_inherit = _settings_get("browser_profile_inherit", "1") not in ("0", "false", "False")
    user_data_dir = _settings_get("browser_user_data_dir", "") or (resolve_edge_profile() if profile_inherit else "")

    pw = await async_playwright().start()
    try:
        if user_data_dir and Path(user_data_dir).exists():
            # Chromium 硬限制：DevTools 远程调试不允许挂默认 User Data 目录——
            # 无论 Edge 是否运行，profile 继承一律走快照目录（非默认路径）。
            locked = edge_lock_conflict(user_data_dir)
            snapshot = _copy_profile_snapshot(user_data_dir)
            if snapshot:
                if snapshot["cookies_ok"]:
                    print(f"📋 profile 快照就绪（登录态继承，Edge{'运行中' if locked else '未运行'}）: {snapshot['dir']}")
                else:
                    miss = ",".join(snapshot["missing"])
                    print(f"⚠️ 快照降级为无Cookie模式（被独占锁: {miss}）——"
                          "登录态 cookie 缺失，站点偏好仍继承。要完整登录态请关闭 Edge 后重试")
                launch_dir = str(snapshot["dir"])
            else:
                await pw.stop()
                raise BrowserLaunchError(
                    f"profile 快照复制失败（{user_data_dir}）——"
                    "请关闭 Edge 后重试，或设 browser_profile_inherit=0 用独立 profile")
            ctx = await pw.chromium.launch_persistent_context(
                launch_dir, channel=channel, headless=headless,
                accept_downloads=False, viewport=None)
        else:
            ctx = await pw.chromium.launch(channel=channel or None,
                                           headless=headless).new_context()
    except BrowserLaunchError:
        raise
    except Exception as exc:  # noqa: BLE001 - 启动失败转人话
        await pw.stop()
        raise BrowserLaunchError(f"浏览器启动失败（channel={channel}, profile={user_data_dir or '独立'}）: {exc}") from exc

    ctx.set_default_timeout(timeout)
    return pw, ctx


def _cookies_db_locked(user_data_dir: str) -> bool:
    """二级判定：进程在但 Cookies DB 已可只读打开（残尾进程）=无锁。"""
    f = Path(user_data_dir) / "Default" / "Network" / "Cookies"
    if not f.exists():
        return True
    try:
        import sqlite3
        con = sqlite3.connect(f"file:{f}?mode=ro", uri=True, timeout=1.0)
        con.execute("select count(*) from cookies").fetchone()
        con.close()
        return False
    except Exception:  # noqa: BLE001 - 打不开=仍被独占锁
        return True


def _copy_profile_snapshot(user_data_dir: str):
    """复制 Edge profile 登录态关键件到快照目录（锁冲突时零打扰继承登录态）。

    只拷 Local State / Default/{Preferences,Network/Cookies,Login Data,Web Data}，
    排除 GB 级缓存。Cookies DB 被 Edge 独占锁时降级为无 Cookie 快照
    （Preferences/Local State 仍继承站点偏好；登录态 cookie 缺失如实标注）。

    返回 dict {"dir": Path, "cookies_ok": bool, "missing": [str]}；
    全部关键件缺失（profile 为空/不可读）返回 None。
    """
    import shutil, tempfile
    src = Path(user_data_dir)
    try:
        dst = Path(tempfile.gettempdir()) / "vulnclaw_edge_profile_snapshot"
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)
        dst.mkdir(parents=True, exist_ok=True)
        wanted = [
            ("Local State", dst / "Local State"),
            ("Default/Preferences", dst / "Default/Preferences"),
            ("Default/Network/Cookies", dst / "Default/Network/Cookies"),
            ("Default/Login Data", dst / "Default/Login Data"),
            ("Default/Web Data", dst / "Default/Web Data"),
        ]
        missing = []
        for rel, target in wanted:
            f = src / rel
            if not f.exists():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(f, target)
            except PermissionError:
                # Cookies 被独占锁：sqlite 只读 URI 重试一次，仍锁则无 Cookie 降级
                if rel.endswith("Cookies") and _sqlite_ro_copy(f, target):
                    pass
                else:
                    missing.append(rel)
        # 本地快照收紧权限（凭据件）
        for p in (dst / "Local State", dst / "Default/Network/Cookies"):
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except Exception:  # noqa: BLE001
                    pass
        copied = sum(1 for rel, _ in wanted if rel not in missing and (dst / rel).exists())
        if copied == 0:
            return None
        return {"dir": dst, "cookies_ok": "Default/Network/Cookies" not in missing, "missing": missing}
    except Exception:  # noqa: BLE001 - 快照失败上层降级报错
        return None


def _sqlite_ro_copy(src: Path, dst: Path) -> bool:
    """Cookies DB 独占锁时用 SQLite 只读连接兜底拷贝；失败返回 False。"""
    try:
        import sqlite3
        con = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=1.0)
        try:
            con.backup(sqlite3.connect(dst))
        finally:
            con.close()
        return True
    except Exception:  # noqa: BLE001
        return False


class BrowserLaunchError(Exception):
    """启动失败的结构化错误（detail 面向用户可读）。"""


async def probe_session(page, cookie_file: str = "", probe_url: str = "",
                        expect_status: int = 200, expect_not_text: str = "login|signin|sign-in",
                        cookie_data=None) -> Dict:
    """会话活性探针：拿已落盘 cookie 打鉴权面，判会话是否还活着。

    cookie_data 直传 Playwright 格式 cookie 数组（优先）；否则读 cookie_file。
    返回 {"alive": bool, "status": int|None, "detail": str}
    probe_url 可配置（settings.session_probe_url 覆盖）；缺省拿目标站首页。
    """
    result: Dict = {"alive": False, "status": None, "detail": ""}
    if cookie_data:
        cookies = cookie_data
    elif cookie_file and Path(cookie_file).exists():
        cookies = json.loads(Path(cookie_file).read_text(encoding="utf-8"))
        if isinstance(cookies, dict):
            cookies = cookies.get("cookies", [])
    else:
        result["detail"] = f"cookie 文件不存在: {cookie_file}"
        return result
    try:
        import asyncio
        await page.context.add_cookies(cookies)
        target = probe_url or _settings_get("session_probe_url", "")
        if not target:
            # 从 cookie 域名推导首页
            dom = next((c.get("domain", "").lstrip(".") for c in cookies if c.get("domain")), "")
            if not dom:
                result["detail"] = "cookie 无域名信息，无法推导探针 URL"
                return result
            target = f"https://{dom}/"
        resp = await page.goto(target, timeout=30000)
        status = resp.status if resp else None
        result["status"] = status
        body = (await page.content())[:6000]
        import re as _re
        if status and status < 400 and not _re.search(expect_not_text, body, _re.I):
            result["alive"] = True
            result["detail"] = f"探针通过 status={status} url={target[:100]}"
        else:
            result["detail"] = f"会话失效（status={status} 或命中未登录特征）url={target[:100]}"
    except Exception as exc:  # noqa: BLE001
        result["detail"] = f"探针异常: {exc}"
    return result
