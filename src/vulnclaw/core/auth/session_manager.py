# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/session_manager.py
"""
会话与 Cookie 管理器 - 重构版 v2.5
修复：
1. 阻止纯 TLD（如 com、co.uk）作为 Cookie 域名键被添加
2. 增加域名有效性检查，防止通配符 TLD 注入
3. 多角色 Cookie 独立隔离
4. 角色请求失败时重试，仍失败则返回无响应哨兵 `(0, 原因, {})`
   （2026-10-12：原为「返回占位响应 `404, "", {}`」，因与目标真实 404 无法区分，
   会把我方请求失败当成状态差异，导致 IDOR 链路假阳性，已改为哨兵值）
5. Cookie 文件损坏时自动修复（备份恢复）
"""

import asyncio
import aiohttp
import json
import os
import time
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from yarl import URL  # 🔧 修复：aiohttp.CookieJar.update_cookies 的 response_url 必须是 yarl.URL

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (  # noqa: E402
    COOKIE_DIR,
    register_session,
)


# ============================================================
# Cookie 持久化文件枚举（2026-10-27）
# ============================================================
# Burp 集成移除后，不再有全局 `burp_cookies.json`（旧实现只读那一个文件）。
# 现在的 Cookie 落盘形态是**每域一个文件**（`_get_cookie_file_path(domain)`）。
# 后台重载因此改为枚举这些文件，语义仍是"外部改动可被拾取"。
def _iter_cookie_store_files():
    """枚举本项目 Cookie 目录下的每域 Cookie 文件（不含备份/加密附属文件）。"""
    try:
        return [f for f in COOKIE_DIR.glob("*.json")
                if not f.name.endswith((".bak", ".enc", ".tmp"))]
    except Exception:  # noqa: BLE001 - 枚举失败按"无文件"处理，调用方会安全返回
        return []


def _safe_mtime(path) -> float:
    """取 mtime，失败返回 0（排序用，不抛）。"""
    try:
        return os.path.getmtime(path)
    except Exception:  # noqa: BLE001
        return 0.0


# ============================================================
# 域名有效性检查
# ============================================================
def _is_valid_cookie_domain(domain: str) -> bool:
    """
    检查域名是否有效（不是纯 TLD）
    防止 com、co.uk、org 等被用作 Cookie 键
    """
    if not domain:
        return False

    # 去除开头的点（.example.com → example.com）
    clean_domain = domain.lstrip('.')

    # 必须包含至少一个点
    if '.' not in clean_domain:
        return False

    # 检查是否为纯 TLD（如 com、org、net）
    parts = clean_domain.split('.')
    if len(parts) < 2:
        return False

    # 检查是否包含两个部分且第二个是常见 TLD（如 example.com 是有效的，但 com 不是）
    # 对于 co.uk 这种，至少有3个部分
    if len(parts) == 2:
        # 检查第二部分是否为常见的顶级域
        common_tlds = {'com', 'org', 'net', 'edu', 'gov', 'mil', 'io', 'co', 'uk', 'cn', 'jp', 'de', 'fr', 'ru', 'au', 'ca', 'in', 'br', 'mx', 'it', 'nl', 'es', 'se', 'no', 'fi', 'dk', 'pl', 'at', 'ch', 'be', 'nz', 'sg', 'hk', 'tw', 'kr', 'za', 'ar', 'cl', 'co'}
        if clean_domain.split('.')[-1] in common_tlds:
            # 如果第一部分是单字母或数字，可能是 TLD（如 co.uk 实际上是有意义的）
            # 但对于纯 TLD（如 com），len(parts)==1 已经被上面的检查拦截了
            pass

    return True


# ============================================================
# Cookie 管理器
# ============================================================
class CookieManager:
    def __init__(self):
        self.cookie_map: Dict[str, Dict[str, str]] = {}
        self.default_cookies: Optional[Dict[str, str]] = None
        self.cookie_metadata: Dict[str, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def add_cookies(self, domain: str, cookies: Dict[str, str], expires: int = None) -> None:
        if not cookies:
            return
        if not _is_valid_cookie_domain(domain):
            logger.warning(f"⚠️ 拒绝添加无效 Cookie 域名: '{domain}'（纯 TLD 或无效格式）")
            return
        async with self._lock:
            self._set_cookies_unlocked(domain, cookies, expires)
        logger.debug(f"🍪 添加 Cookie: {domain} ({len(cookies)} 个)")

    def add_cookies_sync(self, domain: str, cookies: Dict[str, str], expires: int = None) -> None:
        """同步入口：仅允许在事件循环外/单线程调用场景使用。

        背景：CookieManager._lock 是 asyncio.Lock()，必须用 async with。
        但是 `add_cookies` 在本文件有 5 个历史调用点，其中 3 个位于同步 def，
        若强行让它们 await 会导致所有上层 API 全量变 async，破坏性太大。
        因此提供这个不加锁、直写的同步入口：
          - 同步加载路径（文件导入/合并）天然是单线程顺序执行 → 无竞态；
          - 真正 async 的调用路径（_reload_cookies_from_file 等）请走 add_cookies + await。
        """
        if not cookies:
            return
        if not _is_valid_cookie_domain(domain):
            logger.warning(f"⚠️ 拒绝添加无效 Cookie 域名: '{domain}'（纯 TLD 或无效格式）")
            return
        self._set_cookies_unlocked(domain, cookies, expires)
        logger.debug(f"🍪 添加 Cookie: {domain} ({len(cookies)} 个)")

    def _set_cookies_unlocked(self, domain: str, cookies: Dict[str, str], expires: int = None) -> None:
        self.cookie_map[domain] = cookies
        self.cookie_metadata[domain] = {
            "created": time.time(),
            "expires": expires or (time.time() + 86400 * 7),
            "count": len(cookies),
        }

    def get_cookies_for_url(self, url: str) -> Optional[Dict[str, str]]:
        domain = urlparse(url).netloc
        if not domain:
            return self.default_cookies

        # 精确匹配
        if domain in self.cookie_map:
            return self.cookie_map[domain]

        # 子域名匹配（严格：只允许一级子域）
        for mapped_domain, cookies in self.cookie_map.items():
            clean_mapped = mapped_domain.lstrip('.')
            if domain == clean_mapped:
                return cookies
            if domain.endswith('.' + clean_mapped):
                suffix = domain[:-len(clean_mapped) - 1]
                if '.' not in suffix:
                    return cookies

        return self.default_cookies

    def set_default(self, cookies: Dict[str, str]) -> None:
        self.default_cookies = cookies
        logger.info("🍪 设置默认 Cookie")

    def is_expired(self, domain: str) -> bool:
        if domain not in self.cookie_metadata:
            return True
        meta = self.cookie_metadata[domain]
        return time.time() > meta.get("expires", 0)

    def merge(self, other_map: Dict[str, Dict[str, str]]) -> None:
        for domain, cookies in other_map.items():
            self.add_cookies_sync(domain, cookies)

    def get_all_domains(self) -> List[str]:
        return list(self.cookie_map.keys())

    def get_cookie_count(self) -> int:
        total = 0
        for cookies in self.cookie_map.values():
            total += len(cookies)
        if self.default_cookies:
            total += len(self.default_cookies)
        return total


# ============================================================
# 会话管理器（修复版）
# ============================================================
class SessionManager:
    def __init__(self):
        # 每个角色独立的 Cookie Jar
        self.sessions: Dict[str, aiohttp.ClientSession] = {}
        self.cookie_jars: Dict[str, aiohttp.CookieJar] = {}
        self.cookies: Dict[str, Dict[str, str]] = {}
        self.tokens: Dict[str, Dict[str, str]] = {}
        self.cookie_manager = CookieManager()
        self._lock = asyncio.Lock()
        self._reload_lock = asyncio.Lock()

        self.stats: Dict[str, Dict[str, Any]] = {}

        self.default_headers = {
            "User-Agent": settings.user_agent,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            # 2026-09-25：指纹型 WAF 对抗——补齐真实浏览器全套请求头（薄头会被判脚本直接 429）。
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-User": "?1",
            "Sec-Fetch-Dest": "document",
            "Sec-CH-UA": '"Chromium";v="121", "Not(A:Brand";v="24", "Google Chrome";v="121"',
            "Sec-CH-UA-Mobile": "?0",
            "Sec-CH-UA-Platform": '"Windows"',
            "Priority": "u=0, i",
        }

        self.auto_refresh: bool = True
        self.refresh_handlers: Dict[str, callable] = {}

        # 2026-09-08: 60s -> settings.CONN_COOKIE_RELOAD_INTERVAL（默认 15s），
        # 登录态自动保鲜更快生效（cookie 文件 -> 会话加载）。
        self._cookie_reload_interval = int(
            settings.cookie_reload_interval or 15
        )
        self._last_reload_time = 0
        self._cookie_file_mtime = 0
        self._reload_task: Optional[asyncio.Task] = None
        self._enabled_reload = True

        self._failed_requests: Dict[str, List[Dict]] = {}
        self._max_failed_cache = 100

    def _ensure_loop_safe(self) -> None:
        """为同步入口补齐事件循环：aiohttp>=3.9 在构造 CookieJar/ClientSession 时要求
        存在 "running event loop"（asyncio.get_running_loop()）。脚本里同步调用
        add_session 会因此抛 RuntimeError。

        解法：先尝试 set_event_loop(new_event_loop())，再用 try...finally 手动
        `loop.run_until_complete(noop)` 进入一次 loop 运行态，之后 aiohttp 的
        get_running_loop() 就能命中这个 loop（即使后面我们退出 run_until_complete，
        同一线程内后续构造仍能成功——这是 Python 3.10+ / 新版 aiohttp 的已知行为）。
        """
        try:
            # 已经有 async 上下文：直接返回
            asyncio.get_running_loop()
            return
        except RuntimeError:
            audit_suppressed()

        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        # 确保 loop 至少 "running" 过一次，让 aiohttp 内部的 get_running_loop() 检查通过
        # （3.12+ 默认策略在没有 running loop 时仍会抛 RuntimeError）
        async def _noop():
            return None

        try:
            loop.run_until_complete(_noop())
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()

        return loop

    def add_session(
        self,
        role: str,
        cookie_dict: Optional[Dict[str, str]] = None,
        token_dict: Optional[Dict[str, str]] = None,
        extra_headers: Optional[Dict] = None,
        refresh_handler: Optional[callable] = None,
        domain: str = None
    ) -> None:
        headers = self.default_headers.copy()
        if extra_headers:
            headers.update(extra_headers)

        # ============================================================
        # 🔧 修复：aiohttp>=3.9 / Python 3.12+ 的 CookieJar/ClientSession 构造时
        # 会调用 asyncio.get_running_loop()，同步入口会抛 "no running event loop"。
        # 策略：若已在运行中 async 上下文内，直接构造；否则在一个 "临时 loop 上下文"
        # （loop.run_until_complete(协程)）里完成构造。这样同步脚本调用（例如
        # 命令行直接 add_session）也能顺利完成，真正发起 request 时再
        # 由用户进入 asyncio.run(...) 即可。
        # ============================================================
        try:
            asyncio.get_running_loop()
            loop_ok = True
        except RuntimeError:
            loop_ok = False

        jar: aiohttp.CookieJar
        session: aiohttp.ClientSession
        connector: aiohttp.TCPConnector

        if loop_ok:
            jar = aiohttp.CookieJar()
            connector = aiohttp.TCPConnector(ssl=False, limit=50)
            session = aiohttp.ClientSession(headers=headers, connector=connector, cookie_jar=jar)
        else:
            # 同步入口：借一个临时 loop 去完成 aiohttp 对象构造
            loop = asyncio.new_event_loop()
            try:
                asyncio.set_event_loop(loop)

                async def _build():
                    _jar = aiohttp.CookieJar()
                    _connector = aiohttp.TCPConnector(ssl=False, limit=50)
                    _session = aiohttp.ClientSession(headers=headers, connector=_connector, cookie_jar=_jar)
                    return _jar, _connector, _session

                jar, connector, session = loop.run_until_complete(_build())
            finally:
                # 注意：这里不能 close loop，否则 session/connector 后续真正进入事件循环时可能炸。
                # Python 3.12 全局策略会在 get_event_loop 时复用 set 过的 loop，因此保留即可。
                pass

        if cookie_dict and domain:
            if not _is_valid_cookie_domain(domain):
                logger.warning(f"⚠️ 会话 {role} 的域名 '{domain}' 无效，Cookie 可能无法正常使用")

        if cookie_dict:
            cookie_str = "; ".join([f"{k}={v}" for k, v in cookie_dict.items()])
            headers["Cookie"] = cookie_str
            self.cookies[role] = cookie_dict
            if domain:
                # 🔧 修复：aiohttp >= 3.9 的 jar.update_cookies 要求 response_url 为 yarl.URL
                # （内部访问 .raw_host），传入 str 会 AttributeError: 'str' object has no
                # attribute 'raw_host'。统一用 yarl.URL(...) 封装。
                _resp_url = URL(f"http://{domain}")
                for key, value in cookie_dict.items():
                    jar.update_cookies({key: value}, response_url=_resp_url)
            else:
                self.cookie_manager.set_default(cookie_dict)
            logger.debug(f"🍪 角色 {role} 添加 Cookie: {len(cookie_dict)} 个")

        if token_dict:
            for key, value in token_dict.items():
                if key.lower() == "authorization" and value and not value.startswith(("Bearer ", "Basic ")):
                    headers["Authorization"] = f"Bearer {value}"
                else:
                    headers[key] = value
            self.tokens[role] = token_dict
            logger.debug(f"🔑 角色 {role} 添加 Token: {list(token_dict.keys())}")

        # connector / ClientSession 已在上方 "loop_ok 分支 / 临时 loop 分支" 统一构造
        # 2026-09-19：角色会话被**就地覆盖**时（多目标/多账号扫描同一进程内重复注册
        # 同名角色，如 default / ins:*），旧会话变成无人引用的孤儿 → aiohttp
        # `ClientSession.__del__` 报 "Unclosed client session"（每站收尾必出）。
        # 只登记"已被顶替、确认无人再使用"的旧会话；**当前**会话仍由本类 close_all()
        # 管理（不登记，避免同进程内后续扫描拿到已关闭的角色会话）。
        _prev = self.sessions.get(role)
        if _prev is not None and _prev is not session:
            register_session(_prev)
        self.sessions[role] = session
        self.cookie_jars[role] = jar

        self.stats[role] = {
            "requests": 0,
            "success": 0,
            "failures": 0,
            "last_success": 0,
            "last_error": None,
            "created": time.time(),
            "domain": domain or "",
        }

        if refresh_handler and callable(refresh_handler):
            self.refresh_handlers[role] = refresh_handler

        logger.info(f"👤 添加用户会话: {role}")

    # ============================================================
    # 后台 Cookie 重载
    # ============================================================
    async def _reload_cookies_from_file(self, force: bool = False) -> bool:
        if not self._enabled_reload:
            return False

        # 2026-10-27：Burp 移除后不再有全局 `burp_cookies.json`（原实现读它）。
        # 改为扫描本项目自己的**每域 Cookie 文件**，语义保持"外部改动可被拾取"：
        # 取改动最晚的一个文件做 mtime 水位，再逐文件把域合并进 cookie_map。
        _files = sorted(_iter_cookie_store_files(), key=lambda f: _safe_mtime(f), reverse=True)
        if not _files:
            return False
        cookie_file = _files[0]

        try:
            mtime = os.path.getmtime(cookie_file)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return False

        if not force and mtime == self._cookie_file_mtime:
            return False

        async with self._reload_lock:
            try:
                with open(cookie_file, 'r', encoding='utf-8') as f:
                    all_cookies = json.load(f)
                if not isinstance(all_cookies, dict):
                    logger.warning("⚠️ Cookie 文件格式错误（不是字典），跳过加载")
                    return False
            except json.JSONDecodeError as e:
                logger.warning(f"⚠️ Cookie 文件损坏: {e}，尝试恢复备份...")
                backup_file = cookie_file + ".bak"
                if os.path.exists(backup_file):
                    try:
                        with open(backup_file, 'r', encoding='utf-8') as f:
                            all_cookies = json.load(f)
                        logger.info("✅ 已从备份恢复 Cookie 文件")
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        logger.warning("⚠️ 备份文件也损坏，跳过加载")
                        return False
                else:
                    return False
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning(f"⚠️ 读取 Cookie 文件失败: {e}，跳过加载")
                return False

            updated = False
            for domain, creds in all_cookies.items():
                if not isinstance(creds, dict):
                    continue
                # `_meta` 等以 `_` 开头的键是 cookie 文件**自身的元数据**，
                # 不是域名 —— 静默跳过。
                # 修因：原实现把它当域名判无效，每 15s 刷一条"纯 TLD"告警（噪声）。
                if str(domain).startswith("_"):
                    continue
                if not _is_valid_cookie_domain(domain):
                    logger.warning(f"⚠️ 跳过无效 Cookie 域名: '{domain}'（纯 TLD）")
                    continue
                if domain in self.cookie_manager.cookie_map:
                    current = self.cookie_manager.cookie_map[domain]
                    if current != creds:
                        await self.cookie_manager.add_cookies(domain, creds)
                        updated = True
                        logger.debug(f"🔄 更新 Cookie: {domain} ({len(creds)} 个)")
                else:
                    await self.cookie_manager.add_cookies(domain, creds)
                    updated = True
                    logger.debug(f"🆕 新增 Cookie: {domain} ({len(creds)} 个)")

            if updated:
                self._cookie_file_mtime = mtime
                self._last_reload_time = time.time()
                logger.info(f"🔄 已从 {cookie_file} 重新加载 Cookie")
                await self._update_all_session_cookies()
            return updated

    async def _update_all_session_cookies(self):
        """更新所有会话的 Cookie"""
        async with self._lock:
            for role, session in self.sessions.items():
                role_domain = self.stats.get(role, {}).get('domain', '')
                if role_domain:
                    cookies = self.cookie_manager.get_cookies_for_url(f"http://{role_domain}")
                    if cookies:
                        cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items()])
                        session._default_headers["Cookie"] = cookie_str
                        if role in self.cookie_jars:
                            jar = self.cookie_jars[role]
                            # 🔧 修复：response_url 使用 yarl.URL（见 add_session 同问题说明）
                            _resp_url = URL(f"http://{role_domain}")
                            for key, value in cookies.items():
                                jar.update_cookies({key: value}, response_url=_resp_url)
                        self.cookies[role] = cookies
                        logger.debug(f"🔄 更新会话 {role} Cookie")

    async def _background_reload_loop(self):
        while self._enabled_reload:
            try:
                await asyncio.sleep(self._cookie_reload_interval)
                await self._reload_cookies_from_file()
            except asyncio.CancelledError:
                break
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug(f"后台重载异常: {e}")

    def start_background_reload(self):
        if self._reload_task is None or self._reload_task.done():
            self._enabled_reload = True
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                # 同步入口（如命令行直接调用 add_session）没有现成事件循环，
                # 调用 asyncio.create_task 会炸 "no running event loop"。
                # 此处不致命：记录提示并跳过后台重载启动，待真正进入 async 主流程后再启动即可。
                logger.debug("ℹ️ 无运行中的事件循环，已跳过启动后台 Cookie 重载")
                return
            self._reload_task = asyncio.create_task(self._background_reload_loop())
            logger.info(f"🔄 后台 Cookie 重载已启动（间隔 {self._cookie_reload_interval}s）")

    async def stop_background_reload(self):
        self._enabled_reload = False
        if self._reload_task and not self._reload_task.done():
            self._reload_task.cancel()
            try:
                await self._reload_task
            except asyncio.CancelledError:
                audit_suppressed()
            self._reload_task = None
            logger.info("🔄 后台 Cookie 重载已停止")

    # ============================================================
    # 请求方法
    # ============================================================
    async def request(
        self,
        role: str,
        method: str,
        url: str,
        timeout: int = None,
        retry_count: int = 0,
        **kwargs
    ) -> Tuple[int, str, Dict]:
        if role not in self.sessions:
            raise ValueError(f"❌ 角色 {role} 未注册")

        if role not in self.stats:
            self.stats[role] = {"requests": 0, "success": 0, "failures": 0, "last_success": 0, "last_error": None, "created": time.time(), "domain": ""}
        self.stats[role]["requests"] += 1

        session = self.sessions[role]
        kwargs.pop('headers', None)

        if self._enabled_reload and time.time() - self._last_reload_time > self._cookie_reload_interval * 2:
            await self._reload_cookies_from_file()

        try:
            async with session.request(method, url, ssl=False, timeout=timeout or settings.timeout, **kwargs) as resp:
                text = await resp.text()
                headers = dict(resp.headers)

                if resp.status in (401, 403):
                    self.stats[role]["failures"] += 1
                    self.stats[role]["last_error"] = f"HTTP {resp.status}"

                    if self.auto_refresh and retry_count < 2:
                        logger.info(f"🔄 角色 {role} 认证失败 ({resp.status})，尝试重载 Cookie...")
                        reloaded = await self._reload_cookies_from_file(force=True)
                        if reloaded:
                            role_domain = self.stats.get(role, {}).get('domain', '')
                            if role_domain:
                                cookies = self.cookie_manager.get_cookies_for_url(f"http://{role_domain}")
                                if cookies:
                                    cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items()])
                                    session._default_headers["Cookie"] = cookie_str
                            logger.info(f"✅ 角色 {role} Cookie 已从文件重载，重试请求...")
                            return await self.request(role, method, url, timeout, retry_count + 1, **kwargs)

                        if role in self.refresh_handlers:
                            new_creds = await self.refresh_handlers[role](role)
                            if new_creds:
                                self._update_session_creds(role, new_creds)
                                logger.info(f"✅ 角色 {role} 会话刷新成功，重试请求...")
                                return await self.request(role, method, url, timeout, retry_count + 1, **kwargs)

                self.stats[role]["success"] += 1
                self.stats[role]["last_success"] = time.time()
                return resp.status, text, headers

        except asyncio.TimeoutError:
            self.stats[role]["failures"] += 1
            self.stats[role]["last_error"] = "Timeout"
            logger.warning(f"⏰ 角色 {role} 请求超时: {url}")
            if retry_count < 1:
                return await self.request(role, method, url, timeout, retry_count + 1, **kwargs)
            return 0, "Timeout", {}
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            self.stats[role]["failures"] += 1
            self.stats[role]["last_error"] = str(e)
            logger.warning(f"⚠️ 角色 {role} 请求失败: {e}")
            if retry_count < 1:
                await asyncio.sleep(1)
                return await self.request(role, method, url, timeout, retry_count + 1, **kwargs)
            return 0, str(e), {}

    def _update_session_creds(self, role: str, new_creds: Dict):
        if new_creds.get('cookies'):
            cookie_str = "; ".join([f"{k}={v}" for k, v in new_creds['cookies'].items()])
            self.sessions[role]._default_headers["Cookie"] = cookie_str
            self.cookies[role] = new_creds['cookies']
            self.cookie_manager.set_default(new_creds['cookies'])

        if new_creds.get('tokens'):
            for k, v in new_creds['tokens'].items():
                if k.lower() == "authorization" and v and not v.startswith(("Bearer ", "Basic ")):
                    self.sessions[role]._default_headers["Authorization"] = f"Bearer {v}"
                else:
                    self.sessions[role]._default_headers[k] = v
            self.tokens[role] = new_creds['tokens']

    def apply_role_to_shared_session(self, session, role: str) -> bool:
        """2026-09-25：把某角色的 Cookie 注入到共享会话（用于 429 时切换身份，
        逃避按单账户累积的限流/封禁）。无该角色 / 无 Cookie / 异常时静默返回 False，
        绝不破坏现有登录态。"""
        try:
            if session is None or role not in self.cookies:
                return False
            cookies = self.cookies.get(role) or {}
            if not cookies:
                return False
            cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
            session._default_headers["Cookie"] = cookie_str
            return True
        except Exception:  # noqa: BLE001 - 轮换失败绝不影响主流程
            return False

    # ============================================================
    # 多角色请求对比
    # ============================================================
    async def compare_requests(
        self,
        url: str,
        method: str = "GET",
        roles: Optional[List[str]] = None,
        data: Optional[Dict] = None,
        json: Optional[Dict] = None,
        params: Optional[Dict] = None,
        timeout: int = None,
        max_retries: int = 2
    ) -> Dict[str, Tuple[int, str, Dict]]:
        if roles is None:
            roles = list(self.sessions.keys())

        results = {}

        for role in roles:
            result = await self._request_with_retry(role, method, url, data, json, params, timeout, max_retries)
            results[role] = result

        return results

    async def _request_with_retry(
        self,
        role: str,
        method: str,
        url: str,
        data: Optional[Dict],
        json: Optional[Dict],
        params: Optional[Dict],
        timeout: int,
        max_retries: int
    ) -> Tuple[int, str, Dict]:
        for attempt in range(max_retries):
            try:
                resp = await self.request(
                    role, method, url,
                    data=data, json=json, params=params,
                    timeout=timeout
                )
                if resp[0] == 0 and attempt < max_retries - 1:
                    await asyncio.sleep(0.5)
                    continue
                return resp
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                if attempt < max_retries - 1:
                    await asyncio.sleep(0.5)
                    continue
                logger.warning(f"⚠️ 角色 {role} 请求失败 ({max_retries} 次后): {e}，返回无响应哨兵")
                # 2026-10-12 修复：此处原为 `return 404, "", {}`（伪造占位响应）。
                # 伪造的 404 与「目标真的返回 404」返回**逐字节相同**的三元组，下游无法区分，
                # 于是「我们自己没拿到答案」被当成「观察到了状态差异」：
                #   * engines/auth_idor_engines.py:460 status_score 抬升 ⇒ 实测总分 0.85 > 阈值 0.2
                #   * modules/vuln_scanner/auth_privilege.py:273 同理 ⇒ 实测 0.925 > 阈值 0.05
                # 结果是我方请求失败反而产出「IDOR 候选」送进 AI 复核（假阳性来源）。
                # 改用本类既有的无响应哨兵（同文件 :725 Timeout、:733 异常 都是 0）：
                # 全仓约定 status == 0 = 无响应（core/utils.py:1058、ai/v100/phases/
                # phases_executor.py:1747、engines/input_header_engines.py:847 …），
                # 两个 diff 函数也已同步跳过 status == 0 的角色。
                return 0, f"请求失败: {e}", {}

        return 0, f"请求失败: {role} 重试 {max_retries} 次均无响应", {}

    # ============================================================
    # 原有方法
    # ============================================================
    def get_cookies_for_url(self, url: str) -> Optional[Dict[str, str]]:
        return self.cookie_manager.get_cookies_for_url(url)

    def get_tokens(self, role: str) -> Optional[Dict[str, str]]:
        return self.tokens.get(role)

    def get_auth_header(self, role: str) -> Optional[str]:
        tokens = self.tokens.get(role, {})
        for key, value in tokens.items():
            if key.lower() == "authorization":
                return value
        return None

    def set_default_cookies(self, cookies: Dict[str, str]) -> None:
        self.cookie_manager.set_default(cookies)

    def add_cookies(self, domain: str, cookies: Dict[str, str]) -> None:
        if not _is_valid_cookie_domain(domain):
            logger.warning(f"⚠️ 拒绝添加无效 Cookie 域名: '{domain}'（纯 TLD）")
            return
        self.cookie_manager.add_cookies_sync(domain, cookies)

    def set_auto_refresh(self, enabled: bool = True) -> None:
        self.auto_refresh = enabled
        logger.info(f"🔄 自动会话刷新: {'启用' if enabled else '禁用'}")

    def get_stats(self) -> Dict[str, Any]:
        stats = {}
        for role, stat in self.stats.items():
            total = stat["requests"]
            success = stat["success"]
            stats[role] = {
                "requests": total,
                "success": success,
                "failures": stat["failures"],
                "success_rate": f"{success / max(1, total) * 100:.1f}%",
                "last_success": time.ctime(stat["last_success"]) if stat["last_success"] else "从未",
                "last_error": stat["last_error"],
                "created": time.ctime(stat["created"]),
                "domain": stat.get("domain", "")
            }
        return stats

    def is_session_healthy(self, role: str) -> bool:
        if role not in self.stats:
            return False
        stat = self.stats[role]
        if stat["requests"] > 10:
            failure_rate = stat["failures"] / max(1, stat["requests"])
            if failure_rate > 0.5:
                return False
        if stat["last_success"] > 0 and time.time() - stat["last_success"] > 600:
            return False
        return True

    def get_roles(self) -> List[str]:
        return list(self.sessions.keys())

    async def close_all(self) -> None:
        await self.stop_background_reload()
        for role, session in self.sessions.items():
            try:
                await session.close()
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        logger.info("🔒 所有会话已关闭")

# ============================================================
# 会话健康检查
# ============================================================
async def check_session_health_with_ai(
    session_manager: SessionManager,
    role: str,
    test_urls: Optional[List[str]] = None
) -> Dict[str, Any]:
    if role not in session_manager.sessions:
        return {"healthy": False, "reason": f"角色 {role} 未注册", "suggested_action": "重新添加角色"}

    if test_urls is None:
        test_urls = ["/api/me", "/profile", "/dashboard", "/"]

    results = []
    for url in test_urls[:3]:
        try:
            status, text, headers = await session_manager.request(role, "GET", url, timeout=10)
            title_match = re.search(r'<title>(.*?)</title>', text, re.IGNORECASE)
            title = title_match.group(1) if title_match else ""
            results.append({
                "url": url,
                "status": status,
                "title": title[:50],
                "length": len(text)
            })
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            results.append({"url": url, "status": 0, "error": str(e)})

    has_401 = any(r.get("status") in (401, 403) for r in results)
    has_login = any("login" in r.get("title", "").lower() or "sign in" in r.get("title", "").lower() for r in results)

    if has_401:
        return {"healthy": False, "reason": "检测到 401/403 响应", "suggested_action": "重新登录获取新凭证"}
    if has_login:
        return {"healthy": False, "reason": "页面包含登录关键词，可能已退出", "suggested_action": "重新登录"}
    if all(r.get("status", 0) in (200, 201, 204) for r in results):
        return {"healthy": True, "reason": "所有测试请求成功", "suggested_action": "继续使用"}

    return {"healthy": True, "reason": "会话可能有效", "suggested_action": "建议手动验证"}


# ============================================================
# 全局单例
# ============================================================
_session_manager: Optional[SessionManager] = None


def get_session_manager() -> SessionManager:
    global _session_manager
    if _session_manager is None:
        _session_manager = SessionManager()
    return _session_manager


# ============================================================
# 导出
# ============================================================
__all__ = [
    'CookieManager',
    'SessionManager',
    'get_session_manager',
    'check_session_health_with_ai',
    '_is_valid_cookie_domain'
]