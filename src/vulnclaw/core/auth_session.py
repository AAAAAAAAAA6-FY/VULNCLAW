# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/auth_session.py
"""认证态会话维持：登录探测（表单/JSON）+ 凭据重放 + Cookie/Token 维持。

口径（fail-closed，2026-11-23 认证态扫描最小闭环）：
- ``AuthSession.login``：JSON/表单 × 常见用户名字段组合依次探测；凭据来源=
  响应 JSON 的 token 字段 或 Set-Cookie。**网络错误/超时/解析失败/凭据不可
  提取一律返回 None，不抛异常**——调用方拿到 None 即视为“未获得登录态”。
- ``authed_get``：带凭据重放（token 广撒网到常见认证头 + Cookie 快照）的 GET；
  失败返回 None。
- 身份标识：``username``（登录所用账号）与 ``identity``（服务端认可身份）。
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import aiohttp

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10.0

#: 登录响应 JSON 中常见 token 字段候选（小写匹配）
TOKEN_FIELD_CANDIDATES: Tuple[str, ...] = (
    "token", "access_token", "auth_token", "api_token", "session",
    "session_id", "sessionid", "sid", "jwt", "id_token",
)

#: 登录响应 JSON 中常见身份字段候选
IDENTITY_FIELD_CANDIDATES: Tuple[str, ...] = (
    "user", "username", "user_id", "uid", "account", "login", "email",
)

#: 登录探测时的用户名字段候选
USERNAME_FIELD_CANDIDATES: Tuple[str, ...] = ("user", "username", "email", "account")

#: 凭据重放时 token 广撒网的认证头候选（扫描器宽覆盖重放；服务端认哪个用哪个）
AUTH_HEADER_CANDIDATES: Tuple[str, ...] = (
    "X-Sid", "X-Token", "X-Auth-Token", "X-Session-Id", "X-Access-Token", "X-API-Key",
)

#: authed_get 返回：(status, text, headers)
AuthResponse = Tuple[int, str, Dict[str, str]]


def _deep_find(obj: Any, names: Tuple[str, ...], depth: int = 2) -> Optional[str]:
    """在 JSON 结构（限两层）里按字段名候选找第一个非空字符串值。"""
    if depth < 0 or not isinstance(obj, dict):
        return None
    lowered = {str(k).lower(): v for k, v in obj.items()}
    for name in names:
        val = lowered.get(name)
        if isinstance(val, str) and val:
            return val
    for val in lowered.values():
        if isinstance(val, (dict, list)):
            found = _deep_find(val, names, depth - 1)
            if found:
                return found
    return None


def _find_field_name(obj: Any, value: str) -> Optional[str]:
    """反查 JSON 里值为 ``value`` 的字段名（证据回溯用）。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if v == value:
                return str(k)
        for v in obj.values():
            f = _find_field_name(v, value)
            if f:
                return f
    elif isinstance(obj, list):
        for item in obj:
            f = _find_field_name(item, value)
            if f:
                return f
    return None


@dataclass
class AuthSession:
    """一次成功登录的凭据快照 + 复用通道（身份标识 + cookie/token 维持）。"""

    login_url: str
    username: Optional[str] = None            # 登录所用账号（身份标识）
    identity: Optional[str] = None            # 服务端认可的身份（JSON 身份字段优先）
    token: Optional[str] = None               # 登录响应 JSON token 字段值
    token_field: Optional[str] = None         # token 字段名（证据回溯用）
    login_mode: Optional[str] = None          # "json" | "form" | "cookie"
    cookies: Dict[str, str] = field(default_factory=dict)   # 登录时 Set-Cookie 快照
    session: Optional[aiohttp.ClientSession] = None         # 复用连接（含 cookie jar）
    authed: bool = False
    _owns_session: bool = False

    # ---------- 凭据重放 ----------

    def replay_headers(self) -> Dict[str, str]:
        """把已握凭据拼成请求头（token 广撒网 + Cookie 快照）。"""
        headers: Dict[str, str] = {}
        if self.token:
            for name in AUTH_HEADER_CANDIDATES:
                headers[name] = self.token
            headers["Authorization"] = f"Bearer {self.token}"
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))
        return headers

    async def authed_get(self, url: str, *, timeout: float = DEFAULT_TIMEOUT) -> Optional[AuthResponse]:
        """带凭据重放的 GET；失败/超时返回 None（fail-closed）。"""
        try:
            client = self.session
            owns = False
            if client is None or client.closed:
                client = aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=timeout), trust_env=True)
                owns = True
            try:
                async with client.get(
                    url,
                    headers=self.replay_headers(),
                    timeout=aiohttp.ClientTimeout(total=timeout),
                ) as resp:
                    text = await resp.text(errors="ignore")
                    return (resp.status, text, dict(resp.headers))
            finally:
                if owns:
                    await client.close()
        except Exception as exc:  # noqa: BLE001 - fail-closed：单请求失败不外抛
            logger.debug("authed_get %s failed: %s", url, exc)
            return None

    async def aclose(self) -> None:
        """关闭自有连接（外部传入的 session 不代关）。"""
        if self._owns_session and self.session is not None and not self.session.closed:
            try:
                await self.session.close()
            except Exception:  # noqa: BLE001
                pass
        self.session = None

    # ---------- 登录探测 ----------

    @staticmethod
    def _extract_credential(resp, text: str):
        """从登录响应提取 (token, token_field, cookies, identity)；无凭据 ⇒ None。"""
        cookies: Dict[str, str] = {}
        try:
            for k, morsel in resp.cookies.items():
                if morsel.value:
                    cookies[k] = morsel.value
        except Exception:  # noqa: BLE001
            pass
        if not cookies:
            try:
                for line in resp.headers.getall("Set-Cookie", []):
                    first = str(line).split(";", 1)[0]
                    if "=" in first:
                        _k, _v = first.split("=", 1)
                        if _v.strip():
                            cookies[_k.strip()] = _v.strip()
            except Exception:  # noqa: BLE001
                pass
        token: Optional[str] = None
        token_field: Optional[str] = None
        identity: Optional[str] = None
        try:
            data = json.loads(text)
        except Exception:  # noqa: BLE001
            data = None
        if isinstance(data, dict):
            token = _deep_find(data, TOKEN_FIELD_CANDIDATES)
            identity = _deep_find(data, IDENTITY_FIELD_CANDIDATES)
            if token:
                token_field = _find_field_name(data, token)
        if token is None and not cookies:
            return None
        return (token, token_field, cookies, identity)

    @classmethod
    async def login(cls, login_url: str, username: str, password: str,
                    session: Optional[aiohttp.ClientSession] = None, *,
                    timeout: float = DEFAULT_TIMEOUT) -> Optional["AuthSession"]:
        """登录探测：JSON/表单 × 字段名组合依次尝试，凭据可提取才算登录成功。

        失败/超时/凭据不可提取 ⇒ 返回 None（不抛异常，fail-closed）。
        """
        try:
            if session is not None:
                client, owns = session, False
            else:
                client = aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=timeout), trust_env=True)
                owns = True
        except Exception as exc:  # noqa: BLE001
            logger.debug("login client create failed: %s", exc)
            return None
        result: Optional["AuthSession"] = None
        try:
            variants: List[Tuple[str, str, Dict[str, str]]] = []
            for mode in ("json", "form"):
                for fname in USERNAME_FIELD_CANDIDATES:
                    variants.append((mode, fname, {fname: username, "password": password}))
            req_timeout = aiohttp.ClientTimeout(total=timeout)
            for mode, _fname, payload in variants:
                kwargs: Dict[str, Any] = {
                    "headers": {"Accept": "application/json, text/html;q=0.8"},
                    "timeout": req_timeout,
                }
                if mode == "json":
                    kwargs["json"] = payload
                else:
                    kwargs["data"] = payload
                try:
                    async with client.post(login_url, **kwargs) as resp:
                        status = resp.status
                        text = await resp.text(errors="ignore")
                        cred = cls._extract_credential(resp, text)
                except Exception as exc:  # noqa: BLE001 - 单组合失败继续探测下一组合
                    logger.debug("login probe %s failed: %s", mode, exc)
                    continue
                if cred is None or status >= 400:
                    continue
                token, token_field, cookies, identity = cred
                if token is None and not cookies:
                    continue  # 2xx 但无凭据可维持 ⇒ 视为未登录，继续下一组合
                result = cls(
                    login_url=login_url,
                    username=username,
                    identity=identity or username,
                    token=token,
                    token_field=token_field,
                    login_mode=("cookie" if token is None else mode),
                    cookies=cookies,
                    session=client if owns else None,
                    authed=True,
                    _owns_session=owns,
                )
                break
            return result
        except Exception as exc:  # noqa: BLE001 - fail-closed：登录整体失败不外抛
            logger.debug("login %s failed: %s", login_url, exc)
            return None
        finally:
            if owns and result is None:
                try:
                    await client.close()
                except Exception:  # noqa: BLE001
                    pass