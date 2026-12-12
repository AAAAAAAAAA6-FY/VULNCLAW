# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/auth_session_pool.py
"""
P1-7 尾部：已登录会话池（borrow / return / 失效重建）最小可用版。

把凭证桥（credential_bridge）/ auto_login 产出的已登录会话收敛成池，
供扫描链路复用，替代"每个任务重复登录一遍"。

消费模型（并发安全；单事件循环内由 asyncio.Lock 串行化，跨 loop 不保证）：
  - borrow()：取出一个空闲会话并登记借出。同一会话同时只借给一个借方
    （避免两个任务互相污染 Cookie/token 状态）；空闲不足时按凭据蓝图按需
    登录重建（token 凭据直接构造重放会话，零网络）。
  - return_session(sess)：归还。归还前若被 invalidate 声明失效，或
    alive_probe 复核不通过，就地丢弃（重建延迟到下次 borrow）。
  - invalidate(sess)：借方声明失效（authed_get 拿到 401 / 被重定向到
    登录页 / 签名过期……）。只打标记，归还时生效。
  - 重建限流：同一身份 rebuild_window 秒内只重试一次登录，避免 401 风暴
    打爆登录端点；窗口内 borrow 返回 None（fail-closed）。

接线调用链（最小注入面，本模块不反向改编排层）：
  谁建池  — 编排/鉴权前置：pool_from_findings(findings, base_url) 一键
            收敛凭证桥产物；或手工 SessionPool(credentials=...) + seed()
            收编 auto_login 会话。
  谁借    — 鉴权引擎（IDOR 双会话 / authz 四腿 / 越权探测）borrow(role)。
  谁还    — 引擎任务结束 return_session(sess)；发现失效 invalidate 后再还。
借方契约：不得自行 aclose() 池内会话，用完归还即可；异常路径先 invalidate
再还。

全路径 fail-closed：登录失败/凭据缺失/池已关闭一律返回 None，不抛异常；
单点异常不拖垮其余会话。只依赖 auth_session 现有 API，不改其结构。
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

from vulnclaw.core.settings import settings as _settings

logger = logging.getLogger(__name__)

__all__ = [
    "PooledSession",
    "PoolStats",
    "SessionPool",
    "pool_from_findings",
]

#: 登录探测超时（秒），与 credential_bridge 的保守口径一致
DEFAULT_LOGIN_TIMEOUT = 5.0

#: 失效重建限流窗口（秒）：同一身份窗口内只重试一次登录
DEFAULT_REBUILD_WINDOW = 5.0

#: 会话状态常量（字符串字段，不引入枚举依赖）
_STATE_IDLE = "idle"
_STATE_BORROWED = "borrowed"
_STATE_DEAD = "dead"


@dataclass
class PooledSession:
    """池内一个已登录会话的包装（AuthSession + 身份 + 状态）。

    session 是 auth_session.AuthSession，生命周期由池管理；借方不得自行
    aclose()。credential 是该身份的重建蓝图（token 型或账密型）。
    """

    role: str
    session: Any
    credential: Dict[str, str] = field(default_factory=dict)
    state: str = _STATE_IDLE
    failed: bool = False


@dataclass
class PoolStats:
    """池状态快照（监控与测试断言用）。"""

    idle: int = 0
    borrowed: int = 0
    dead: int = 0
    rebuilds: int = 0
    last_rebuild_ts: float = 0.0


class SessionPool:
    """已登录会话池：borrow / return_session / invalidate / seed / aclose。

    credentials：重建蓝图，元素形如::

        {"role": "u1", "login_url": "http://t/login",
         "username": "u1", "password": "..."}

    或 token 型::

        {"role": "token", "login_url": "http://t", "token": "eyJ..."}

    role 是身份标识；蓝图之外还可用 seed() 收编外部已登录会话。
    alive_probe：async (session) -> bool，归还时的活性复核（未提供则信任
    借方，不额外打网络）。
    """

    def __init__(
        self,
        credentials: Optional[Sequence[Dict[str, str]]] = None,
        *,
        alive_probe: Optional[Callable[[Any], Awaitable[bool]]] = None,
        rebuild_window: float = None,
        login_timeout: float = None,
    ) -> None:
        if rebuild_window is None:
            rebuild_window = _settings.session_pool_rebuild_window
        if login_timeout is None:
            login_timeout = _settings.session_pool_login_timeout
        self._credentials: List[Dict[str, str]] = [
            dict(c) for c in (credentials or []) if isinstance(c, dict)
        ]
        self._alive_probe = alive_probe
        self._rebuild_window = max(0.0, float(rebuild_window))
        self._login_timeout = max(0.5, float(login_timeout))
        self._sessions: List[PooledSession] = []
        self._lock = asyncio.Lock()
        self._closed = False
        self._last_rebuild_ts: Dict[str, float] = {}
        self._rebuild_attempts = 0

    # ---------- 状态 ----------

    def stats(self) -> PoolStats:
        idle = borrowed = dead = 0
        for ps in self._sessions:
            if ps.state == _STATE_IDLE:
                idle += 1
            elif ps.state == _STATE_BORROWED:
                borrowed += 1
            else:
                dead += 1
        last = max(self._last_rebuild_ts.values()) if self._last_rebuild_ts else 0.0
        return PoolStats(idle=idle, borrowed=borrowed, dead=dead,
                         rebuilds=self._rebuild_attempts, last_rebuild_ts=last)

    # ---------- 会话体判定 ----------

    @staticmethod
    def _body_dead(session: Any) -> bool:
        """会话体是否已不可用（借方异常路径 close 过 / 无凭据可重放）。"""
        if session is None:
            return True
        try:
            raw = getattr(session, "session", None)
            if getattr(raw, "closed", False):
                return True
            if raw is None and getattr(session, "token", None) is None:
                return True
        except Exception:  # noqa: BLE001 - 判定异常按死会话处理
            return True
        return False

    @staticmethod
    async def _close_quiet(session: Any) -> None:
        close = getattr(session, "aclose", None)
        if close is None:
            return
        try:
            await close()
        except Exception:  # noqa: BLE001 - 清理路径不外抛
            pass

    # ---------- 登录 / 重建 ----------

    @staticmethod
    def _token_replay_session(cred: Dict[str, str]):
        """token 凭据 → 直接构造重放会话（零网络；镜像 credential_bridge 语义）。"""
        from vulnclaw.core.auth_session import AuthSession
        role = str(cred.get("role") or "recovered-token")
        return AuthSession(
            login_url=str(cred.get("login_url") or ""),
            username=role,
            identity=role,
            token=str(cred.get("token") or ""),
            token_field=None,
            login_mode="token_replay",
            cookies={},
            session=None,          # 惰性：authed_get 自建/自关连接
            authed=True,
            _owns_session=False,
        )

    async def _login(self, cred: Dict[str, str]):
        """单凭据登录（fail-closed，不抛异常）。"""
        from vulnclaw.core.auth_session import AuthSession
        try:
            if cred.get("token"):
                return self._token_replay_session(cred)
            return await AuthSession.login(
                str(cred.get("login_url") or ""),
                str(cred.get("username") or ""),
                str(cred.get("password") or ""),
                timeout=self._login_timeout,
            )
        except Exception as exc:  # noqa: BLE001 - 单凭据失败不拖垮池
            logger.debug("session pool login failed: %s", exc)
            return None

    def _blueprint_for(self, role: str) -> Optional[Dict[str, str]]:
        for cred in self._credentials:
            if str(cred.get("role") or "") == role:
                return cred
        return None

    async def _rebuild_locked(self, role: Optional[str]):
        """必须持锁调用。删同身份坏会话 + 重建（带限流窗口）。"""
        if not self._credentials and not self._sessions:
            return None
        # 目标身份：显式 role > 最近坏会话的 role > 蓝图首个
        target = role
        if target is None:
            dead = [p for p in self._sessions if p.state == _STATE_DEAD]
            target = dead[0].role if dead else str(
                (self._credentials or [{}])[0].get("role") or "")
        if not target:
            return None
        now = time.monotonic()
        if now - self._last_rebuild_ts.get(target, 0.0) < self._rebuild_window:
            return None  # 窗口内不重复打登录端点（fail-closed）
        self._last_rebuild_ts[target] = now
        self._rebuild_attempts += 1
        cred = self._blueprint_for(target)
        if cred is None:
            # 蓝图缺失时借用该身份坏会话上留存的凭据（seed 时可带）
            for p in self._sessions:
                if p.role == target and p.credential:
                    cred = dict(p.credential)
                    break
        if cred is None:
            return None
        # 清掉同身份坏会话（重建成败与否，坏会话都不应再被借）
        self._sessions = [p for p in self._sessions
                          if not (p.role == target and p.state == _STATE_DEAD)]
        session = await self._login(cred)
        if session is None:
            return None
        ps = PooledSession(role=target, session=session,
                           credential=dict(cred), state=_STATE_IDLE)
        self._sessions.append(ps)
        return ps

    # ---------- 对外入口 ----------

    async def borrow(self, role: Optional[str] = None):
        """借出一个已登录会话；同一会话同时只借给一个借方。

        role 为空取任意空闲会话；空闲不足按蓝图登录重建。失败返回 None。
        """
        if self._closed:
            return None
        async with self._lock:
            for ps in self._sessions:
                if ps.state != _STATE_IDLE:
                    continue
                if role is not None and ps.role != role:
                    continue
                if self._body_dead(ps.session):
                    ps.state = _STATE_DEAD
                    continue
                ps.state = _STATE_BORROWED
                return ps.session
            ps = await self._rebuild_locked(role)
            if ps is None:
                return None
            ps.state = _STATE_BORROWED
            return ps.session

    async def seed(self, role: str, session: Any,
                   credential: Optional[Dict[str, str]] = None) -> None:
        """收编外部已登录会话（凭证桥 / auto_login 产物），state=idle。"""
        async with self._lock:
            if self._closed or session is None:
                return
            self._sessions.append(PooledSession(
                role=str(role or "seeded"), session=session,
                credential=dict(credential or {}), state=_STATE_IDLE))

    async def return_session(self, session: Any) -> None:
        """归还。已声明失效或活性复核不通过的会话就地丢弃（不抛异常）。"""
        if self._closed or session is None:
            return
        async with self._lock:
            ps = next((p for p in self._sessions
                       if p.session is session and p.state == _STATE_BORROWED),
                      None)
            if ps is None:
                # 非池内会话或重复归还：尽力代关，不当错误
                await self._close_quiet(session)
                return
            if ps.failed:
                ps.state = _STATE_DEAD
                ps.failed = False
                return
            if self._alive_probe is not None:
                try:
                    alive = bool(await self._alive_probe(ps.session))
                except Exception:  # noqa: BLE001 - 探针异常按"不可信"处理
                    alive = False
                if not alive:
                    ps.state = _STATE_DEAD
                    return
            ps.state = _STATE_IDLE

    async def invalidate(self, session: Any) -> None:
        """借方声明失效（401 / 登录页跳转 / 签名过期…）；归还时生效。"""
        if self._closed or session is None:
            return
        async with self._lock:
            ps = next((p for p in self._sessions if p.session is session), None)
            if ps is not None:
                ps.failed = True

    async def aclose(self) -> None:
        """关闭全部池内会话（owned 连接由 AuthSession.aclose 自理）。"""
        self._closed = True
        async with self._lock:
            for ps in self._sessions:
                await self._close_quiet(ps.session)
            self._sessions = []


# ---------------------------------------------------------------- 一键入口
async def pool_from_findings(
    findings: List[dict],
    base_url: str,
    *,
    login_paths: Optional[Sequence[str]] = None,
    usernames: Optional[Sequence[str]] = None,
    bridge_timeout: float = 5.0,
    **pool_kwargs: Any,
) -> SessionPool:
    """凭证桥产物 → 会话池（"谁建池"的一键入口）。

    内部调用 credential_bridge.build_sessions_from_findings 建会话，成功的
    会话 seed 进池；role=凭据 kind（token/bearer/password），同 kind 多条时
    追加序号保证 role 唯一；凭据蓝图记录登录端点/账号/token 值，失效重建
    可直接复用，不需要重新跑发现链路。
    """
    from vulnclaw.core.credential_bridge import build_sessions_from_findings
    infos = await build_sessions_from_findings(
        findings, base_url, timeout=bridge_timeout,
        login_paths=login_paths, usernames=usernames)
    pairs = []
    counts: Dict[str, int] = {}
    for info in infos:
        if info.status != "session" or info.session is None:
            continue
        sess = info.session
        role = info.kind
        counts[role] = counts.get(role, 0) + 1
        if counts[role] > 1:
            role = role + "#" + str(counts[role])
        cred: Dict[str, str] = {
            "role": role,
            "login_url": str(getattr(sess, "login_url", "") or base_url),
        }
        if info.kind in ("token", "bearer"):
            cred["token"] = info.value
        else:
            cred["password"] = info.value
            cred["username"] = str(getattr(sess, "username", "") or "")
        pairs.append((info, cred))
    pool = SessionPool([cred for _info, cred in pairs], **pool_kwargs)
    for info, cred in pairs:
        await pool.seed(cred["role"], info.session, credential=cred)
    return pool
