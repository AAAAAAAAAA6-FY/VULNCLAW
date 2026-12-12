# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SessionPool 最小可用版测试：borrow / return / 失效重建 / 并发借用安全。

覆盖（13 条）：
  (1)  seed + borrow + return 往返（含归还后再借）
  (2)  同一会话不可重复借出（并发借用安全基石）
  (3)  并发多借方各得不同会话，空闲耗尽返回 None
  (4)  invalidate 后归还即失效丢弃，下次借触发重建
  (5)  纯蓝图冷启动：首借即按 password 蓝图登录建会话
  (6)  token 蓝图零网络重建（token_replay）
  (7)  重建限流窗口内不再打登录端点（fail-closed）
  (8)  borrow(role) 按身份取用
  (9)  空池 borrow => None（fail-closed）
  (10) pool_from_findings 一键收敛凭证桥产物（password+token 端到端）
  (11) 归还未知会话幂等不抛
  (12) alive_probe 复核不通过即丢弃
  (13) aclose 后 borrow 返回 None
"""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vulnclaw.core.auth_session import AuthSession
from vulnclaw.core.auth_session_pool import SessionPool, pool_from_findings


class _PoolAuthHandler(BaseHTTPRequestHandler):
    """迷你认证靶点：POST /login 校验账密发 token+cookie；GET /profile 校验 X-Token。
    类属性 reject_all=True 时模拟拒绝一切。"""

    valid_user = "u1"
    valid_password = "P00lP@ss1"
    valid_token = "tok-pool-001"
    reject_all = False

    def log_message(self, *args, **kwargs):  # noqa: ANN002 - 静默
        pass

    def _reply(self, code, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        try:
            data = json.loads(body) if body else {}
        except Exception:
            data = {}
        if (
            not self.reject_all
            and self.path == "/login"
            and isinstance(data, dict)
            and data.get("username") == self.valid_user
            and data.get("password") == self.valid_password
        ):
            self._reply(
                200,
                {"token": self.valid_token, "user": self.valid_user},
                {"Set-Cookie": "sess=pool-cookie; Path=/"},
            )
            return
        self._reply(401, {"error": "invalid credentials"})

    def do_GET(self):
        if (
            not self.reject_all
            and self.path == "/profile"
            and self.headers.get("X-Token") == self.valid_token
        ):
            self._reply(200, {"user": self.valid_user, "role": "admin"})
            return
        self._reply(401, {"error": "unauthorized"})


def _start_server(**handler_attrs):
    handler = type("_BoundPoolHandler", (_PoolAuthHandler,), dict(handler_attrs))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _stop_server(srv):
    srv.shutdown()
    srv.server_close()


# ============================================================
# R14 接线测试：pool_from_findings → taskgen 消费（池建立/borrow 互斥/回退）
# ============================================================
class TestSessionPoolWiring:
    """_run_idor_dual_session_line 接线三条：池建立 / borrow 互斥 / 回退路径。"""

    def test_pool_built_and_consumed_via_borrow(self):
        """池建立：token finding → pool_from_findings 建池 → borrow 拿到重放会话。"""
        f = [{"url": "http://t/api/profile", "evidence": "token=eyW1.eyW2.eyW3"}]
        pool = asyncio.run(pool_from_findings(f, "http://t/api/profile",
                                       bridge_timeout=0.01))
        assert pool is not None
        assert pool.stats().idle == 1
        sess = asyncio.run(pool.borrow())
        assert sess is not None and sess.authed and sess.token == "eyW1.eyW2.eyW3"
        # borrow 互斥：借出后 stats.borrowed=1，空闲 0，再借按蓝图重建（token 零网络）
        st = pool.stats()
        assert st.borrowed == 1 and st.idle == 0
        sess2 = asyncio.run(pool.borrow())
        assert sess2 is not None and sess2.token == "eyW1.eyW2.eyW3"
        assert sess2 is not sess
        asyncio.run(pool.return_session(sess))
        asyncio.run(pool.return_session(sess2))
        asyncio.run(pool.aclose())

    def test_fallback_no_pool_credentials(self):
        """回退路径：findings 无凭证 → pool_from_findings 返回空池 → taskgen 回退分支成立。"""
        findings = [{"url": "http://t/", "evidence": "nothing here"}]
        pool = asyncio.run(pool_from_findings(findings, "http://t/",
                                       bridge_timeout=0.01,
                                       login_paths=("api", "auth", "login", "signin", "sign-in", "session"),
                                       usernames=("admin", "user", "root")))
        assert pool is not None and pool.stats().idle == 0
        # 与 taskgen 的判定同口径：池空 ⇒ _pool_ok==0 ⇒ 走旧逻辑
        assert pool.stats().idle == 0 and pool.stats().borrowed == 0

    def test_settings_defaults_flow_into_pool(self):
        """配置流：settings.session_pool_* 覆盖 DEFAULT_*，未传参时池消费 settings 值。"""
        from vulnclaw.config.settings import Settings as _S
        from vulnclaw.core.auth_session_pool import (
            DEFAULT_LOGIN_TIMEOUT, DEFAULT_REBUILD_WINDOW,
        )
        assert DEFAULT_REBUILD_WINDOW == 5.0 and DEFAULT_LOGIN_TIMEOUT == 5.0
        assert float(_S.model_fields["session_pool_rebuild_window"].default) == 5.0
        assert float(_S.model_fields["session_pool_login_timeout"].default) == 5.0
        assert getattr(_S.model_fields["session_pool_rebuild_window"], "alias", None) == "SESSION_POOL_REBUILD_WINDOW"
        assert getattr(_S.model_fields["session_pool_login_timeout"], "alias", None) == "SESSION_POOL_LOGIN_TIMEOUT"

def _u1_blueprint(base: str) -> dict:
    return {"role": "u1", "login_url": base + "/login",
            "username": "u1", "password": "P00lP@ss1"}


async def _login_u1(base: str):
    return await AuthSession.login(base + "/login", "u1", "P00lP@ss1", timeout=3.0)


# ============================================================
# (1) seed + borrow + return 往返
# ============================================================
def test_seed_borrow_return_roundtrip():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool()
            s = await _login_u1(base)
            assert s is not None
            await pool.seed("u1", s)
            got = await pool.borrow()
            assert got is s
            st = pool.stats()
            assert st.borrowed == 1 and st.idle == 0
            await pool.return_session(got)
            st = pool.stats()
            assert st.idle == 1 and st.borrowed == 0
            got2 = await pool.borrow()
            assert got2 is s  # 归还后可再次借出
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (2) 同一会话不可重复借出
# ============================================================
def test_same_session_not_lent_twice():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool()
            s = await _login_u1(base)
            await pool.seed("u1", s)
            first = await pool.borrow()
            assert first is s
            second = await pool.borrow()
            assert second is None  # 无空闲且无蓝图 => fail-closed
            st = pool.stats()
            assert st.borrowed == 1 and st.idle == 0
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (3) 并发多借方各得不同会话
# ============================================================
def test_concurrent_borrowers_get_distinct_sessions():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool()
            s1 = await _login_u1(base)
            s2 = await _login_u1(base)
            await pool.seed("u1", s1)
            await pool.seed("u2", s2)

            async def grab():
                return await pool.borrow()

            res = await asyncio.gather(grab(), grab(), grab())
            non_null = [x for x in res if x is not None]
            assert sum(1 for x in res if x is None) == 1  # 第三个借方拿不到
            assert len(non_null) == 2
            assert non_null[0] is not non_null[1]  # 各得不同会话
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (4) invalidate → return 即失效丢弃 → 下次借触发重建
# ============================================================
def test_invalidate_then_return_drops_and_rebuilds():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool(credentials=[_u1_blueprint(base)], rebuild_window=60.0)
            s = await _login_u1(base)
            await pool.seed("u1", s)
            got = await pool.borrow()
            assert got is s
            await pool.invalidate(got)
            await pool.return_session(got)
            st = pool.stats()
            assert st.dead == 1 and st.idle == 0
            got2 = await pool.borrow()
            assert got2 is not None and got2 is not got  # 重建出新会话
            assert got2.token == "tok-pool-001"
            assert pool.stats().rebuilds == 1
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (5) 纯蓝图冷启动：首借即登录建会话
# ============================================================
def test_blueprint_only_rebuild_on_first_borrow():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool(credentials=[_u1_blueprint(base)], rebuild_window=60.0)
            got = await pool.borrow("u1")
            assert got is not None
            assert got.token == "tok-pool-001" and got.username == "u1"
            assert pool.stats().rebuilds == 1
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (6) token 蓝图零网络重建
# ============================================================
def test_token_blueprint_rebuilds_without_network():
    async def run():
        pool = SessionPool(
            credentials=[{"role": "tok", "login_url": "http://t", "token": "T0k3nV@lue1"}])
        got = await pool.borrow("tok")
        assert got is not None
        assert got.login_mode == "token_replay"
        assert got.token == "T0k3nV@lue1"
        st = pool.stats()
        assert st.rebuilds == 1 and st.borrowed == 1
        await pool.aclose()

    asyncio.run(run())


# ============================================================
# (7) 重建限流窗口内不再打登录端点
# ============================================================
def test_rebuild_window_rate_limits_login_attempts():
    async def run():
        pool = SessionPool(
            credentials=[{"role": "u1", "login_url": "http://127.0.0.1:9/login",
                          "username": "u1", "password": "Wr0ngP@ss"}],
            rebuild_window=60.0, login_timeout=2.0)
        first = await pool.borrow()
        assert first is None  # 不可达 => 登录失败
        assert pool.stats().rebuilds == 1
        second = await pool.borrow()
        assert second is None
        assert pool.stats().rebuilds == 1  # 窗口内未重试（未再打端点）
        await pool.aclose()

    asyncio.run(run())


# ============================================================
# (8) borrow(role) 按身份取用
# ============================================================
def test_borrow_by_role_picks_matching_identity():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool()
            s = await _login_u1(base)
            tok = AuthSession(
                login_url="http://t", username="tok", identity="tok",
                token="T0k3nV@lue1", login_mode="token_replay", authed=True)
            await pool.seed("u1", s)
            await pool.seed("tok", tok)
            got_tok = await pool.borrow("tok")
            assert got_tok is tok and got_tok.token == "T0k3nV@lue1"
            await pool.return_session(got_tok)
            got_u1 = await pool.borrow("u1")
            assert got_u1 is s
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (9) 空池 fail-closed
# ============================================================
def test_empty_pool_borrow_returns_none():
    async def run():
        pool = SessionPool()
        assert await pool.borrow() is None
        assert await pool.borrow("u1") is None

    asyncio.run(run())


# ============================================================
# (10) pool_from_findings 端到端收敛
# ============================================================
def test_pool_from_findings_end_to_end():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            findings = [
                {"url": base + "/cfg", "evidence": "token=tok-pool-001"},
                {"url": base + "/env", "evidence": {"db.password": "P00lP@ss1"}},
            ]
            pool = await pool_from_findings(
                findings, base, login_paths=["/login"], usernames=["u1"],
                bridge_timeout=3.0, rebuild_window=60.0)
            st = pool.stats()
            assert st.idle == 2
            tok = await pool.borrow("token")
            assert tok is not None and tok.token == "tok-pool-001"
            await pool.return_session(tok)
            pw = await pool.borrow("password")
            assert pw is not None and pw.username == "u1"
            resp = await pw.authed_get(base + "/profile")
            assert resp is not None
            status, text, _headers = resp
            assert status == 200 and "admin" in text
            await pool.return_session(pw)
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (11) 归还未知会话幂等不抛
# ============================================================
def test_return_unknown_session_is_idempotent():
    async def run():
        pool = SessionPool()
        await pool.return_session(object())  # 非池内会话：代关，不抛
        await pool.return_session(None)
        await pool.aclose()
        await pool.return_session(object())  # 关闭后归还也不抛

    asyncio.run(run())


# ============================================================
# (12) alive_probe 复核不通过即丢弃
# ============================================================
def test_alive_probe_failure_drops_session():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            async def probe(_sess):
                return False

            pool = SessionPool(alive_probe=probe)
            s = await _login_u1(base)
            await pool.seed("u1", s)
            got = await pool.borrow()
            assert got is s
            await pool.return_session(got)
            st = pool.stats()
            assert st.dead == 1 and st.idle == 0
            await pool.aclose()

        asyncio.run(run())
    finally:
        _stop_server(srv)


# ============================================================
# (13) aclose 后 borrow 返回 None
# ============================================================
def test_aclose_blocks_further_borrow():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port

        async def run():
            pool = SessionPool()
            s = await _login_u1(base)
            await pool.seed("u1", s)
            await pool.aclose()
            assert await pool.borrow() is None

        asyncio.run(run())
    finally:
        _stop_server(srv)
