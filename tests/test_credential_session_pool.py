# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""P1-7 尾巴接线测试：credential_bridge → auth_session 会话池自动登录。

覆盖（12 条）：
  (1) 0 findings => 空池
  (2) 无凭据 findings => 空池
  (3) token 凭据 => 直接重放会话（零网络）
  (4) bearer 凭据 => 直接重放会话
  (5) password 凭据 x 本地迷你靶点 => 登录成功建会话
  (6) 坏密码 x 真实 401 靶点 => login_failed 不抛
  (7) 不可达端点 => fail-closed login_failed
  (8) 重复凭据（同 value 多 finding）=> 去重只建一次
  (9) secret/access_key => skipped
  (10) 混合池端到端：成功+失败+token+跳过各归其位
  (11) 会话池产物可用于 authed_get（下游鉴权引擎复用通路）
  (12) 同步包装 build_sessions_from_findings_sync
"""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vulnclaw.core.credential_bridge import (
    build_sessions_from_findings,
    build_sessions_from_findings_sync,
)


class _PoolAuthHandler(BaseHTTPRequestHandler):
    """迷你认证靶点：POST /login 校验 username/password，成功发 token+cookie；
    GET /profile 校验 X-Token。类属性 reject_all=True 时模拟坏凭据/拒绝一切。"""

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
# (1)(2) 空入参
# ============================================================
def test_empty_findings_build_no_sessions():
    out = asyncio.run(build_sessions_from_findings([], "http://127.0.0.1:1"))
    assert out == []


def test_findings_without_credentials_build_no_sessions():
    findings = [{"url": "http://t/", "evidence": "no secrets here", "detail": {"ok": 1}}]
    out = asyncio.run(build_sessions_from_findings(findings, "http://127.0.0.1:1"))
    assert out == []


# ============================================================
# (3)(4) token/bearer => 直接重放会话（零网络）
# ============================================================
def test_token_credential_builds_replay_session_without_probe():
    findings = [
        {
            "url": "http://t/api/config",
            "source_type": "http_response",
            "evidence": "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig9",
        }
    ]
    out = asyncio.run(build_sessions_from_findings(findings, "http://t"))
    assert len(out) == 1
    info = out[0]
    assert info.status == "session" and info.kind == "token"
    sess = info.session
    assert sess is not None
    assert sess.authed is True
    assert sess.token == "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig9"
    assert sess.login_mode == "token_replay"
    headers = sess.replay_headers()
    assert headers["Authorization"] == "Bearer " + sess.token
    assert headers["X-Token"] == sess.token


def test_bearer_credential_builds_replay_session():
    findings = [{"url": "http://t/", "detail": "authorization: Bearer abc.def-ghi_123"}]
    out = asyncio.run(build_sessions_from_findings(findings, "http://t"))
    assert len(out) == 1
    info = out[0]
    assert info.kind == "bearer" and info.status == "session"
    assert info.session is not None and info.session.token == "abc.def-ghi_123"


# ============================================================
# (5) password x 本地迷你靶点 => 登录成功
# ============================================================
def test_password_credential_logs_in_on_local_server():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port
        findings = [
            {
                "url": base + "/actuator/env",
                "source_type": "actuator_env",
                "evidence": {"spring.datasource.password": "P00lP@ss1"},
            }
        ]
        out = asyncio.run(
            build_sessions_from_findings(
                findings, base, login_paths=["/login"], usernames=["u1"], timeout=3.0
            )
        )
    finally:
        _stop_server(srv)
    assert len(out) == 1
    info = out[0]
    assert info.status == "session" and info.kind == "password"
    assert info.detail and "login ok" in info.detail
    sess = info.session
    assert sess is not None and sess.authed is True
    assert sess.token == "tok-pool-001"
    assert sess.login_mode == "json"
    assert sess.username == "u1"
    assert sess.cookies.get("sess") == "pool-cookie"
    asyncio.run(sess.aclose())


# ============================================================
# (6)(7) 坏凭据 / 不可达 => fail-closed
# ============================================================
def test_bad_password_reports_login_failed_without_raise():
    srv = _start_server(reject_all=True)
    try:
        base = "http://127.0.0.1:%d" % srv.server_port
        findings = [{"url": base + "/", "evidence": "password=Wr0ngP@ss"}]
        out = asyncio.run(
            build_sessions_from_findings(
                findings, base, login_paths=["/login"], usernames=["u1"], timeout=3.0
            )
        )
    finally:
        _stop_server(srv)
    assert len(out) == 1
    info = out[0]
    assert info.status == "login_failed"
    assert info.session is None
    assert info.detail


def test_unreachable_endpoint_fails_closed():
    findings = [{"url": "http://127.0.0.1:9/", "evidence": "password=AnyPass1"}]
    out = asyncio.run(
        build_sessions_from_findings(
            findings,
            "http://127.0.0.1:9",
            login_paths=["/api/auth/login"],
            usernames=["admin"],
            timeout=2.0,
        )
    )
    assert len(out) == 1
    assert out[0].status == "login_failed"
    assert out[0].session is None


# ============================================================
# (8) 重复凭据去重
# ============================================================
def test_duplicate_credentials_dedup_to_one_session():
    value = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkdXAifQ.samedup"
    findings = [
        {"url": "http://a/", "evidence": "token=" + value},
        {"url": "http://b/", "detail": "token=" + value},
    ]
    out = asyncio.run(build_sessions_from_findings(findings, "http://t"))
    assert len(out) == 1
    assert out[0].value == value
    assert out[0].source_url == "http://a/"  # 保留首次出现


# ============================================================
# (9) secret/access_key => skipped
# ============================================================
def test_secret_and_access_key_are_skipped():
    findings = [
        {"url": "http://t/", "evidence": "secret=S3cr3tV@l accessKey=AKIAXXXXXXXXXX"}
    ]
    out = asyncio.run(build_sessions_from_findings(findings, "http://127.0.0.1:1"))
    assert len(out) == 2
    assert {i.kind for i in out} == {"secret", "access_key"}
    assert all(i.status == "skipped" and i.session is None for i in out)


# ============================================================
# (10) 混合池端到端
# ============================================================
def test_mixed_pool_end_to_end_statuses():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port
        findings = [
            {"url": base + "/env", "evidence": {"db.password": "P00lP@ss1"}},
            {"url": base + "/env", "evidence": "password=Wr0ngP@ss"},
            {"url": base + "/cfg", "evidence": "token=eyJhbGciOiJIUzI1NiJ9.a.b"},
            {"url": base + "/env", "evidence": "secret=JustASecret1"},
        ]
        out = asyncio.run(
            build_sessions_from_findings(
                findings, base, login_paths=["/login"], usernames=["u1"], timeout=3.0
            )
        )
    finally:
        _stop_server(srv)
    assert len(out) == 4
    assert sorted(i.status for i in out) == [
        "login_failed",
        "session",
        "session",
        "skipped",
    ]
    good_pw = [i for i in out if i.kind == "password" and i.status == "session"]
    assert len(good_pw) == 1 and good_pw[0].session is not None
    for info in out:
        if info.session is not None:
            asyncio.run(info.session.aclose())


# ============================================================
# (11) 会话池产物供 authed_get 复用（下游鉴权通路）
# ============================================================
def test_pool_session_reusable_for_authed_get():
    srv = _start_server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_port
        findings = [
            {"url": base + "/cfg", "evidence": "token=" + _PoolAuthHandler.valid_token}
        ]
        out = asyncio.run(build_sessions_from_findings(findings, base))
        info = out[0]
        assert info.status == "session"
        sess = info.session
        assert sess is not None
        resp = asyncio.run(sess.authed_get(base + "/profile"))
        assert resp is not None
        status, text, _headers = resp
        assert status == 200 and "admin" in text
    finally:
        _stop_server(srv)


# ============================================================
# (12) 同步包装
# ============================================================
def test_sync_wrapper_matches_async_shape():
    findings = [{"url": "http://t/", "evidence": "token=abc.def.ghi"}]
    out = build_sessions_from_findings_sync(findings, "http://t")
    assert len(out) == 1 and out[0].status == "session" and out[0].kind == "token"
