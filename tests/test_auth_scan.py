# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""认证态扫描闭环测试：AuthSession（登录会话维持/凭据重放）+ AuthzIDOREngine（水平越权）。

覆盖（≥5 条，2026-11-23 认证态扫描最小闭环）：
  ① 判据纯函数离线：A 内容 + B 拿到同标记 ⇒ True
  ② 判据纯函数离线：B 401 ⇒ False / B 内容不同（只有自己的标记）⇒ False
  ③ AuthSession fail-closed：不可达地址登录返回 None 不抛
  ④ AuthSession 登录探测+凭据重放（本地 stdlib 迷你靶点，不依赖 8090）
  ⑤ 引擎注册守卫：get_all_engines 含 authz_idor（且 scan/check 能力齐）
  ⑥ 8090 E2E（/__baseline__ 不可达 ⇒ pytest.skip）：引擎直跑 FINDINGS≥1 High
  ⑦ 负向：lab 无 sid 401 ⇒ 判据 False，不产 finding
"""
from __future__ import annotations

import asyncio
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnclaw.core.auth_session import AuthSession
from vulnclaw.core.scanner import engine_capability, get_all_engines
from vulnclaw.engines.auth_credential_engines import (
    AuthzIDOREngine,
    extract_sensitive_markers,
    judge_idor,
)

from tests.lab import LAB_BASE  # P1-5：靶场基址单一事实源（test_no_new_lab_hardcode）
LAB = LAB_BASE

_OWNER_JSON = json.dumps({"id": "alice-101", "owner": "alice", "note": "card:4111-1111"})
_OTHER_JSON = json.dumps({"id": "bob-201", "owner": "bob", "note": "card:4222-2222"})


# ============================================================
# ①②③ 判据纯函数 + fail-closed（离线）
# ============================================================
def test_judge_idor_positive_same_marker():
    """A(200) 含 card:4111-1111，B(200) 命中同一标记 ⇒ True。"""
    assert judge_idor(200, _OWNER_JSON, 200, _OWNER_JSON) is True
    b_mix = '{"id":"alice-101","owner":"alice","note":"card:4111-1111","extra":1}'
    assert judge_idor(200, _OWNER_JSON, 200, b_mix) is True


def test_judge_idor_negative_attacker_401():
    """B 401/403 ⇒ False（无论 A 内容是什么）。"""
    assert judge_idor(200, _OWNER_JSON, 401, "unauthorized") is False
    assert judge_idor(200, _OWNER_JSON, 403, "forbidden") is False


def test_judge_idor_negative_content_differs():
    """B 200 但内容是 B 自己的资源（无 A 的标记）⇒ False。"""
    assert judge_idor(200, _OWNER_JSON, 200, _OTHER_JSON) is False
    assert judge_idor(200, _OWNER_JSON, 200, '{"error":"empty"}') is False


def test_extract_sensitive_markers_shape():
    ms = extract_sensitive_markers(_OWNER_JSON)
    assert "card:4111-1111" in ms


def test_auth_session_fail_closed_on_unreachable():
    """不可达地址登录 ⇒ None（不抛异常，fail-closed）。"""
    async def _scenario():
        return await AuthSession.login("http://127.0.0.1:9/api/auth/login",
                                       "alice", "alicepw", timeout=2.0)
    assert asyncio.run(_scenario()) is None


# ============================================================
# ④ 登录探测 + 凭据重放（本地迷你靶点，不依赖 8090）
# ============================================================
class _MiniAuthHandler(BaseHTTPRequestHandler):
    """迷你认证靶点：POST /login(JSON username) 发 token+cookie；GET /order/1 验 X-Token。"""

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
        if self.path == "/login":
            try:
                data = json.loads(body) if body else {}
            except Exception:
                data = {}
            if isinstance(data, dict) and data.get("username") == "u1" and data.get("password") == "p1":
                self._reply(200, {"token": "tok-u1", "user": "u1"},
                            {"Set-Cookie": "sess=cookie-u1; Path=/"})
                return
        self._reply(401, {"error": "invalid credentials"})

    def do_GET(self):
        if self.path == "/order/1" and self.headers.get("X-Token") == "tok-u1":
            self._reply(200, {"id": "1", "note": "card:9999-8888"})
            return
        self._reply(401, {"error": "unauthorized"})


def test_auth_session_login_probe_and_replay():
    """登录（JSON 探测到 username 组合）→ token+cookie 提取 → authed_get 带 X-Token 重放。"""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MiniAuthHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        async def _scenario():
            sess = await AuthSession.login(f"{base}/login", "u1", "p1")
            assert sess is not None and sess.authed, "登录探测失败"
            assert sess.token == "tok-u1"
            assert sess.token_field == "token"
            assert sess.identity == "u1"
            assert sess.cookies.get("sess") == "cookie-u1"
            replay = sess.replay_headers()
            assert replay.get("X-Token") == "tok-u1"
            res = await sess.authed_get(f"{base}/order/1")
            await sess.aclose()
            return res

        res = asyncio.run(_scenario())
        assert res is not None, "authed_get 失败（凭据重放未生效）"
        status, text, _headers = res
        assert status == 200
        assert "card:9999-8888" in text
    finally:
        srv.shutdown()
        srv.server_close()


# ============================================================
# ⑤ 注册守卫
# ============================================================
def test_engine_registry_contains_authz_idor():
    """守卫：authz_idor 必须被自动发现机制真实注册（scan+check 能力齐）。"""
    engines = get_all_engines()
    names = {str(getattr(e, "name", "")) for e in engines}
    assert "authz_idor" in names, "authz_idor 未进注册表（check 占位缺失或注册失败）"
    eng = next(e for e in engines if getattr(e, "name", "") == "authz_idor")
    has_scan, has_check = engine_capability(eng)
    assert has_scan, "authz_idor 必须暴露 scan 能力"
    assert has_check, "scan 型引擎也必须显式实现 check 占位（BaseEngine.check 是抽象方法）"


# ============================================================
# ⑥⑦ 8090 E2E（不可达 ⇒ skip）+ 负向
# ============================================================
def _lab_alive() -> bool:
    try:
        with urllib.request.urlopen(LAB + "/__baseline__", timeout=5) as resp:
            return resp.status == 200
    except Exception:  # noqa: BLE001
        return False


def test_engine_e2e_authz_idor_high_on_lab():
    """E2E：引擎直跑 lab ⇒ FINDINGS≥1 且 High，evidence 带双方响应对比。"""
    if not _lab_alive():
        pytest.skip("lab 8090 不可达（/__baseline__ 探测失败），E2E 跳过")

    async def _scenario():
        eng = AuthzIDOREngine()
        return await eng.scan(LAB + "/api/order/alice-101", None)

    findings = asyncio.run(_scenario())
    assert len(findings) >= 1, f"expect ≥1 finding, got: {findings!r}"
    highs = [f for f in findings if str(f.get("severity", "")).lower() == "high"]
    assert len(highs) >= 1, f"expect ≥1 High, got: {findings!r}"
    f = highs[0]
    assert "IDOR" in str(f.get("type", "")) and "越权" in str(f.get("type", ""))
    ev = str(f.get("evidence", ""))
    assert "card:4111-1111" in ev, f"evidence 缺敏感标记对比: {ev!r}"
    assert "alice" in ev and "bob" in ev, "evidence 缺双方身份对比"


def test_lab_no_credentials_401_no_finding():
    """负向：无 sid 访问 ⇒ 401；判据对 401 恒 False ⇒ 不产 finding（报了=误报）。"""
    if not _lab_alive():
        pytest.skip("lab 8090 不可达，负向用例跳过")
    try:
        with urllib.request.urlopen(LAB + "/api/order/alice-101", timeout=5) as resp:
            status, text = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            text = exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            text = ""
    assert status == 401, f"无 sid 应 401, got {status}"
    assert judge_idor(200, _OWNER_JSON, status, text) is False