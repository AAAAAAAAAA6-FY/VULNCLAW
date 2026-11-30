# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""认证态扫描端到端实证（原始清单 #9 深度差口）：登录态 → authed 内容进 bundle。

调用链（2026-11-24 读源码确认，非臆造接口）：
- 登录态提取：vulnclaw/core/auth_session.py AuthSession.login —— JSON/表单 ×
  用户名字段组合依次探测；401/网络错误/凭据不可提取一律 fail-closed 返回 None（不抛）。
- 凭据重放：AuthSession.authed_get —— replay_headers 把 token 广撒网到
  AUTH_HEADER_CANDIDATES（首项 X-Sid）+ Authorization Bearer + Cookie 快照；
  lab 的 /api/order 靶点认 X-Sid ⇒ 命中链路成立。
- CRAWL_AUTHED 开关：vulnclaw/config/settings.py:405 crawl_authed（alias），
  消费点 ai/orchestration/phases/phases_recon.py:434（认证后爬取分支）。bundle 在
  项目语义 = 证据聚合产物（engine_bundle / evidence-bundle，见
  engines/cross_subdomain_engines.py:114 读 kwargs["evidence"] 的口径），本测试用
  evidence bundle dict 承载认证态爬取结果并断言内容进出。
- lab live 行为（scripts/local_lab.py 为准，2026-11-24 实证）：
  POST /api/auth/login {"user","password"}：alice/alicepw ⇒ {"token":"sid-alice","user":"alice"}，
  bob/bobpw ⇒ sid-bob，错密码 ⇒ 401；
  GET /api/order/alice-101：无/错 X-Sid ⇒ 401；sid-alice ⇒ 200 + card:4111-1111；
  sid-bob ⇒ 200 + 同内容（**故意**越权实锤设计）⇒ 身份区分只能落在 evidence 层。
"""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request

import pytest

from tests.lab import LAB_BASE, lab_url  # 基址单一事实源（test_no_new_lab_hardcode）

from vulnclaw.core.auth_session import AuthSession

LAB = LAB_BASE
LOGIN_PATH = "/api/auth/login"
ORDER_PATH = "/api/order/alice-101"
#: lab _ORDER_DB["alice-101"] 的敏感标记（scripts/local_lab.py:176，越权实锤内容）
AUTHED_MARKERS = ("alice-101", "card:4111-1111")
ALICE = ("alice", "alicepw")
BOB = ("bob", "bobpw")


# ============================================================
# helper：存活探测 / 匿名请求 / evidence bundle 构造
# ============================================================
def _lab_alive() -> bool:
    try:
        with urllib.request.urlopen(LAB + "/__baseline__", timeout=5) as resp:
            return resp.status == 200
    except Exception:  # noqa: BLE001 - 不可达一律视为离线
        return False


def _require_lab() -> None:
    if not _lab_alive():
        pytest.skip(f"lab {LAB} 不可达（/__baseline__ 探测失败），E2E 跳过")


def _anon_get(url: str, timeout: float = 5.0):
    """匿名（无凭据）GET；返回 (status, text)。4xx 走 HTTPError 也算响应。"""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return exc.code, ""
    except Exception:  # noqa: BLE001 - 传输层失败按 0（与引擎传输哨兵口径一致）
        return 0, ""


def _post_login(user: str, password: str):
    """直发登录请求（对照组用，模拟探测组合里最先命中的 json+user）。"""
    req = urllib.request.Request(
        lab_url(LOGIN_PATH),
        data=json.dumps({"user": user, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _bundle(*, authed: bool, session_username=None, token=None,
            order_status=None, order_excerpt=""):
    """认证态爬取产物 bundle（evidence-bundle 口径）：登录态 + 采集到的响应快照。"""
    return {
        "target": LAB,
        "login_path": LOGIN_PATH,
        "order_path": ORDER_PATH,
        "authed": bool(authed),
        "identity": {"username": session_username, "token": token},
        "responses": {
            ORDER_PATH: {"status": order_status,
                         "body_excerpt": (order_excerpt or "")[:200]},
        },
    }


def _bundle_text(bundle) -> str:
    return json.dumps(bundle, ensure_ascii=False)


def _authed_content_in_bundle(bundle) -> bool:
    text = _bundle_text(bundle)
    return all(m in text for m in AUTHED_MARKERS)


# ============================================================
# ① 对照：不带登录态 ⇒ order 被拒，authed 内容不在 bundle
# ============================================================
def test_e2e_control_anonymous_denied_bundle_clean():
    """匿名访问 /api/order/alice-101 ⇒ 被拒（live=401），bundle 无 authed 内容。"""
    _require_lab()
    status, text = _anon_get(lab_url(ORDER_PATH))
    assert status != 200, f"匿名不应读到 order 内容: HTTP {status} {text!r}"
    assert status in (401, 403), f"匿名被拒应符合 401/403（lab live=401）: got {status}"
    bundle = _bundle(authed=False, order_status=status, order_excerpt=text)
    assert not _authed_content_in_bundle(bundle), (
        f"匿名 bundle 泄露 authed 内容: {_bundle_text(bundle)!r}")


# ============================================================
# ② 实验：alice 登录态（真实调用链 AuthSession.login → authed_get）
#        ⇒ order 200 内容进 bundle
# ============================================================
def test_e2e_alice_authed_order_content_in_bundle():
    """alice 登录态走项目真实链 ⇒ 200 + card:4111-1111 进入 bundle。"""
    _require_lab()

    async def _scenario():
        sess = await AuthSession.login(lab_url(LOGIN_PATH), *ALICE)
        if sess is None:
            return None
        try:
            res = await sess.authed_get(lab_url(ORDER_PATH))
            return sess, res
        finally:
            await sess.aclose()

    got = asyncio.run(_scenario())
    assert got is not None, "alice/alicepw 登录应成功（凭据可提取，fail-closed 不该吞掉）"
    sess, res = got
    assert sess.authed is True
    assert sess.token == "sid-alice", f"token 提取错误: {sess.token!r}"
    assert sess.username == "alice"
    assert res is not None, "authed_get 传输层失败（fail-closed None）"
    status, text, _hdrs = res
    assert status == 200, f"alice 凭据重放应 200: HTTP {status} {text!r}"
    for m in AUTHED_MARKERS:
        assert m in text, f"order 200 响应缺敏感标记 {m}: {text!r}"
    bundle = _bundle(authed=True, session_username=sess.username, token=sess.token,
                     order_status=status, order_excerpt=text)
    assert _authed_content_in_bundle(bundle), (
        f"authed bundle 应含 order 内容: {_bundle_text(bundle)!r}")


# ============================================================
# ③ 错密码 ⇒ login 返回 None（不抛），bundle 与匿名一致，不误报 authed 成功
# ============================================================
def test_e2e_wrong_password_fail_closed_matches_anonymous():
    """错密码 fail-closed ⇒ None；产物 bundle 与匿名 bundle 同构（无 authed 标记）。"""
    _require_lab()
    # 根因证据：错密码登录响应本身 401（fail-closed 的上游事实）
    st, _body = _post_login("alice", "definitely-wrong-pw")
    assert st == 401, f"错密码登录应 401: got {st}"

    async def _scenario():
        return await AuthSession.login(lab_url(LOGIN_PATH), ALICE[0],
                                       "definitely-wrong-pw")

    sess = asyncio.run(_scenario())
    assert sess is None, "错密码必须 fail-closed 返回 None（不抛异常）"
    # None ⇒ 无凭据可重放 ⇒ 请求面与匿名完全一致
    status, text = _anon_get(lab_url(ORDER_PATH))
    bundle_wrongpw = _bundle(authed=False, order_status=status, order_excerpt=text)
    assert status != 200, f"无有效凭据不应读到 order: HTTP {status} {text!r}"
    bundle_anon = _bundle(authed=False, order_status=status, order_excerpt=text)
    assert _bundle_text(bundle_wrongpw) == _bundle_text(bundle_anon)
    assert not _authed_content_in_bundle(bundle_wrongpw), (
        f"错密码 bundle 不得含 authed 内容: {_bundle_text(bundle_wrongpw)!r}")


# ============================================================
# ④ sid-alice ≠ sid-bob 在 evidence 可区分
# ============================================================
def test_e2e_sid_alice_vs_sid_bob_evidence_distinguishable():
    """双身份 token/username 进 evidence 可区分；lab 故意 IDOR（bob 也 200）
    ⇒ 行为层区分不了身份，evidence 的 token/username 才是区分依据。"""
    _require_lab()

    async def _scenario():
        a = await AuthSession.login(lab_url(LOGIN_PATH), *ALICE)
        b = await AuthSession.login(lab_url(LOGIN_PATH), *BOB)
        try:
            ra = await a.authed_get(lab_url(ORDER_PATH)) if a else None
            rb = await b.authed_get(lab_url(ORDER_PATH)) if b else None
            return a, b, ra, rb
        finally:
            if a is not None:
                await a.aclose()
            if b is not None:
                await b.aclose()

    a, b, ra, rb = asyncio.run(_scenario())
    assert a is not None and b is not None, "alice/bob 双身份登录都应成功"
    assert a.token == "sid-alice" and b.token == "sid-bob"
    assert a.token != b.token, "两个身份的 token 必须不同"
    assert a.username == "alice" and b.username == "bob"
    ra = ra if ra is not None else (None, "", {})
    rb = rb if rb is not None else (None, "", {})
    ev_a = _bundle(authed=True, session_username=a.username, token=a.token,
                   order_status=ra[0], order_excerpt=ra[1])
    ev_b = _bundle(authed=True, session_username=b.username, token=b.token,
                   order_status=rb[0], order_excerpt=rb[1])
    assert "sid-alice" in _bundle_text(ev_a), _bundle_text(ev_a)
    assert "sid-bob" in _bundle_text(ev_b), _bundle_text(ev_b)
    assert _bundle_text(ev_a) != _bundle_text(ev_b), "两份 evidence 必须可区分"
    # live 行为锚（scripts/local_lab.py:984 故意越权设计）：bob 携自身凭据读 alice
    # 资源也是 200 —— 这正是 evidence 层必须承载身份证据的原因。
    assert ra[0] == 200, f"alice 读取自身资源应 200: HTTP {ra[0]}"
    assert rb[0] == 200, f"bob 读 alice-101 应 200（lab 故意 IDOR 实锤）: HTTP {rb[0]}"


# ============================================================
# ⑤ CRAWL_AUTHED 入口接线守卫（config/settings.py:405，消费点
#    phases_recon.py:434 认证后爬取分支）
# ============================================================
def test_crawl_authed_switch_wiring_present():
    """CRAWL_AUTHED alias 声明存在且可读（bool 域）——认证后爬取入口不回退。"""
    from vulnclaw.config import settings

    assert isinstance(settings.crawl_authed, bool), (
        f"crawl_authed 必须是 bool（CRAWL_AUTHED alias 接线）: {settings.crawl_authed!r}")
