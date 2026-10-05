# -*- coding: utf-8 -*-
"""老手线（veteran_digest）真机端到端回归：本地 HTTP 靶 + 真实代码路径，不 mock。

守卫的四件事（对应 2026-09-25 真机验证）：
  1. 语义请求清单：自身 UA / 静态资源必须被剔除；
  2. 假设卡生成：三类卡（authz/idor/redirect）+ 上限；
  3. 通用差分执行器：登录态 vs **真匿名**——回归守卫，曾因 `session=None` 复用共享
     会话（带登录 Cookie）导致两侧恒等、老手线恒 0 候选；redirect 卡曾因未关跟随
     重定向导致 3xx 丢失、恒不命中；
  4. mine_params 止损：连续 3 词响应与基线相同即停发剩余词。

本地靶按「请求是否带 Cookie」返回不同内容，从而真实区分登录态与匿名。
"""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnclaw.config.settings import settings

REQ_LOG: list = []


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: str, loc: str = "") -> None:
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802 - http.server 约定
        cookie = self.headers.get("Cookie") or ""
        REQ_LOG.append((self.path, bool(cookie)))
        path = self.path.split("?")[0]
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        if path.startswith("/flat"):
            # 任何参数都返回同一响应 ⇒ 触发止损
            self._send(200, "FLAT-SAME-BODY" + "x" * 300)
        elif path.startswith("/pub"):
            # 登录态与匿名内容一致 ⇒ 公开资源 ⇒ 非洞
            self._send(200, "PUBLIC-CONTENT")
        elif path.startswith("/account/"):
            oid = path.split("/")[-1]
            self._send(200, f"SECRET-ACCOUNT {oid}" if cookie else "PUBLIC-CONTENT")
        elif path.startswith("/order/"):
            oid = path.split("/")[-1]
            self._send(200, f"order {oid} SECRET owner" if cookie else f"order {oid} public view")
        elif path.startswith("/redirect"):
            val = ""
            for part in query.split("&"):
                if part.startswith("url="):
                    val = part[4:]
            self._send(302, "redirecting", loc=val or "/")
        else:
            # 各不存在路径互不相同 ⇒ 不会被判成 catch-all 兜底壳
            self._send(404, "NOT-FOUND-UNIQUE-" + path)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture(scope="module")
def local_target():
    """起一个本地 HTTP 靶，返回 (base_url, REQ_LOG)。"""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old_scope = settings.allowed_scope
    settings.allowed_scope = []          # 本机靶不入白名单会被 scope 门拦掉
    try:
        yield f"http://localhost:{port}", REQ_LOG
    finally:
        settings.allowed_scope = old_scope
        srv.shutdown()


@pytest.fixture(autouse=True)
def _fresh_shared_session():
    """每个用例独立事件循环 ⇒ 共享会话必须重建，否则 asyncio.run 复用到死循环上的 session。"""
    from vulnclaw.core import utils as _u

    def _reset() -> None:
        sess = getattr(_u, "_SHARED_SESSION", None)
        if sess is not None and not sess.closed:
            try:
                asyncio.run(sess.close())
            except Exception:  # noqa: BLE001 - 清理失败不阻断用例
                pass
        _u._SHARED_SESSION = None

    _reset()
    yield
    _reset()


# ---------------------------------------------------------------- 1 语义请求清单
def test_digest_filters_own_ua_and_static(local_target, tmp_path):
    from vulnclaw.core.veteran_digest import load_bridge_history

    own_ua = str(getattr(settings, "user_agent", "") or "")
    sample = [
        {"url": "http://t.example/pub?a=1", "method": "GET",
         "request_headers": {"user-agent": own_ua, "cookie": "s=1"}},      # 自身流量→剔
        {"url": "http://t.example/app.js", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},            # 静态→剔
        {"url": "http://t.example/admin/panel", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real", "cookie": "s=1"}},
        {"url": "http://t.example/order/12345", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
        {"url": "http://t.example/go?url=http://x", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
    ]
    p = tmp_path / "history.jsonl"
    p.write_text("\n".join(json.dumps(s, ensure_ascii=False) for s in sample),
                 encoding="utf-8")

    kept = load_bridge_history(path=str(p))
    kept_paths = sorted(k["url"].split("t.example")[-1] for k in kept)
    assert kept_paths == ["/admin/panel", "/go?url=http://x", "/order/12345"], kept_paths


def test_digest_semantic_classification(local_target, tmp_path):
    from vulnclaw.core.veteran_digest import digest_requests, load_bridge_history

    sample = [
        {"url": "http://t.example/admin/panel", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
        {"url": "http://t.example/order/12345", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
        {"url": "http://t.example/go?url=http://x", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
    ]
    p = tmp_path / "h2.jsonl"
    p.write_text("\n".join(json.dumps(s, ensure_ascii=False) for s in sample),
                 encoding="utf-8")
    digest = digest_requests(load_bridge_history(path=str(p)))
    by_path = {d["path"]: d for d in digest}
    assert by_path["/admin/panel"]["private_path"] is True
    assert by_path["/order/12345"]["path_ids"] == ["12345"]
    assert by_path["/go"]["controllable"] == ["url"]


# ---------------------------------------------------------------- 2 假设卡
def test_build_cards_kinds_and_cap(local_target, tmp_path):
    from vulnclaw.core.veteran_digest import build_cards, digest_requests, load_bridge_history

    sample = [
        {"url": "http://t.example/admin/panel", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
        {"url": "http://t.example/order/12345", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
        {"url": "http://t.example/go?url=http://x", "method": "GET",
         "request_headers": {"user-agent": "Mozilla/5.0 Real"}},
    ]
    p = tmp_path / "h3.jsonl"
    p.write_text("\n".join(json.dumps(s, ensure_ascii=False) for s in sample),
                 encoding="utf-8")
    digest = digest_requests(load_bridge_history(path=str(p)))
    cards = build_cards(digest)
    kinds = {c["kind"] for c in cards}
    assert {"authz", "idor", "redirect"} <= kinds, kinds
    assert len(cards) <= 30
    assert len(build_cards(digest, max_cards=2)) <= 2      # 上限生效


# ---------------------------------------------------------------- 3 差分执行器
def test_execute_card_differential(local_target):
    from vulnclaw.core.veteran_digest import execute_card
    from vulnclaw.core.utils import get_shared_session

    target, log = local_target

    def card(kind, path, variable, path_id=""):
        return {"kind": kind, "method": "GET", "url": target + path,
                "variable": variable, "private_path": True, "path_id": path_id,
                "id_hint_word": "", "only_with_auth": True}

    async def run():
        sess = await get_shared_session(target)
        sess.headers["Cookie"] = "boxsessid=REALCOOKIE123"   # 登录态标识
        try:
            got = {}
            for name, c in (
                ("public_same", card("authz", "/pub", "session:anonymous")),
                ("authz_diff", card("authz", "/account/12345", "session:anonymous")),
                ("idor_diff", card("idor", "/order/999", "path:999", path_id="999")),
                ("redirect_canary", card("redirect", "/redirect", "query:url")),
            ):
                log.clear()
                r = await execute_card(c, target)
                got[name] = (r.get("kind") if r else None,
                             [bool(ck) for _, ck in log])
            return got
        finally:
            if not sess.closed:
                await sess.close()

    got = asyncio.run(run())

    # 公开资源：登录态与匿名同内容 ⇒ 非洞（不得因修了匿名侧而误报）
    assert got["public_same"][0] is None, got["public_same"]
    # 匿名侧必须真的不带 Cookie（守卫 session=None 复用共享会话的回归）
    assert got["public_same"][1] == [True, False], got["public_same"]
    assert got["authz_diff"][0] == "authz", got["authz_diff"]
    assert got["authz_diff"][1] == [True, False], got["authz_diff"]
    assert got["idor_diff"][0] == "idor", got["idor_diff"]
    # redirect 曾被跟随重定向吃掉 3xx ⇒ 守卫 allow_redirects=False
    assert got["redirect_canary"][0] == "redirect", got["redirect_canary"]


# ---------------------------------------------------------------- 4 止损
def test_mine_params_stop_loss(local_target):
    from vulnclaw.modules.recon import mine_params

    target, log = local_target
    words = [f"w{i}" for i in range(120)]
    log.clear()
    asyncio.run(mine_params(target + "/flat", wordlist=words, max_params=120))
    sent = [p for p, _ in log if p.startswith("/flat")]
    # 发了请求（否则说明 HTTP 根本没打通，是假通过）+ 远少于 120（止损生效）
    assert 0 < len(sent) <= 20, f"止损未生效或 HTTP 未打通：发了 {len(sent)} 次 / 词表 {len(words)}"
