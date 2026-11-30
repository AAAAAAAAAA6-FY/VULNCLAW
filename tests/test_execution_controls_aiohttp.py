# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""执行控制平面在 **aiohttp 主链路 / requests 同步出口 / impersonate 通道** 上的接线守卫
—— 2026-10-16（子代理 E）。

存在理由
--------
上一轮（子代理 D）把两道执行控制闸（全局急停 kill switch、单目标请求预算）接到了
**httpx/HTTP-2 出站收口**（`core/http_client.py:638-641`）。但 D 如实报告的缺口是：

  * `core/utils.py::_http_request`（aiohttp 主链路）**只有预算**（:2221），**没有急停**；
  * `core/impersonate.py::impersonate_request@@ 只接了 egress/ssrf，**急停与预算都没有**；
  * `sync_get/sync_post` **自己**用 `requests` 发请求（不是 `asyncio.run(async_get)` 薄封装）
    ⇒ 同样两道闸全缺。

本文件把"任何引擎/工具/载荷的请求都必须过闸"这句话钉在**真跑**上：用 `http.server` 起
本地 HTTP 服务端，用**真实的** `utils.async_get / sync_get / impersonate_request` 打它，
断言的不是"函数被调用了"，而是**服务端新增命中数 = 0**（证明请求真的没发出去）。

覆盖：
  A 默认配置零行为变化（急停关、预算 0 ⇒ 不拦、不计数、不写默认台账）
  B 急停：无哨兵放行 / 运行中创建哨兵 ⇒ 拦且服务端零新增命中 / 删哨兵恢复
  C 预算：=2 ⇒ 第 3 个被拦，服务端只收到 2 次
  D 急停不消耗预算
  E 同步出口（sync_get/sync_post）同样过闸
  F impersonate 通道同样过闸（并证明与 utils **共用同一计数器**）
  G 静态接线守卫（顺序契约：kill -> scope/egress/ssrf -> budget -> 发送）

诚实边界（未验证项，见交付报告）
  * 本机 `curl_cffi` **未安装** ⇒ `impersonate_request` 在真实环境下于
    `if sess is None: return None` 处就返回（闸门在它**之后**）⇒ F 组用"桩会话 + 真实闸门"
    验证：闸门是真的、请求确实没下发，但**没有**验证 curl_cffi 真实传输路径。
"""
import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import ast as _ast

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core import http_client as HC  # noqa: E402
from vulnclaw.core import impersonate as IMP  # noqa: E402
from vulnclaw.core import policy_ledger as PL  # noqa: E402
from vulnclaw.core import utils as U  # noqa: E402
from vulnclaw.core.settings import settings as _settings  # noqa: E402

KILL_PREFIX = "[REQUEST-KILLSWITCH]"
BUDGET_PREFIX = "[REQUEST-BUDGET]"


# ============================================================ 本地真服务端

class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        with self.server.lock:                      # type: ignore[attr-defined]
            self.server.hits += 1                   # type: ignore[attr-defined]
            self.server.paths.append(self.path)     # type: ignore[attr-defined]
        body = b"alive"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond

    def log_message(self, *args):                   # 静音（避免 pytest 捕获噪声）
        pass


@pytest.fixture()
def lab():
    """真实本地 HTTP 服务端（线程内 serve_forever），返回 (base_url, hits 列表)。"""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.lock = threading.Lock()                   # type: ignore[attr-defined]
    httpd.hits = 0                                  # type: ignore[attr-defined]
    httpd.paths = []                                # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]
    try:
        yield base, httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _hits(httpd) -> int:
    with httpd.lock:
        return int(httpd.hits)


# ============================================================ 隔离夹具

@pytest.fixture()
def ledger(tmp_path):
    """隔离台账路径（**绝不**写默认的 _runtime_cache/audit/）。

    与下面的 autouse `_isolate` 指向同一个 tmp_path 文件（同一路径字符串 ⇒
    `PL.ledger_path` 的 patch 已覆盖它）。
    """
    return tmp_path / "policy_ledger.jsonl"


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """每个用例：台账落 tmp_path、预算关、egress/ssrf 关、代理关、急停缓存干净。

    并在用例边界核对**默认台账路径未被写入**（本仓红线：测试不得污染
    _runtime_cache/audit/）。
    """
    ledger_file = tmp_path / "policy_ledger.jsonl"
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: ledger_file)
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    monkeypatch.setattr(_settings, "kill_switch_file", "")
    monkeypatch.setattr(_settings, "egress_allowlist", "")
    monkeypatch.setattr(_settings, "ssrf_guard", "0")
    monkeypatch.setattr(_settings, "allowed_scope", "")
    monkeypatch.setattr(_settings, "proxy", None)
    monkeypatch.setattr(U, "_pool_active_proxy", lambda: None)
    monkeypatch.setattr(HC, "_KILL_SWITCH_TTL_S", 0)   # 每次真 stat（去掉 1s 等待）
    HC.reset_kill_switch_cache()
    U.reset_http_budget()
    U.reset_http_breaker()
    yield ledger_file
    HC.reset_kill_switch_cache()
    U.reset_http_budget()
    U.reset_http_breaker()


def _rows(path: Path):
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


async def _aio_get(url: str):
    import aiohttp
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=90)) as session:
        return await U.async_get(url, session=session, no_retry=True)


def _get(url: str):
    return asyncio.run(_aio_get(url))


# ============================================================ A 默认零行为变化

def test_default_config_request_succeeds_and_server_hits_once(lab):
    """默认（无哨兵、预算 0）：真实 async_get 打通，服务端恰好收到 1 次。"""
    base, httpd = lab
    status, text, headers = _get(base + "/a")
    assert status == 200 and text == "alive"
    assert headers.get("Content-Type") == "text/plain"
    assert _hits(httpd) == 1
    # 既有行为（改动前就如此）：_http_request 的 _count_http_request 是**无条件**的
    # —— 预算=0 只是"不限制"，计数仍照记（供 http_budget_stats 诊断与自动分档用）。
    # 本断言锁住的就是这个"与改动前逐字节一致"的口径（对照探针见交付报告）。
    assert U.http_budget_stats() == {"127.0.0.1": 1}


def test_default_config_kill_helper_is_zero_cost(monkeypatch):
    """默认（kill_switch_file=""）⇒ 辅助闸门零 stat、零 import 返回 None。"""
    monkeypatch.setattr(_settings, "kill_switch_file", "")
    calls = []
    real_exists = HC.os.path.exists
    # 该窗口内只调用本辅助函数（不触网、不碰 aiohttp），故全局 patch 是安全的
    monkeypatch.setattr(HC.os.path, "exists", lambda p: (calls.append(p), real_exists(p))[1])
    assert U._kill_switch_block_reason("http://t.test/a") is None
    assert calls == [], "默认配置下不得有任何 stat 磁盘副作用"
    assert U._request_budget_block_reason("http://t.test/a") is None
    assert U.http_budget_stats() == {}


def test_never_writes_default_audit_ledger(tmp_path, monkeypatch, lab):
    """台账隔离红线：所有拦截都落 tmp_path，默认 audit 台账逐字节不变。"""
    base, httpd = lab
    default_ledger = ROOT / "_runtime_cache" / "audit" / "policy_ledger.jsonl"
    before = default_ledger.read_bytes() if default_ledger.exists() else None
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    sentinel.write_text("stop", encoding="utf-8")
    status, text, _ = _get(base + "/blocked")
    assert status == 0 and text.startswith(KILL_PREFIX)
    after = default_ledger.read_bytes() if default_ledger.exists() else None
    assert before == after, "默认 _runtime_cache/audit/ 台账被测试污染"


# ============================================================ B 急停（真跑）

def test_no_sentinel_request_passes(lab, tmp_path, monkeypatch):
    base, httpd = lab
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    assert HC.kill_switch_active() is False
    status, _, _ = _get(base + "/ok")
    assert status == 200
    assert _hits(httpd) == 1


def test_sentinel_created_mid_run_blocks_and_server_sees_zero_new_hits(lab, tmp_path, monkeypatch):
    """**核心用例**：运行中创建哨兵文件 ⇒ 后续请求被拦，且服务端**新增命中数 = 0**。

    证明的不是"函数返回了 0"，而是请求真的**没有发出去**（传输层发送次数为 0）。
    """
    base, httpd = lab
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()

    status, _, _ = _get(base + "/before")           # 运行中：此刻放行
    assert status == 200
    assert _hits(httpd) == 1

    sentinel.write_text("operator hit the switch", encoding="utf-8")   # 操作员中途 touch
    HC.reset_kill_switch_cache()                    # TTL=0 已设，这里显式失效更稳

    hits_before_block = _hits(httpd)
    for i in range(3):
        status, text, headers = _get(base + "/after%d" % i)
        assert status == 0, "急停生效后请求必须被拦（status=0 与既有短路同型）"
        assert text.startswith(KILL_PREFIX), text
        assert "操作员急停" in text and "KILL_SWITCH_FILE" in text
        assert headers == {}
    assert _hits(httpd) == hits_before_block, (
        "急停生效后服务端仍收到新请求 ⇒ 闸门接在发送之后（无效接线）")
    assert HC.kill_switch_active() is True


def test_sentinel_removed_resumes(lab, tmp_path, monkeypatch):
    """哨兵删除 ⇒ 恢复放行（急停可逆，不是一次性熔断）。

    本用例用的是 **TTL=0（每次真 stat）+ 显式 `HC.reset_kill_switch_cache()`** 两种手段，
    不是"等 1 秒"。
    """
    base, httpd = lab
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()

    sentinel.write_text("stop", encoding="utf-8")
    status, text, _ = _get(base + "/blocked")
    assert status == 0 and text.startswith(KILL_PREFIX)
    assert _hits(httpd) == 0

    sentinel.unlink()
    HC.reset_kill_switch_cache()
    status, _, _ = _get(base + "/resumed")
    assert status == 200
    assert _hits(httpd) == 1


def test_kill_switch_hit_writes_ledger_row(lab, tmp_path, monkeypatch, ledger):
    """急停命中必须**先落台账再拦**，kind="kill" / verdict="denied"（复用 D 的唯一实现）。"""
    base, httpd = lab
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    sentinel.write_text("stop", encoding="utf-8")

    status, text, _ = _get(base + "/x")
    assert status == 0 and text.startswith(KILL_PREFIX)
    rows = _rows(ledger)
    assert len(rows) == 1, "急停命中必须落一行台账，实为 %d" % len(rows)
    assert rows[0]["kind"] == "kill" and rows[0]["verdict"] == "denied"
    assert "急停" in rows[0]["reason"]
    assert PL.verify_ledger(path=ledger)[0] is True, "落账后链必须自洽"
    assert _hits(httpd) == 0


def test_ttl_caches_the_stat_on_the_aiohttp_path(lab, tmp_path, monkeypatch):
    """TTL 记忆化在 aiohttp 链路上同样生效（低开销依据；不是每请求一次 stat）。"""
    base, httpd = lab
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    monkeypatch.setattr(HC, "_KILL_SWITCH_TTL_S", 60.0)
    HC.reset_kill_switch_cache()
    calls = []
    real_exists = HC.os.path.exists
    monkeypatch.setattr(HC.os.path, "exists", lambda p: (calls.append(p), real_exists(p))[1])
    for i in range(5):
        status, _, _ = _get(base + "/t%d" % i)
        assert status == 200
    assert len(calls) == 1, "TTL 窗口内应只 stat 一次，实为 %d 次" % len(calls)


# ============================================================ C 预算（真跑）

def test_budget_two_blocks_third_and_server_sees_only_two(lab, monkeypatch):
    """预算=2 ⇒ 第 3 个请求被拦，服务端**只**收到 2 次（真没发出去）。"""
    base, httpd = lab
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 2)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()

    assert _get(base + "/1")[0] == 200
    assert _get(base + "/2")[0] == 200
    status, text, headers = _get(base + "/3")
    assert status == 0 and text.startswith(BUDGET_PREFIX), text
    assert "预算" in text
    assert headers == {}
    assert _hits(httpd) == 2, "超预算请求不得真的发出去"
    assert U.http_budget_stats() == {"127.0.0.1": 2}, "被拒的请求不得计入"


def test_budget_key_is_host_only_shared_with_httpx_counter(lab, monkeypatch):
    """预算与 httpx 收口**共用同一计数器**（core/utils._HTTP_REQ_COUNT），不新建第二套。"""
    base, httpd = lab
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 3)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()
    assert _get(base + "/a")[0] == 200
    assert U.http_budget_stats() == {"127.0.0.1": 1}
    # httpx 侧的执行点（D 的实现）看到的是同一份状态 ⇒ 直接打满
    HC.check_request_budget(base + "/b")
    HC.check_request_budget(base + "/c")
    assert U.http_budget_stats() == {"127.0.0.1": 3}
    status, text, _ = _get(base + "/d")
    assert status == 0 and text.startswith(BUDGET_PREFIX)
    assert _hits(httpd) == 1
    assert not hasattr(U, "_HTTP_REQ_COUNT_AIOHTTP"), "预算状态必须只有一份"


# ============================================================ D 急停不消耗预算

def test_kill_switch_blocked_request_does_not_consume_budget(lab, tmp_path, monkeypatch):
    """急停拦下的请求**不消耗**预算（急停排在最前，走不到 _count_http_request）。"""
    base, httpd = lab
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 5)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    sentinel.write_text("stop", encoding="utf-8")

    for i in range(3):
        status, text, _ = _get(base + "/k%d" % i)
        assert status == 0 and text.startswith(KILL_PREFIX)
    assert U.http_budget_stats() == {}, "被急停拦下的请求不得计入预算"
    assert _hits(httpd) == 0


# ============================================================ E 同步出口（T3）

def test_sync_get_is_not_a_thin_wrapper_and_passes_the_gates(lab, tmp_path, monkeypatch):
    """T3 结论：`sync_get/sync_post` **自己**用 requests 发请求（不是 asyncio.run 薄封装）
    ⇒ 必须单独接线。本用例真跑：过闸、命中、急停后服务端零新增命中。
    """
    base, httpd = lab
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()

    status, text, _ = U.sync_get(base + "/s1")
    assert status == 200 and text == "alive"
    assert _hits(httpd) == 1

    sentinel.write_text("stop", encoding="utf-8")
    HC.reset_kill_switch_cache()
    status, text, _ = U.sync_get(base + "/s2")
    assert status == 0 and text.startswith(KILL_PREFIX)
    assert _hits(httpd) == 1, "同步出口的急停未生效（请求仍发出去了）"


def test_sync_post_passes_the_gates_and_budget(lab, monkeypatch):
    base, httpd = lab
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 1)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()
    assert U.sync_post(base + "/p1", data={"a": "1"})[0] == 200
    status, text, _ = U.sync_post(base + "/p2", data={"a": "2"})
    assert status == 0 and text.startswith(BUDGET_PREFIX)
    assert _hits(httpd) == 1


def test_sync_get_default_config_unchanged(lab):
    """默认配置：同步出口行为不变（200 + 正文 + 头），且零计数。"""
    base, httpd = lab
    status, text, headers = U.sync_get(base + "/d")
    assert status == 200 and text == "alive"
    assert headers.get("Content-Type") == "text/plain"
    assert _hits(httpd) == 1
    assert U.http_budget_stats() == {}


# ============================================================ F impersonate 通道（T2）

class _StubSession:
    """桩传输层：只记录"是否被调用"，不触网。

    诚实边界：本机 **curl_cffi 未安装** ⇒ 真实 `AsyncSession` 不存在，且
    `impersonate_request` 在 `if sess is None: return None` 处早退（闸门在其后）
    ⇒ 无法真跑 curl_cffi 传输。这里把**传输**换成桩、**闸门保持真实**：
    断言闸门命中时 `session.request` 调用次数为 0（即请求确实没下发）。
    """

    def __init__(self):
        self.calls = []

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))

        class _Resp:
            status_code = 200
            text = "imp-alive"
            headers = {"Server": "stub"}

        return _Resp()


@pytest.fixture()
def imp_stub(monkeypatch):
    """把 impersonate 的会话来源换成桩（真实闸门 + 桩传输）。"""
    stub = _StubSession()

    async def _fake_session():
        return stub

    monkeypatch.setattr(IMP, "_session", _fake_session)
    monkeypatch.setattr(_settings, "http_impersonate_rotate", False)
    return stub


def test_impersonate_default_config_passes_and_dispatches(imp_stub):
    """默认配置：伪装通道正常放行并把请求交给传输层（零行为变化）。"""
    body = asyncio.run(IMP.impersonate_get("http://t.test/x"))
    assert body == (200, "imp-alive", {"Server": "stub"})
    assert len(imp_stub.calls) == 1
    assert U.http_budget_stats() == {}


def test_impersonate_kill_switch_blocks_and_dispatches_nothing(imp_stub, tmp_path, monkeypatch, ledger):
    """急停生效 ⇒ 返回 None（该函数既有契约）且传输层调用次数 = 0。"""
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    sentinel.write_text("stop", encoding="utf-8")

    assert asyncio.run(IMP.impersonate_get("http://t.test/x")) is None
    assert imp_stub.calls == [], "急停生效时请求仍被下发到传输层"
    rows = _rows(ledger)
    assert [r["kind"] for r in rows] == ["kill"]


def test_impersonate_budget_uses_the_same_counter(imp_stub, monkeypatch):
    """预算：与 aiohttp / httpx **共用同一计数器**（U._HTTP_REQ_COUNT）。"""
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 2)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()

    assert asyncio.run(IMP.impersonate_get("http://t.test/1")) is not None
    assert asyncio.run(IMP.impersonate_get("http://t.test/2")) is not None
    assert asyncio.run(IMP.impersonate_get("http://t.test/3")) is None
    assert len(imp_stub.calls) == 2, "超预算请求不得下发"
    assert U.http_budget_stats() == {"t.test": 2}, (
        "impersonate 通道的预算必须记在 core/utils 的既有计数器上（不是第二套）")


def test_impersonate_kill_switch_does_not_consume_budget(imp_stub, tmp_path, monkeypatch):
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 5)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    U.reset_http_budget()
    sentinel = tmp_path / "KILL_SWITCH"
    monkeypatch.setattr(_settings, "kill_switch_file", str(sentinel))
    HC.reset_kill_switch_cache()
    sentinel.write_text("stop", encoding="utf-8")
    for _ in range(3):
        assert asyncio.run(IMP.impersonate_get("http://t.test/x")) is None
    assert U.http_budget_stats() == {}
    assert imp_stub.calls == []


def test_curl_cffi_real_transport_smoke(monkeypatch, tmp_path):
    """真实传输冒烟（R12）：curl_cffi 可用 ⇒ impersonate 通道对本地真 HTTP 服务真跑。

    取代旧的「未安装边界钉」：边界翻转后的升级方式不是改断言，而是补真跑用例——
    本机起线程 HTTP 服务，真实 curl_cffi 会话发出 GET/POST，服务端回显校验 ⇒
    桩从此不能冒充真实验证。未安装 ⇒ skip（「没跑」绝不冒充「没问题」）。
    """
    if not IMP.CURL_CFFI_AVAILABLE:
        pytest.skip("curl_cffi 未安装 ⇒ 真实传输冒烟不可执行（如需覆盖请安装 curl_cffi）")
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    monkeypatch.setattr(_settings, "http_max_requests_per_target", 10)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    monkeypatch.setattr(_settings, "kill_switch_file", str(tmp_path / "NO_KILL_SWITCH"))
    HC.reset_kill_switch_cache()
    U.reset_http_budget()

    seen = {}

    class _H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = ("impersonate-ok " + self.path).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            seen["post_body"] = self.rfile.read(n).decode("utf-8", "replace")
            seen["post_ua"] = self.headers.get("User-Agent", "")
            body = b"post-ok"
            self.send_response(201)
            self.send_header("Content-Length", "7")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a, **k):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        pool = IMP.get_impersonate_pool()
        assert len(pool) > 0, "指纹池为空 ⇒ curl_cffi 会话构建失败（真实通道不可用）"
        res_get = asyncio.run(IMP.impersonate_request("GET", f"http://127.0.0.1:{port}/probe?x=1"))
        assert res_get is not None, "真实 curl_cffi 通道返回 None（会话构建失败或闸门误拦）"
        status, text, _headers = res_get
        assert status == 200 and "impersonate-ok /probe" in text, (status, text[:120])
        res_post = asyncio.run(IMP.impersonate_request("POST", f"http://127.0.0.1:{port}/submit", data="k=v"))
        assert res_post is not None and res_post[0] == 201, res_post
        assert seen.get("post_body") == "k=v", seen
        assert (seen.get("post_ua") or "").strip(), "真实通道应携带 UA（impersonate 指纹语义）"
    finally:
        srv.shutdown()
        srv.server_close()


# ============================================================ G 静态接线守卫

def _strip_comments(src: str) -> str:
    return "\n".join(x for x in src.splitlines() if not x.strip().startswith("#"))


def test_aiohttp_main_path_wires_kill_switch_first():
    """`utils._http_request` 必须接急停，且顺序 kill < egress < dedup < budget < count < 发送。

    ⚠️ 顺序判定必须**限定在 _http_request 函数体内**：这些 token（如
    `http_dedup_should_skip(`）在文件别处还有定义/注释，用全文 `str.index` 会拿到
    别处的位置 ⇒ 守卫恒红或恒绿（本项目已因此误判过多次）。
    """
    body = _strip_comments((ROOT / "src" / "vulnclaw" / "core" / "utils.py").read_text(encoding="utf-8"))
    start = body.index("async def _http_request(")
    end = body.index("\n\n\ndef ", start)
    seg = body[start:end]
    assert "_kill_switch_block_reason(url)" in seg, "急停必须被调用（不是只定义）"
    order = [
        "_kill_switch_block_reason(url)",
        "if settings.allowed_scope:",
        "_egress_ssrf_block_reason(url)",
        "http_dedup_should_skip(",
        "http_breaker_tripped(",
        "http_budget_exhausted(",
        "_count_http_request(url)",
        "await _global_rate_limit.acquire()",
    ]
    idx = [seg.index(tok) for tok in order]
    assert idx == sorted(idx), "顺序契约被破坏：%s" % list(zip(order, idx))
    # 三个前置短路必须都在**真正发送之前**
    send = seg.index("session.request(")
    assert max(idx) < send, "闸门必须在发送之前"


def test_sync_exits_wire_both_gates():
    src = (ROOT / "src" / "vulnclaw" / "core" / "utils.py").read_text(encoding="utf-8")
    tree_src = _strip_comments(src)
    for fn in ("def sync_get(", "def sync_post("):
        start = tree_src.index(fn)
        end = tree_src.index("\n\n\ndef ", start)
        seg = tree_src[start:end]
        assert "_kill_switch_block_reason(url)" in seg, "%s 缺急停" % fn
        assert "_request_budget_block_reason(url)" in seg, "%s 缺预算" % fn
        assert seg.index("_kill_switch_block_reason(url)") < seg.index("_egress_ssrf_block_reason(url)")
        assert seg.index("_egress_ssrf_block_reason(url)") < seg.index("_request_budget_block_reason(url)")
        assert seg.index("_request_budget_block_reason(url)") < seg.index("requests.")


def test_impersonate_wires_both_gates_in_order():
    src = (ROOT / "src" / "vulnclaw" / "core" / "impersonate.py").read_text(encoding="utf-8")
    body = _strip_comments(src)
    order = [
        "check_kill_switch(url)",
        "check_egress(url)",
        "check_ssrf(url)",
        "check_request_budget(url)",
        "await sess.request(",
    ]
    idx = [body.index(tok) for tok in order]
    assert idx == sorted(idx), "顺序契约被破坏：%s" % list(zip(order, idx))


def test_helpers_delegate_to_the_single_http_client_implementation():
    """绝不新建第二套判定/缓存/落账：辅助闸门只 import 并调用 http_client 的既有实现。"""
    src = (ROOT / "src" / "vulnclaw" / "core" / "utils.py").read_text(encoding="utf-8")
    tree_src = _strip_comments(src)
    for fn in ("def _kill_switch_block_reason(", "def _request_budget_block_reason("):
        start = tree_src.index(fn)
        end = tree_src.index("\n\n\ndef ", start)
        seg = tree_src[start:end]
        assert "from vulnclaw.core.http_client import" in seg, "%s 必须复用 http_client" % fn
    assert "_kill_cache" not in tree_src, "不得在本模块再建一份急停缓存"


class TestDedupEvidenceWhitelist:
    """2026-10-18 P0：dedup 不得吞参数化证据请求。

    病灶：http_dedup_should_skip 原实现「查+写」一体，且不区分请求语义 ⇒
    ① 失败请求也登记，一次网络抖动废掉整个 TTL；
    ② 带 query/body 的证据请求（反射 gate、三变差分、payload 对照）被换成
       status=0 哨兵串 ⇒ check() 在 L0 门禁处 0.0s 返回 None ⇒ 整类漏报。
    修复：check/mark 拆分 + 白名单制（只有无 query 且无 body 的 GET 参与去重）。
    """

    def _src(self):
        p = ROOT / "src" / "vulnclaw" / "core" / "utils.py"
        return _ast.parse(p.read_text(encoding="utf-8")), p.read_text(encoding="utf-8")

    def test_should_skip_is_read_only_and_mark_is_separate(self):
        tree, src = self._src()
        fns = [n for n in _ast.walk(tree) if isinstance(n, _ast.FunctionDef) and n.name == "http_dedup_should_skip"]
        assert fns, "http_dedup_should_skip 必须存在"
        seg = _ast.get_source_segment(src, fns[0]) or ""
        assert "_DEDUP_SEEN[key] =" not in seg, "should_skip 不得写表（登记必须由 _dedup_mark 负责）"
        marks = [n for n in _ast.walk(tree) if isinstance(n, _ast.FunctionDef) and n.name == "_dedup_mark"]
        assert marks, "必须存在 _dedup_mark（只在真实拿到响应后登记）"

    def test_mark_called_only_on_success_path(self):
        tree, src = self._src()
        req = [n for n in _ast.walk(tree) if isinstance(n, _ast.AsyncFunctionDef) and n.name == "_http_request"]
        assert req, "_http_request 必须存在"
        seg = _ast.get_source_segment(src, req[0]) or ""
        assert "_dedup_mark(" in seg, "_http_request 必须调用 _dedup_mark（否则失败也登记）"

    def test_evidence_requests_are_exempt(self):
        tree, src = self._src()
        fns = [n for n in _ast.walk(tree) if isinstance(n, _ast.FunctionDef) and n.name == "http_dedup_should_skip"]
        seg = _ast.get_source_segment(src, fns[0]) or ""
        # 白名单制：非 GET 不跳过；GET 但带 query 或 body 不跳过
        assert "!= 'GET'" in seg or '!= "GET"' in seg, "非 GET 必须豁免"
        assert "urlsplit" in seg, "必须解析 query 判定证据请求"
        assert "return False" in seg, "必须存在豁免返回"

    def test_dedup_whitelist_real_behavior(self, lab, monkeypatch):
        from vulnclaw.core.settings import settings as _s
        monkeypatch.setattr(_s, 'http_dedup_enabled', True, raising=True)
        monkeypatch.setattr(_s, 'http_dedup_ttl_s', 600, raising=True)
        """端到端：同一 URL 连发两次，第 2 次必须真发（不被吞）。"""
        import asyncio
        from vulnclaw.core.utils import async_get
        base_url, _hits = lab
        url = base_url + "/xss?q=probe_guard_1"
        # 必须在同一个事件循环内连发：async_get 的 ClientSession 是跨调用缓存的，
        # 两次 asyncio.run 各自新建/销毁 loop ⇒ 第二次报 "Event loop is closed"
        # （与本守卫想验证的 dedup 语义无关，属测试方法缺陷）。
        async def _twice():
            return await async_get(url, no_retry=True), await async_get(url, no_retry=True)
        (st1, t1, _h1), (st2, t2, _h2) = asyncio.run(_twice())
        assert st1 == 200 and st2 == 200, "证据请求第二次必须真发（哨兵吞请求即漏报）"
        assert not t2.startswith("[REQUEST-"), "不得返回哨兵串"
