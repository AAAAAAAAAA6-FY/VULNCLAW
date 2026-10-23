# -*- coding: utf-8 -*-
"""E5.1 scope 硬约束单测：域名/CIDR/IP 白名单矩阵 + event_hooks 拦截链路。

另含方案 B（HTTP 请求/响应归档）单测：默认关零行为变更、候选优先、敏感头脱敏、
body 截断、归档异常静默。
"""
import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest

from vulnclaw.core import http_client
from vulnclaw.core import utils as core_utils
from vulnclaw.core.http_client import (
    ScopeGuardError,
    url_in_scope,
    _scope_guard,
)

DOMAIN = ["example.com"]
CIDR = ["10.0.0.0/8"]
MIXED = ["example.com", "10.0.0.0/8", "192.168.1.5"]


class TestUrlInScope:
    def test_empty_scope_allows_all(self):
        assert url_in_scope("http://evil.com/x", []) is True

    def test_exact_domain(self):
        assert url_in_scope("http://example.com/x", DOMAIN) is True
        assert url_in_scope("https://www.example.com/x", DOMAIN) is True

    def test_subdomain(self):
        assert url_in_scope("https://a.b.example.com/x", DOMAIN) is True

    def test_suffix_spoof_rejected(self):
        assert url_in_scope("https://evil-example.com/x", DOMAIN) is False
        assert url_in_scope("https://notexample.com/x", DOMAIN) is False

    def test_wildcard_entry(self):
        assert url_in_scope("https://deep.app.internal.example.com/x", ["*.example.com"]) is True
        assert url_in_scope("https://evil.com/x", ["*.example.com"]) is False

    def test_cidr_and_ip(self):
        assert url_in_scope("http://10.1.2.3/x", CIDR) is True
        assert url_in_scope("http://11.1.2.3/x", CIDR) is False
        assert url_in_scope("http://192.168.1.5/x", ["192.168.1.5"]) is True
        assert url_in_scope("http://192.168.1.6/x", ["192.168.1.5"]) is False

    def test_mixed_scope(self):
        assert url_in_scope("https://api.example.com/x", MIXED) is True
        assert url_in_scope("http://10.0.0.9/x", MIXED) is True
        assert url_in_scope("http://evil.net/x", MIXED) is False


class TestScopeEntryNormalization:
    """2026-09-19：白名单条目归一化——写协议/路径/大写/前导点都不再静默失效。"""

    def test_parse_scope_normalizes_entries(self, monkeypatch):
        monkeypatch.setattr(
            http_client.settings, "allowed_scope",
            " https://WWW.Example.com/ , 10.0.0.0/8 ,.foo.com, *.bar.com ",
        )
        assert http_client.parse_scope() == [
            "www.example.com", "10.0.0.0/8", "foo.com", "bar.com",
        ]

    def test_scheme_prefixed_entry_matches(self, monkeypatch):
        monkeypatch.setattr(http_client.settings, "allowed_scope", "https://www.example.com/")
        assert url_in_scope("https://www.example.com/x") is True
        assert url_in_scope("https://evil.com/x") is False

    def test_uppercase_host_url_matches(self, monkeypatch):
        monkeypatch.setattr(http_client.settings, "allowed_scope", "example.com")
        assert url_in_scope("https://WWW.Example.COM/x") is True


class TestNormalizeTargetUrl:
    """2026-09-19：`-t` 目标归一化——无论是否写前缀、写的是什么前缀都不得报错。"""

    @staticmethod
    def _n(raw):
        return core_utils.normalize_target_url(raw)

    def test_scheme_variants(self):
        assert self._n("pornbox.com") == "https://pornbox.com"
        assert self._n("http://pornbox.com") == "http://pornbox.com"
        assert self._n("HTTPS://WWW.Example.com") == "https://www.example.com"
        assert self._n("http:/host.com") == "http://host.com"
        assert self._n("http:host.com") == "http://host.com"
        assert self._n("//host.com") == "https://host.com"

    def test_wrong_scheme_coerced_to_default(self):
        assert self._n("ftp://host.com") == "https://host.com"
        assert self._n("httpx://host.com") == "https://host.com"

    def test_host_port_not_eaten_as_scheme(self):
        assert self._n("host.com:8080") == "https://host.com:8080"
        assert self._n("10.0.0.5:8080") == "https://10.0.0.5:8080"

    def test_wrapped_and_whitespace(self):
        assert self._n("  `https://a.com/x?Q=1`  ") == "https://a.com/x?Q=1"
        assert self._n("<https://a.com>") == "https://a.com"

    def test_path_case_preserved(self):
        assert self._n("example.com/Path/To?Q=AbC") == "https://example.com/Path/To?Q=AbC"

    def test_idempotent(self):
        once = self._n("FTP://WWW.Example.com/Path")
        assert self._n(once) == once

    def test_invalid_inputs_raise(self):
        for bad in ("", "   ", "`'", "https://", "https://host.com:abc"):
            with pytest.raises(ValueError):
                self._n(bad)


class TestScopeGuardHook:
    @staticmethod
    def _req(url):
        return SimpleNamespace(url=url)

    def test_guard_blocks_out_of_scope(self, monkeypatch):
        monkeypatch.setattr(http_client.settings, "allowed_scope", "example.com")
        with pytest.raises(ScopeGuardError):
            asyncio.run(_scope_guard(self._req("https://evil.net/x")))

    def test_guard_passes_in_scope(self, monkeypatch):
        monkeypatch.setattr(http_client.settings, "allowed_scope", "example.com")
        asyncio.run(_scope_guard(self._req("https://sub.example.com/x")))

    def test_guard_disabled_when_empty(self, monkeypatch):
        monkeypatch.setattr(http_client.settings, "allowed_scope", "")
        asyncio.run(_scope_guard(self._req("https://anything.example/x")))


class _ScopeRaisingClient:
    """假 httpx 会话：request() 抛 ScopeGuardError，模拟 event_hooks 在发送前拦截。"""

    def __init__(self, exc):
        self.exc = exc

    async def request(self, method, url, **kwargs):
        raise self.exc


class _ScopeFakeManager:
    def __init__(self, client):
        self._client = client

    async def get_client(self, url=None):
        return self._client


class TestHttp2ScopeInterceptIsObservable:
    """2026-10-13 补：HTTP/2 路径的越界拦截**必须与「请求真的失败」可区分**。

    背景：`_scope_guard`（:148-156）作为 `event_hooks.request` 挂在 httpx 客户端上
    （`_SessionManager.get_client` :372 接线），越界时抛 `ScopeGuardError`。而
    `_http2_request` 原先只有 `(EgressBlockError, SSRFGuardError)` 与 catch-all 两个
    except ⇒ `ScopeGuardError` 落进 catch-all 的 `logger.debug`，**debug 默认不输出**
    ⇒ 越界拦截在日志里等于不存在（本仓头号缺陷族「静默降级无痕迹」）。

    触发面主要是**重定向落点**：起始 URL 已过 `core.utils.async_get` 的越界检查，
    但 302 之后的新 URL 只由本路径的钩子拦 —— 那正是最该留痕的一次拦截。

    本条用**运行口径**（真跑 `_http2_request`）而不是源码口径：源码口径无法发现
    「改了分支但异常仍被前一个 except 先接住」这类失效。
    """

    def test_scope_guard_error_logs_warning_and_returns_none(self, monkeypatch, caplog):
        import logging

        monkeypatch.setattr(http_client, "HTTPX_AVAILABLE", True)
        monkeypatch.setattr(http_client, "_HTTPX_MISSING_WARNED", False)
        monkeypatch.setattr(
            http_client, "_session_manager",
            _ScopeFakeManager(_ScopeRaisingClient(ScopeGuardError("E5 越界: https://evil.net/x"))),
        )

        with caplog.at_level(logging.DEBUG):
            out = asyncio.run(http_client._http2_request("GET", "https://evil.net/x"))

        assert out is None, "越界必须降级返回 None（由调用方回退 aiohttp），不得抛出"
        warn = [r for r in caplog.records
                if r.levelno >= logging.WARNING and "越界" in r.getMessage()]
        assert warn, (
            "ScopeGuardError 被 catch-all 的 logger.debug 吞掉 ⇒ 越界拦截在日志里不可见"
            "（✅ 型静默失能）。\n"
            f"  实际记录：{[(r.levelname, r.getMessage()) for r in caplog.records]}\n"
            "  修法：在 catch-all 之前加 `except ScopeGuardError` 并 logger.warning。\n"
            "  注意：logger.debug 不算 —— 用户默认看不到。"
        )

    def test_scope_guard_hook_blocks_before_transport(self, monkeypatch):
        """真 httpx 客户端 + 真钩子 + MockTransport：拦截必须发生在**出网之前**。

        这条才是「传输层发送次数 = 0」的有效证据：用 `MockTransport` 当唯一的
        出网口并记录调用，若钩子没挂上或没抛，handler 就会被调用 ⇒ 断言失败。
        """
        httpx = pytest.importorskip("httpx", reason="httpx 未装，本路径不可用")

        hits: list = []

        def _handler(request):  # pragma: no cover - 钩子生效时永不执行
            hits.append(str(request.url))
            return httpx.Response(200, text="leaked")

        async def _run():
            client = httpx.AsyncClient(
                transport=httpx.MockTransport(_handler),
                event_hooks={"request": [_scope_guard]},
            )
            try:
                return await client.get("https://evil.net/x")
            finally:
                await client.aclose()

        monkeypatch.setattr(http_client.settings, "allowed_scope", "example.com")
        with pytest.raises(ScopeGuardError):
            asyncio.run(_run())
        assert hits == [], "越界请求竟然到达了传输层 ⇒ 钩子未拦截（E5 防线失效）"


class TestDefaultPathWiring:
    """E5.1 必须覆盖默认 aiohttp 出口（core.utils.async_get），而非仅 HTTP/2 路径。"""

    def test_default_path_blocks_out_of_scope(self, monkeypatch):
        monkeypatch.setattr(core_utils.settings, "allowed_scope", "example.com")
        with pytest.raises(ScopeGuardError):
            asyncio.run(core_utils.async_get("https://evil.net/x"))


class _RecordingCM:
    """假 async context manager：只记录 kwargs，不发真请求。"""

    async def __aenter__(self):
        raise RuntimeError("stop: 只验证 kwargs")

    async def __aexit__(self, *exc):
        return False


class _RecordingSession:
    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append(kwargs)
        return _RecordingCM()


class TestProxySemantics:
    """代理解析语义：**显式 proxy=None 必须真的直连**。

    踩过的坑（2026-09-12）：旧写法 `kwargs.pop('proxy', None) or settings.proxy or 池`
    会让 `async_get(url, proxy=None)` 依旧走配置代理——于是 phases_recon 里那句
    "直连重试"实际还在用同一个坏代理重试（等于没兜底），真实目标上表现为**静默零结果**。
    """

    def _call(self, monkeypatch, url="http://example.com/", **kw):
        monkeypatch.setattr(core_utils.settings, "allowed_scope", "")
        monkeypatch.setattr(core_utils.settings, "proxy", "http://127.0.0.1:8080")
        monkeypatch.setattr(core_utils, "_pool_active_proxy", lambda: None)
        session = _RecordingSession()
        asyncio.run(core_utils._http_request(
            "GET", url, session=session, no_retry=True, **kw))
        return session.calls[0]

    def test_explicit_none_means_direct(self, monkeypatch):
        assert "proxy" not in self._call(monkeypatch, proxy=None)

    def test_explicit_empty_means_direct(self, monkeypatch):
        assert "proxy" not in self._call(monkeypatch, proxy="")

    def test_omitted_uses_configured_proxy(self, monkeypatch):
        assert self._call(monkeypatch)["proxy"] == "http://127.0.0.1:8080"

    def test_localhost_bypasses_proxy(self, monkeypatch):
        assert "proxy" not in self._call(monkeypatch, url="http://localhost:9/")


# ============================================================
# 方案 B：HTTP 请求/响应归档（全部走假 session，不发真实网络）
# ============================================================
class _ArchiveFakeContent:
    """假响应体：分块 read（对齐 aiohttp StreamReader 语义）。"""

    def __init__(self, data: bytes):
        self._data = data

    async def read(self, n: int) -> bytes:
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk


class _ArchiveFakeResponse:
    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = dict(headers or {})
        self.content = _ArchiveFakeContent(body)


class _ArchiveFakeCM:
    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        return self._resp

    async def __aexit__(self, *exc):
        return False


class _ArchiveFakeSession:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        return _ArchiveFakeCM(self.resp)


class TestHttpArchive:
    """方案 B：默认关闭零行为变更 / 候选优先 / 敏感头脱敏 / body 截断 / 异常静默。"""

    URL = "http://example.com/a?q=1"

    @staticmethod
    def _patch(monkeypatch, tmp_path, *, full=False, max_kb=32, raw_secrets=False):
        arch = tmp_path / "http.jsonl"
        monkeypatch.setattr(core_utils, "_archive_file_path", lambda: str(arch))
        monkeypatch.setattr(core_utils.settings, "allowed_scope", "")
        monkeypatch.setattr(core_utils.settings, "proxy", None)
        monkeypatch.setattr(core_utils, "_pool_active_proxy", lambda: None)
        monkeypatch.setattr(core_utils.settings, "http_archive", True)
        monkeypatch.setattr(core_utils.settings, "http_archive_full", full)
        monkeypatch.setattr(core_utils.settings, "http_archive_max_body_kb", max_kb)
        monkeypatch.setattr(core_utils.settings, "http_archive_raw_secrets", raw_secrets)
        core_utils._reset_http_archive_state()
        return arch

    @staticmethod
    def _records(arch):
        if not arch.exists():
            return []
        return [json.loads(ln) for ln in arch.read_text(encoding="utf-8").splitlines() if ln.strip()]

    @classmethod
    def _one_request(cls, resp, *, url=None, headers=None, data=None):
        session = _ArchiveFakeSession(resp)
        kwargs = {"session": session, "headers": headers, "no_retry": True}
        if data is not None:
            kwargs["data"] = data
        return asyncio.run(core_utils._http_request("POST" if data is not None else "GET",
                                                    url or cls.URL, **kwargs))

    # ---------------- ① 默认关 = 零行为变更 ----------------
    def test_disabled_is_zero_behavior_change(self, monkeypatch, tmp_path):
        monkeypatch.setattr(core_utils, "_archive_file_path", lambda: str(tmp_path / "never.jsonl"))
        monkeypatch.setattr(core_utils.settings, "allowed_scope", "")
        monkeypatch.setattr(core_utils.settings, "proxy", None)
        monkeypatch.setattr(core_utils, "_pool_active_proxy", lambda: None)
        monkeypatch.setattr(core_utils.settings, "http_archive", False)
        core_utils._reset_http_archive_state()

        status, text, _ = self._one_request(_ArchiveFakeResponse(500, body=b"boom"))

        assert (status, text) == (500, "boom")
        assert not (tmp_path / "never.jsonl").exists()

    # ---------------- ② 候选请求落盘且字段齐全 ----------------
    def test_candidate_request_archived_with_all_fields(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path)

        status, _, _ = self._one_request(_ArchiveFakeResponse(
            500, headers={"Content-Type": "text/plain"}, body=b"boom"))

        assert status == 500
        recs = self._records(arch)
        assert len(recs) == 1
        rec = recs[0]
        for key in ("ts", "method", "url", "status", "elapsed_ms", "candidate", "candidate_reason",
                    "req_headers", "req_body", "req_body_truncated",
                    "resp_headers", "resp_body", "resp_body_truncated", "caller"):
            assert key in rec, f"归档记录缺字段 {key}: {sorted(rec)}"
        assert rec["method"] == "GET" and rec["url"] == self.URL
        assert rec["status"] == 500 and rec["resp_body"] == "boom"
        assert rec["candidate"] is True
        assert rec["resp_headers"]["Content-Type"] == "text/plain"
        assert rec["caller"].startswith("test_scope_guard.py:"), rec["caller"]

    # ---------------- ③ 敏感头必须脱敏（核心判据）----------------
    def test_sensitive_headers_never_written_in_clear(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path)
        secret = "cookie-secret-XYZ"

        self._one_request(
            _ArchiveFakeResponse(500, headers={"Set-Cookie": f"sid={secret}"}, body=b"plain-body"),
            headers={"Cookie": f"session={secret}", "Authorization": f"Bearer {secret}",
                     "X-Api-Key": secret, "X-Trace": "keep-me"},
        )

        content = arch.read_text(encoding="utf-8")
        assert secret not in content, "敏感头原值被写进了归档文件"
        rec = self._records(arch)[0]
        for name, raw in (("Cookie", f"session={secret}"),
                          ("Authorization", f"Bearer {secret}"),
                          ("X-Api-Key", secret),
                          ("Set-Cookie", f"sid={secret}")):
            src = rec["req_headers"] if name != "Set-Cookie" else rec["resp_headers"]
            masked = src[name]
            assert set(masked) == {"name", "len", "sha256_8"}, masked
            assert masked["name"] == name
            assert masked["len"] == len(raw)
            assert masked["sha256_8"] == hashlib.sha256(raw.encode()).hexdigest()[:8]
        assert rec["req_headers"]["X-Trace"] == "keep-me"  # 非敏感头原样保留

    # ---------------- ④ body 截断 ----------------
    def test_bodies_truncated_to_limit(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path, max_kb=1)

        self._one_request(_ArchiveFakeResponse(500, body=b"A" * 5000), data="B" * 3000)

        rec = self._records(arch)[0]
        assert len(rec["resp_body"]) == 1024 and rec["resp_body_truncated"] is True
        assert len(rec["req_body"]) == 1024 and rec["req_body_truncated"] is True

    # ---------------- ⑤ 归档异常不得影响请求 ----------------
    def test_archive_write_failure_is_silent(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path)

        def _boom(path):
            raise OSError("disk full")

        monkeypatch.setattr(core_utils, "_archive_open_append", _boom)

        status, text, _ = self._one_request(_ArchiveFakeResponse(500, body=b"boom"))

        assert (status, text) == (500, "boom")
        assert not arch.exists()

    # ---------------- ⑥ 默认模式跳过"干净 200"，full 模式全量 ----------------
    def test_clean_200_skipped_by_default(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path)
        self._one_request(_ArchiveFakeResponse(200, body=b"ok"))
        assert self._records(arch) == []

    def test_clean_200_archived_in_full_mode(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path, full=True)
        self._one_request(_ArchiveFakeResponse(200, body=b"ok"))
        assert len(self._records(arch)) == 1

    # ---------------- ⑦ 显式候选标记：一次性，作用于紧随其后的请求 ----------------
    def test_marker_forces_archive_of_next_request_once(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path)
        core_utils.mark_http_archive_candidate("疑似 SQLi 命中，需人工复核")

        async def _two_clean_requests():
            for _ in range(2):
                await core_utils._http_request(
                    "GET", self.URL, session=_ArchiveFakeSession(_ArchiveFakeResponse(200, body=b"ok")),
                    no_retry=True)

        asyncio.run(_two_clean_requests())

        recs = self._records(arch)
        assert len(recs) == 1, "标记应只作用于紧随其后的一个请求"
        assert recs[0]["candidate"] is True
        assert "疑似 SQLi" in recs[0]["candidate_reason"]
        # caller 必须指向**业务协程**（本例是 _two_clean_requests），而不是 asyncio 内部帧
        assert recs[0]["caller"].startswith("test_scope_guard.py:"), recs[0]["caller"]

    # ---------------- ⑧ 请求失败（无响应）也是候选 ----------------
    def test_network_failure_is_archived(self, monkeypatch, tmp_path):
        arch = self._patch(monkeypatch, tmp_path)
        monkeypatch.setattr(core_utils.settings, "proxy", None)

        class _BoomSession:
            def request(self, method, url, **kwargs):
                raise ConnectionResetError("connection reset by peer")

        status, _, _ = asyncio.run(core_utils._http_request(
            "GET", self.URL, session=_BoomSession(), no_retry=True))

        assert status == 0
        rec = self._records(arch)[0]
        assert rec["status"] == 0 and rec["candidate"] is True and "reset" in rec["candidate_reason"]