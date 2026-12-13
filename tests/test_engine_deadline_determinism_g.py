# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""R14-G（批次 G）引擎 deadline 确定化回归（2026-12-13）。

覆盖三引擎确定性预算四步样板（cap 截断主判据 + 100ms 量化兜底 + 审计留痕）：
- deserialization.DeserializationEngine.scan / .check（deser_budget_criterion）
- form_post_engines.FormPostEngine.scan（form_post_budget_criterion）
- form_post_engines.FormStoredXSSEngine.scan（form_post_budget_criterion）

判据与 tests/test_el_deadline_determinism.py 同构：
1. cap 截断：settings.el_max_payload_attempts 主判据，请求次数恰好可断言；
2. 双跑：同 fixture 两次执行，请求序列与 finding 逐字段一致；
3. 审计：finding 携带 *_budget_criterion（attempt_cap[N] /
   deadline_quantized_100ms 二态）。
"""

import asyncio
import json
import math
import time

import pytest

from vulnclaw.core.settings import settings
from vulnclaw.engines import deserialization as deser_mod
from vulnclaw.engines import form_post_engines as fp_mod
from vulnclaw.engines.deserialization import DeserializationEngine
from vulnclaw.engines.form_post_engines import FormPostEngine, FormStoredXSSEngine

_CLEAN = "<html>hello world</html>"
_HIT_BODY = (
    "com.fasterxml.jackson.databind.exc.InvalidDefinitionException: "
    "Cannot construct instance of java.lang.Runtime"
)


class _SeqGet:
    """按预置响应序列循环返回的 GET 桩（记录全部请求 URL）。"""

    def __init__(self, status=200, bodies=(_CLEAN,), headers=None):
        self.status = status
        self.bodies = list(bodies)
        self.headers = dict(headers or {})
        self.urls = []
        self.calls = 0

    async def __call__(self, url, *args, **kwargs):
        self.urls.append(url)
        body = self.bodies[min(self.calls, len(self.bodies) - 1)]
        self.calls += 1
        return (self.status, body, dict(self.headers))


class _XSSGet(_SeqGet):
    """XSS 重取桩：基线页面 + 最近一次提交回显（模拟存储后读回）。"""

    def __init__(self, base_html, holder):
        super().__init__(200, [base_html])
        self._holder = holder

    async def __call__(self, url, *args, **kwargs):
        self.urls.append(url)
        self.calls += 1
        return (200, self.bodies[0] + self._holder.get("echo", ""), {})


class _EchoPost:
    """POST 桩：可选 responder 定制回包（记录全部提交）。"""

    def __init__(self, responder=None):
        self.posts = []
        self.calls = 0
        self._responder = responder

    async def __call__(self, url, *args, **kwargs):
        self.calls += 1
        data = kwargs.get("data") or {}
        self.posts.append((url, data))
        if self._responder is not None:
            return self._responder(url, data, self.calls)
        return (200, "posted", {})


def _pin_deser(monkeypatch, stub):
    """deserialization 定桩：换 async_get + safe_request，中和 OOB 与 Cookie 探针。"""
    monkeypatch.setattr(deser_mod, "async_get", stub, raising=False)
    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", stub, raising=False)

    class _NoOOB:
        def __init__(self, *a, **k):
            pass

        async def request_domain(self):
            return None

    monkeypatch.setattr("vulnclaw.core.oob_channel.OOBChannel", _NoOOB, raising=False)

    async def _no_cookie(self, *a, **k):
        return []

    monkeypatch.setattr(DeserializationEngine, "_probe_session_cookie", _no_cookie, raising=True)
    return stub


def _pin_fp(monkeypatch, get_stub, post_stub):
    """form_post_engines 定桩：换 async_get/async_post，页面采集关停。"""
    monkeypatch.setattr(fp_mod, "async_get", get_stub, raising=False)
    monkeypatch.setattr(fp_mod, "async_post", post_stub, raising=False)

    async def _no_harvest(*a, **k):
        return []

    monkeypatch.setattr(fp_mod, "_harvest_form_pages", _no_harvest, raising=False)


_FP_FORM = (
    '<html><form action="http://t.local/post">'
    '<input type="text" name="user">'
    '<input type="password" name="pwd">'
    '<input type="hidden" name="__viewstate" value="abc">'
    '<input type="submit" name="btn" value="Go">'
    '</form></html>'
)
_FP_FORM_PLAIN = (
    '<html><form action="http://t.local/post">'
    '<input type="text" name="q">'
    '<input type="submit" name="btn" value="Go">'
    '</form></html>'
)
_LOGIN_PAGE = "<html><title>login page</title></html>"
_LOGGED_IN = "<html><title>acublog news</title><a href=\"/logout\">logout</a></html>"
_XSS_PAGE = (
    '<html><form action="http://t.local/post">'
    '<textarea name="comment"></textarea>'
    '</form></html>'
)


# ------------------------------------------------------------ deserialization


def test_deser_scan_attempt_cap_bounds_payloads(monkeypatch):
    """cap=3、全程无命中：主动探测恰好 3 次请求（第 4 个 payload 被 cap 截断）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 3, raising=True)
    stub = _pin_deser(monkeypatch, _SeqGet(200, [_CLEAN]))
    findings = asyncio.run(
        DeserializationEngine().scan("http://t.local/index?cls=1", session=None))
    assert stub.calls == 4, f"基线 1 次 + 探测恰好 3 次，实际 {stub.calls}"
    probe_urls = stub.urls[1:]
    assert len(probe_urls) == 3 and len(set(probe_urls)) == 3
    assert findings == [], "无命中时不应产出主动注入 finding"


def test_deser_scan_same_fixture_two_runs_identical(monkeypatch):
    """同 fixture 双跑：请求序列与 finding 逐字段一致，且审计判据留痕。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    results, url_seqs = [], []
    for _ in range(2):
        stub = _pin_deser(monkeypatch, _SeqGet(200, [_CLEAN, _HIT_BODY]))
        results.append(asyncio.run(
            DeserializationEngine().scan("http://t.local/index?cls=1", session=None)))
        url_seqs.append(list(stub.urls))
    assert url_seqs[0] == url_seqs[1], "两次执行的请求序列必须一致"
    assert (json.dumps(results[0], sort_keys=True, ensure_ascii=False)
            == json.dumps(results[1], sort_keys=True, ensure_ascii=False)), \
        "同 fixture 两次执行的 finding 必须逐字段一致"
    criteria = [f.get("deser_budget_criterion") for f in results[0]
                if f.get("method") == "deserialization" and f.get("payload") != "(baseline)"]
    assert "attempt_cap[48]" in criteria, f"主动命中必须留痕判据: {criteria}"


def test_deser_check_hit_records_budget_criterion(monkeypatch):
    """check() 首个 payload 即命中：finding 携带 deser_budget_criterion。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    stub = _pin_deser(monkeypatch, _SeqGet(200, [_HIT_BODY]))
    result = asyncio.run(DeserializationEngine().check(
        url="http://t.local/api?data=1", param="data",
        normal_resp=(200, _CLEAN, {}),
        parsed_query="data=1", session=None))
    assert result is not None, "cap 内命中必须照常产出 finding"
    assert stub.calls == 1
    assert result["deser_budget_criterion"] == "attempt_cap[48]"


# ------------------------------------------------------------ form_post_probe


def test_form_post_attempt_cap_bounds_probes(monkeypatch):
    """cap=2、纯文本表单（无 password ⇒ 无错误凭据对照 POST）：恰好 2 次探针
    POST（第 3 个 probe 被 cap 截断）。对照 POST 仅在含密码字段表单发生。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    get_stub, post_stub = _SeqGet(200, [_FP_FORM_PLAIN]), _EchoPost()
    _pin_fp(monkeypatch, get_stub, post_stub)
    findings = asyncio.run(FormPostEngine().scan(
        "http://t.local/home", session=None,
        form_pages=["http://t.local/comments"], form_fields=[]))
    assert post_stub.calls == 2, f"cap=2 无密码表单应恰好 2 次探针 POST，实际 {post_stub.calls}"
    assert findings == [], "无信号时不应产出 finding"


def test_form_post_same_fixture_two_runs_identical(monkeypatch):
    """同 fixture 双跑：POST 次数与 finding 逐字段一致，审计判据留痕。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)

    def _responder(url, data, calls):
        pwd = str(data.get("pwd") or "")
        if pwd.startswith("Wrong"):
            return (200, _LOGIN_PAGE, {})
        return (200, _LOGGED_IN, {})

    runs = []
    for _ in range(2):
        get_stub = _SeqGet(200, [_FP_FORM])
        post_stub = _EchoPost(_responder)
        _pin_fp(monkeypatch, get_stub, post_stub)
        findings = asyncio.run(FormPostEngine().scan(
            "http://t.local/home", session=None,
            form_pages=["http://t.local/login"], form_fields=[]))
        runs.append((post_stub.calls, findings))
    assert runs[0][0] == runs[1][0] == 3, \
        f"每轮 = 对照 1 次 + cap 内 2 次探针 = 3 POST，实际 {runs}"
    assert (json.dumps(runs[0][1], sort_keys=True, ensure_ascii=False)
            == json.dumps(runs[1][1], sort_keys=True, ensure_ascii=False)), \
        "同 fixture 两次执行的 finding 必须逐字段一致"
    assert runs[0][1], "认证绕过命中必须产出 finding"
    assert runs[0][1][0]["form_post_budget_criterion"] == "attempt_cap[2]"


# ------------------------------------------------------------ form_stored_xss


def test_stored_xss_attempt_cap_bounds_pages(monkeypatch):
    """cap=2、3 个页面均无命中：恰好处理 2 页（第 3 页被 cap 截断）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    get_stub = _SeqGet(200, [_XSS_PAGE])
    post_stub = _EchoPost()
    _pin_fp(monkeypatch, get_stub, post_stub)
    findings = asyncio.run(FormStoredXSSEngine().scan(
        "http://t.local/home", session=None,
        form_pages=["http://t.local/c%d" % i for i in range(3)], form_fields=[]))
    assert get_stub.calls == 4, f"2 页 x（取页+重取）=4 次 GET，实际 {get_stub.calls}"
    assert post_stub.calls == 2, f"2 页 x 1 次 POST，实际 {post_stub.calls}"
    assert findings == [], "无持久化回显时不应产出 finding"


def test_stored_xss_fallback_deadline_past_makes_no_request(monkeypatch):
    """cap=0 兜底 + deadline 已过：量化后判定耗尽，0 次请求。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 0, raising=True)
    base = math.floor(time.monotonic() * 10) / 10.0
    get_stub, post_stub = _SeqGet(200, [_XSS_PAGE]), _EchoPost()
    _pin_fp(monkeypatch, get_stub, post_stub)
    findings = asyncio.run(FormStoredXSSEngine().scan(
        "http://t.local/home", session=None,
        form_pages=["http://t.local/comments"], form_fields=[],
        deadline=base - 1.0))
    assert get_stub.calls == 0, f"过期 deadline 不应发任何 GET，实际 {get_stub.calls}"
    assert post_stub.calls == 0, f"过期 deadline 不应发任何 POST，实际 {post_stub.calls}"
    assert findings == []


def test_stored_xss_hit_records_budget_criterion(monkeypatch):
    """POST 回写后重取命中：finding 携带 form_post_budget_criterion。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    holder = {"echo": ""}

    def _post_responder(url, data, calls):
        holder["echo"] = "".join(str(v) for v in data.values())
        return (200, "ok", {})

    get_stub = _XSSGet(_XSS_PAGE, holder)
    post_stub = _EchoPost(_post_responder)
    _pin_fp(monkeypatch, get_stub, post_stub)
    findings = asyncio.run(FormStoredXSSEngine().scan(
        "http://t.local/home", session=None,
        form_pages=["http://t.local/comments"], form_fields=[]))
    assert findings, "持久化回显命中必须产出 finding"
    assert findings[0]["form_post_budget_criterion"] == "attempt_cap[48]"


def test_deser_fallback_deadline_quantized_bucket(monkeypatch):
    """cap=0 兜底 + 注入固定 clock（每请求 +60ms）：量化到 base+0.1 桶
    恰好 2 次探测请求后收口（对任意真实相位确定）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 0, raising=True)
    base = math.floor(time.monotonic() * 10) / 10.0
    stub = _pin_deser(monkeypatch, _SeqGet(200, [_CLEAN]))

    def _fake_monotonic():
        return base + 0.06 * max(0, stub.calls - 1)

    monkeypatch.setattr(deser_mod.time, "monotonic", _fake_monotonic)
    findings = asyncio.run(
        DeserializationEngine().scan("http://t.local/index?cls=1", session=None,
                                     deadline=base + 0.05))
    assert stub.calls == 3, f"基线 1 次 + 量化桶内 2 次探测，实际 {stub.calls}"
    assert findings == []
