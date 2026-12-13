# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""R14-Batch I 引擎 deadline 确定化回归（2026-12-13）。

覆盖三个引擎文件（web_advanced_engines / http_engines /
second_order_injection_engines）的三类确定性证据，与
test_el_deadline_determinism.py（EL/LDAP）同构：
1. cap 截断：settings.el_max_payload_attempts 主判据（复用 EL key，
   禁新增 settings 字段），请求次数逐次可断言；
2. 审计字段：finding 携带 <engine>_budget_criterion 判据留痕；
3. 双跑全等：同 fixture 两次执行请求序列与 finding 完全一致。
"""

import asyncio
import json
import math
import time

import pytest

from vulnclaw.core.settings import settings
from vulnclaw.engines.web_advanced_engines import XPathInjectionEngine
from vulnclaw.engines.http_engines import OpenRedirectEngine
from vulnclaw.engines.second_order_injection_engines import SecondOrderInjectionEngine

_XPATH_MOD = "vulnclaw.engines.web_advanced_engines"
_OR_MOD = "vulnclaw.engines.http_engines"
_CLEAN = "clean page ok"


class _SeqGet:
    """按预置响应序列循环返回的 async_get 桩（记录全部请求 URL）。"""

    def __init__(self, status, bodies, headers=None):
        self.status = status
        self.bodies = list(bodies)
        self.headers = headers or {}
        self.urls = []
        self.calls = 0

    async def __call__(self, url, session=None, timeout=None, **kwargs):
        self.urls.append(url)
        body = self.bodies[min(self.calls, len(self.bodies) - 1)]
        self.calls += 1
        return (self.status, body, self.headers)


# ---------------- web_advanced_engines.py :: XPathInjectionEngine ----------------


def _run_xpath_check(stub, deadline=None):
    engine = XPathInjectionEngine()
    kwargs = {}
    if deadline is not None:
        kwargs["deadline"] = deadline
    return asyncio.run(engine.check(
        url="http://t.local/list?id=1", param="id",
        normal_resp=(500, _CLEAN, {}),
        parsed_query="id=1", session=None, **kwargs))


def test_xpath_attempt_cap_truncates_payload_loop(monkeypatch):
    """cap=2、全程无命中：恰好 2 次请求后确定性截断（复刻 EL 边界语义）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    stub = _SeqGet(200, [_CLEAN])
    monkeypatch.setattr(_XPATH_MOD + ".async_get", stub, raising=False)
    result = _run_xpath_check(stub)
    assert stub.calls == 2, f"cap 边界应恰好截断在 2 次请求，实际 {stub.calls}"
    assert result is None


def test_xpath_finding_records_budget_criterion(monkeypatch):
    """首 payload 即命中：照常出 finding 且 xpath_budget_criterion 审计字段存在。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    stub = _SeqGet(200, ["XPathException raised"])
    monkeypatch.setattr(_XPATH_MOD + ".async_get", stub, raising=False)
    result = _run_xpath_check(stub)
    assert result is not None, "cap 内命中必须照常产出 finding"
    assert result["xpath_budget_criterion"] == "attempt_cap[48]"
    assert result["type"].startswith("XPath注入")


def test_xpath_same_fixture_two_runs_identical(monkeypatch):
    """同 fixture 两次执行：请求 URL 序列与 finding 逐字段相等（确定性总验收）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    bodies = [_CLEAN, _CLEAN, "libxml error raised"]
    runs = []
    for _ in range(2):
        stub = _SeqGet(200, bodies)
        monkeypatch.setattr(_XPATH_MOD + ".async_get", stub, raising=False)
        result = _run_xpath_check(stub)
        runs.append({"urls": list(stub.urls), "result": result})
    assert runs[0]["urls"] == runs[1]["urls"], "两次执行的请求序列必须一致"
    assert (
        json.dumps(runs[0]["result"], sort_keys=True, ensure_ascii=False)
        == json.dumps(runs[1]["result"], sort_keys=True, ensure_ascii=False)
    ), "同 fixture 双跑 finding 必须逐字段相等"


# ---------------- http_engines.py :: OpenRedirectEngine ----------------


def _run_open_redirect_check(stub, deadline=None):
    engine = OpenRedirectEngine()
    kwargs = {}
    if deadline is not None:
        kwargs["deadline"] = deadline
    return asyncio.run(engine.check(
        url="http://t.local/jump?redirect=1", param="redirect",
        normal_resp=(200, _CLEAN, {}),
        parsed_query="redirect=1", session=None, **kwargs))


def test_open_redirect_attempt_cap_truncates_payload_loop(monkeypatch):
    """cap=1、全程无命中：恰好 1 次请求后确定性截断。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 1, raising=True)
    stub = _SeqGet(200, [_CLEAN])
    monkeypatch.setattr(_OR_MOD + ".async_get", stub, raising=False)
    result = _run_open_redirect_check(stub)
    assert stub.calls == 1, f"cap 边界应恰好截断在 1 次请求，实际 {stub.calls}"
    assert result is None


def test_open_redirect_hit_records_budget_criterion(monkeypatch):
    """首 payload 即 302 外域：finding 携带 open_redirect_budget_criterion 审计字段。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    stub = _SeqGet(302, ["moved"], headers={"Location": "//evil.com"})
    monkeypatch.setattr(_OR_MOD + ".async_get", stub, raising=False)
    result = _run_open_redirect_check(stub)
    assert result is not None, "cap 内命中必须照常产出 finding"
    assert result["open_redirect_budget_criterion"] == "attempt_cap[48]"
    assert result["type"].startswith("开放重定向")


# -------- second_order_injection_engines.py :: SecondOrderInjectionEngine（scan 型） --------


class _ScanResp:

    def __init__(self, status, text=""):
        self.status = status
        self._text = text

    async def text(self):
        return self._text


class _ScanCtx:

    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        return self._resp

    async def __aexit__(self, *exc):
        return False


class _ScanSession:
    """最小 aiohttp 形状桩：记录 URL，按工厂返回响应。"""

    def __init__(self, factory):
        self._factory = factory
        self.urls = []

    def get(self, url, timeout=None):
        self.urls.append(url)
        return _ScanCtx(self._factory(url))


_ENDPOINTS = [
    "http://t.local/notes?note=x",
    "http://t.local/guestbook?msg=y",
    "http://t.local/board?comment=z",
]


def test_second_order_cap_truncates_write_candidates(monkeypatch):
    """cap=2、写端点全部 404：恰好 2 个候选 × 1 次写探针 = 2 次请求（旧 wall-clock 下不可断言）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    sess = _ScanSession(lambda url: _ScanResp(404, "nope"))
    findings = asyncio.run(SecondOrderInjectionEngine().scan(
        target="http://t.local", session=sess, endpoints=_ENDPOINTS))
    assert len(sess.urls) == 2, f"cap 边界应恰好截断在 2 个写候选，实际 {len(sess.urls)}"
    assert findings == []


def test_second_order_expired_deadline_fallback_makes_no_request(monkeypatch):
    """cap=0 兜底 + deadline 已过：量化后仍判定耗尽，0 次请求（任意相位成立）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 0, raising=True)
    base = math.floor(time.monotonic() * 10) / 10.0
    sess = _ScanSession(lambda url: _ScanResp(404, "nope"))
    findings = asyncio.run(SecondOrderInjectionEngine().scan(
        target="http://t.local", session=sess, endpoints=_ENDPOINTS,
        deadline=base - 1.0))
    assert len(sess.urls) == 0, f"过期 deadline 不应发出任何请求，实际 {len(sess.urls)}"
    assert findings == []
