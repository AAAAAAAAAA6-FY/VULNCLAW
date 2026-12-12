# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""R13-4 EL 引擎 deadline 确定化回归（2026-12-13）。

根因：el_injection 的 payload 循环以裸 wall-clock（time.monotonic() >= deadline）
提前收口，收口点随 bundle 信号量等待 / QPS 限速在轮次间漂移，导致同一端点
检出在轮次间波动（实测 3/0/2）。修复：确定性尝试次数上限
（settings.el_max_payload_attempts）为主判据；wall-clock 仅作兜底并按 100ms
桶量化；实际判据写入 finding 的 el_budget_criterion 字段留痕。

R14-B2（2026-12-13）：LDAPEngine.check 复刻同一三层预算（复用
el_max_payload_attempts；wall-clock 兜底 100ms 量化；finding.ldap_budget_criterion
留痕），下方 LDAP 用例与 EL 用例同构。

本文件提供两类确定性证据：
1. 注入固定 clock（假 monotonic，按请求计数推进）-- 收口请求次数逐次可断言；
2. 同 fixture 两次执行 -- 请求 URL 序列与 finding 完全一致。
"""

import asyncio
import json
import math
import time

import pytest

from vulnclaw.core.settings import settings
from vulnclaw.engines.input_injection_engines import ELInjectionEngine, LDAPEngine

_MOD = "vulnclaw.engines.input_injection_engines"
_CLEAN = "expression page ok"


class _SeqGet:
    """按预置响应序列循环返回的 async_get 桩（记录全部请求 URL）。"""

    def __init__(self, status, bodies):
        self.status = status
        self.bodies = list(bodies)
        self.urls = []
        self.calls = 0

    async def __call__(self, url, session=None, timeout=None, **kwargs):
        self.urls.append(url)
        body = self.bodies[min(self.calls, len(self.bodies) - 1)]
        self.calls += 1
        return (self.status, body, {})


def _pin(monkeypatch, stub):
    """与 test_transport_sentinel_guard 同款定桩：换 async_get + 中和 WAF 探测。"""
    monkeypatch.setattr(_MOD + ".async_get", stub, raising=False)

    async def _no_waf(self, *a, **k):
        return None

    monkeypatch.setattr(ELInjectionEngine, "detect_waf", _no_waf, raising=False)
    monkeypatch.setattr(ELInjectionEngine, "try_waf_bypass", _no_waf, raising=False)
    return stub


def _run_check(stub, deadline=None):
    engine = ELInjectionEngine()
    kwargs = {}
    if deadline is not None:
        kwargs["deadline"] = deadline
    return asyncio.run(engine.check(
        url="http://t.local/el?expr=1", param="expr",
        normal_resp=(200, _CLEAN, {}),
        parsed_query="expr=1", session=None, **kwargs))


def test_el_attempt_cap_bounds_payload_attempts(monkeypatch):
    """cap=2、全程无命中：恰好 2 次请求（旧 wall-clock 判据下次数不可断言）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    stub = _pin(monkeypatch, _SeqGet(200, [_CLEAN]))
    result = _run_check(stub)
    assert stub.calls == 2, f"期望恰好 2 次请求，实际 {stub.calls}"
    assert len(set(stub.urls)) == 2  # payload 顺序稳定，URL 各不相同
    assert result is None


def test_el_attempt_cap_keeps_full_hit_and_records_criterion(monkeypatch):
    """cap=2、首个 payload 即命中：照常出 finding 且判据留痕可审计。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    stub = _pin(monkeypatch, _SeqGet(200, ["result=49"]))
    result = _run_check(stub)
    assert stub.calls == 1
    assert result is not None, "cap 内命中必须照常产出 finding"
    assert result["payload"] == "${7*7}"
    assert result["el_budget_criterion"] == "attempt_cap[2]"


def test_el_attempt_cap_hit_at_boundary_payload(monkeypatch):
    """cap=2、命中在第 3 个 payload：cap 边界处确定性截断（不越界多打）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 2, raising=True)
    stub = _pin(monkeypatch, _SeqGet(200, [_CLEAN, _CLEAN, "computed=7777777"]))
    result = _run_check(stub)
    assert stub.calls == 2, f"cap 边界应恰好截断在 2 次请求，实际 {stub.calls}"
    assert result is None


def test_el_fallback_deadline_past_makes_no_request(monkeypatch):
    """cap=0 兜底 + deadline 已过：量化后仍判定耗尽，0 次请求（任意相位成立）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 0, raising=True)
    base = math.floor(time.monotonic() * 10) / 10.0
    stub = _pin(monkeypatch, _SeqGet(200, [_CLEAN]))
    result = _run_check(stub, deadline=base - 1.0)
    assert stub.calls == 0, f"过期 deadline 不应发出任何请求，实际 {stub.calls}"
    assert result is None


def test_el_fallback_quantized_deadline_cuts_at_bucket(monkeypatch):
    """cap=0 兜底 + 注入固定 clock：假 monotonic 每请求推进 60ms，deadline=base+0.05
    量化到 base+0.1 桶，恰好 2 次请求后收口（对任意真实相位确定）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 0, raising=True)
    base = math.floor(time.monotonic() * 10) / 10.0
    stub = _pin(monkeypatch, _SeqGet(200, [_CLEAN]))

    def _fake_monotonic():
        return base + 0.06 * stub.calls

    monkeypatch.setattr(inj_time_module(), "monotonic", _fake_monotonic)
    result = _run_check(stub, deadline=base + 0.05)
    assert stub.calls == 2, f"100ms 桶量化应收口在 2 次请求，实际 {stub.calls}"
    assert result is None


def inj_time_module():
    """引擎模块引用的 time 模块（与其内 time.monotonic 调用同源）。"""
    import vulnclaw.engines.input_injection_engines as inj
    return inj.time


def test_el_same_fixture_two_runs_identical(monkeypatch):
    """同 fixture 两次执行：请求 URL 序列与 finding 完全一致（确定性总验收）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    bodies = [_CLEAN, _CLEAN, "computed=7777777"]
    results, url_seqs = [], []
    for _ in range(2):
        stub = _pin(monkeypatch, _SeqGet(200, bodies))
        results.append(_run_check(stub))
        url_seqs.append(list(stub.urls))
    assert url_seqs[0] == url_seqs[1], "两次执行的请求序列必须一致"
    assert (json.dumps(results[0], sort_keys=True, ensure_ascii=False)
            == json.dumps(results[1], sort_keys=True, ensure_ascii=False))
    assert results[0] is not None and results[0]["payload"] == "${7*'7'}"
    assert results[0]["el_budget_criterion"].startswith("attempt_cap[")


# ---------------- R14-B2: LDAP 三层预算（与 EL 同构） ----------------


def _ldap_pin(monkeypatch, stub):
    """LDAP 定桩：换 async_get + 中和 WAF 探测（与 _pin 同构，引擎类不同）。"""
    monkeypatch.setattr(_MOD + ".async_get", stub, raising=False)

    async def _no_waf(self, *a, **k):
        return None

    monkeypatch.setattr(LDAPEngine, "detect_waf", _no_waf, raising=False)
    monkeypatch.setattr(LDAPEngine, "try_waf_bypass", _no_waf, raising=False)
    return stub


def _run_ldap_check(stub, deadline=None):
    engine = LDAPEngine()
    kwargs = {}
    if deadline is not None:
        kwargs["deadline"] = deadline
    return asyncio.run(engine.check(
        url="http://t.local/ldap?user=1", param="user",
        normal_resp=(200, "clean page", {}),
        parsed_query="user=1", session=None, **kwargs))


def test_ldap_same_fixture_two_runs_identical(monkeypatch):
    """同 fixture 两次执行：请求 URL 序列与 finding 逐字段相等（确定性总验收）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    bodies = ["clean page", "clean page", "javax.naming exception occurred"]
    runs = []
    for _ in range(2):
        stub = _ldap_pin(monkeypatch, _SeqGet(200, bodies))
        result = _run_ldap_check(stub)
        runs.append({"urls": list(stub.urls), "result": result})
    assert runs[0]["urls"] == runs[1]["urls"], "两次执行的请求序列必须一致"
    assert (
        json.dumps(runs[0]["result"], sort_keys=True, ensure_ascii=False)
        == json.dumps(runs[1]["result"], sort_keys=True, ensure_ascii=False)
    ), "同 fixture 双跑 finding 必须逐字段相等"


def test_ldap_attempt_cap_truncates_payload_loop(monkeypatch):
    """cap=3、全程无命中：恰好 3 次请求后确定性截断（复刻 EL 边界语义）。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 3, raising=True)
    stub = _ldap_pin(monkeypatch, _SeqGet(200, ["clean page"]))
    result = _run_ldap_check(stub)
    assert stub.calls == 3, f"cap 边界应恰好截断在 3 次请求，实际 {stub.calls}"
    assert result is None


def test_ldap_finding_records_budget_criterion(monkeypatch):
    """首 payload 即命中：照常出 finding 且 ldap_budget_criterion 审计字段存在。"""
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48, raising=True)
    stub = _ldap_pin(monkeypatch, _SeqGet(200, ["javax.naming exception occurred"]))
    result = _run_ldap_check(stub)
    assert result is not None, "cap 内命中必须照常产出 finding"
    assert result["payload"] == "*"
    assert result["ldap_budget_criterion"] == "attempt_cap[48]"
    assert result["type"].startswith("LDAP注入")
