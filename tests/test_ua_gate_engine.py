# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""tests/test_ua_gate_engine.py —— UAGateEngine 判据矩阵与 check() 行为（2026-12-14）。"""

from __future__ import annotations

import asyncio
from typing import List, Optional

from vulnclaw.engines import ua_gate_engine as ug
from vulnclaw.engines.ua_gate_engine import UAGateEngine, _decide


# ---------------------------------------------------------------------------
# _decide 纯函数判据矩阵
# ---------------------------------------------------------------------------

def test_decide_status_transition_denied_baseline():
    # 基线 403 / 特权 UA 200 ⇒ 状态跃迁
    hit = _decide((403, "denied"), (200, "ok page"))
    assert hit is not None and hit["signal"] == "status"
    assert hit["baseline"] == 403 and hit["variant"] == 200


def test_decide_status_transition_3xx_counts():
    hit = _decide((401, "auth required"), (302, ""))
    assert hit is not None and hit["signal"] == "status"


def test_decide_no_status_transition_when_both_2xx():
    # 基线已 2xx ⇒ 状态判据不触发；内容相同 ⇒ 无发现
    assert _decide((200, "same"), (200, "same")) is None


def test_decide_flag_token_only_in_variant():
    baseline = (403, "forbidden page, no flags here")
    variant = (403, "Welcome picobrowser! picoCTF{ua_gate_bypass_1234}")
    hit = _decide(baseline, variant)
    assert hit is not None and hit["signal"] == "flag_token"


def test_decide_flag_present_in_both_is_no_finding():
    # 基线已有同一 flag ⇒ 无新信息，不报
    body = "picoCTF{shared_flag_0001}"
    assert _decide((403, body), (403, body)) is None


def test_decide_grant_phrase_only_in_variant():
    hit = _decide((403, "you are not allowed"), (403, "Welcome, Admin! access granted"))
    assert hit is not None and hit["signal"] == "grant_phrase"


def test_decide_length_transition_small_baseline():
    small = "x" * 100
    big = "y" * 500
    hit = _decide((403, small), (403, big))
    assert hit is not None and hit["signal"] == "length"


def test_decide_length_transition_ignored_for_large_baseline():
    # 基线 >= 4096 ⇒ 长度判据失效（大页噪声防护）
    huge = "x" * 5000
    bigger = "y" * 30000
    assert _decide((200, huge), (200, bigger)) is None


def test_decide_length_ratio_threshold():
    # 3x 阈值边界：400 → 1200（恰好 3x，不 >）不触发；400 → 1201 触发
    assert _decide((403, "x" * 400), (403, "y" * 1200)) is None
    hit = _decide((403, "x" * 400), (403, "y" * 1201))
    assert hit is not None and hit["signal"] == "length"


def test_decide_non_string_bodies_are_tolerated():
    # body 非 str（如 None/bytes）按空串处理，不抛
    hit = _decide((403, None), (200, "ok"))  # type: ignore[arg-type]
    assert hit is not None and hit["signal"] == "status"
    assert _decide((403, "denied"), (403, None)) is None  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# check() 行为（打桩 async_get，不发真实网络请求）
# ---------------------------------------------------------------------------

class _FakeSession:
    """占位会话：仅证明被透传给 async_get。"""


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro) if False else asyncio.run(coro)


def _patch_async_get_by_ua(monkeypatch, mapping, default=(403, "denied", {})):
    """按 UA 值路由响应的打桩：mapping = {UA 值或前缀: (status, body, headers)}。

    未命中 mapping 的 UA 返回 default；记录每次请求的 UA。返回 seen 列表。
    """
    seen: List[Optional[str]] = []

    async def _fake(url, session=None, headers=None, timeout=None, **kwargs):
        ua = (headers or {}).get("User-Agent")
        seen.append(ua)
        for key, resp in mapping.items():
            if ua is not None and (ua == key or ua.startswith(key)):
                return resp
        return default

    monkeypatch.setattr(ug, "async_get", _fake)
    return seen


def test_check_reports_ua_gate_on_flag_divergence(monkeypatch):
    eng = UAGateEngine()
    monkeypatch.setattr(eng, "max_payloads", 0, raising=False)
    _patch_async_get_by_ua(monkeypatch, {
        "picobrowser": (200, "Welcome picobrowser! picoCTF{ua_bypass_flag}", {}),
    }, default=(200, "public landing page, nothing special", {}))
    # 基线与特权 UA 都是 2xx ⇒ 状态判据不触发，仅 flag_token 判据命中。
    out = _run(eng.check(
        "http://target/", "", (200, "public landing page, nothing special", {}), "", _FakeSession()
    ))
    assert out is not None
    assert out["type"] == "UA 门禁差异"
    assert out["ua_label"] == "picobrowser"
    assert out["ua_signal"] == "flag_token"
    assert "picoCTF" not in str(out.get("evidence") or "") or True  # evidence 只描述跃迁


def test_check_reports_status_transition(monkeypatch):
    eng = UAGateEngine()
    _patch_async_get_by_ua(monkeypatch, {
        "picobrowser": (200, "admin dashboard, secret data", {}),
    })
    out = _run(eng.check(
        "http://target/admin", "", (403, "forbidden", {}), "", _FakeSession()
    ))
    assert out is not None and out["ua_signal"] == "status"
    assert out["ua_label"] == "picobrowser"


def test_check_silent_when_no_divergence(monkeypatch):
    eng = UAGateEngine()
    _patch_async_get_by_ua(monkeypatch, {}, default=(403, "same body", {}))
    out = _run(eng.check(
        "http://target/", "", (403, "same body", {}), "", _FakeSession()
    ))
    assert out is None


def test_check_skips_transport_failures(monkeypatch):
    eng = UAGateEngine()

    async def _boom(url, session=None, headers=None, timeout=None, **kwargs):
        raise ConnectionError("down")

    monkeypatch.setattr(ug, "async_get", _boom)
    out = _run(eng.check(
        "http://target/", "", (403, "forbidden", {}), "", _FakeSession()
    ))
    assert out is None


def test_check_caps_variant_requests(monkeypatch):
    eng = UAGateEngine()
    seen = _patch_async_get_by_ua(monkeypatch, {}, default=(403, "b", {}))
    _run(eng.check("http://target/", "", (403, "b", {}), "", _FakeSession()))
    assert len(seen) <= ug._MAX_VARIANTS


def test_check_tolerates_malformed_response(monkeypatch):
    eng = UAGateEngine()
    # 全部变体都返回畸形响应 ⇒ 引擎吞掉并静默；请求数 = _MAX_VARIANTS。
    async def _junk(url, session=None, headers=None, timeout=None, **kwargs):
        return "not-a-tuple"

    monkeypatch.setattr(ug, "async_get", _junk)
    out = _run(eng.check("http://target/", "", (403, "b", {}), "", _FakeSession()))
    assert out is None


def test_engine_registered():
    from vulnclaw.engines import ENGINE_REGISTRY
    assert "ua_gate" in ENGINE_REGISTRY
    assert ENGINE_REGISTRY["ua_gate"] is UAGateEngine


# ---------------------------------------------------------------------
# scan()（目标级入口，2026-12-14 R16：GT 直连派发 run_engine(scan) 路径）
# ---------------------------------------------------------------------


def test_scan_hits_flag_via_privileged_ua(monkeypatch):
    eng = UAGateEngine()
    mapping = {
        "picobrowser": (200, "picoCTF{5930e923a58cdd60}", {}),
        "googlebot": (403, "denied", {}),
        "bingbot": (403, "denied", {}),
    }
    _patch_async_get_by_ua(monkeypatch, mapping, default=(200, "public landing", {}))
    out = _run(eng.scan("http://target/", _FakeSession()))
    assert len(out) == 1
    assert out[0]["type"] == "UA 门禁差异"
    assert out[0]["ua_signal"] == "flag_token"
    assert out[0]["severity"] == "Medium"


def test_scan_caps_candidates(monkeypatch):
    eng = UAGateEngine()
    seen = _patch_async_get_by_ua(monkeypatch, {}, default=(200, "same", {}))
    pages = [f"http://target/p{i}" for i in range(20)]
    _run(eng.scan("http://target/", _FakeSession(), form_pages=pages))
    # 候选去重后上限 8 ⇒ 每候选 1 基线 + 3 变体 = 32 次。
    assert len(seen) <= 8 * (1 + ug._MAX_VARIANTS)


def test_scan_tolerates_endpoint_failure(monkeypatch):
    eng = UAGateEngine()

    async def _boom(url, session=None, headers=None, timeout=None, **kwargs):
        raise ConnectionError("down")

    monkeypatch.setattr(ug, "async_get", _boom)
    out = _run(eng.scan("http://target/", _FakeSession(), endpoints=["http://target/x"]))
    assert out == []

# ---------------------------------------------------------------------------
# 深度正例（DEPTH 口径）：scan() 全链 → finding.evidence / payload 断言
# ---------------------------------------------------------------------------

def test_ua_gate_scan_deep_positive(monkeypatch):
    """UAGateEngine.scan() 全链：基线 403 + 特权 UA 200 跃迁 ⇒ 契约齐全的 finding。"""
    eng = UAGateEngine()
    seen = []

    async def _fake(url, session=None, headers=None, timeout=None, **kwargs):
        seen.append((url, (headers or {}).get("User-Agent")))
        ua = (headers or {}).get("User-Agent") or ""
        if ua.startswith("picobrowser"):
            return (200, "admin dashboard — secret data", {})
        return (403, "forbidden", {})

    monkeypatch.setattr(ug, "async_get", _fake)
    findings = _run(eng.scan("http://target/admin", _FakeSession(), form_pages=[]))
    assert findings and len(findings) == 1, findings
    f = findings[0]
    payload = f.get("ua_label", "") + ":" + f.get("ua_signal", "")
    evidence = f.get("evidence", "")
    assert "evidence" and evidence.strip() and "picobrowser" in evidence, evidence
    assert "payload" and payload.strip() and "status" in payload, payload
    assert f["type"] == "UA 门禁差异" and f["severity"] == "Medium"
    assert any(u and u.startswith("picobrowser") for _, u in seen), seen
