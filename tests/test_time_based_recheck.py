# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""时间盲注「延迟必须可复现」守卫（2026-11-18 真实扫描误报）。

实测（demo.testfire.net 第 3 轮）：报告在 search.jsp?query 上给出
「SQL注入-时间盲注 ... 确认延迟 1.8s (对比请求正常)」，而 curl 复测同一条 URL：
  baseline 0.53s / payload 0.55s ⇒ **纯网络抖动**，不是注入。
原实现只发**一对**请求，diff > 3.0 就成立；扫描期间目标 RTT 抖动完全能造出这个差值。

修法：超过阈值后再发一对，两次都超阈值才判成立；复测失败按不可复现处理（fail-closed）。
"""
from __future__ import annotations

import types

import pytest

from vulnclaw.engines import base as eng_base


def _fake_engine():
    return types.SimpleNamespace(time_based_threshold=4.5)


def _series(values):
    it = iter(values)
    return lambda: next(it)


def _run(monkeypatch, times, responses=None):
    """times: 按调用顺序给出的 time.time() 返回值（每对请求 2 次）。"""
    calls = {"n": 0}

    async def _fake_get(url, session=None, timeout=None, no_retry=False, **_kw):  # noqa: ARG001
        return (200, "ok")

    monkeypatch.setattr(eng_base, "async_get", _fake_get)
    clock = _series(times)
    monkeypatch.setattr(eng_base.time, "time", clock)
    import asyncio

    return asyncio.run(eng_base.BaseEngine.detect_time_based(
        _fake_engine(), "http://t/x", "q", "1 AND SLEEP(5)", "1 AND SLEEP(0)", "q=1", None))


def test_single_shot_delay_is_not_enough(monkeypatch):
    """首测 3.8s 差值、复测 0.0s ⇒ 抖动，不得成立。"""
    ok, diff = _run(monkeypatch, [0.0, 4.0, 4.0, 4.2, 4.2, 4.6, 4.6, 4.8])
    assert ok is False, (ok, diff)
    assert diff < 3.0


def test_reproducible_delay_is_accepted(monkeypatch):
    """两次都 ~3.8s 差值 ⇒ 真时间盲注，成立。"""
    ok, diff = _run(monkeypatch, [0.0, 4.0, 4.0, 4.2, 4.2, 8.2, 8.2, 8.4])
    assert ok is True, (ok, diff)
    assert diff > 3.0


def test_fast_pair_stays_negative(monkeypatch):
    """没有延迟就不发复测（零额外开销），仍然判否。"""
    ok, diff = _run(monkeypatch, [0.0, 0.6, 0.6, 0.8])
    assert ok is False
    assert diff < 3.0
