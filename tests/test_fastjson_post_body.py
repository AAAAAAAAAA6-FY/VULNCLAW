# -*- coding: utf-8 -*-
"""Fastjson POST body 目标级自探针单元测试（2026-11-30）。

实现契约：_probe_post_body(url, session, deadline=) — json= kwarg POST、
本地/私网 opt-in、预算 ≤4 POST、进程内去重（_SELF_PROBE_ATTEMPTED[fastjson_post_body]）。
注意：实现内 from vulnclaw.core.utils import async_post 为函数内导入，
monkeypatch 必须打在 vulnclaw.core.utils.async_post 上。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.engines import framework_zero_day_engines as fz  # noqa: E402
from vulnclaw.engines.framework_zero_day_engines import (  # noqa: E402
    FastjsonDeserializationEngine,
)
import vulnclaw.core.utils as cutils  # noqa: E402
from tests.lab import LOOPBACK_BASE  # noqa: E402  回环基址单一事实源（P1-5 教义）

FINGERPRINT = "com.alibaba.fastjson.JSONException: autoType is not support"


class _Resp:
    def __init__(self, status, text):
        self._p = (status, text)

    def __getitem__(self, i):
        return self._p[i]


@pytest.fixture(autouse=True)
def _clear_dedup():
    fz._SELF_PROBE_ATTEMPTED.clear()
    yield
    fz._SELF_PROBE_ATTEMPTED.clear()


def _patch_post(monkeypatch, posts, handler):
    async def _fake_post(url, **kw):
        posts.append((url, kw.get("json")))
        return handler(url, kw.get("json"))

    monkeypatch.setattr(cutils, "async_post", _fake_post)


def _default_handler(probe_status=200):
    def _h(url, data):
        if isinstance(data, dict) and data.get("probe") == 1:
            return _Resp(probe_status, '{"msg":"ok"}')
        return _Resp(500, FINGERPRINT)
    return _h


@pytest.mark.asyncio
async def test_post_body_hit(monkeypatch):
    posts = []
    _patch_post(monkeypatch, posts, _default_handler())
    eng = FastjsonDeserializationEngine()
    f = await eng._probe_post_body(LOOPBACK_BASE + "/json", None)
    assert f is not None, "指纹命中应产出 finding"
    assert "POST" in str(f.get("type", ""))
    assert len(posts) >= 2, "先探端点再发探针"


@pytest.mark.asyncio
async def test_all_endpoints_404_no_probe_payloads(monkeypatch):
    posts = []

    def _h(url, data):
        return _Resp(404, "not found")

    _patch_post(monkeypatch, posts, _h)
    eng = FastjsonDeserializationEngine()
    f = await eng._probe_post_body(LOOPBACK_BASE + "/nope", None)
    assert f is None
    assert len(posts) == len(FastjsonDeserializationEngine.POST_PROBE_ENDPOINTS), (
        "全部 404：每端点只发探测请求，零 payload 请求"
    )


@pytest.mark.asyncio
async def test_budget_cap_four_posts(monkeypatch):
    """④ 预算截断：总 POST 数硬顶 ≤ POST_PROBE_MAX_POSTS（不依赖端点表长度）。"""
    posts = []

    def _h(url, data):
        # 端点探测永远通过、payload 永不命中指纹 → 两端点走满也必须被预算硬顶
        if isinstance(data, dict) and data.get("probe") == 1:
            return _Resp(200, '{"msg":"ok"}')
        return _Resp(200, '{"code":0}')

    _patch_post(monkeypatch, posts, _h)
    eng = FastjsonDeserializationEngine()
    f = await eng._probe_post_body("http://127.0.0.1:8092/json", None)
    assert f is None
    assert len(posts) <= FastjsonDeserializationEngine.POST_PROBE_MAX_POSTS, (
        f"预算硬顶被突破：{len(posts)} > {FastjsonDeserializationEngine.POST_PROBE_MAX_POSTS}"
    )


@pytest.mark.asyncio
async def test_non_local_zero_requests(monkeypatch):
    posts = []

    def _bad(url, data):
        raise AssertionError("非本地目标不应发任何请求")

    _patch_post(monkeypatch, posts, _bad)
    eng = FastjsonDeserializationEngine()
    f = await eng._probe_post_body("http://example.com/json", None)
    assert f is None
    assert posts == []


@pytest.mark.asyncio
async def test_dedup_second_call_zero_requests(monkeypatch):
    posts = []
    # probe_status=404 ⇒ 两端点都只发探测请求、不产出 finding，表完整走一遍；
    # 第二次调用所有端点都已在 attempted 集合 ⇒ 零新增请求。
    _patch_post(monkeypatch, posts, _default_handler(probe_status=404))
    eng = FastjsonDeserializationEngine()
    await eng._probe_post_body("http://127.0.0.1:8091/json", None)
    n_first = len(posts)
    await eng._probe_post_body("http://127.0.0.1:8091/json", None)
    assert len(posts) == n_first, "同端点二次调用应被去重"


@pytest.mark.asyncio
async def test_check_wiring_non_local_no_request(monkeypatch):
    """check() 收尾接线：非本地目标走完 check 全程不发 POST。"""
    posts = []

    def _bad(url, data):
        raise AssertionError("非本地目标不应发任何 POST")

    _patch_post(monkeypatch, posts, _bad)

    async def _fake_oob(**kw):
        return None

    monkeypatch.setattr(fz, "_run_oob_scan", _fake_oob)
    eng = FastjsonDeserializationEngine()
    f = await eng.check(
        "http://example.com/json", "", (200, "ok", {}), "",
        session=None, deadline=None,
    )
    assert f is None
    assert posts == []
