# -*- coding: utf-8 -*-
"""Struts2 S2-045 Content-Type header 目标级自探针单元测试（2026-11-30）。

实现契约：_probe_s2045(url, session, normal_text, deadline=) —
  async_get(headers={"Content-Type": OGNL}) 本地/私网 opt-in、预算 ≤6 请求、
  进程内去重（_SELF_PROBE_ATTEMPTED[struts2_s2045]）；判据=数学水印回显（579）
  或 S2-045 特征报错指纹（org.apache.struts），禁止只凭状态码判定。
注意：实现内 from vulnclaw.core.utils import async_get 为函数内导入，
monkeypatch 必须打在 vulnclaw.core.utils.async_get 上。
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
    Struts2OGNLEngine,
)
import vulnclaw.core.utils as cutils  # noqa: E402


class _Resp:
    def __init__(self, status, text):
        self._p = (status, text)

    def __getitem__(self, i):
        return self._p[i]


class _Resp3(tuple):
    """三元组响应 mock：tuple 子类对齐生产契约 async_get -> Tuple[int, str, Dict]。
    引擎对响应第三元做 isinstance(tuple) 防御，mock 必须真 tuple。"""

    def __new__(cls, status, text, headers=None):
        return super().__new__(cls, (status, text, headers or {}))


@pytest.fixture(autouse=True)
def _clear_dedup():
    fz._SELF_PROBE_ATTEMPTED.clear()
    yield
    fz._SELF_PROBE_ATTEMPTED.clear()


def _patch_get(monkeypatch, posts, handler):
    async def _fake_get(url, **kw):
        posts.append((url, kw.get("headers")))
        return handler(url, kw.get("headers"))

    monkeypatch.setattr(cutils, "async_get", _fake_get)


def _default_handler():
    def _h(url, headers):
        ct = (headers or {}).get("Content-Type", "")
        if "%{" in ct or "${" in ct:
            return _Resp(500, "Struts Problem Report\nOGNL evaluation result: 579")
        return _Resp(200, "normal page")
    return _h


@pytest.mark.asyncio
async def test_s2045_watermark_hit(monkeypatch):
    posts = []
    _patch_get(monkeypatch, posts, _default_handler())
    eng = Struts2OGNLEngine()
    f = await eng._probe_s2045("http://127.0.0.1:8081/doUpload.action", None, "")
    assert f is not None, "数学水印 579 回显应产出 finding"
    assert "579" in str(f.get("evidence", ""))
    assert "S2-045" in str(f.get("type", ""))
    assert len(posts) >= 1


@pytest.mark.asyncio
async def test_s2045_error_fingerprint(monkeypatch):
    posts = []

    def _h(url, headers):
        ct = (headers or {}).get("Content-Type", "")
        if "%{" in ct:
            return _Resp(400, "org.apache.struts2.dispatcher.multipart error")
        return _Resp(200, "normal page")

    _patch_get(monkeypatch, posts, _h)
    eng = Struts2OGNLEngine()
    f = await eng._probe_s2045("http://127.0.0.1:8081/", None, "")
    assert f is not None, "struts 报错指纹应产出疑似 finding"
    assert str(f.get("severity", "")) in ("High", "Medium")


@pytest.mark.asyncio
async def test_s2045_non_local_zero_requests(monkeypatch):
    posts = []

    def _bad(url, headers):
        raise AssertionError("非本地目标不应发任何请求")

    _patch_get(monkeypatch, posts, _bad)
    eng = Struts2OGNLEngine()
    f = await eng._probe_s2045("http://example.com/", None, "")
    assert f is None
    assert posts == []


@pytest.mark.asyncio
async def test_s2045_dedup_second_call(monkeypatch):
    posts = []

    def _h(url, headers):
        return _Resp(200, "normal page")

    _patch_get(monkeypatch, posts, _h)
    eng = Struts2OGNLEngine()
    await eng._probe_s2045("http://127.0.0.1:8081/", None, "")
    n_first = len(posts)
    await eng._probe_s2045("http://127.0.0.1:8081/", None, "")
    # 契约：key=(端点|payload) 全局去重 + 每次调用预算 8（2026-12-10：2 header + 6 水印）。
    # keys = 2 header + 4 端点×2 水印 = 10，首轮吃满 8，第二轮补剩余 2 个 —— 同一 key 永不重复探测。
    total = len(posts)
    keys = [u + "|" + str(h.get("Content-Type")) for u, h in posts]
    assert total == n_first + 2, "第二轮只补预算外剩余 key"
    assert len(set(keys)) == total, "同一 key 永不重复探测"


@pytest.mark.asyncio
async def test_s2045_budget_cap(monkeypatch):
    posts = []

    def _h(url, headers):
        return _Resp(200, "normal page")

    _patch_get(monkeypatch, posts, _h)
    eng = Struts2OGNLEngine()
    await eng._probe_s2045("http://127.0.0.1:8082/", None, "")
    assert len(posts) <= Struts2OGNLEngine._S2045_MAX_REQUESTS, "预算上限"


@pytest.mark.asyncio
async def test_s2045_header_surface_hit(monkeypatch):
    """2026-12-10 第二观测面：OGNL 写响应头 nonce，静默 200 目标实锤 S2-045。"""
    posts = []

    def _h(url, headers):
        ct = (headers or {}).get("Content-Type", "")
        if "setHeader" in ct:
            return _Resp3(200, "silent page", {"X-VLC-S2045": "CONFIRMED"})
        return _Resp3(200, "silent page", {})

    _patch_get(monkeypatch, posts, _h)
    eng = Struts2OGNLEngine()
    f = await eng._probe_s2045("http://127.0.0.1:8081/", None, "")
    assert f is not None, "响应头 nonce 回读应产出 Critical finding"
    assert str(f.get("severity", "")) == "Critical"
    assert "响应头" in str(f.get("type", ""))


@pytest.mark.asyncio
async def test_s2045_header_non_local_zero_requests(monkeypatch):
    """header 观测面同样受本地/私网 opt-in 约束。"""
    posts = []

    def _bad(url, headers):
        raise AssertionError("非本地目标不应发任何请求")

    _patch_get(monkeypatch, posts, _bad)
    eng = Struts2OGNLEngine()
    f = await eng._probe_s2045("http://example.com/", None, "")
    assert f is None
    assert posts == []
