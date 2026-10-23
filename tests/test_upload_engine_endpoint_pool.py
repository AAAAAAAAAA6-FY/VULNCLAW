# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""FileUploadEngine 端点池消费 + origin 相对探测 + 预算护栏 单元测试。

背景（实测，2026-10-21，R17 /upload 漏报）：
  全局扫描把 recon 已发现的端点以 endpoints= 传给 engine.scan()，
  但 FileUploadEngine 此前**完全忽略** kwargs，只拿 target 自己拼路径 ——
  而 target 常常已经带路径（http://h:8090/upload），拼出来的是
  /upload/upload、/upload/file 这种不存在的 URL，30 次探测全空转，
  最后又被 engine_task_timeout_s 超时杀掉 ⇒ 零 finding。

本文件全部离线：async_get / async_post 用替身，不发任何网络请求。
钉住四件事：
  1. scan() 消费 kwargs["endpoints"]（端点池里已知的上传页不能被无视）；
  2. discover_endpoints() 的路径候选相对 **origin** 探测（不相对 target 本身）；
  3. _pool_upload_candidates() 只按 URL 关键字预筛，不猜参数名、不跨站；
  4. 预算护栏：预算耗尽即停手（fail-closed，不超时不误报）。
"""
import asyncio

import pytest

from vulnclaw.engines import input_content_engines as mod
from vulnclaw.engines.input_engines import FileUploadEngine

UPLOAD_FORM = (
    '<html><body><form method="post" enctype="multipart/form-data">'
    '<input type="file" name="file"><button>Upload</button></form></body></html>'
)
UPLOAD_OK_BODY = "upload success: /uploads/test.txt saved"


def _path_of(url: str) -> str:
    from urllib.parse import urlsplit
    return urlsplit(str(url)).path or "/"


def _make_fakes(monkeypatch, upload_paths):
    """upload_paths 里的路径返回上传表单，其余一律 404；POST 一律成功。"""
    seen = {"get": [], "post": []}

    async def fake_get(url, session=None, timeout=None, no_retry=False, **kw):
        seen["get"].append(str(url))
        if _path_of(url) in upload_paths:
            return (200, UPLOAD_FORM, {})
        return (404, "not found", {})

    async def fake_post(url, data=None, json=None, session=None, headers=None,
                        timeout=None, no_retry=False, **kw):
        seen["post"].append(str(url))
        return (200, UPLOAD_OK_BODY, {})

    monkeypatch.setattr(mod, "async_get", fake_get)
    monkeypatch.setattr(mod, "async_post", fake_post)
    return seen


def test_scan_consumes_endpoint_pool(monkeypatch):
    """端点池里已知的上传页（不在 30 条硬编码路径表里）也必须被扫到。"""
    eng = FileUploadEngine()
    seen = _make_fakes(monkeypatch, {"/account/avatar"})

    findings = asyncio.run(eng.scan(
        "http://fixture.local/",
        object(),
        endpoints=[{"url": "http://fixture.local/account/avatar"}],
    ))

    assert seen["post"], "端点池里的上传页没有被实测（kwargs['endpoints'] 被忽略）"
    assert any("/account/avatar" in u for u in seen["post"]), seen["post"]
    types = [str(f.get("type") or "") for f in findings]
    assert any(t.startswith("文件上传") for t in types), types
    sev = {str(f.get("severity") or "") for f in findings}
    assert sev & {"High", "Critical"}, sev


def test_scan_probes_paths_relative_to_origin(monkeypatch):
    """target 带路径时，路径候选必须相对 origin 拼，不能拼成 /upload/upload。"""
    eng = FileUploadEngine()
    seen = _make_fakes(monkeypatch, {"/upload"})

    asyncio.run(eng.scan("http://fixture.local/upload", object()))

    probed = [_path_of(u) for u in seen["get"]]
    assert "/upload/upload" not in probed, probed
    assert "/upload/file" not in probed, probed
    assert "/upload" in probed, probed


def test_pool_upload_candidates_filters_by_keyword_only():
    """端点池预筛只认 URL 关键字（不猜参数名、去掉 query），同 origin 由下游收窄。"""
    eng = FileUploadEngine()
    pool = [
        {"url": "http://fixture.local/upload?q=1"},
        {"url": "http://fixture.local/accounts/profile"},
        {"url": "http://fixture.local/static/app.js"},
        {"url": "http://other.local/upload"},
        "http://fixture.local/import",
        "",
        None,
    ]
    out = eng._pool_upload_candidates(pool)
    assert "http://fixture.local/static/app.js" not in out, out
    assert "http://fixture.local/upload" in out, out
    assert "http://fixture.local/import" in out, out


def test_discover_endpoints_drops_cross_origin_pool_entries(monkeypatch):
    """端点池里的站外 URL 绝不能被当上传端点探（上传请求不得发到站外）。"""
    eng = FileUploadEngine()
    seen = _make_fakes(monkeypatch, {"/upload"})

    out = asyncio.run(eng.discover_endpoints(
        "http://fixture.local/",
        object(),
        extra=["http://other.local/upload", "http://fixture.local/upload"],
    ))

    assert out == ["http://fixture.local/upload"], out
    assert not any("other.local" in u for u in seen["get"]), seen["get"]


def test_budget_guard_stops_scanning_when_exhausted(monkeypatch):
    """预算耗尽必须收手：不发 POST、不产出 finding（fail-closed）。"""
    eng = FileUploadEngine()
    seen = _make_fakes(monkeypatch, {"/upload"})
    monkeypatch.setattr(eng, "_expired", lambda deadline: True)

    findings = asyncio.run(eng.scan("http://fixture.local/upload", object()))

    assert not seen["post"], "预算已耗尽仍发了上传请求"
    assert findings == [], findings


def test_budget_seconds_scales_with_engine_timeout(monkeypatch):
    """预算秒数 = 单任务硬上限 × 安全系数，且有下限。"""
    from vulnclaw.core.settings import settings

    eng = FileUploadEngine()
    monkeypatch.setattr(settings, "engine_task_timeout_s", 100)
    assert eng._budget_seconds() == pytest.approx(100 * eng._BUDGET_SAFETY)

    monkeypatch.setattr(settings, "engine_task_timeout_s", 1)
    assert eng._budget_seconds() >= 20.0
