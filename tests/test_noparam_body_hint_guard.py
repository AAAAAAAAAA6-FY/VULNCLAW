# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""无参端点派发：路径表盲区 + 「响应自述」第二证据源（2026-11-05）。

根因（实测）
------------
`_NOPARAM_PATH_HINTS` 是**纯路径正则表**，天然覆盖不到**根路径**（`/` 不含任何
关键词）。而根路径恰恰常承载"单参数取址/取文件"接口 —— 实测 `ssrf_fetch` 靶机
就是 `GET /?url=...`。后果链：
  端点被爬到 → 引擎已注册 → 但 `_noparam_hint_matches('/')` 返回 `[]`
  ⇒ **没有任务派下去** ⇒ `SSRFEngine.check()` 从未被调用 ⇒ 全流程扫描 finding=0。
（`run_v100_scan` 对该靶机实测 63 个结果键、真实发包、finding 数 0。）

补法：加**第二路证据源** —— 服务端自己的响应正文说"缺少 url / 需要参数"。
这是"该端点读某个参数"的**服务端自述证据**，比继续猜路径名更硬。
纪律：证据不命中就不派（fail-closed，绝不退回"随便塞个 url 参数"）。
"""

import pytest

from vulnclaw.ai.orchestration.phases import phases_taskgen as T


def test_root_path_has_no_path_hint():
    """前提断言：根路径确实在路径表盲区里（这条解释为什么需要第二证据源）。"""
    assert T._noparam_hint_matches("/", {"ssrf": 7, "sqli": 7}) == []
    # 对照：带关键词的路径照旧命中（零回归）
    assert ("ssrf", "url") in T._noparam_hint_matches("/fetch", {"ssrf": 7})


@pytest.mark.parametrize("body,expect", [
    ("url required", ("ssrf", "url")),
    ("url is required", ("ssrf", "url")),
    ("missing url parameter", ("ssrf", "url")),
    ("missing parameter", ("sqli", "id")),
    ("缺少参数", ("sqli", "id")),
    ("file is required", ("lfi", "file")),
])
def test_body_hint_matches_self_described_need(body, expect):
    """服务端自述需要参数 ⇒ 映射到对应引擎（带语义参数名）。"""
    got = T._noparam_body_hint_matches(body, {"ssrf": 7, "sqli": 7, "lfi": 7})
    assert expect in got


@pytest.mark.parametrize("body", [
    "", "   ", "<html>home</html>", "1 row: id=1", "OK", "welcome",
])
def test_body_hint_is_fail_closed(body):
    """无自述证据 ⇒ **不派**（绝不退回"随便塞个参数"）。"""
    assert T._noparam_body_hint_matches(body, {"ssrf": 7, "sqli": 7, "lfi": 7}) == []


def test_body_hint_respects_engine_allowlist():
    """非空白名单 ⇒ 白名单外引擎不得被派出（与路径表 `_av and ...` 同口径）。

    注：空 dict 表示"没有评分表"⇒ 不过滤（与 `_noparam_hint_matches` 逐字一致）。
    这条守卫锁的是"真正的白名单裁剪"，不是"池被清空就静默零派发"。
    """
    assert T._noparam_body_hint_matches("url required", {"sqli": 7}) == []
    # 白名单里含 ssrf ⇒ 放行
    assert ("ssrf", "url") in T._noparam_body_hint_matches("url required", {"ssrf": 7})


@pytest.mark.asyncio
async def test_probe_returns_empty_on_transport_failure(monkeypatch):
    """探测失败 / 传输层哨兵 ⇒ 空串（调用方据此不派任务）。"""
    async def _bad(url, **kw):
        return (0, "[REQUEST-FAILED] connect refused", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _bad)
    assert await T._probe_noparam_body("http://127.0.0.1:1/") == ""


@pytest.mark.asyncio
async def test_probe_returns_empty_on_server_error(monkeypatch):
    """5xx / 429 不是可用证据（服务端错误页的自述不可信）。"""
    async def _e500(url, **kw):
        return (500, "url required", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _e500)
    assert await T._probe_noparam_body("http://t/") == ""


@pytest.mark.asyncio
async def test_probe_returns_body_on_success(monkeypatch):
    """正常响应（含 4xx 业务语义）⇒ 返回正文，供自述匹配。"""
    async def _ok(url, **kw):
        return (400, "url required", {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _ok)
    body = await T._probe_noparam_body("http://t/")
    assert "url required" in body
    assert T._noparam_body_hint_matches(body, {"ssrf": 7}) == [("ssrf", "url")]


# ============================================================
# 零爬取兜底：扫描目标自身必须进入端点池（2026-11-05）
# ============================================================
def test_self_target_is_always_an_endpoint():
    """**实测根因**：爬虫把根路径 `GET /` 判为无效入口（该端点裸 GET 返回 400，
    业务语义是"必须带 url 参数"）⇒ `crawled_endpoints` **完全为空**
    ⇒ 端点循环一次都不跑 ⇒ 无参端点派发（含响应自述）无从触发
    ⇒ 全流程零 finding（实测 ssrf_fetch 靶机 finding 数 0）。

    目标 URL 是**用户显式给出**的入口，不需要爬虫再"发现"一次。
    修法：`_crawled_budget` 先塞入目标自身（params=[]），再拼爬取结果。
    删掉这条 ⇒ 零爬取场景下整条派发链路重新空转。
    """
    import inspect

    from vulnclaw.ai.orchestration.phases import phases_taskgen as TG

    src = inspect.getsource(TG._generate_tasks)
    # 断言"目标自身入池"这一动作存在于端点池构造处（行为级守卫见下一条）
    assert "_self_target" in src, "_generate_tasks 不再把目标自身补进端点池"
    assert '_crawled_budget.append({"url": _self_target' in src, (
        "目标自身不再是端点池的第一个条目 ⇒ 零爬取时无端点可派发")


def test_body_hint_module_exports_probe():
    """探测实现必须真的存在（否则第二证据源永远拿不到正文）。"""
    from vulnclaw.ai.orchestration.phases import phases_taskgen as TG

    assert callable(getattr(TG, "_probe_noparam_body", None))
    assert callable(getattr(TG, "_noparam_body_hint_matches", None))
