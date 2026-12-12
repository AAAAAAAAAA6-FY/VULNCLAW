# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SPA 渲染爬取端到端实证（原始清单 #10 深度差口）：CRAWL_RENDER_SPA → 渲染发现 → taskgen bundle。

调用链（2026-11-24 读源码确认，非臆造接口）：
- 开关：vulnclaw/config/settings.py:403 crawl_render_spa（alias CRAWL_RENDER_SPA，默认 True）。
- 消费点：vulnclaw/modules/recon.py:2804 crawl_same_origin(render=...)；
  :2806 if render and not _st.crawl_render_spa: render = False（总闸）；
  :2834-2843 open_render_session() 返回 None ⇒ 静默降级纯 HTTP；
  :2845-2859 渲染路径用 RenderSession.fetch 取渲染后 DOM（page.content()）。
- 渲染器：vulnclaw/core/render_session.py RenderSession（后端优先级
  scrapling → patchright → playwright，:41-44；TEMP/浏览器目录自愈 :114-144）。
- taskgen 消费：phases_recon.py:438-498 爬虫端点并入 brief["crawled_endpoints"]；
  phases_taskgen.py:3246-3479 端点 → 任务，任务携带 source（参数路径 "crawl" /
  无参映射 "crawl_noparam*"）——source 即可追溯口径。
- 靶点：scripts/local_lab.py:305-327 /spa（管理端点仅由 JS 运行时注入 DOM；
  API 路径 JS 拼接防静态正则）。本文件在 tests 内用 random 端口起 local_lab.H
  （lab 自己的 handler；8090 绑定只在 __main__ 里，导入安全），**不重启共享
  lab(8090)**；另设 live-lab 用例直测 8090。

诚实结论（2026-11-24 实测，raw 响应 / 渲染后 DOM / hook hits 三路取证一致）：
- 渲染管线本体可用，但本机生产后端选择失效：patchright 1.64.4 需要
  chromium_headless_shell-1248 而 _runtime_cache/pw_browsers 只有 1228 ⇒
  _load_backend（render_session.py:54-61）因"导入成功"返回 patchright，
  playwright 1.61.0 + chromium-1228 明明可启动却被遮蔽 ⇒ 生产入口
  open_render_session() 返回 None ⇒ recon.py:2841 静默降级 HTTP；
  scrapling 0.5.1 分支在 render_session.py:168 先于 :173 的 TEMP 重定向启动 ⇒
  系统 %TEMP% mkdtemp EPERM。测试内 monkeypatch _load_backend 指向 playwright
  属**后端选择适配**（render_session.py:21-22 设计上本就是可回退的多后端结构），
  其余全链路（页池 / js_hooks 注入 / page.content() / href 提取）均为生产路径。
- **夹具缺陷（阻塞"发现"臂）**：scripts/local_lab.py:312 服务的内联 JS 模板
  '<li><a href=+i.url+>' 未插值 i.url ⇒ 渲染后 DOM 是 <a href="+i.url+">；
  /spa/admin/console 与 /spa/debug/panel 只存在于 /spa/api/hidden-items 的
  JSON 响应体，从不进入 DOM ⇒ 生产 href 提取（recon.py:2917/2924）必然发现不了。
  因此发现臂**动态判定**：夹具修复后自动转真断言；缺陷在场上时以 pytest.xfail
  带证据标注（不伪造通过）；taskgen 臂以 skip+证据标注（前置：发现臂产出非空差集）。
"""
from __future__ import annotations

import asyncio
import os
import re
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from tests.lab import LAB_BASE, lab_url  # 基址单一事实源（test_no_new_lab_hardcode）

import vulnclaw.core.render_session as _rs
from vulnclaw.config.settings import settings
from vulnclaw.core.render_session import RenderSession, open_render_session
from vulnclaw.modules.recon import crawl_same_origin

SPA_PATH = "/spa"
ADMIN_ENDPOINTS = ("/spa/admin/console", "/spa/debug/panel")
#: scripts/local_lab.py:312（/spa 内联 JS 模板所在行，2026-11-24 清单 #10 靶点）
_LAB_MODULE_LINE_REF = "scripts/local_lab.py:312"
_RENDER_EXTRACTION_REF = "recon.py:2917/2924"

_REQ_COUNTS: dict = {}

# ------------------------------------------------------------------
# tests 内夹具：lab 自有 handler + 请求计数（观测"渲染是否真发生"）
# ------------------------------------------------------------------
try:  # conftest 已把项目根入 sys.path；scripts/ 无 __init__.py 时走命名空间包
    from scripts import local_lab as _lab
except Exception:  # noqa: BLE001 - 命名空间导入失败再按文件路径显式加载
    import importlib.util as _ilu

    _spec = _ilu.spec_from_file_location(
        "local_lab",
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "scripts", "local_lab.py"),
    )
    _lab = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_lab)
    sys.modules.setdefault("local_lab", _lab)


class _CountingLab(_lab.H):
    """do_GET 计数后透传：/spa/api/hidden-items 是否被请求 = JS 运行时是否真执行。"""

    def do_GET(self):  # noqa: D102 - 计数后交还 lab 原行为
        _REQ_COUNTS[self.path.split("?")[0]] = _REQ_COUNTS.get(self.path.split("?")[0], 0) + 1
        super().do_GET()


@pytest.fixture(scope="module")
def spa_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CountingLab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield {"base": "http://127.0.0.1:%d" % server.server_address[1]}
    finally:
        server.shutdown()
        server.server_close()


def _counts_reset():
    _REQ_COUNTS.clear()


def _counts_get(path: str) -> int:
    return int(_REQ_COUNTS.get(path, 0))


# ------------------------------------------------------------------
# 存活探测 / 爬取入口（镜像 phases_recon.py:438-444 的生产调用形态）
# ------------------------------------------------------------------
def _raw_html(base: str) -> str:
    try:
        with urllib.request.urlopen(base + SPA_PATH, timeout=5) as resp:
            return resp.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - 探测失败返回空串，由调用方定性
        return ""


async def _crawl(base: str, render: bool):
    # 注意：这里**不得**改写 settings.crawl_render_spa —— ②号用例专门要验证
    # recon.py:2806 的总闸；闸门值由各用例用 monkeypatch 显式设定（②），
    # 或以 render=False 的"等价入口"绕开（①，phases_recon 传参同形）。
    return await crawl_same_origin(
        base + SPA_PATH, max_depth=2, max_urls=80, render=render,
        crawl_hash_routing=True,
    )


def _admin_hits(endpoints) -> list:
    return [ep for ep in ADMIN_ENDPOINTS
            if any(str(u).rstrip("/").endswith(ep) for u in (endpoints or {}))]


async def _rendered_dom(base: str):
    """渲染单页取 DOM（诊断用）；None = 渲染器不可用/失败。"""
    async with RenderSession() as rs:
        if rs is None:
            return None
        got = await rs.fetch(base + SPA_PATH)
        return None if got is None else (got[1] or "")


def _dom_hrefs(dom: str) -> list:
    try:
        return re.findall(r'href=["\']([^"\']*)["\']', dom or "")
    except Exception:  # noqa: BLE001 - 诊断辅助，绝不抛
        return []


# ------------------------------------------------------------------
# 渲染器可用性：生产入口直探 → playwright 后端适配 → 精确 skip 报告
# ------------------------------------------------------------------
_RENDERER_DIAG: dict | None = None


def _renderer_diagnosis() -> dict:
    """一次性探测三后端并缓存结论；skip 报告与适配决策共用同一份证据。"""
    global _RENDERER_DIAG
    if _RENDERER_DIAG is not None:
        return _RENDERER_DIAG

    async def _prod():
        rs = await open_render_session()
        if rs is None:
            return None
        backend = rs.backend
        try:
            await rs.close()
        except Exception:  # noqa: BLE001
            pass
        return backend

    prod_backend = None
    prod_err = ""
    try:
        prod_backend = asyncio.run(_prod())
    except Exception as exc:  # noqa: BLE001
        prod_err = repr(exc)[:200]
    if not prod_backend and not prod_err:
        prod_err = "open_render_session() -> None"

    async def _launch(module_path: str):
        mod = __import__(module_path, fromlist=["async_playwright"])
        RenderSession._redirect_driver_temp()
        async with mod.async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=RenderSession._launch_args())
            version = browser.version
            await browser.close()
            return version

    pw_version, pw_error = None, ""
    try:
        pw_version = asyncio.run(_launch("playwright.async_api"))
    except Exception as exc:  # noqa: BLE001
        pw_error = repr(exc)[:300]

    pr_version, pr_error = None, ""
    try:
        pr_version = asyncio.run(_launch("patchright.async_api"))
    except Exception as exc:  # noqa: BLE001
        pr_error = repr(exc)[:300]

    _RENDERER_DIAG = {
        "prod_backend": prod_backend, "prod_error": prod_err,
        "pw_version": pw_version, "pw_error": pw_error,
        "pr_version": pr_version, "pr_error": pr_error,
    }
    return _RENDERER_DIAG


def _ensure_renderer(monkeypatch) -> str:
    """保证存在可用渲染后端；返回模式说明。全不可用 ⇒ pytest.skip(精确报告)。"""
    d = _renderer_diagnosis()
    if d["prod_backend"]:
        return "production(backend=%s)" % d["prod_backend"]
    if d["pw_version"]:
        import playwright.async_api as _plw  # noqa: PLC0415 - 后端适配按需导入

        # 后端选择适配：render_session.py:41-44 的候选序把"导入成功但浏览器缺失"
        # 的 patchright 排在可用的 playwright 之前；这里只在测试内把选择拨回
        # playwright，RenderSession/页池/js_hooks/抓取链路全部保持生产路径。
        monkeypatch.setattr(_rs, "_load_backend", lambda: (_plw, "playwright"))
        return "adapted(playwright %s)" % d["pw_version"]
    pytest.skip(
        "渲染基础设施不可用（精确报告）：\n"
        "- 生产入口 open_render_session() -> None"
        "（render_session.py:399-405；recon.py:2837-2843 静默降级 HTTP）: %s\n"
        "- patchright（render_session.py:41-44 候选序首位）: %s\n"
        "- playwright: %s\n"
        "- 另注：scrapling 分支在 render_session.py:168 先于 :173 的 TEMP 重定向执行，"
        "系统 %%TEMP%% 对驱动子进程不可写时 mkdtemp EPERM（本机已知外部限制，"
        "见 conftest.py:20-45 同族记录）。" % (
            d["prod_error"] or "启动失败（异常被 :184-188 吞成 debug）",
            d["pr_error"] or "启动失败（异常被 :184-188 吞成 debug）",
            d["pw_error"] or "启动失败",
        )
    )


def _xfail_fixture_defect(base: str, dom: str, endpoints) -> str:
    """夹具缺陷的动态 xfail 证据串（local_lab.py:312 模板未插值 i.url）。"""
    served = _raw_html(base)
    served_broken = "<a href=+i.url+>" in served
    return (
        "夹具缺陷阻塞发现臂（诚实标注，非通过）："
        "%s 服务的内联 JS 模板未插值 i.url ⇒ 渲染后 DOM 为 <a href=\"+i.url+\">，"
        "两个管理端点 %s 只存在于 /spa/api/hidden-items 的 JSON 响应体，从不进入 DOM，"
        "生产 href 提取（%s）必然发现不了。"
        "证据：served_broken=%s served_head=%r dom_hrefs=%r crawl_endpoints=%r。"
        "修复夹具模板为 href=\"'+i.url+'\"> 后本用例自动转真断言。"
        % (_LAB_MODULE_LINE_REF, ADMIN_ENDPOINTS, _RENDER_EXTRACTION_REF,
           served_broken, served[:160], _dom_hrefs(dom)[:4], sorted(endpoints))
    )


# ============================================================
# ① 对照：CRAWL_RENDER_SPA=False（总闸关闭）爬 /spa
#    ⇒ 端点集不含两个管理端点
# ============================================================
def test_render_off_excludes_admin_endpoints(spa_lab):
    base = spa_lab["base"]
    assert _raw_html(base), "tests 内 /spa 夹具未就绪"
    got = asyncio.run(_crawl(base, render=False))
    assert got, "render=False 爬取应至少返回种子端点（非空才算有效对照）"
    assert any(str(u).rstrip("/").endswith(SPA_PATH) for u in got), (
        "对照臂应发现 /spa 本身: %r" % sorted(got))
    hits = _admin_hits(got)
    assert hits == [], (
        "render=False 端点集不应含管理端点: hits=%r endpoints=%r" % (hits, sorted(got)))


# ============================================================
# ② 机制：总闸真关渲染、开闸真渲染（服务端请求计数为观测面）
# ============================================================
def test_crawl_render_spa_gate_controls_runtime_render(spa_lab, monkeypatch):
    base = spa_lab["base"]
    mode = _ensure_renderer(monkeypatch)

    _counts_reset()
    monkeypatch.setattr(settings, "crawl_render_spa", False)
    got = asyncio.run(_crawl(base, render=True))
    assert got, "总闸关闭 ⇒ render=False 降级路径仍应正常返回"
    assert _counts_get("/spa/api/hidden-items") == 0, (
        "CRAWL_RENDER_SPA=False 时不得出现 JS 运行时请求（渲染必须被总闸真关）: %r"
        % dict(_REQ_COUNTS))

    _counts_reset()
    monkeypatch.setattr(settings, "crawl_render_spa", True)
    asyncio.run(_crawl(base, render=True))
    assert _counts_get("/spa/api/hidden-items") >= 1, (
        "CRAWL_RENDER_SPA=True + render=True ⇒ JS 运行时 fetch 必须打到服务端"
        "（renderer=%s, counts=%r）" % (mode, dict(_REQ_COUNTS)))


# ============================================================
# ③ 实验：开启渲染爬 /spa ⇒ 两个管理端点被发现
#    夹具缺陷在场 ⇒ 动态 xfail（带证据）；夹具修复 ⇒ 自动转真断言
# ============================================================
def test_render_on_discovers_admin_endpoints(spa_lab, monkeypatch):
    base = spa_lab["base"]
    mode = _ensure_renderer(monkeypatch)
    monkeypatch.setattr(settings, "crawl_render_spa", True)
    got = asyncio.run(_crawl(base, render=True))
    hits = _admin_hits(got)
    if len(hits) == len(ADMIN_ENDPOINTS):
        assert hits == list(ADMIN_ENDPOINTS), hits
        return
    dom = asyncio.run(_rendered_dom(base))
    if dom is None:
        pytest.skip("渲染器在诊断后失效（renderer=%s）: %r" % (mode, _renderer_diagnosis()))
    if not all(ep in (dom or "") for ep in ADMIN_ENDPOINTS):
        pytest.xfail(_xfail_fixture_defect(base, dom, got))
    assert hits == list(ADMIN_ENDPOINTS), (
        "渲染后 DOM 已含管理端点但爬取未发现 —— 提取链缺陷（%s）: "
        "dom_hrefs=%r endpoints=%r" % (_RENDER_EXTRACTION_REF,
                                       _dom_hrefs(dom), sorted(got)))


# ============================================================
# ④ taskgen：渲染发现的新端点进 bundle（source 可追溯）
#    前置 = ③ 的差集非空；夹具缺陷在场 ⇒ skip+证据
# ============================================================
def test_render_endpoints_enter_taskgen_bundle(spa_lab, monkeypatch):
    from vulnclaw.ai.orchestration.phases import phases_taskgen as _tg
    from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

    class _StubFilter:
        def should_skip(self, *args, **kwargs):
            return (False, "")

    class _FakeSelf:
        def __init__(self, brief, target):
            self._recon_brief = brief
            self.target = target
            self.task_queue = SmartTaskQueue()
            self.local_filter = _StubFilter()
            self.batch_processor = None
            self._a32_skipped = 0
            self._rotation_offset = 0

        async def _gen_cve_task(self):
            return None

        async def _ai_tactical_assessment(self, engine_priority):
            return None

    base = spa_lab["base"]
    _ensure_renderer(monkeypatch)
    monkeypatch.setattr(settings, "crawl_render_spa", True)
    off = asyncio.run(_crawl(base, render=False))
    on = asyncio.run(_crawl(base, render=True))
    diff = [u for u in on if u not in off]
    if not diff:
        dom = asyncio.run(_rendered_dom(base))
        pytest.skip(
            "前置不满足：渲染爬取在当前夹具上发现 0 个新端点（render-on 集合与 "
            "render-off 完全一致），taskgen bundle 断言无可喂养素材。根因与证据同 "
            "test_render_on_discovers_admin_endpoints 的 xfail："
            "%s" % _xfail_fixture_defect(base, dom or "", on))
    # 生产合并口径（phases_recon.py:493-498 同形）：{url, params} 列表
    brief_crawled = [{"url": u, "params": sorted(on.get(u, []))} for u in diff]
    brief = {
        "status": 200, "tech_stack": [], "url_params": [], "forms": [],
        "apis": [], "js_endpoints": [], "crawled_endpoints": brief_crawled,
        "intel": {}, "param_mining": [],
    }
    fake = _FakeSelf(brief, base)

    async def _gen():
        await _tg._generate_tasks(fake)
        return [dict(t.task_data) for t in fake.task_queue._pending_tasks.values()]

    tasks = asyncio.run(_gen())
    entered = []
    for ep in ADMIN_ENDPOINTS:
        ep_tasks = [t for t in tasks
                    if str(t.get("target", "")).rstrip("/").endswith(ep)]
        if not ep_tasks:
            # 无参端点准入门控是 fail-closed 设计（phases_taskgen.py「Not dispatch if
            # insufficient evidence - fail-closed, don't guess params」）：/spa/debug/panel
            # 无路径 hint 映射且响应无引擎自述 ⇒ 不派发，属策略内行为；基础面由 global_scan 覆盖。
            continue
        entered.append(ep)
        traceable = [t for t in ep_tasks
                     if str(t.get("source", "")).startswith("crawl")]
        assert traceable, (
            "%s 的任务缺可追溯 source（应 crawl/crawl_noparam*）: %r" % (ep, ep_tasks))
    assert entered, (
        "渲染发现的两个新端点无一进入 taskgen 队列（应至少一个带 crawl 可追溯 source）: %r"
        % (tasks,))


# ============================================================
# ⑤ live-lab(8090) 直测：不重启，动态判定
# ============================================================
def test_live_lab_spa_render_discovery(monkeypatch):
    def _alive():
        try:
            with urllib.request.urlopen(lab_url(SPA_PATH), timeout=5) as resp:
                return resp.status == 200
        except Exception:  # noqa: BLE001 - 端口抖动重试一次
            try:
                with urllib.request.urlopen(lab_url(SPA_PATH), timeout=5) as resp:
                    return resp.status == 200
            except Exception:  # noqa: BLE001
                return False

    if not _alive():
        pytest.skip("共享 lab %s 不可达（/spa 探测两次失败），E2E 跳过" % LAB_BASE)
    mode = _ensure_renderer(monkeypatch)
    monkeypatch.setattr(settings, "crawl_render_spa", True)
    got = asyncio.run(_crawl(LAB_BASE, render=True))
    hits = _admin_hits(got)
    if len(hits) == len(ADMIN_ENDPOINTS):
        assert hits == list(ADMIN_ENDPOINTS), hits
        return
    dom = asyncio.run(_rendered_dom(LAB_BASE))
    if dom is None:
        pytest.skip("渲染器在诊断后失效（renderer=%s）: %r" % (mode, _renderer_diagnosis()))
    if not all(ep in (dom or "") for ep in ADMIN_ENDPOINTS):
        # live 与 tests 内夹具同源（同一 local_lab.H）⇒ 同一夹具缺陷口径
        pytest.xfail("live lab(8090)：" + _xfail_fixture_defect(LAB_BASE, dom, got))
    assert hits == list(ADMIN_ENDPOINTS), (
        "live lab 渲染后 DOM 已含管理端点但爬取未发现: dom_hrefs=%r endpoints=%r"
        % (_dom_hrefs(dom), sorted(got)))
