# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.
"""渲染面 / SPA 深爬模块（最小可用版）。

RenderCrawler.render(url) 用 headless Chromium 渲染页面，产出结构化 dict：

- routes:    渲染后可见的路由（location.hash + DOM 中的 a[href^="#"]）；
- endpoints: page.on("request") 拦截到的 fetch/xhr 请求 URL（前端真实发出的）；
- links:     渲染后 DOM 中的链接（相对链接按当前页面 URL 解析为绝对地址）；
- degraded:  True 表示浏览器渲染失败，结果来自 static_extract 静态降级。

实现纪律：

- 任何浏览器级异常（playwright 缺失 / chromium 未下载或修订版不匹配 / 启动、
  导航失败）一律走降级路径 static_extract(html)，degraded=True，绝不向外抛异常；
- chromium 二进制不可用时模块仍然可用（自动降级为静态提取），如实标注而非
  静默失败；
- recon 侧已有静态 JS 分析（collectors.JSDeepAnalyzer 等），本模块的价值在
  "渲染后"信息：hash/history 路由与前端 fetch/xhr 端点——这些静态提取看不到。
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin
from urllib.request import Request, urlopen

__all__ = ["BrowserRenderError", "RenderCrawler", "static_extract"]

DEFAULT_MAX_PAGES = 10
DEFAULT_BUDGET_S = 60.0
_NAV_TIMEOUT_MS = 10_000
_STATIC_FETCH_TIMEOUT_S = 10.0
_ASYNC_SETTLE_MS = 300

class BrowserRenderError(RuntimeError):
    """浏览器渲染阶段不可恢复失败（由 render() 捕获并降级）。"""

# ---- 静态提取正则（纯启发式，够最小可用版；扫描整段 HTML 以覆盖内联 onclick） ----
_A_HREF_RE = re.compile(r"<a\b[^>]*?href\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_FETCH_CALL_RE = re.compile(r"\bfetch\s*\(\s*[\"']([^\"']*)[\"']")
_AXIOS_METHOD_RE = re.compile(
    r"\baxios\s*\.\s*(?:get|post|put|delete|patch|head|request)\s*\(\s*[\"']([^\"']*)[\"']"
)
_AXIOS_CALL_RE = re.compile(r"\baxios\s*\(\s*[\"']([^\"']*)[\"']")
_SKIP_PREFIXES = ("javascript:", "data:", "blob:", "about:", "mailto:", "tel:")

_ROUTES_JS = """() => {
  const out = new Set();
  const h = location.hash;
  if (h && h !== "#") out.add(h);
  document.querySelectorAll('a[href^="#"]').forEach((a) => {
    const v = a.getAttribute("href");
    if (v && v !== "#") out.add(v);
  });
  return Array.from(out);
}"""

_LINKS_JS = """() => Array.from(document.querySelectorAll("a[href]"))
  .map((a) => a.getAttribute("href"))
  .filter((v) => v && v !== "#")"""

def static_extract(html: str, base_url: str = "") -> Dict[str, Any]:
    """从静态 HTML 提取 hash 路由 / JS 字面量端点 / 链接。

    纯函数：不依赖浏览器、不联网、绝不抛异常；任何失败返回空结构
    （degraded=True）。端点识别覆盖 fetch('x') / fetch("x") /
    axios.get|post|put|delete|patch('x') / axios('x')，以及 onclick 等内联
    属性里的同类字面量。
    """
    result: Dict[str, Any] = {"routes": [], "endpoints": [], "links": [], "degraded": True}
    if not isinstance(html, str) or not html:
        return result
    try:
        routes: List[str] = []
        links: List[str] = []
        seen_routes: Set[str] = set()
        seen_links: Set[str] = set()
        for href in _A_HREF_RE.findall(html):
            href = href.strip()
            if not href:
                continue
            if href.startswith("#") and href != "#" and href not in seen_routes:
                seen_routes.add(href)
                routes.append(href)
            if href.lower().startswith(_SKIP_PREFIXES):
                continue
            resolved = urljoin(base_url, href) if base_url else href
            if resolved and resolved != "#" and resolved not in seen_links:
                seen_links.add(resolved)
                links.append(resolved)
        endpoints: List[str] = []
        seen_eps: Set[str] = set()
        for regex in (_FETCH_CALL_RE, _AXIOS_METHOD_RE, _AXIOS_CALL_RE):
            for raw in regex.findall(html):
                ep = raw.strip()
                if not ep or ep.lower().startswith(_SKIP_PREFIXES) or ep in seen_eps:
                    continue
                seen_eps.add(ep)
                endpoints.append(ep)
        result["routes"] = routes
        result["links"] = links
        result["endpoints"] = endpoints
    except Exception:
        pass
    return result

class RenderCrawler:
    """headless 渲染爬取器：浏览器可用时真实渲染，否则静态降级。"""

    def __init__(self, headless: bool = True, user_agent: Optional[str] = None) -> None:
        self.headless = headless
        self.user_agent = user_agent

    def render(
        self,
        url: str,
        max_pages: int = DEFAULT_MAX_PAGES,
        budget_s: float = DEFAULT_BUDGET_S,
    ) -> Dict[str, Any]:
        """渲染入口：任何异常都不外抛；浏览器级失败自动降级 static_extract。"""
        try:
            return self._render_with_playwright(url, max_pages=max_pages, budget_s=budget_s)
        except Exception:
            return self._render_degraded(url)

    # ---- 降级路径 ----

    def _render_degraded(self, url: str) -> Dict[str, Any]:
        """浏览器不可用时的降级：urllib 抓初始 HTML 后静态提取（尽力而为）。"""
        html = ""
        try:
            req = Request(
                url,
                headers={"User-Agent": self.user_agent or "vulnclaw-render-crawler/0.1"},
            )
            with urlopen(req, timeout=_STATIC_FETCH_TIMEOUT_S) as resp:
                html = resp.read().decode("utf-8", errors="replace")
        except Exception:
            html = ""
        result = static_extract(html, base_url=url)
        result["degraded"] = True
        return result

    # ---- 渲染路径 ----

    def _render_with_playwright(
        self,
        url: str,
        max_pages: int,
        budget_s: float,
    ) -> Dict[str, Any]:
        try:
            from playwright.sync_api import sync_playwright
        except Exception as exc:  # playwright 包缺失
            raise BrowserRenderError("playwright import failed: %s" % exc) from exc

        routes: List[str] = []
        endpoints: List[str] = []
        links: List[str] = []
        seen_routes: Set[str] = set()
        seen_eps: Set[str] = set()
        seen_links: Set[str] = set()

        def absorb(
            new_routes: List[str],
            new_endpoints: List[str],
            new_links: List[str],
        ) -> None:
            for item in new_routes or []:
                if item and item not in seen_routes:
                    seen_routes.add(item)
                    routes.append(item)
            for item in new_endpoints or []:
                if item and item not in seen_eps:
                    seen_eps.add(item)
                    endpoints.append(item)
            for item in new_links or []:
                if item and item not in seen_links:
                    seen_links.add(item)
                    links.append(item)

        collected_eps: Set[str] = set()

        def on_request(request: Any) -> None:
            try:
                if request.resource_type in ("fetch", "xhr"):
                    u = request.url
                    if u:
                        collected_eps.add(u)
            except Exception:
                pass

        deadline = time.monotonic() + max(float(budget_s), 1.0)
        pages_cap = max(int(max_pages), 1)
        visited = 0
        first_ok = False

        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(headless=self.headless)
            except Exception as exc:  # chromium 未下载 / 修订版不匹配 / 启动失败
                raise BrowserRenderError("chromium launch failed: %s" % exc) from exc
            try:
                kwargs: Dict[str, Any] = {}
                if self.user_agent:
                    kwargs["user_agent"] = self.user_agent
                context = browser.new_context(**kwargs)
                page = context.new_page()
                page.on("request", on_request)

                queue: List[str] = [url]
                enqueued: Set[str] = {url}
                while queue and visited < pages_cap and time.monotonic() < deadline:
                    target = queue.pop(0)
                    remaining_ms = max(int((deadline - time.monotonic()) * 1000), 1_000)
                    nav_timeout = min(remaining_ms, _NAV_TIMEOUT_MS)
                    try:
                        page.goto(target, wait_until="networkidle", timeout=nav_timeout)
                    except Exception:
                        try:
                            page.goto(
                                target,
                                wait_until="domcontentloaded",
                                timeout=nav_timeout,
                            )
                        except Exception:
                            if not first_ok:
                                raise BrowserRenderError("navigate failed: %s" % target)
                            continue
                    first_ok = True
                    visited += 1
                    try:
                        page.wait_for_timeout(_ASYNC_SETTLE_MS)
                    except Exception:
                        pass
                    page_url = page.url
                    dom_routes = self._safe_evaluate(page, _ROUTES_JS)
                    dom_links = self._safe_evaluate(page, _LINKS_JS)
                    full_links: List[str] = []
                    for href in dom_links:
                        if href.lower().startswith(_SKIP_PREFIXES):
                            continue
                        full_links.append(urljoin(page_url, href))
                    absorb(list(dom_routes), sorted(collected_eps), full_links)
                    collected_eps.clear()
                    # hash 路由继续渲染（同源导航，受 max_pages / 预算约束）
                    for r in dom_routes:
                        candidate = urljoin(page_url, r)
                        if candidate not in enqueued:
                            enqueued.add(candidate)
                            queue.append(candidate)
            finally:
                try:
                    browser.close()
                except Exception:
                    pass

        if not first_ok:
            raise BrowserRenderError("no page rendered")
        return {"routes": routes, "endpoints": endpoints, "links": links, "degraded": False}

    @staticmethod
    def _safe_evaluate(page: Any, js: str) -> List[str]:
        try:
            value = page.evaluate(js)
            return [v for v in (value or []) if isinstance(v, str)]
        except Exception:
            return []
