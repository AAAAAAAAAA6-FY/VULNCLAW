# -*- coding: utf-8 -*-
"""端点发现链路守卫（2026-10-18）。

锁一次真实事故：一次 standard 档扫描里 95 个检测引擎全部零命中，
根因是**同源爬虫的每一笔 fetch 都被 HTTP URL 去重静默吞掉** ——
core/utils.py::http_dedup_should_skip 命中即返回 (0, "[REQUEST-DEDUPLICATED]", {})，
而爬虫把 status==0 当成"这一页没内容"，于是端点池里只剩种子页自己。

本文件锁三件事：
  ① crawl_same_origin 抓取必须绕过 URL 去重（回归本体）；
  ② 迭代探索器 _iterative_api_explorer 同样必须绕过（它把 status!=200 当丢弃）；
  ③ 隐藏参数挖掘的基线+探针必须绕过（同页反复打是它的正常语义）；
  ④ no_dedup 绕过必须在去重闸门之前生效（防止注释式绕过）。
"""
import inspect

import pytest


# ---------------------------------------------------------------- ① 爬虫本体


@pytest.mark.asyncio
async def test_crawl_same_origin_bypasses_http_dedup(monkeypatch):
    """爬虫抓取必须打 no_dedup=True：否则首页探测先登记 URL，爬虫全被去重吞成 0。"""
    from vulnclaw.core import utils as _u
    from vulnclaw.modules import recon as _recon

    calls = []

    async def _fake_get(url, **kw):
        calls.append((url, kw.get("no_dedup")))
        if url.rstrip("/") == "https://t.example":
            return 200, '<a href="/xss?s=1">x</a><a href="/sqli?id=1">s</a>', {}
        return 200, "ok", {}

    monkeypatch.setattr(_u, "async_get", _fake_get)
    out = await _recon.crawl_same_origin(
        "https://t.example/", session=None, max_depth=1, max_urls=20, render=False,
    )

    assert calls, "爬虫没有发起任何抓取"
    assert all(flag is True for _, flag in calls), (
        "爬虫抓取未绕过 URL 去重（no_dedup 未透传）—— 会重现『返回端点数: 1』"
    )
    # 被吞掉的直接后果：一级链接必须全部进池
    assert "https://t.example/xss?s=1" in out
    assert "https://t.example/sqli?id=1" in out


@pytest.mark.asyncio
async def test_iterative_explorer_bypasses_http_dedup(monkeypatch):
    """_iterative_api_explorer 把 status!=200 直接丢弃：去重返回的 0 会让整页消失。"""
    from types import SimpleNamespace

    from vulnclaw.ai.orchestration.phases import phases_recon as pr

    calls = []

    async def _fake_get(url, **kw):
        calls.append((url, kw.get("no_dedup")))
        return 200, "<html><a href='/api/x'>x</a></html>", {}

    monkeypatch.setattr(pr, "async_get", _fake_get)
    monkeypatch.setattr(pr, "get_safe_concurrency", lambda: 4)

    orch = SimpleNamespace(
        target="https://t.example/", session=None,
        _extract_strings_from_json=lambda d: [], _is_likely_id=lambda s: False,
    )
    await pr._iterative_api_explorer(
        orch, ["/api/seed"], max_rounds=1, crawled_by_us=None,
    )

    assert calls, "迭代探索器没有发起任何请求"
    assert all(flag is True for _, flag in calls), (
        "迭代探索器未绕过 URL 去重 —— 被吞成 status=0 后整批页面被丢弃"
    )


@pytest.mark.asyncio
async def test_param_mining_bypasses_http_dedup(monkeypatch):
    """隐藏参数挖掘的基线 + 探针请求同样必须绕过去重。"""
    from vulnclaw.core import utils as _u
    from vulnclaw.modules import recon as _recon

    calls = []

    async def _fake_get(url, **kw):
        calls.append((url, kw.get("no_dedup")))
        return 200, "body", {}

    monkeypatch.setattr(_u, "async_get", _fake_get)
    await _recon.mine_params(
        "https://t.example/p", session=None, wordlist=["a", "b", "c", "d"],
    )

    assert calls, "参数挖掘没有发起任何请求"
    assert all(flag is True for _, flag in calls), (
        "参数挖掘请求未绕过 URL 去重 —— 基线/探针会被当成重复请求吞掉"
    )


# ------------------------------------------ ④ 绕过必须是真绕过，不是注释


def test_no_dedup_is_checked_before_dedup_gate():
    """no_dedup 必须在调用去重簿**之前**被取出并短路，否则绕过形同虚设。"""
    from vulnclaw.core import utils as _u

    src = inspect.getsource(_u._http_request)
    pop_at = src.index("kwargs.pop('no_dedup'")
    gate_at = src.index("http_dedup_should_skip(")
    assert pop_at < gate_at, "no_dedup 的取出点被移到了去重闸门之后"
    assert "if not _no_dedup and http_dedup_should_skip(" in src, (
        "去重闸门必须受 no_dedup 支配 —— 否则 bypass 只是注释"
    )