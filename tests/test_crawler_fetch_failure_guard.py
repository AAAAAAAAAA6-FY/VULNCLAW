# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""同源爬虫「传输失败不得冒充空页面」守卫（2026-11-04）。

真实事故：共享 aiohttp session 被上游并发组收口关闭后，`async_get` **不抛异常**，
返回 `(0, "[REQUEST-FAILED] Network error: Session is closed", {})`。而 `_visit`
的闸门只判 `status is None` ⇒ status=0 被当成「抓到一张没有链接的页面」登记进
results ⇒ 队列立刻空 ⇒ 同源爬虫只剩种子自己。

实测对照（`_runtime_cache/tmp/probe_crawl_closed_session.py`）：
  A 关闭的 session → 1 端点 0 参数
  B 同一个站点、裸 session → 23 端点 21 带参
  C A 的端点全无参数（证明不是"站点只有一页"）

本守卫锁三件事，缺一条都判红：
  ① 传输失败**不入池**（结果里不能出现那个 URL）；
  ② 失败**不静默**（caplog 必须出现「抓取失败」，否则塌成 0 端点与
     「目标本来就没有链接」在日志里长得一模一样）；
  ③ 反向对照——正常 200 页面照常入池、且**不**误报失败（防止把闸门写成
     「一律不认」，那样测试也会绿）。

判据为什么必须带反向对照：只断言「失败不入池」的话，把 `results[url]` 整段
删掉也能绿——那时爬虫什么都没抓到，缺陷换了个形态活下来。
"""
import asyncio
import logging

from vulnclaw.modules.recon import crawl_same_origin

_TARGET = "http://crawl-gate-guard.invalid/"
_FAILED_RESP = (0, "[REQUEST-FAILED] Network error: Session is closed", {})
_OK_HTML = ('<html><body>'
            '<a href="/forum.asp?id=1">forum</a>'
            '<a href="/search.asp?q=x">search</a>'
            '</body></html>')


def _patch_async_get(monkeypatch, responder):
    """把 `crawl_same_origin` 内部局部 import 的 async_get 换成桩。

    `crawl_same_origin` 在函数体内 `from vulnclaw.core.utils import async_get`，
    所以必须打在 `vulnclaw.core.utils` 模块属性上，打在本模块上不生效。
    """
    calls = []

    async def _fake(url, **kwargs):
        calls.append(url)
        return responder(url, len(calls))

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _fake)
    return calls


def _crawl():
    return asyncio.run(crawl_same_origin(_TARGET, session=None,
                                        max_depth=1, max_urls=10, render=False))


def test_transport_failure_is_not_recorded_as_page(monkeypatch, caplog):
    """① + ②：传输失败既不进结果，也必须在日志里说出来。"""
    _patch_async_get(monkeypatch, lambda url, n: _FAILED_RESP)

    with caplog.at_level(logging.WARNING):
        out = _crawl()

    assert _TARGET not in out, (
        f"传输失败被当成页面登记了：{sorted(out)}"
        "（这正是「23 端点塌成 1」的机制）")
    assert out == {}, f"全失败时不应有任何端点，实得 {sorted(out)}"

    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "抓取失败" in joined, (
        "失败必须显式告警：否则「塌成 0 端点」与「目标本来就没有链接」无法区分")


def test_failure_count_is_reported_with_total(monkeypatch, caplog):
    """② 补充：回收时给出失败次数，便于判断是一次抖动还是全程不通。"""
    _patch_async_get(monkeypatch, lambda url, n: _FAILED_RESP)

    with caplog.at_level(logging.WARNING):
        _crawl()

    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "抓取失败 1 次" in joined, f"应报出失败次数，实际日志：{joined}"


def test_normal_page_still_enters_pool(monkeypatch, caplog):
    """③ 反向对照：正常页面必须照常入池，且不得误报失败。"""
    def _responder(url, n):
        return (200, _OK_HTML, {}) if n == 1 else _FAILED_RESP

    _patch_async_get(monkeypatch, _responder)

    with caplog.at_level(logging.WARNING):
        out = _crawl()

    assert _TARGET in out, f"种子页本身必须入池，实得 {sorted(out)}"
    # 带 query 的链接按原样入池（不剥 query —— 那是 endpoint_key 的职责，不是爬虫的）
    assert out[f"{_TARGET}forum.asp?id=1"] == ["id"], (
        f"链接参数必须被抽出，实得 {sorted(out.items())}")

    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "抓取失败" in joined, (
        "后续子页失败仍须计失败（只是种子页成功，不等于全站通）")
    assert "抓取失败（首个）" in joined, "首条失败应带 URL，便于定位是哪一层断的"
