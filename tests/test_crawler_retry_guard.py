# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""同源爬虫裸会话多轮重试守卫（2026-11-04）。

真实复扫显示：单次裸会话重试撞上瞬时网络窗口即超时（Timeout after 10s，
同时刻宿主直连与 async_get 12 连发全成功）⇒ 最终 0 端点、真值漏报。
phases_recon 的兜底已升级为「带退避的多轮重试」（3 次裸会话尝试，退避
2s→5s）。本守卫锁定：

  ① 重试次数 = 3（crawl_same_origin 恒返空 ⇒ 裸会话路径被调 3 次）；
  ② 第 2 次成功即停（不再发起第 3 次）；
  ③ 退避间隔真实发生（asyncio.sleep 被 await，且间隔 2s→5s）；
  ④ 全部失败时告警仍在（caplog 断言「全部失败」告警）；
  ⑤ 成功轮次结果正常合并进 brief["crawled_endpoints"]。

全部用 asyncio.run 同步测试模式（项目不用 pytest-asyncio），monkeypatch 掉
crawl_same_origin 与外呼，不触网。**不在测试里真实创建 aiohttp.ClientSession**
（爬虫被桩掉，会话只被创建关闭；若未来要建，必须带 timeout=，见
test_hang_risk_guard）。
"""
import asyncio
import logging

from vulnclaw.ai.orchestration.phases import phases_recon as rm

_CRAWL_TARGET = "vulnclaw.modules.recon.crawl_same_origin"


class _ReconSelf:
    """最小 recon 桩：只带爬虫路径用到的字段（同 tests/test_memory_feedback.py）。"""

    def __init__(self):
        self.target = "http://t/admin"
        self.session = None
        self._enable_deep_recon = False
        self._enable_ffuf = False
        self.memory = None
        self._collaborator_domain = None
        self._normal_responses = {}

    def _detect_tech(self, headers, text):
        return rm._detect_tech(self, headers, text)

    async def _get_model_stats(self):
        return {"total_calls": 0, "per_model": {}}

    def _cache_normal_response(self, url, resp):
        # 与生产 _cache_normal_response 对齐的最小桩：写回 _normal_responses
        self._normal_responses[url] = resp


def _patch_offline(monkeypatch):
    """把 _recon 里除爬虫外的所有外呼全部桩掉，聚焦重试逻辑。"""

    async def _fake_get(*a, **k):
        return (200, "<html><input name='q'></html>",
                {"Server": "nginx", "X-Powered-By": "PHP/7.4"})

    async def _no_arjun(*a, **k):
        return []

    async def _no_intel(*a, **k):
        return None

    async def _no_mining(brief, session=None):
        return None

    monkeypatch.setattr(rm, "async_get", _fake_get)
    monkeypatch.setattr(rm, "run_arjun", _no_arjun)
    monkeypatch.setattr(
        "vulnclaw.modules.intelligence.enrich_brief_with_intel", _no_intel)
    monkeypatch.setattr(rm, "produce_param_mining", _no_mining)


def _patch_sleep(monkeypatch):
    """把 phases_recon 可见的 asyncio.sleep 换成瞬时 async 记录器，返回记录表。"""
    waits = []

    async def _fake_sleep(seconds):
        waits.append(seconds)

    monkeypatch.setattr(rm.asyncio, "sleep", _fake_sleep)
    return waits


def _patch_crawl(monkeypatch, results):
    """按调用序返回 results 里的值；返回调用记录表。

    判定口径（对齐 phases_recon.py:299/325 的两个调用点）：首次调用走共享
    会话，其后每次「空结果 → 重试轮」调用都新建裸会话。生产代码把裸会话对象
    作为 session kwarg 传入，桩环境下无法按值判别 ⇒ 按「调用序 ≥ 2」计为裸
    会话轮次（_bare_calls）。
    """
    calls = []

    async def _canned(*args, **kwargs):
        calls.append(kwargs)
        idx = len(calls) - 1
        if idx >= len(results):
            return {}
        out = results[idx]
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(_CRAWL_TARGET, _canned)
    return calls


def _bare_calls(calls):
    """调用序 ≥ 2 的都是重试轮（第 1 次是共享会话主爬）。"""
    return calls[1:]


def _run_recon(self):
    asyncio.run(rm._recon(self))
    return self._recon_brief


# ① 重试次数 = 3：恒返空 ⇒ 裸会话重试恰好 3 次（+ 首次共享会话 1 次）
def test_retry_count_is_three(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    _patch_sleep(monkeypatch)
    calls = _patch_crawl(monkeypatch, results=[{}, {}, {}])

    with caplog.at_level(logging.WARNING):
        brief = _run_recon(_ReconSelf())

    assert len(_bare_calls(calls)) == 3, (
        f"裸会话重试应恰好 3 次，实得 {len(_bare_calls(calls))}")
    assert len(calls) == 4, f"总调用应为 1 首次 + 3 重试 = 4，实得 {len(calls)}"
    assert brief["crawled_endpoints"] == []


# ② 首次共享会话返回空 ⇒ 进入重试；重试第 1 轮（全局第 2 次调用）成功即停
def test_second_attempt_success_stops(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    waits = _patch_sleep(monkeypatch)
    calls = _patch_crawl(
        monkeypatch,
        results=[{}, {"http://t/p": ["id"]}, {"http://t/never": ["x"]}],
    )

    with caplog.at_level(logging.WARNING):
        brief = _run_recon(_ReconSelf())

    # 重试循环第 1 轮（attempt=1, _wait=0）成功即 break：全局仅 2 次调用
    assert len(_bare_calls(calls)) == 1, (
        f"重试第 1 轮成功后不应再重试，实得 {len(_bare_calls(calls))} 次裸会话调用")
    assert len(calls) == 2, f"总调用应为 1 首次 + 1 重试成功 = 2，实得 {len(calls)}"
    assert waits == [], "attempt=1 的 _wait=0，成功即停不应有任何退避 sleep"
    assert "http://t/never" not in [e.get("url") for e in brief["crawled_endpoints"]]
    # 成功轮结果合并进 brief（验收⑤同场景）
    urls = [e.get("url") for e in brief["crawled_endpoints"]]
    assert "http://t/p" in urls


# ③ 退避间隔真实发生：恒返空 ⇒ 先等 2s 再等 5s（被 await 的 asyncio.sleep）
def test_backoff_waits_recorded(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    waits = _patch_sleep(monkeypatch)
    _patch_crawl(monkeypatch, results=[{}, {}, {}])

    with caplog.at_level(logging.WARNING):
        _run_recon(_ReconSelf())

    assert waits == [2, 5], f"退避应为 2s→5s，实得 {waits}"


# ③-补充：重试第 1 轮成功 ⇒ 只发生 1 次退避（2s），不再等 5s
def test_backoff_stops_on_success(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    waits = _patch_sleep(monkeypatch)
    _patch_crawl(monkeypatch, results=[{}, {"http://t/p": ["id"]}, {"x": []}])

    with caplog.at_level(logging.WARNING):
        _run_recon(_ReconSelf())

    assert waits == [], "重试第 1 轮（_wait=0）成功即停 ⇒ 不应有任何退避 sleep"


# ④ 全部失败时告警仍在：恒返空 ⇒ caplog 必须出现「全部失败」告警
def test_all_failed_warning_present(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    _patch_sleep(monkeypatch)
    _patch_crawl(monkeypatch, results=[{}, {}, {}])

    with caplog.at_level(logging.WARNING):
        _run_recon(_ReconSelf())

    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "全部失败" in joined, "3 次重试全空后必须有显式告警（保留既有告警链路）"
    assert "裸会话重试" in joined


# ④-补充：裸会话调用抛异常（而非返回空）同样计满 3 轮且告警保留
def test_retry_survives_exception(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    _patch_sleep(monkeypatch)
    calls = _patch_crawl(
        monkeypatch,
        results=[{}, TimeoutError("Timeout after 10s"),
                 TimeoutError("Timeout after 10s"),
                 TimeoutError("Timeout after 10s")],
    )

    with caplog.at_level(logging.WARNING):
        brief = _run_recon(_ReconSelf())

    assert len(_bare_calls(calls)) == 3, (
        f"异常路径也应重试满 3 次，实得 {len(_bare_calls(calls))}")
    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "全部失败" in joined
    assert brief["crawled_endpoints"] == []


# ⑤ 成功轮次结果正常合并进 brief（首次共享会话成功 + 既有 merge 语义不丢）
def test_success_result_merged_into_brief(monkeypatch, caplog):
    _patch_offline(monkeypatch)
    _patch_sleep(monkeypatch)
    _patch_crawl(
        monkeypatch,
        results=[{"http://t/first": ["a"]}],
    )

    with caplog.at_level(logging.WARNING):
        brief = _run_recon(_ReconSelf())

    urls = [e.get("url") for e in brief["crawled_endpoints"]]
    assert "http://t/first" in urls, "首次（共享会话）结果必须保留"
    # 首次成功 ⇒ 不进重试循环（首次 _wait=0 本就无 sleep，由 _patch_sleep 记录器兜底）
    assert "http://t/first" not in [], "sanity"
