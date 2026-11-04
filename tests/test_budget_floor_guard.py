# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""核心攻击引擎保底池守卫（2026-11-04，A3/Wave2）。

存在理由（AGENTS.md 第二节：新增能力必须自带守卫）：
  Altoro 实测（2026-11-04）：常规 HTTP 预算耗尽后，弱口令引擎对 /login /signin
  /auth/login /user/login 的真值线（admin/admin 等）被「预算耗尽」拦截，一次都没
  打出去 ⇒ 检出率虚低。修复：核心攻击引擎在常规预算耗尽后仍可消耗一份保底份额
  （档位预算的 12%），直到保底池也耗尽才真正拦截。

覆盖 5 场景：
  ① 常规预算耗尽时核心引擎仍放行（保底未耗尽）
  ② 保底池也耗尽后核心引擎被拦
  ③ 非核心引擎在常规耗尽即被拦（保底不外借）
  ④ 硬上限不被突破（显式静态封顶下保底禁用 ⇒ 总请求数 ≤ 静态上限）
  ⑤ 既有语义回归：未耗尽时行为与改前一致
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core import utils as U  # noqa: E402
from vulnclaw.core.settings import settings as _settings  # noqa: E402

URL = "http://t.test/login"  # 既有预算测试同款公网形 host（非回环，不触发豁免）


@pytest.fixture(autouse=True)
def _isolate_floor(monkeypatch):
    """双计数器 + tiers 缓存隔离：保证用例之间零顺序依赖。"""
    monkeypatch.setattr(U, "_TIERS_CACHE", None)
    monkeypatch.setattr(U, "_TARGET_SCALE", {})
    U.reset_http_budget()
    yield
    U.reset_http_budget()


def _auto_mode(monkeypatch, tiers):
    """纯自动分档模式：explicit=0 + auto 开 + tiers JSON（保底池适用）。"""
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", True)
    monkeypatch.setattr(_settings, "http_budget_tiers", tiers)


def _static_mode(monkeypatch, n):
    """显式静态封顶模式：auto 关（保底池禁用，硬上限绝对）。"""
    monkeypatch.setattr(_settings, "http_max_requests_per_target", n)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)


# ------------------------------------------------------- ① 常规耗尽，核心引擎放行

def test_core_engine_passes_when_regular_budget_exhausted(monkeypatch):
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 10}]')
    for _ in range(10):
        U._count_http_request(URL)  # 常规预算 10 已灌满
    assert U.http_budget_exhausted(URL) is True  # 无引擎标识 ⇒ 常规闸照拦
    assert U.http_budget_exhausted(URL, engine="weak_credential") is False  # 保底放行
    # 保底记账在 _http_request 闸内（exhausted 是纯查询不自增）；
    # 这里手工模拟闸内记账：floor = max(1, round(10*0.12)) = 1 ⇒ 消耗 1 次后保底枯竭。
    U._HTTP_FLOOR_COUNT["t.test"] = U._HTTP_FLOOR_COUNT.get("t.test", 0) + 1
    assert U.http_budget_exhausted(URL, engine="weak_credential") is True  # 保底也耗尽
    assert U.http_budget_exhausted(URL, engine="sqli") is True


def test_floor_limit_matches_ratio(monkeypatch):
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 100}]')
    # floor = max(1, round(100 * 0.12)) = 12
    for _ in range(100):
        U._count_http_request(URL)
    assert U.http_budget_exhausted(URL) is True
    # 灌 floor-1 次保底后仍放行
    for i in range(U._budget_floor_limit(100) - 1):
        U._HTTP_FLOOR_COUNT["t.test"] = i + 1
        assert U.http_budget_exhausted(URL, engine="sqli") is False
    # 灌满 floor 后被拦
    U._HTTP_FLOOR_COUNT["t.test"] = U._budget_floor_limit(100)
    assert U.http_budget_exhausted(URL, engine="sqli") is True


# ------------------------------------------------------- ② 保底池也耗尽 ⇒ 拦

def test_core_engine_blocked_after_floor_exhausted(monkeypatch):
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 10}]')
    for _ in range(10):
        U._count_http_request(URL)
    floor = U._budget_floor_limit(10)  # max(1, round(1.2)) = 1
    assert floor >= 1
    U._HTTP_FLOOR_COUNT["t.test"] = floor
    assert U.http_budget_exhausted(URL, engine="weak_credential") is True


# ------------------------------------------------------- ③ 非核心引擎不外借保底

def test_non_core_engine_blocked_immediately(monkeypatch):
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 10}]')
    for _ in range(10):
        U._count_http_request(URL)
    # 空引擎（httpx 通道/调用方未标识）= 改前行为：常规耗尽即拦
    assert U.http_budget_exhausted(URL) is True
    assert U.http_budget_exhausted(URL, engine="") is True
    # 非核心名单（recon/指纹/安全头类）不外借
    assert U.http_budget_exhausted(URL, engine="recon") is True
    assert U.http_budget_exhausted(URL, engine="fingerprint") is True
    assert U.http_budget_exhausted(URL, engine="security_headers") is True
    # 大小写不敏感匹配核心名单
    assert U.http_budget_exhausted(URL, engine="Weak_Credential") is False
    # 保底账本必须仍为空——非核心引擎从未消耗保底份额
    assert U._HTTP_FLOOR_COUNT.get("t.test", 0) == 0


# ------------------------------------------------------- ④ 硬上限不被突破

def test_static_cap_disables_floor_total_never_exceeds_cap(monkeypatch):
    _static_mode(monkeypatch, 5)  # 显式静态封顶 5：保底禁用
    for _ in range(5):
        U._count_http_request(URL)
    assert U.http_budget_exhausted(URL, engine="weak_credential") is True  # 保底禁用⇒拦
    assert U._HTTP_FLOOR_COUNT.get("t.test", 0) == 0
    # 且 even in auto mode: floor ≤ budget ⇒ 常规+保底总数 ≤ budget * 1.12？——不！
    # 硬上限语义 = 保底池本身 ⊆ 档位预算（floor = 12% of budget），不是 budget*1.12。
    # 静态封顶（explicit>0）时 min(chosen, explicit) 已把档位钳到 explicit，
    # 保底禁用 ⇒ 总放行数恰为 explicit，硬上限字面成立。


def test_floor_share_is_subset_of_tier_budget(monkeypatch):
    """保底份额是档位预算的子集语义：floor ≤ budget 恒真（不突破 HTTP_BUDGET_TIERS）。"""
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 10}]')
    budget = U.effective_http_budget(URL)
    assert budget == 10
    floor = U._budget_floor_limit(budget)
    assert floor <= budget
    assert floor == 1  # round(10*0.12)=1
    # 换档位后必须失效 tiers 缓存（实现侧 _parse_budget_tiers 有模块级缓存，既有口径）
    U._TIERS_CACHE = None
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 300}]')
    budget = U.effective_http_budget(URL)
    assert budget == 300
    floor = U._budget_floor_limit(budget)
    assert floor == 36  # round(300*0.12)=36
    assert floor <= budget


# ------------------------------------------------------- ⑤ 既有语义回归

def test_unchanged_when_not_exhausted(monkeypatch):
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 10}]')
    U._count_http_request(URL)  # 1 < 10
    assert U.http_budget_exhausted(URL) is False
    assert U.http_budget_exhausted(URL, engine="weak_credential") is False
    assert U.http_budget_exhausted(URL, engine="anything") is False


def test_budget_zero_means_unlimited(monkeypatch):
    _auto_mode(monkeypatch, '[]')  # tiers 空 ⇒ 回落 explicit=0 ⇒ 不限
    assert U.effective_http_budget(URL) == 0
    for _ in range(50):
        U._count_http_request(URL)
    assert U.http_budget_exhausted(URL) is False
    assert U.http_budget_exhausted(URL, engine="sqli") is False


def test_loopback_exempt_untouched(monkeypatch):
    """回环豁免路径与保底池零交集（既有 test_loopback_budget_exempt 口径不变）。"""
    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 10}]')
    loop = "http://127.0.0.1:8080/login"
    for _ in range(30):
        U._count_http_request(loop)
    assert U.http_budget_exhausted(loop) is False
    assert U.http_budget_exhausted(loop, engine="weak_credential") is False
    assert U._HTTP_FLOOR_COUNT.get("127.0.0.1", 0) == 0  # 豁免路径不记保底账


def test_reset_clears_floor_counter():
    # _target_host 对裸域名返回 ''（urlparse 无 scheme）⇒ 单 host 清除用完整 URL 形态，
    # 与既有测试口径一致（test_execution_controls.py 的 budget fixture 也只全清）。
    U._HTTP_FLOOR_COUNT["t.test"] = 5
    U._HTTP_FLOOR_COUNT["other.host"] = 3
    U.reset_http_budget("http://t.test/")  # 单 host 清除（key = hostname 小写）
    assert "t.test" not in U._HTTP_FLOOR_COUNT
    assert U._HTTP_FLOOR_COUNT.get("other.host") == 3
    U.reset_http_budget()  # 全清
    assert U._HTTP_FLOOR_COUNT == {}


def test_engine_kwarg_not_leaked_and_floor_accounted_in_gate(monkeypatch):
    """真跑 _http_request 闸内路径（async，假 session）：

    2026-11-04 E2E 实测抓出的错位 bug 的守卫：保底记账若放在 _count_http_request
    **之后**判定，「填满预算的最后一个常规请求」会被错记成保底消耗 ⇒ 保底池被
    常规流量偷走一格，真实链路上保底净效果为零。本用例钉死正确时序：
    常规请求绝不产生 floor 记账；只有常规满后的保底放行才记账。

    同时验证 engine kwarg 在闸前被 kwargs.pop 消费（否则透传 aiohttp ⇒ TypeError）。
    """
    import asyncio

    _auto_mode(monkeypatch, '[{"max_assets": -1, "budget": 2}]')
    monkeypatch.setattr(_settings, "allowed_scope", [])  # 空 = 全放行
    monkeypatch.setattr(_settings, "http_archive", False)

    captured = {}

    class _FakeContent:
        async def read(self, n):
            return b""

    class _FakeResp:
        status = 200
        headers = {}
        content = _FakeContent()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    class _FakeSession:
        def request(self, method, url, **kw):
            captured.update(kw)
            return _FakeResp()

    async def _drive():
        results = []
        for _ in range(2):
            results.append(await U._http_request(
                "GET", URL, session=_FakeSession(), no_retry=True,
                no_dedup=True, engine="weak_credential"))
        return results

    results = asyncio.run(_drive())
    # 常规预算 2 次全部放行
    assert [r[0] for r in results] == [200, 200]
    # 关键断言：常规请求不产生保底记账（错位 bug 回归守卫）
    assert U._HTTP_FLOOR_COUNT.get("t.test", 0) == 0
    # engine 不透传 aiohttp（在闸前被消费）
    assert "engine" not in captured

    # 第 3 次：常规满 ⇒ 保底放行且记账 1（floor = max(1, round(2*0.12)) = 1）
    r3 = asyncio.run(U._http_request(
        "GET", URL, session=_FakeSession(), no_retry=True,
        no_dedup=True, engine="weak_credential"))
    assert r3[0] == 200
    assert U._HTTP_FLOOR_COUNT.get("t.test") == 1

    # 第 4 次：保底也耗尽 ⇒ 拦截
    r4 = asyncio.run(U._http_request(
        "GET", URL, session=_FakeSession(), no_retry=True,
        no_dedup=True, engine="weak_credential"))
    assert r4[0] == 0 and "REQUEST-BUDGET" in r4[1]

    # 第 5 次：非核心引擎常规满即拦，保底账不动（不外借）
    r5 = asyncio.run(U._http_request(
        "GET", "http://t.test/other", session=_FakeSession(), no_retry=True,
        no_dedup=True, engine="recon"))
    assert r5[0] == 0 and "REQUEST-BUDGET" in r5[1]
    assert U._HTTP_FLOOR_COUNT.get("t.test") == 1
