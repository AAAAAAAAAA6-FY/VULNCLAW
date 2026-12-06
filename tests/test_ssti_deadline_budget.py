# -*- coding: utf-8 -*-
"""tests/test_ssti_deadline_budget.py —— SSTI 引擎预算内自收口（回归护栏）

缺陷（2026-10-22 R24/R24b 修）
------------------------------
生产轮 coverage.json 里 ssti 引擎在 4 个端点上全部 status=failed / reason=timeout，
墙钟 1085s / 1354s。真实成因有两层：
  1) SSTI 是最后一个不感知 deadline 的注入引擎 —— L0(1 发) + L1(10 发) + 二次复核(1 发)
     + L2(11 发) + L3(17 发) 固定串行发包，每发 timeout=settings.timeout(30s)，
     编排层下发的 76.5s 引擎预算根本约束不住它；
  2) L1 的 WAF 分支走 BaseEngine.try_waf_bypass，该链预算从**它自己**起算，链内每发
     safe_request 固定 timeout=30s（base.py:1119），单发就能吃掉 30s —— 剩余 2s 预算时
     仍可能再挂 30s，越过外层 wait_for ⇒ 整份结果被丢弃（连已确认的 L1 finding 也没了）。

改法（src/vulnclaw/engines/web_injection_engines.py）
--------------------------------------------------
1) 模块级统一口径：_resolve_deadline / _budget_remaining / _converge_timeout；
2) check() 入口预算门：剩余 <= _BUDGET_MIN_VIABLE_S(0.5s) 直接 return None，**零请求**；
3) 每个 HTTP 请求 timeout = min(base_timeout, max(1.0, 剩余预算))；
4) L0/L1/L2/L3 每个子阶段前判剩余预算，耗尽即收口；
5) 预算耗尽时**返回已确认的 finding**（l1_result / l2_result），不整份丢弃；
6) R24b：SSTIEngine 覆写 try_waf_bypass —— 剩余预算 <= WAF_BYPASS_MIN_BUDGET_S(5s) 时
   直接跳过绕过；否则把基类绕过链包进 asyncio.wait_for(_converge_timeout(...))，
   超时写失败记忆并返回 None。**type 字符串逐字未改。**

本文件覆盖
----------
(a) 预算充裕 ⇒ 正常检出，type 含 "SSTI"；
(b) 预算 3s ⇒ 请求 timeout 全部收敛到 <= ~3s，引擎在预算内自行收口（不发满 22 发）；
(c) 预算 0.4s ⇒ 立刻 return None 且**零请求**；
(d) 中途预算耗尽 ⇒ 返回**已确认的 L1 结果**，而不是 None / 不是被外层砍掉；
(e) WAF 绕过按预算收敛：剩余 < 5s 时不进基类链路；剩余充裕时正常透传。

全部离线（monkeypatch 打桩 async_get），不依赖靶场存活。
"""

import asyncio
import time

import pytest

import vulnclaw.engines.base as be
import vulnclaw.engines.web_injection_engines as wie
from vulnclaw.engines.web_injection_engines import SSTIEngine

TARGET = "http://example.com/ssti?name=1"
PARAM = "name"
PARSED_QUERY = "name=1"

# L0 回显探针 marker（与引擎常量同源，避免两边漂移）
MARKER = SSTIEngine.L0_PROBE_MARKER

# 干净基线正文：无数字 49、无 WAF 特征、无模板引擎签名；长度 > 100。
CLEAN_BODY = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
    "incididunt ut labore et dolore magna aliqua ut enim ad minim veniam quis nostrud "
    "exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat duis aute "
) * 2

# 无命中响应：与基线不同（L0 判据②：2xx 且与基线不同 ⇒ 放行），但既无 marker 也无 49。
NOHIT_BODY = CLEAN_BODY + " tail"

# 命中响应：marker 回显（L0 过）+ "49"（L1 {{7*7}} 命中）+ 长度 < 500
# ⇒ 走 _check_l1 的 "not is_in_normal_response and len(text) < 500" 分支，
#   产出 type = "SSTI-L1算术检测(Jinja2/Twig/Nunjucks)"、stage = L1。
HIT_BODY = "echo=" + MARKER + " result=49 done"


class _Harness:
    """打桩计数器：记录 async_get 每次调用（URL / timeout）并模拟单发耗时。"""

    def __init__(self, cost=0.0, hit=False):
        self.calls = []
        self.cost = cost
        self.hit = hit

    def install(self, monkeypatch):
        async def _fake_async_get(url, session=None, timeout=None, **kwargs):
            self.calls.append((str(url), timeout))
            if self.cost:
                await asyncio.sleep(self.cost)
            # P2-7 fp 门对齐（2026-12-01 引擎契约）：二次复核请求（URL 含 1337*2）
            # 必须回显新算式结果 2674，否则 L1 一律按单次巧合不产出 —— 打桩同步该契约。
            _u = str(url).replace("%2A", "*")
            if self.hit and "1337*2" in _u:
                return (200, "echo=" + MARKER + " result=2674 done",
                        {"content-type": "text/html"})
            return (200, HIT_BODY if self.hit else NOHIT_BODY,
                    {"content-type": "text/html"})

        monkeypatch.setattr(wie, "async_get", _fake_async_get)
        monkeypatch.setattr(be, "async_get", _fake_async_get)
        return self

    @property
    def timeouts(self):
        return [t for _url, t in self.calls if t is not None]


def _engine():
    eng = SSTIEngine()
    eng._fingerprint_cache = {}
    return eng


async def _run(eng, **kwargs):
    return await eng.check(url=TARGET, param=PARAM,
                           normal_resp=(200, CLEAN_BODY, {}),
                           parsed_query=PARSED_QUERY, session=None, **kwargs)


# ---------------------------------------------------------------------------
# (a) 预算充裕 ⇒ 正常检出
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_ample_budget_detects_ssti(monkeypatch):
    """(a) 预算充裕（60s）：正常检出，type 含 "SSTI"，stage=L1。"""
    h = _Harness(cost=0.0, hit=True).install(monkeypatch)

    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run(_engine(), deadline=time.monotonic() + 60.0), timeout=20.0)
    elapsed = time.monotonic() - t0

    assert result is not None, "预算充裕时 L1 必须检出 SSTI"
    assert "SSTI" in result["type"], result["type"]
    assert result.get("stage") == "L1"
    assert result["parameter"] == PARAM
    assert elapsed < 5.0, f"离线打桩不该慢：{elapsed:.2f}s"
    assert h.calls, "至少要发 L0 探针"


# ---------------------------------------------------------------------------
# (b) 预算 3s ⇒ timeout 收敛 + 预算内收口
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_b_three_second_budget_converges_timeouts(monkeypatch):
    """(b) 预算 3s、单发 0.6s：所有请求 timeout 收敛到 <= ~3s，且不发满 22 发。"""
    h = _Harness(cost=0.6, hit=False).install(monkeypatch)

    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run(_engine(), deadline=time.monotonic() + 3.0), timeout=20.0)
    elapsed = time.monotonic() - t0

    assert result is None, "无命中响应不应产出 finding"
    assert h.calls, "L0 探针应已发出"
    assert elapsed < 3.9, f"引擎未在预算内收口：{elapsed:.2f}s"
    # 收敛断言：没有一个请求能拿到超过剩余预算的 timeout（+50ms 容差）
    assert max(h.timeouts) <= 3.05, h.timeouts
    assert min(h.timeouts) >= 1.0, h.timeouts
    # 固定串行发包是 1(L0)+10(L1)+11(L2)+17(L3)=39 发；预算 3s 必须远小于此
    assert len(h.calls) <= 8, f"预算内不该发 {len(h.calls)} 发"


# ---------------------------------------------------------------------------
# (c) 预算 0.4s ⇒ 零请求 return None
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_c_expired_budget_returns_none_without_any_request(monkeypatch):
    """(c) 剩余预算 0.4s（< _BUDGET_MIN_VIABLE_S）：立刻 return None，一个请求都不发。"""
    h = _Harness(cost=0.0, hit=True).install(monkeypatch)

    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run(_engine(), deadline=time.monotonic() + 0.4), timeout=10.0)
    elapsed = time.monotonic() - t0

    assert result is None
    assert h.calls == [], f"预算不足必须零请求，实际发了 {len(h.calls)} 发"
    assert elapsed < 0.5


@pytest.mark.asyncio
async def test_c2_already_expired_deadline_returns_none(monkeypatch):
    """(c2) deadline 已过期：同样零请求 return None。"""
    h = _Harness(cost=0.0, hit=True).install(monkeypatch)

    result = await asyncio.wait_for(
        _run(_engine(), deadline=time.monotonic() - 5.0), timeout=10.0)

    assert result is None
    assert h.calls == []


# ---------------------------------------------------------------------------
# (d) 中途预算耗尽 ⇒ 返回已确认结果
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_d_budget_exhaustion_midway_returns_confirmed_result(monkeypatch):
    """(d) L1 已确认、L2 途中预算耗尽：返回 L1 的 finding（不是 None）。"""
    h = _Harness(cost=0.5, hit=True).install(monkeypatch)

    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run(_engine(), deadline=time.monotonic() + 3.0), timeout=20.0)
    elapsed = time.monotonic() - t0

    assert result is not None, "预算中途耗尽也必须返回已确认的 L1 结果"
    assert "SSTI" in result["type"], result["type"]
    assert result.get("stage") == "L1"
    assert elapsed < 4.0, f"引擎未在预算内收口：{elapsed:.2f}s"
    # L0 + L1(第 1 发即命中) + L2 若干发 ⇒ 明显多于 2 发，说明确实进过 L2 才被预算截断
    assert len(h.calls) > 2, f"应已进入 L2 阶段：{len(h.calls)} 发"
    assert len(h.calls) < 1 + 1 + 11 + 17, "不该跑满全部 payload"


# ---------------------------------------------------------------------------
# (e) WAF 绕过按预算收敛（R24b）
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_e_waf_bypass_skipped_when_budget_low(monkeypatch):
    """(e) 剩余预算 1s（< WAF_BYPASS_MIN_BUDGET_S=5s）：不进基类绕过链，直接 None。"""
    eng = _engine()
    eng._ssti_deadline = time.monotonic() + 1.0

    called = {"n": 0}

    async def _boom(*args, **kwargs):
        called["n"] += 1
        raise AssertionError("预算不足时不得进入基类 WAF 绕过链")

    monkeypatch.setattr(be.BaseEngine, "_try_waf_bypass_inner", _boom)

    t0 = time.monotonic()
    out = await asyncio.wait_for(
        eng.try_waf_bypass(TARGET, PARAM, "{{7*7}}", PARSED_QUERY, None,
                           "unknown", (200, CLEAN_BODY, {})),
        timeout=5.0)
    elapsed = time.monotonic() - t0

    assert out is None
    assert called["n"] == 0, "预算不足时不得调用基类绕过链"
    assert elapsed < 0.5


@pytest.mark.asyncio
async def test_e2_waf_bypass_passes_through_with_budget(monkeypatch):
    """(e2) 预算充裕（60s）：正常透传基类绕过结果。"""
    eng = _engine()
    eng._ssti_deadline = time.monotonic() + 60.0

    async def _fake_bypass(self, url, param, original_payload, parsed_query,
                           session, waf_type, normal_resp):
        return {"type": "WAF-BYPASS-STUB", "url": url, "parameter": param}

    monkeypatch.setattr(be.BaseEngine, "try_waf_bypass", _fake_bypass)

    out = await asyncio.wait_for(
        eng.try_waf_bypass(TARGET, PARAM, "{{7*7}}", PARSED_QUERY, None,
                           "unknown", (200, CLEAN_BODY, {})),
        timeout=5.0)

    assert out is not None and out["type"] == "WAF-BYPASS-STUB"


@pytest.mark.asyncio
async def test_e3_waf_bypass_timeout_is_absorbed(monkeypatch):
    """(e3) 基类绕过链超时：被 wait_for 吸收，返回 None 而不是把异常抛给 L1。"""
    eng = _engine()
    eng._ssti_deadline = time.monotonic() + 6.0  # > 5s 门槛，但 _cap 收敛后仍会截断

    async def _slow_bypass(self, url, param, original_payload, parsed_query,
                           session, waf_type, normal_resp):
        await asyncio.sleep(30.0)
        return {"type": "SHOULD-NOT-REACH"}

    monkeypatch.setattr(be.BaseEngine, "try_waf_bypass", _slow_bypass)

    t0 = time.monotonic()
    out = await asyncio.wait_for(
        eng.try_waf_bypass(TARGET, PARAM, "{{7*7}}", PARSED_QUERY, None,
                           "unknown", (200, CLEAN_BODY, {})),
        timeout=15.0)
    elapsed = time.monotonic() - t0

    assert out is None, "绕过链超时必须被吸收成 None"
    assert elapsed <= 6.5, f"绕过链必须按剩余预算截断，实际 {elapsed:.2f}s"
