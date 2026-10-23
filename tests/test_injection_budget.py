# -*- coding: utf-8 -*-
"""tests/test_injection_budget.py —— 注入引擎（SQLi/CMDI/NoSQL）预算内自收口（回归护栏）

缺陷（2026-10-21 修）
---------------------
编排层 phases_executor._execute_engine_check 给每个引擎套 engine_task_timeout_s
（默认 90s）的 asyncio.wait_for，超时即 **整份结果丢弃** —— 该引擎本轮**已确认**
的 finding 也没了（R19 日志 4 次「⏱ [Bundle] 引擎 sqli 子超时（90s）」）。
且引擎内部单请求超时固定（20s 时间型 / settings.timeout=30s 普通型），
**不按剩余预算收敛** ⇒ 预算耗尽时仍可能挂在一条 30s 长请求上，来不及在预算内返回。

改法（src/vulnclaw/engines/web_injection_engines.py）
--------------------------------------------------
1) 模块级统一口径：_resolve_deadline / _budget_remaining / _converge_timeout；
2) 每个 HTTP 请求的 timeout = min(base_timeout, max(1.0, 剩余预算))；
3) 入口预算门：预算不足直接返回，**不发任何请求**；
4) 前期成本阶段（参数探针 / DB 指纹 / 快失败探针门）预算不足时跳过 —— 它们本身
   不产生判定结论（probe_param 恒 True；指纹失败只降级 All），跳过不改判据；
5) 预算耗尽 break 后**返回已确认的 finding**（_confirmed 局部变量），不整份丢弃；
6) 引擎产出的 type 字符串**逐字未改**（下游对账口径依赖它）。

本文件覆盖
----------
(a) deadline 已过期 ⇒ 引擎立刻返回且**零请求**；
(b) 预算只剩 2s ⇒ 发出的请求 timeout <= ~2s（timeout 按剩余预算收敛）；
(c) 预算耗尽 break 后仍返回已确认的 finding（假响应构造报错注入场景）；
(d) 正常检出路径仍产出 type 串（SQLi 报错注入 + CMDI/NoSQL 口径）；
(e) 三引擎（SQLi/CMDI/NoSQL）口径一致：入口门 + timeout 收敛 + 预算内返回。

全部离线（monkeypatch 打桩 async_get），不依赖靶场存活。
"""

import asyncio
import time
from urllib.parse import unquote_plus

import pytest

import vulnclaw.engines.base as be
import vulnclaw.engines.web_injection_engines as wie
from vulnclaw.core.settings import settings
from vulnclaw.engines.web_injection_engines import (
    CMDIEngine,
    NoSQLEngine,
    SQLiEngine,
)

TARGET = "http://example.com/sqli?id=1"
PARAM = "id"
PARSED_QUERY = "id=1"

# 干净基线正文：len > 100（probe_param / _fast_thr 的前提），且**不含**任何
# SQL 报错短语、也不含指纹关键词 ⇒ _fingerprint_db 只会得到 Unknown 并提前终止。
CLEAN_BODY = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
    "incididunt ut labore et dolore magna aliqua enim ad minim veniam quis nostrud "
    "exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat duis aute "
    "irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat "
) * 2

# 报错注入正文：含高辨识度报错短语，且短语不在基线正文里
# ⇒ 走 check() 的 new_phrases 分支产出 error_based finding。
ERROR_BODY = (
    'Warning: mysql_fetch_array(): supplied argument is not a valid MySQL result '
    'resource in /var/www/include/db.php on line 12 near "'
)

# 只有 URL 含这个标记才回 ERROR_BODY —— 指纹 payload（' AND 1=1-- '）不含它，
# 所以打桩不会意外把 _fingerprint_db 喂成 MySQL。
SIGNAL_MARKER = "OR 1=1"


class _Harness:
    """打桩计数器：记录 async_get 每次调用（URL / timeout）并模拟单发耗时。"""

    def __init__(self, cost=0.0, signal=True):
        self.calls = []
        self.cost = cost
        self.signal = signal

    def install(self, monkeypatch):
        async def _fake_async_get(url, session=None, timeout=None, **kwargs):
            self.calls.append((str(url), timeout))
            if self.cost:
                await asyncio.sleep(self.cost)
            up = unquote_plus(str(url)).upper()
            hit = self.signal and SIGNAL_MARKER in up
            return (200, ERROR_BODY if hit else CLEAN_BODY,
                    {"content-type": "text/html"})

        monkeypatch.setattr(wie, "async_get", _fake_async_get)
        monkeypatch.setattr(be, "async_get", _fake_async_get)
        return self

    @property
    def timeouts(self):
        return [t for _url, t in self.calls if t is not None]


def _sqli_engine(max_payloads=20):
    eng = SQLiEngine()
    eng.max_payloads = max_payloads
    eng._fingerprint_cache = {}
    return eng


def _cmdi_engine():
    eng = CMDIEngine()
    eng.max_payloads = 20
    return eng


def _nosql_engine():
    eng = NoSQLEngine()
    eng.max_payloads = 20
    return eng


async def _run_sqli(eng, **kwargs):
    return await eng.check(url=TARGET, param=PARAM,
                           normal_resp=(200, CLEAN_BODY, {}),
                           parsed_query=PARSED_QUERY, session=None, **kwargs)


async def _run_cmdi(eng, url="http://example.com/cmd?cmd=ls", param="cmd", **kwargs):
    return await eng.check(url=url, param=param,
                           normal_resp=(200, CLEAN_BODY, {}),
                           parsed_query="cmd=ls", session=None, **kwargs)


async def _run_nosql(eng, url="http://example.com/api?id=1", param="id", **kwargs):
    return await eng.check(url=url, param=param,
                           normal_resp=(200, CLEAN_BODY, {}),
                           parsed_query="id=1", session=None, **kwargs)


# ---------------------------------------------------------------------------
# (a) deadline 已过期 ⇒ 立刻返回且零请求
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_expired_deadline_returns_without_any_request(monkeypatch):
    """(a) deadline 已过期：SQLi 引擎立刻返回 None，**一个请求都不发**。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    monkeypatch.setattr(settings, "sqli_fast_fail", False)

    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=time.monotonic() - 1.0),
        timeout=10.0,
    )
    elapsed = time.monotonic() - t0

    assert result is None
    assert h.calls == [], f"预算耗尽时不应发任何请求，实测 {len(h.calls)} 发"
    assert elapsed < 1.0, f"应立即返回，实测 {elapsed:.3f}s"
    print(f"\n[a] expired deadline: requests={len(h.calls)} elapsed={elapsed:.3f}s result={result}")


@pytest.mark.asyncio
async def test_a2_expired_deadline_cmdi_and_nosql_return_without_request(monkeypatch):
    """(a) 同一口径：CMDI / NoSQL 引擎在 deadline 已过期时也不发请求。"""
    h = _Harness(cost=0.0).install(monkeypatch)

    cmdi = await asyncio.wait_for(
        _run_cmdi(_cmdi_engine(), deadline=time.monotonic() - 1.0), timeout=10.0)
    assert cmdi is None
    assert h.calls == [], f"CMDI 预算耗尽时不应发请求，实测 {len(h.calls)} 发"

    h2 = _Harness(cost=0.0).install(monkeypatch)
    nosql = await asyncio.wait_for(
        _run_nosql(_nosql_engine(), deadline=time.monotonic() - 1.0), timeout=10.0)
    assert nosql is None
    assert h2.calls == [], f"NoSQL 预算耗尽时不应发请求，实测 {len(h2.calls)} 发"
    print(f"\n[a2] cmdi requests=0 nosql requests=0")


# ---------------------------------------------------------------------------
# (b) 预算只剩 2s ⇒ 发出的请求 timeout <= ~2s
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_b_timeout_converges_to_remaining_budget(monkeypatch):
    """(b) 剩余预算 2s ⇒ 引擎发出的每条请求 timeout 都 <= ~2s（不再固定 20/30s）。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    monkeypatch.setattr(settings, "sqli_fast_fail", False)

    deadline = time.monotonic() + 2.0
    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=deadline), timeout=15.0)

    assert h.calls, "引擎至少应发一次请求才能验证 timeout 收敛"
    # 收敛公式：timeout = min(base, max(1.0, 剩余预算))
    assert max(h.timeouts) <= 2.0 + 0.05, (
        f"请求 timeout 必须收敛到剩余预算内，实测 max={max(h.timeouts)}")
    print(f"\n[b] budget=2.0s requests={len(h.calls)} max_timeout={max(h.timeouts):.2f}s "
          f"finding={(result or {}).get('type')}")


@pytest.mark.asyncio
async def test_b2_cmdi_and_nosql_timeout_converges(monkeypatch):
    """(b) 同一口径：CMDI / NoSQL 的请求 timeout 也按剩余预算收敛。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    await asyncio.wait_for(
        _run_cmdi(_cmdi_engine(), deadline=time.monotonic() + 2.0), timeout=15.0)
    assert h.calls, "CMDI 应发出请求"
    assert max(h.timeouts) <= 2.0 + 0.05, (
        f"CMDI 请求 timeout 必须收敛，实测 max={max(h.timeouts)}")

    h2 = _Harness(cost=0.0).install(monkeypatch)
    await asyncio.wait_for(
        _run_nosql(_nosql_engine(), deadline=time.monotonic() + 2.0), timeout=15.0)
    assert h2.calls, "NoSQL 应发出请求"
    assert max(h2.timeouts) <= 2.0 + 0.05, (
        f"NoSQL 请求 timeout 必须收敛，实测 max={max(h2.timeouts)}")
    print(f"\n[b2] cmdi max_timeout={max(h.timeouts):.2f}s "
          f"nosql max_timeout={max(h2.timeouts):.2f}s")


@pytest.mark.asyncio
async def test_b3_converge_timeout_formula_unit():
    """(b) 收敛公式本身：min(base, max(1.0, 剩余预算))。"""
    c = wie._converge_timeout
    assert c(30, 100) == 30.0            # 预算充足 ⇒ 用原 base
    assert c(30, 2.0) == 2.0             # 预算 2s ⇒ 收敛到 2s
    assert c(30, 0.2) == 1.0             # 预算耗尽 ⇒ 下限 1.0s（不发无限长请求）
    assert c(20, 12.0) == 12.0           # 中间值 ⇒ 线性收敛
    assert c(20, 25.0) == 20.0           # 预算 > base ⇒ 保持 base
    print("\n[b3] converge_timeout(30,100)=%s (30,2)=%s (30,0.2)=%s (20,12)=%s"
          % (c(30, 100), c(30, 2.0), c(30, 0.2), c(20, 12.0)))


# ---------------------------------------------------------------------------
# (c) 预算耗尽 break 后仍返回已确认的 finding
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_c_budget_exhausted_still_returns_confirmed_finding(monkeypatch):
    """(c) 预算压力下**已确认的 finding 必须回来**（不能整份丢弃）。

    打桩：每发 0.15s + 预算 0.9s ⇒ 主 payload 循环跑到中途预算就见底；
    命中标记 payload（1'OR 1=1）在耗尽前被试到 ⇒ 引擎 break 后仍必须返回该 finding。
    """
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    h = _Harness(cost=0.15).install(monkeypatch)

    deadline = time.monotonic() + 0.9
    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=deadline), timeout=15.0)
    elapsed = time.monotonic() - t0

    assert result is not None, "预算压力下必须返回已确认的 finding，不能整份丢弃"
    assert result["method"] == "error_based"
    assert result["type"].startswith("SQL注入-"), f"type 串格式变了: {result['type']}"
    assert elapsed <= 1.2, f"必须很快收口，实测 {elapsed:.3f}s"
    print(f"\n[c] requests={len(h.calls)} elapsed={elapsed:.3f}s "
          f"finding={result['type']}")


@pytest.mark.asyncio
async def test_c2_confirmed_finding_survives_tight_budget(monkeypatch):
    """(c) 预算只够跑几发 ⇒ 依然带回 finding（核心收益：不再整份丢弃）。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    h = _Harness(cost=0.02).install(monkeypatch)

    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=time.monotonic() + 0.9), timeout=15.0)

    assert result is not None, "紧预算下也必须带回已确认 finding"
    assert result["method"] == "error_based"
    print(f"\n[c2] requests={len(h.calls)} finding={result['type']}")


@pytest.mark.asyncio
async def test_c3_budget_exhausted_without_confirmation_returns_none(monkeypatch):
    """(c) 反向：预算耗尽且**尚未确认**任何结论 ⇒ 返回 None（不产生误报）。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    h = _Harness(cost=0.15, signal=False).install(monkeypatch)

    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=time.monotonic() + 0.9), timeout=15.0)

    assert result is None, "没有确认结论时不得报 finding"
    assert len(h.calls) <= 20, f"请求数必须有界，实测 {len(h.calls)} 发"
    print(f"\n[c3] requests={len(h.calls)} result={result}")


# ---------------------------------------------------------------------------
# (d) 正常检出路径仍产出 type 串（逐字未改）
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_d_normal_detection_still_produces_type_string(monkeypatch):
    """(d) 预算充足时，报错注入的 type 串逐字不变：SQL注入-报错注入(...) 。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    h = _Harness(cost=0.0).install(monkeypatch)

    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=time.monotonic() + 60.0), timeout=30.0)

    assert result is not None
    assert result["method"] == "error_based"
    assert result["type"].startswith("SQL注入-报错注入("), (
        f"type 串被改动了: {result['type']}")
    assert result["parameter"] == PARAM
    assert result["url"] == TARGET
    print(f"\n[d] requests={len(h.calls)} type={result['type']}")


@pytest.mark.asyncio
async def test_d2_type_strings_unchanged_across_engines(monkeypatch):
    """(d) 三个引擎的 type 前缀口径不变（下游对账依赖这些字符串）。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    monkeypatch.setattr(settings, "sqli_fast_fail", False)

    sqli = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=time.monotonic() + 60.0), timeout=30.0)
    assert sqli is not None and sqli["type"].startswith("SQL注入-")

    # CMDI：';id' 会命中 CMD_OUTPUT_INDICATORS('uid=')
    cmdi_h = _Harness(cost=0.0).install(monkeypatch)

    async def _cmd_get(url, session=None, timeout=None, **kwargs):
        cmdi_h.calls.append((str(url), timeout))
        up = unquote_plus(str(url)).upper()
        if "ID" in up:
            return (200, "uid=0(root) gid=0(root) groups=0(root)", {"content-type": "text/plain"})
        return (200, CLEAN_BODY, {"content-type": "text/html"})

    monkeypatch.setattr(wie, "async_get", _cmd_get)
    monkeypatch.setattr(be, "async_get", _cmd_get)

    cmdi = await asyncio.wait_for(
        _run_cmdi(_cmdi_engine(), deadline=time.monotonic() + 60.0), timeout=30.0)
    assert cmdi is not None, "CMDI 应检出命令执行"
    assert cmdi["type"].startswith("命令注入-"), f"type 串被改动了: {cmdi['type']}"

    # NoSQL：JSON $ne 命中 NOSQL_ERROR_INDICATORS
    nosql_h = _Harness(cost=0.0).install(monkeypatch)

    async def _nosql_get(url, session=None, timeout=None, **kwargs):
        nosql_h.calls.append((str(url), timeout))
        up = unquote_plus(str(url)).upper()
        if "%24NE" in up or "$NE" in up:
            return (200, 'MongoError: unknown operator: $ne', {"content-type": "application/json"})
        return (200, CLEAN_BODY, {"content-type": "text/html"})

    monkeypatch.setattr(wie, "async_get", _nosql_get)
    monkeypatch.setattr(be, "async_get", _nosql_get)

    nosql = await asyncio.wait_for(
        _run_nosql(_nosql_engine(), deadline=time.monotonic() + 60.0), timeout=30.0)
    assert nosql is not None, "NoSQL 应检出注入"
    assert nosql["type"].startswith("NoSQL注入"), f"type 串被改动了: {nosql['type']}"

    print(f"\n[d2] sqli={sqli['type']} | cmdi={cmdi['type']} | nosql={nosql['type']}")


# ---------------------------------------------------------------------------
# (e) 引擎在给定预算内**必定返回**（不等外层 wait_for 砍）
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_e_engine_returns_within_budget(monkeypatch):
    """(e) 给定 deadline：引擎必须**在 deadline 内**返回（而不是被外层砍掉）。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    h = _Harness(cost=0.03).install(monkeypatch)

    budget = 2.0
    deadline = time.monotonic() + budget
    t0 = time.monotonic()
    result = await asyncio.wait_for(
        _run_sqli(_sqli_engine(), deadline=deadline), timeout=budget + 5.0)
    elapsed = time.monotonic() - t0

    assert elapsed <= budget + 0.5, (
        f"引擎必须在自己的预算内返回，实测 {elapsed:.3f}s > {budget}s")
    print(f"\n[e] budget={budget}s elapsed={elapsed:.3f}s requests={len(h.calls)} "
          f"finding={(result or {}).get('type')}")


@pytest.mark.asyncio
async def test_e2_no_deadline_kwarg_is_still_bounded(monkeypatch):
    """(e) 脱离编排器单跑（无 deadline kwarg）也必须有界：自给 engine_task_timeout_s。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    monkeypatch.setattr(settings, "engine_task_timeout_s", 0.1)
    h = _Harness(cost=0.02).install(monkeypatch)

    t0 = time.monotonic()
    result = await asyncio.wait_for(_run_sqli(_sqli_engine()), timeout=5.0)
    elapsed = time.monotonic() - t0

    assert elapsed < 1.0, f"自给预算必须生效，实测 {elapsed:.3f}s"
    assert len(h.calls) <= 20, f"自给预算同样要拦住后续 payload，实测 {len(h.calls)} 发"
    print(f"\n[e2] requests={len(h.calls)} elapsed={elapsed:.3f}s result={result}")


# ---------------------------------------------------------------------------
# (f) CMDI 的 A/B 时间盲注复核也必须按剩余预算收敛（原 timeout=20 / 10 固定）
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_f_cmdi_ab_verify_timeouts_converge_to_budget(monkeypatch):
    """(f) CMDI._verify_time_based_cmdi 里的 20s / 10s 固定超时必须按剩余预算收敛。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    eng = _cmdi_engine()

    deadline = time.monotonic() + 2.0
    verified, slow_times, fast = await eng._verify_time_based_cmdi(
        "x; sleep 5", "http://example.com/cmd?cmd=ls", "cmd", "cmd=ls",
        None, False, deadline=deadline,
    )

    assert h.calls, "复核必须真的发了请求"
    assert all(t <= 2.05 for t in h.timeouts), (
        f"每请求 timeout 必须 <= 剩余预算 2s，实测 {h.timeouts}")
    assert h.timeouts[0] <= 2.05, f"慢段 timeout 必须收敛，实测 {h.timeouts[0]}"
    print(f"\n[f] cmdi_ab_verify timeouts={h.timeouts} verified={verified} "
          f"slow={slow_times} fast={fast}")


@pytest.mark.asyncio
async def test_f2_cmdi_ab_verify_budget_exhausted_makes_zero_request(monkeypatch):
    """(f2) 预算耗尽时 CMDI A/B 复核直接放弃，**零请求**（不挂 20s 长请求）。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    eng = _cmdi_engine()

    verified, slow_times, fast = await eng._verify_time_based_cmdi(
        "x; sleep 5", "http://example.com/cmd?cmd=ls", "cmd", "cmd=ls",
        None, False, deadline=time.monotonic() - 1.0,
    )

    assert len(h.calls) == 0, f"预算耗尽必须零请求，实测 {len(h.calls)} 发"
    assert verified is False and slow_times == [] and fast == 0.0
    print(f"\n[f2] requests={len(h.calls)} verified={verified} slow={slow_times} fast={fast}")
