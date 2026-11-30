# -*- coding: utf-8 -*-
"""tests/test_sqli_deadline_budget.py —— SQLi 引擎按 deadline 分阶段收口（回归护栏）

缺陷（2026-10-20 修）
---------------------
编排层 phases_executor._execute_engine_check 给每个引擎套 engine_task_timeout_s
（默认 90s）的 asyncio.wait_for，超时即 return None ⇒ 该引擎本轮**已确认**的 finding
全部丢弃、也不写 coverage；实现内部还硬编码 timeout=120（120 > 90 ⇒ 永不触发的死代码）。
SQLiEngine.check 的请求计划（fingerprint 16-17 发 + 快失败门 3 发 + 主循环 <=max_payloads 发）
最坏 135s（负向）/405s（正向），结构上必然超过 90s ⇒ R12 日志里 20 次
「⏱ [Bundle] 引擎 sqli 子超时（90s）」，metrics 里 sqli 恒 timeouts=0/errors=0。

改法
----
编排层把墙钟 deadline 灌进 kwargs（deadline = budget - kill_margin，kill_margin = 预算的
15%，默认 90s 预算 ⇒ 13.5s），外层 wait_for 只做兜底（deadline + 8s）；SQLiEngine 自己
按阶段提前收口并返回已确认结果。

本文件覆盖
----------
1. 红态自证：同样打桩，给足墙钟 ⇒ 引擎能确认 finding；墙钟一收紧 ⇒ 外层 wait_for 抛
   TimeoutError，finding 到不了编排器（这就是「已做的工作全废」）。
2. 绿态：给 deadline ⇒ 引擎在预算内自行收口并返回已确认 finding（不等外层砍）。
3. 快失败门预算耗尽 ⇒ 视为无信号，走既有 return None（判据不变）。
4. 主 payload 循环顶部预算耗尽 ⇒ break，已确认结果正常返回。
5. _verify_time_based 预算耗尽 ⇒ (False, 0.0)，零请求（物理慢段最后做）。
6. 编排层确实透传 deadline、外层兜底 = deadline + 8s。
7. 共享单例 engine.max_payloads 调用后恢复（成功路径 + 异常路径）。
8. 有/无 deadline 的实测耗时与请求数对比（-s 打印数字）。
"""

import asyncio
import time
from types import SimpleNamespace
from urllib.parse import unquote_plus

import pytest

import vulnclaw.engines.base as be
import vulnclaw.engines.web_injection_engines as wie
import vulnclaw.ai.orchestration.phases.phases_executor as pe
import vulnclaw.core.coverage as _cov
from vulnclaw.core.settings import settings
from vulnclaw.engines.web_injection_engines import SQLiEngine

TARGET = "http://example.com/sqli?id=1"
PARAM = "id"
PARSED_QUERY = "id=1"

# 干净基线正文：len > 100（probe_param / _fast_thr 的前提），且**不含**任何 SQL 报错短语，
# 也不含 sql/syntax/mysql 等指纹关键词 ⇒ _fingerprint_db 只会得到 Unknown 并提前终止。
CLEAN_BODY = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
    "incididunt ut labore et dolore magna aliqua enim ad minim veniam quis nostrud "
    "exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat duis aute "
    "irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat "
) * 2

# 报错注入正文：含高辨识度报错短语，且这些短语不在基线正文里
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

    def __init__(self, cost=0.0, free_calls=0, cost_after=None, signal=True):
        self.calls = []
        self.cost = cost
        self.free_calls = free_calls
        self.cost_after = cost if cost_after is None else cost_after
        self.signal = signal

    def install(self, monkeypatch):
        async def _fake_async_get(url, session=None, timeout=None, **kwargs):
            idx = len(self.calls)
            self.calls.append((str(url), timeout))
            wait = self.cost if idx < self.free_calls else self.cost_after
            if wait:
                await asyncio.sleep(wait)
            up = unquote_plus(str(url)).upper()
            hit = self.signal and SIGNAL_MARKER in up
            return (200, ERROR_BODY if hit else CLEAN_BODY,
                    {"content-type": "text/html"})

        monkeypatch.setattr(wie, "async_get", _fake_async_get)
        monkeypatch.setattr(be, "async_get", _fake_async_get)
        return self


def _engine(max_payloads=20):
    eng = SQLiEngine()
    eng.max_payloads = max_payloads
    eng._fingerprint_cache = {}
    return eng


async def _run(eng, **kwargs):
    return await eng.check(url=TARGET, param=PARAM,
                           normal_resp=(200, CLEAN_BODY, {}),
                           parsed_query=PARSED_QUERY, session=None, **kwargs)


# ---------------------------------------------------------------------------
# 1. 红态自证：同一打桩，墙钟收紧 ⇒ finding 到不了编排器
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_red_wallclock_cut_loses_already_confirmable_finding(monkeypatch):
    """红态：引擎其实**能**确认 finding，但外层墙钟一到就整轮砍掉，结果全部丢失。

    历史对应：R12 日志 20 次「⏱ [Bundle] 引擎 sqli 子超时（90s）」，metrics 里
    sqli timeouts=0/errors=0（引擎自身没报错，是被编排层砍的）。
    """
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    cost, cut = 0.03, 0.45

    # (a) 墙钟给足：引擎自行跑完并确认 finding
    h_ok = _Harness(cost=cost).install(monkeypatch)
    t0 = time.monotonic()
    res_ok = await asyncio.wait_for(_run(_engine()), timeout=60.0)
    t_ok = time.monotonic() - t0

    assert res_ok is not None and res_ok["method"] == "error_based", (
        "前置自证：这套打桩确实能确认一个报错注入 finding")
    confirmed_at = len(h_ok.calls)
    assert confirmed_at >= 15

    # (b) 墙钟收紧到子超时：同一打桩被外层 wait_for 砍掉
    h_cut = _Harness(cost=cost).install(monkeypatch)
    t0 = time.monotonic()
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(_run(_engine()), timeout=cut)
    t_cut = time.monotonic() - t0

    assert len(h_cut.calls) < confirmed_at, "被砍时还没走到确认点"
    print(f"\n[red] 给足墙钟: {confirmed_at} 发 / {t_ok:.2f}s / "
          f"finding={res_ok['type']} | 墙钟{cut:.2f}s: {len(h_cut.calls)} 发 / "
          f"{t_cut:.2f}s / TimeoutError，finding 丢失")


# ---------------------------------------------------------------------------
# 2. 绿态：按 deadline 分阶段收口
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_green_with_deadline_returns_confirmed_finding(monkeypatch):
    """绿态：给了 deadline，引擎在预算内收口并把已确认的报错注入 finding 返回编排层。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    eng = _engine()
    deadline = time.monotonic() + 5.0
    t0 = time.monotonic()

    result = await asyncio.wait_for(_run(eng, deadline=deadline),
                                    timeout=deadline - time.monotonic() + 5.0)
    elapsed = time.monotonic() - t0

    assert result is not None, "有预算时引擎必须返回已确认 finding，而不是等外层砍"
    assert result["method"] == "error_based"
    assert result["parameter"] == PARAM
    assert elapsed < 5.0, f"必须在 deadline 内收口，实测 {elapsed:.3f}s"
    print(f"\n[green] requests={len(h.calls)} elapsed={elapsed:.3f}s "
          f"finding={result['type']} payload={result['payload']!r}")


@pytest.mark.asyncio
async def test_green_deadline_vs_none_elapsed_comparison(monkeypatch):
    """实测对比：同一打桩下「无 deadline（自给 90s）」vs「有 deadline 分阶段收口」。

    打三个数：引擎返回前发了多少请求、耗时多少、有没有把 finding 带回来。
    """
    cost = 0.03
    monkeypatch.setattr(settings, "sqli_fast_fail", False)

    # (a) 无 deadline：引擎自给 engine_task_timeout_s(90s) ⇒ 把 payload 列表跑到底。
    h_none = _Harness(cost=cost).install(monkeypatch)
    t0 = time.monotonic()
    res_none = await asyncio.wait_for(_run(_engine()), timeout=120.0)
    t_none = time.monotonic() - t0
    confirmed_at = len(h_none.calls)
    # 单发墙钟 = 打桩 sleep + 引擎自身 CPU 开销（detect_waf / 响应差异计算，实测约 10ms/发）。
    # 预算必须按墙钟标定，不能只按 sleep 标定，否则会被 CPU 开销吃掉而误判「预算没生效」。
    per_call = t_none / confirmed_at

    # 无收口门的前缀有多大：fingerprint(16-17 发) + 快失败门探针（工单刻意不设门）
    h_floor = _Harness(cost=cost).install(monkeypatch)
    await asyncio.wait_for(_run(_engine(), deadline=time.monotonic() - 1.0), timeout=60.0)
    ungated_prefix = len(h_floor.calls)

    # (b) 有 deadline 且预算只够跑一半：引擎自行收口，work 有界。
    h_dl = _Harness(cost=cost).install(monkeypatch)
    budget = per_call * 10
    t0 = time.monotonic()
    res_dl = await asyncio.wait_for(_run(_engine(), deadline=t0 + budget),
                                    timeout=budget + 5.0)
    t_dl = time.monotonic() - t0

    # (c) 有 deadline 且预算覆盖确认点：finding 必须回到编排器（修复的核心收益）。
    # 相对墙钟标定必须与引擎入口绝对门取 max：SQLiEngine.check 在剩余预算
    # < wie._BUDGET_MIN_VIABLE_S 时一发不发直接 return None（2026-11-11 实测
    # 快机 t_none≈0.33s ⇒ 1.15×t_none≈0.38s < 0.5s ⇒ HEAD 既有 flaky：
    # 负载重才过、单跑必挂）。断言不削弱，只补物理下限。
    h_keep = _Harness(cost=cost).install(monkeypatch)
    budget_keep = max(per_call * confirmed_at * 1.15,
                      wie._BUDGET_MIN_VIABLE_S * 1.15)
    t0 = time.monotonic()
    res_keep = await asyncio.wait_for(_run(_engine(), deadline=t0 + budget_keep),
                                      timeout=budget_keep + 5.0)
    t_keep = time.monotonic() - t0

    print(f"\n[compare] 无收口门前缀={ungated_prefix} 发（fingerprint+探针，刻意不设门）")
    print(f"[compare] (a) 无deadline: {confirmed_at} 发 / {t_none:.2f}s / "
          f"finding={(res_none or {}).get('type')}")
    print(f"[compare] (b) deadline={budget:.2f}s: {len(h_dl.calls)} 发 / {t_dl:.2f}s / "
          f"finding={(res_dl or {}).get('type')}")
    print(f"[compare] (c) deadline={budget_keep:.2f}s: {len(h_keep.calls)} 发 / "
          f"{t_keep:.2f}s / finding={(res_keep or {}).get('type')}")

    # (b) 预算有界：请求数显著低于跑满；耗时上界 = 预算 + 无门前缀 + 在途请求
    assert len(h_dl.calls) < confirmed_at, "预算内必须提前收口，少发请求"
    t_budget = budget + per_call * (ungated_prefix + 2) + 0.05
    assert t_dl <= t_budget, (
        f"收口耗时上界 {t_budget:.3f}s = 预算 {budget:.2f}s + 无门前缀 {ungated_prefix} 发 + 在途 2 发；实测 {t_dl:.3f}s")
    # (c) 覆盖确认点时必须带回 finding
    assert res_keep is not None and res_keep["method"] == "error_based"
    assert t_keep <= budget_keep + 0.05


@pytest.mark.asyncio
async def test_green_probe_stage_budget_exhausted_falls_into_fast_fail(monkeypatch):
    """快失败门：预算耗尽 ⇒ 视为「无信号」，走既有 return None（判据不变，不再发探针）。"""
    h = _Harness(cost=0.0, signal=False).install(monkeypatch)
    eng = _engine()

    result = await asyncio.wait_for(_run(eng, deadline=time.monotonic() - 1.0),
                                    timeout=10.0)
    assert result is None
    # fingerprint 阶段刻意不加收口门（16-17 发是指纹缓存的主要收益来源），
    # 但探针一发都不能再发。
    assert len(h.calls) <= 20, f"预算耗尽后不应再发探针，实测 {len(h.calls)} 发"


@pytest.mark.asyncio
async def test_green_main_loop_break_bounds_requests(monkeypatch):
    """主 payload 循环顶部预算门：break ⇒ 不再空转发请求（对照跑会跑满整个 payload 列表）。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    cost = 0.02

    h_with = _Harness(cost=cost).install(monkeypatch)
    t0 = time.monotonic()
    res_with = await asyncio.wait_for(_run(_engine(), deadline=t0 + 0.1),
                                       timeout=10.0)
    t_with = time.monotonic() - t0

    h_ctrl = _Harness(cost=cost).install(monkeypatch)
    t0 = time.monotonic()
    await asyncio.wait_for(_run(_engine()), timeout=60.0)
    t_ctrl = time.monotonic() - t0

    assert res_with is None, "预算耗尽且尚未确认 ⇒ 既有语义就是返回 None"
    assert len(h_with.calls) < len(h_ctrl.calls), (
        f"收口跑必须少发请求：with={len(h_with.calls)} vs control={len(h_ctrl.calls)}")
    assert t_with < t_ctrl
    print(f"\n[main-loop-break] with_deadline: {len(h_with.calls)} 发 / {t_with:.3f}s "
          f"| control: {len(h_ctrl.calls)} 发 / {t_ctrl:.3f}s")


@pytest.mark.asyncio
async def test_green_main_loop_break_still_returns_confirmed_finding(monkeypatch):
    """主循环顶部预算门不能吞掉**已确认**的结果：预算收紧也要把已判定 finding 带回去。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    cost = 0.02

    h_ok = _Harness(cost=cost).install(monkeypatch)
    t_ok = time.monotonic()
    res_ok = await asyncio.wait_for(_run(_engine()), timeout=60.0)
    _t_ok = time.monotonic() - t_ok
    confirmed_at = len(h_ok.calls)
    assert res_ok is not None and res_ok["method"] == "error_based"

    # 预算覆盖到确认点（墙钟标定 + 15% 余量吸收调度抖动）⇒ 引擎仍须把 finding 带回编排器。
    # 同 test_green_deadline_compare：相对标定必须越过 check 入口绝对可行下限
    # wie._BUDGET_MIN_VIABLE_S，否则快机上 1.15×_t_ok < 0.5s 直接一发不发。
    per_call = _t_ok / confirmed_at  # 墙钟单发成本（含引擎 CPU 开销）
    h_2 = _Harness(cost=cost).install(monkeypatch)
    budget = max(per_call * confirmed_at * 1.15,
                 wie._BUDGET_MIN_VIABLE_S * 1.15)
    res_2 = await asyncio.wait_for(_run(_engine(), deadline=time.monotonic() + budget),
                                   timeout=budget + 5.0)
    assert res_2 is not None, "已确认的 finding 不得因提前收口而丢失"
    assert res_2["method"] == "error_based"
    print(f"\n[main-loop-keep] 确认点={confirmed_at} 发，收口跑 "
          f"{len(h_2.calls)} 发（预算 {budget:.2f}s）仍带回了 finding")


@pytest.mark.asyncio
async def test_green_verify_time_based_no_budget_returns_false(monkeypatch):
    """时间盲注是物理慢的一段：预算耗尽 ⇒ 直接返回 (False, 0.0)，零请求。"""
    h = _Harness(cost=0.0).install(monkeypatch)
    eng = _engine()

    ok, elapsed = await eng._verify_time_based(
        TARGET, PARAM, "1' AND SLEEP(5)", "1' AND 1=1", PARSED_QUERY, None,
        deadline=time.monotonic() - 1.0,
    )
    assert ok is False and elapsed == 0.0
    assert h.calls == [], f"预算耗尽时不应发任何请求，实测 {len(h.calls)} 发"


@pytest.mark.asyncio
async def test_green_self_default_budget_without_deadline_kwarg(monkeypatch):
    """脱离编排器单跑（无 deadline kwarg）也必须有界：自给 engine_task_timeout_s 默认值。"""
    monkeypatch.setattr(settings, "sqli_fast_fail", False)
    monkeypatch.setattr(settings, "engine_task_timeout_s", 0.1)
    h = _Harness(cost=0.02).install(monkeypatch)

    t0 = time.monotonic()
    result = await asyncio.wait_for(_run(_engine()), timeout=5.0)
    elapsed = time.monotonic() - t0

    assert result is None
    assert elapsed < 1.0, f"自给预算必须生效，实测 {elapsed:.3f}s"
    assert len(h.calls) <= 20, f"自给预算同样要拦住后续 payload，实测 {len(h.calls)} 发"
    print(f"\n[self-default] requests={len(h.calls)} elapsed={elapsed:.3f}s")


# ---------------------------------------------------------------------------
# 3+4. 编排层：deadline 透传 / 外层兜底 / max_payloads 恢复
# ---------------------------------------------------------------------------

class _RecordingEngine:
    name = "sqli"

    def __init__(self, orig_max_payloads=7, boom=False):
        self.max_payloads = orig_max_payloads
        self.seen = []
        self.seen_max_payloads = []
        self._boom = boom

    async def check(self, **kwargs):
        self.seen.append(kwargs)
        self.seen_max_payloads.append(self.max_payloads)
        if self._boom:
            raise RuntimeError("stub engine bug")
        return {"type": "SQL注入-报错注入(stub)", "evidence": "stub evidence"}


class _AsyncioSpy:
    """透传真实 asyncio，只额外记录 wait_for 的 timeout。"""

    def __init__(self, sink):
        import asyncio as _a
        self._real = _a
        self._sink = sink

    def __getattr__(self, name):
        return getattr(self._real, name)

    async def wait_for(self, aw, timeout=None):
        self._sink.append(timeout)
        return await self._real.wait_for(aw, timeout=timeout)


def _orchestrator(target):
    class _RateLimiter:
        async def acquire(self, *a, **k):
            return True

        async def record_success(self, *a, **k):
            return None

        async def record_failure(self, *a, **k):
            return None

    class _Balancer:
        async def record_result(self, *a, **k):
            return None

    class _LocalFilter:
        # 2026-11-19：生产调用契约已扩展为
        # quick_rule_check(param, response, url, payload=...)，本桩必须跟随，
        # 否则 TypeError 会被 engine 异常兜底吞掉 ⇒ finding 归零（假绿/假红都会发生）。
        def quick_rule_check(self, param, response, url="", payload="", **kwargs):
            return None

    async def _next_model():
        return "glm-x"

    async def _record_model_result(*a, **k):
        return None

    return SimpleNamespace(
        target=target,
        session=None,
        _collaborator_domain="",
        _processed_params=set(),
        _confirmed_params=set(),
        _confirmed_categories={},
        _incremental_scanned=set(),
        _resume_skip_done=False,
        _pending_verify=[],
        _normal_responses_lock=asyncio.Lock(),
        _normal_responses={target: (200, CLEAN_BODY, {})},
        _normal_responses_ts={target: time.time()},
        _normal_resp_inflight={},
        _model_to_provider={"glm-x": "zhipu"},
        _total_engine_calls=0,
        rate_limiter=_RateLimiter(),
        balancer=_Balancer(),
        local_filter=_LocalFilter(),
        _get_next_model=_next_model,
        _record_model_result=_record_model_result,
        _record_engine_metric=lambda *a, **k: None,
        _funnel_bump=lambda *a, **k: None,
        _stream_notify_pending=lambda n: asyncio.sleep(0),
        _starved_logged=set(),
    )


def _patch_executor(monkeypatch, engine, wait_for_timeouts=None):
    ledger = SimpleNamespace(record_run=lambda *a, **k: None,
                            record_failed=lambda *a, **k: None,
                            record_skipped=lambda *a, **k: None)
    monkeypatch.setattr(pe, "get_engine_by_name", lambda _n: engine)
    monkeypatch.setattr(_cov, "get_coverage_ledger", lambda *a, **k: ledger)

    async def _no_sqlmap(*a, **k):
        return None

    monkeypatch.setattr(pe, "_maybe_sqlmap_confirm", _no_sqlmap)
    if wait_for_timeouts is not None:
        monkeypatch.setattr(pe, "asyncio", _AsyncioSpy(wait_for_timeouts))


@pytest.mark.asyncio
async def test_executor_passes_deadline_and_restores_max_payloads(monkeypatch):
    """编排层：把墙钟 deadline 灌进 kwargs（deadline = 预算 - kill_margin）；
    外层兜底 wait_for = deadline + 8s；返回后共享单例 engine.max_payloads 恢复原值。"""
    budget = float(settings.engine_task_timeout_s or 90)
    engine = _RecordingEngine(orig_max_payloads=7)
    waits = []
    _patch_executor(monkeypatch, engine, wait_for_timeouts=waits)
    orch = _orchestrator(TARGET)

    t_before = time.monotonic()
    result = await pe._execute_engine_check(
        orch, {"engine": "sqli", "target": TARGET, "param": PARAM, "payload_limit": 3})
    t_after = time.monotonic()

    assert engine.seen, "engine.check 必须被调用"
    kwargs = engine.seen[0]
    assert "deadline" in kwargs, f"必须透传 deadline，实际 kwargs={sorted(kwargs)}"
    # 2026-10-21（exec-budget 对齐）：deadline = 预算 - kill_margin（kill_margin = 预算的
    # 15%，90s 预算 ⇒ 13.5s）。旧口径是 budget-3s，lead 的 deadline 倒挂补丁后已不成立。
    kill_margin = max(4.0, min(20.0, budget * 0.15))
    assert t_before + budget - kill_margin - 0.5 <= kwargs["deadline"] <= (
        t_before + budget - kill_margin + 1.0
    ), (
        f"deadline 应为 预算-kill_margin ≈ {budget - kill_margin:.1f}s，"
        f"实测 +{kwargs['deadline'] - t_before:.2f}s")
    assert engine.seen_max_payloads == [3], "调用期间 max_payloads 应被设成 payload_limit"
    assert engine.max_payloads == 7, "调用结束后必须恢复共享单例原值"

    assert waits, "外层兜底 wait_for 仍然存在"
    expected_wait = budget - kill_margin + 8.0
    assert expected_wait - 1.0 <= waits[0] <= expected_wait + 1.0, (
        f"兜底上限应为 deadline+8s ≈ {expected_wait:.0f}s，实测 {waits[0]}")
    assert result is not None and result.get("engine") == "sqli"
    assert t_after - t_before < 5.0
    print(f"\n[executor] deadline=+{kwargs['deadline'] - t_before:.1f}s "
          f"wait_for_timeout={waits[0]:.1f}s max_payloads restored={engine.max_payloads}")


@pytest.mark.asyncio
async def test_executor_restores_max_payloads_on_failure(monkeypatch):
    """引擎自身抛异常时也要恢复 max_payloads（finally 覆盖异常路径）。"""
    engine = _RecordingEngine(orig_max_payloads=9, boom=True)
    _patch_executor(monkeypatch, engine)
    orch = _orchestrator(TARGET)

    result = await pe._execute_engine_check(
        orch, {"engine": "sqli", "target": TARGET, "param": PARAM, "payload_limit": 2})

    assert result is None
    assert engine.seen_max_payloads == [2]
    assert engine.max_payloads == 9, "异常路径同样必须恢复共享单例原值"


# ---------------------------------------------------------------------------
# 4. 2026-10-21（exec-budget）：engine_bundle 墙钟封顶
# ---------------------------------------------------------------------------

class _BundleOrch:
    """最小 orchestrator 桩：只提供 _run_one_task 用到的字段。"""

    def __init__(self, budget_s=600.0):
        self.target = TARGET
        self._attack_deadline_ts = time.time() + budget_s
        self._ai_engine_blacklist = set()
        self._task_pick_ts = {}
        self.task_queue = SimpleNamespace(
            pending_count=lambda: 10,
            complete_task=lambda *a, **k: asyncio.sleep(0),
        )

        class _RL:
            async def acquire(self, *a, **k):
                return True

        self.rate_limiter = _RL()

    async def _get_next_model(self):
        return "glm-x"


@pytest.mark.asyncio
async def test_bundle_timeout_capped_by_engine_task_timeout_max(monkeypatch):
    """bundle 任务的墙钟上限必须被 engine_task_timeout_max_s(240) 封顶。

    回归背景（2026-10-21）：bundle 墙钟原按『单任务上限 × 引擎数』放大，
    59 引擎的 bundle 可吃满整个 attack 阶段剩余预算（实测 2633s），
    单个 bundle 就把整轮时间预算吸干 ⇒ 后续任务全被判败。
    """
    cap_max = float(settings.engine_task_timeout_max_s or 240)
    budget = 600.0
    orch = _BundleOrch(budget_s=budget)
    waits = []

    async def _fake_wait_for(aw, timeout=None):
        waits.append(timeout)
        return await aw

    monkeypatch.setattr(pe.asyncio, "wait_for", _fake_wait_for)
    monkeypatch.setattr(pe, "is_protected_task", lambda _t: False)

    async def _never(*a, **k):
        return None

    monkeypatch.setattr(orch, "_safe_execute_task", _never, raising=False)

    engines = [f"e{i}" for i in range(59)]
    result = await pe._run_one_task(
        orch, {"type": "engine_bundle", "engines": engines, "target": TARGET}, "task_cap",
        asyncio.Semaphore(1))

    assert result is None
    assert waits, "_run_one_task 必须走 wait_for 包裹"
    # waits[0] 是 _lifecycle 内 _get_next_model 的 subprocess_timeout(60s)，
    # 最后一个才是整包墙钟（_run_one_task 的 wait_for(_lifecycle(), timeout=timeout)）。
    bundle_wait = waits[-1]
    assert bundle_wait <= cap_max + 0.01, (
        f"bundle 墙钟必须被 engine_task_timeout_max_s({cap_max:.0f}s) 封顶，"
        f"实测 {bundle_wait:.1f}s")
    assert bundle_wait >= 10.0, f"bundle 墙钟不得低于 10s 下限，实测 {bundle_wait:.1f}s"
    assert bundle_wait < budget, (
        f"bundle 墙钟不应等于整段阶段预算({budget:.0f}s)，实测 {bundle_wait:.1f}s")

# ---------------------------------------------------------------------------
# 9. 2026-11-07（复核后修复）：外层 >= 内层 + 余量（含 grace 分支）
# ---------------------------------------------------------------------------
# 缺陷形态（三种，均实测于本仓库）：
#   ① 默认 ENGINE_TASK_TIMEOUT_MAX_S=240 vs sqli 内层 90×3=270 ⇒ 外层 240 < 内层 270，
#      内层 wait_for 永不可达；外层先推开账本 task_timeout，R22 想看的
#      「[Bundle] 子超时」warning 一条都不会出现。
#   ② 生产 .env=320 ⇒ 外层 270 == 内层 270 ⇒ 零余量：两个 wait_for 同时到点、外层先触发，
#      gather 整份被 CancelledError 砍掉，表现与修复前逐字相同。
#   ③ 预算耗尽 grace 分支外层**不乘** _slow_mult_task ⇒ 外层 60 vs 内层 270，倒挂 4.5 倍。
# 修法：内层由 clamp_bundle_inner_budget 压进外层墙钟之内（不动外层上限语义，
#      与上面 test_bundle_timeout_capped_by_engine_task_timeout_max 并存不冲突）。


async def _collect_bundle_inner_waits(orchestrator, engines, outer_timeout=None, monkeypatch=None):
    """跑一次 _execute_engine_bundle，抓取内层单引擎 wait_for 的 timeout 值。

    只拦 wait_for 的**入参**不改语义；引擎执行体打桩成常量返回，零网络。
    """
    vf = SimpleNamespace()
    waits = []
    orig = pe.asyncio.wait_for

    async def _fake_wait_for(aw, timeout=None):
        waits.append(timeout)
        return await aw

    async def _fake_check(self, sub):
        return {"evidence": "stub"}

    monkeypatch.setattr(pe.asyncio, "wait_for", _fake_wait_for)
    monkeypatch.setattr(pe, "_execute_engine_check", _fake_check, raising=False)
    try:
        task = {"engines": list(engines), "target": TARGET, "param": PARAM}
        if outer_timeout is not None:
            task["_bundle_outer_timeout_s"] = float(outer_timeout)
        await pe._execute_engine_bundle(orchestrator, task)
    finally:
        pe.asyncio.wait_for = orig
    return waits


def test_bundle_inner_budget_is_single_formula():
    """内层预算只有一处公式：base × 该 bundle 内最慢引擎倍率（禁止第二份）。"""
    base = float(settings.engine_task_timeout_s or 90)
    assert pe.bundle_inner_budget_s(["sqli"]) == base * 3.0
    assert pe.bundle_inner_budget_s(["lfi"]) == base * 1.5
    assert pe.bundle_inner_budget_s(["unknown_engine"]) == base * 1.0
    # 多引擎取最慢那个的倍率（不是求和，也不是相乘）
    assert pe.bundle_inner_budget_s(["sqli", "lfi"]) == base * 3.0
    # base 可显式覆盖（测试注入用）
    assert pe.bundle_inner_budget_s(["sqli"], base_s=10) == 30.0


#: 三种**真实发生过的外层墙钟取值**（不是 cap_max，是 _run_one_task 里 :995/:1002 的最终值）：
#:   · 240 —— 默认 ENGINE_TASK_TIMEOUT_MAX_S=240 压住 90×3 ⇒ 余量 -30s（倒挂）
#:   · 270 —— 生产 .env=320 时 min(90×3, budget, 320)=270 ⇒ 余量 0s（零余量，两 wait_for 同时到点）
#:   ·  60 —— 预算耗尽 grace 分支 max(10,min(60,120)) ⇒ 余量 -210s（4.5 倍倒挂）
REAL_OUTER_TIMEOUTS = (240.0, 270.0, 60.0)


@pytest.mark.parametrize("outer,margin", [(o, 10.0) for o in REAL_OUTER_TIMEOUTS])
def test_clamp_keeps_outer_at_least_inner_plus_margin(outer, margin):
    """钳制后必须满足 外层 >= 内层 + margin（本次修复的核心不变量）。"""
    per_engine = pe.bundle_inner_budget_s(["sqli"])
    inner = pe.clamp_bundle_inner_budget(per_engine, outer, margin_s=margin)
    assert inner <= per_engine + 1e-9, "只许收紧，不许放大内层预算"
    assert outer >= inner + margin - 1e-9, (
        f"外层({outer}s) 必须不小于 内层({inner}s)+余量({margin}s) —— 否则内层 wait_for 永不触发")
    # 余量必须**严格为正**：零余量时两个 wait_for 同时到点，外层先推开 CancelledError，
    # gather 整份被砍 ⇒ 表现与"内层永不可达"逐字相同（生产 .env 320 正是这种形态）。
    assert outer - inner > 0, f"外层({outer}s) 与内层({inner}s) 之间必须留正余量，实测 {outer - inner:.1f}s"


def test_clamp_press_down_when_inner_would_exceed_outer():
    """内层撞上限时必须**真的被压低到 outer-margin**，而不是原样返回。

    这条钉死"余量"本身：若实现退化成"不压低"（余量算成 0），240/60 两个场景会立刻违反。
    """
    margin = pe._BUNDLE_OUTER_MARGIN_S
    per_engine = pe.bundle_inner_budget_s(["sqli"])   # 270
    for outer in (240.0, 60.0):
        inner = pe.clamp_bundle_inner_budget(per_engine, outer, margin_s=margin)
        expected = max(pe._BUNDLE_INNER_FLOOR_S, outer - margin)
        assert inner == pytest.approx(expected), (
            f"外层({outer}s) 小于内层({per_engine}s) 时必须压到 {expected}s，实测 {inner}s")


def test_clamp_outer_none_keeps_legacy_semantics():
    """未被外层调度包裹（outer=None，如测试直接调用）⇒ 不钳制，保持既有语义。"""
    per_engine = pe.bundle_inner_budget_s(["sqli"])
    assert pe.clamp_bundle_inner_budget(per_engine, None) == per_engine
    assert pe.clamp_bundle_inner_budget(per_engine, 0) == per_engine
    assert pe.clamp_bundle_inner_budget(per_engine, "not-a-number") == per_engine


def test_clamp_never_below_inner_floor():
    """外层小到离谱时，内层退回下限而不是 0/负数（否则子预算等于必然超时）。"""
    inner = pe.clamp_bundle_inner_budget(pe.bundle_inner_budget_s(["sqli"]), 5.0)
    assert inner == pe._BUNDLE_INNER_FLOOR_S
    assert inner > 0


@pytest.mark.asyncio
@pytest.mark.parametrize("outer", REAL_OUTER_TIMEOUTS)
async def test_execute_bundle_inner_wait_for_stays_inside_outer(monkeypatch, outer):
    """_execute_engine_bundle 真正传入 wait_for 的内层值，必须落在外层之内。"""
    orch = _BundleOrch(budget_s=600.0)
    orch._bundle_engine_semaphore = None
    waits = await _collect_bundle_inner_waits(orch, ["sqli"], outer_timeout=outer, monkeypatch=monkeypatch)
    assert waits, "内层必须走 wait_for 包裹（否则等锁阻塞会吃掉预算）"
    inner = max(waits)
    assert outer >= inner + pe._BUNDLE_OUTER_MARGIN_S - 1e-9, (
        f"外层({outer}s) 与内层({inner}s) 之间必须有正余量({pe._BUNDLE_OUTER_MARGIN_S}s)")


@pytest.mark.asyncio
async def test_execute_bundle_without_outer_keeps_full_inner_budget(monkeypatch):
    """直接调用（无外层调度）时内层保持完整预算，避免测试/工具入口被意外收紧。"""
    orch = _BundleOrch(budget_s=600.0)
    orch._bundle_engine_semaphore = None
    waits = await _collect_bundle_inner_waits(orch, ["sqli"], outer_timeout=None, monkeypatch=monkeypatch)
    assert max(waits) == pe.bundle_inner_budget_s(["sqli"])


@pytest.mark.asyncio
async def test_grace_branch_injects_outer_timeout_for_bundle(monkeypatch):
    """**grace 分支回归**：预算耗尽（budget<=0）时外层墙钟必须同样灌给 bundle。

    背景：grace 分支（phases_executor._run_one_task 的 else 支）外层
    = max(10, min(60, ATTACK_DYNAMIC_GRACE_S)) **不乘** _slow_mult_task ——
    修复前它恒为 60，而 sqli 内层恒为 90×3=270 ⇒ 4.5 倍倒挂，
    整包只能被外层取消、内层一次都不触发。本用例钉住"这条分支也要注入"。
    """
    orch = _BundleOrch(budget_s=-1.0)   # deadline 已过 ⇒ budget < 0
    # ⚠️ grace 分支的**唯一可达条件**：budget<=0 且 is_protected_task(task) 为真。
    # 普通任务在更早的分支（:955）就被判败出队了，根本走不到 grace。
    waits = []

    async def _fake_wait_for(aw, timeout=None):
        waits.append(timeout)
        return await aw

    captured = {}

    async def _fake_safe(task):
        captured.update(task)
        return None

    monkeypatch.setattr(pe.asyncio, "wait_for", _fake_wait_for)
    monkeypatch.setattr(pe, "is_protected_task", lambda _t: True)
    monkeypatch.setattr(orch, "_safe_execute_task", _fake_safe, raising=False)

    await pe._run_one_task(
        orch, {"type": "engine_bundle", "engines": ["sqli"], "target": TARGET}, "task_grace",
        asyncio.Semaphore(1))

    outer = captured.get("_bundle_outer_timeout_s")
    assert outer is not None, (
        "grace 分支必须把外层墙钟注入 bundle（否则 bundle 无法钳制内层，"
        "sqli 内层 270s 相对外层 60s 永远倒挂")
    # 内层必须落在这个外层之内
    inner = pe.clamp_bundle_inner_budget(pe.bundle_inner_budget_s(["sqli"]), outer)
    assert float(outer) >= inner + pe._BUNDLE_OUTER_MARGIN_S - 1e-9

