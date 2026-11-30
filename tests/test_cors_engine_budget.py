# -*- coding: utf-8 -*-
"""CORSEngine 软预算 / 有界并发回归测试（永久守卫，对应 R17 的 /cors 漏报事故）。

2026-10-21 事故背景（R17 扫描对账 23 条 FN 之一）：
  src/vulnclaw/ai/orchestration/phases/phases_executor.py 的
  ``asyncio.wait_for(_lifecycle(), timeout=engine_task_timeout_s)``（默认 90s）
  到点后走 ``except asyncio.TimeoutError`` → ``complete_task(success=False)``
  + ``return None``，于是该任务的**全部产出被丢弃**。
  CORSEngine.scan 修复前对每个端点**串行**发 7 个请求：test_cors_config 1 次
  + test_origin_reflection 内部再串行遍历 ATTACKER_ORIGINS[:5] 共 5 次
  + test_preflight 1 次；而 core/utils.py 的 _global_rate_limit 对每个出网请求
  强制 settings.rps（默认 2）的间隔限速 ⇒ 墙钟 ≈ N * 7 / rps。
  实测基线：N=80 → 81.2s（已贴 90s 线），N=91 起必然被外层掐掉，
  端点池里的 /cors 及其 "CORS 通配符配置"(Medium) 整轮漏报。

本文件锁死四件事（全部离线：async_get / async_options 被替身，不发真实请求）：
  1. 引擎内部必须有界并发：大端点池不得串行跑满外层任务超时；
  2. 软预算用尽时必须**返回已收集结果**，绝不能返回 []（fail-closed 只允许"少几条"）；
  3. 「路径疑似 CORS」的端点（如 /cors）必须仍被探测到，且产出顺序稳定；
  4. 外层取消（等价于 wait_for 90s 超时）不得遗留未收尾任务。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio
import time

import pytest

import vulnclaw.engines.input_header_engines as mod
from vulnclaw.engines.input_header_engines import CORSEngine

_BASE = LAB_BASE + ""
_ACAO_STAR = {"Access-Control-Allow-Origin": "*"}


def _slow_get(delay, headers=None):
    """替身 async_get：固定延迟 delay 秒后返回 (status, body, headers)。"""

    async def _get(url, **kwargs):
        await asyncio.sleep(delay)
        return (200, "", dict(headers or {}))

    return _get


def _slow_options(delay, headers=None):
    """替身 async_options：固定延迟 delay 秒后返回 (status, body, headers)。"""

    async def _options(url, **kwargs):
        await asyncio.sleep(delay)
        return (200, "", dict(headers or {}))

    return _options


def _stub_all(monkeypatch, delay, headers=None):
    monkeypatch.setattr(mod, "async_get", _slow_get(delay, headers))
    monkeypatch.setattr(mod, "async_options", _slow_options(delay, headers))


@pytest.mark.asyncio
async def test_scan_many_endpoints_finishes_inside_outer_task_timeout(monkeypatch):
    """红线：40 个端点不得串行跑满外层任务超时。

    修复前的串行实现需要 40 * 7 * 0.2s = 56s 墙钟，生产上等价于被
    asyncio.wait_for(90s) 取消、findings 全丢；此处把外层上限按比例缩到 6s
    —— 旧实现必然超时，新实现（并发 7 + 两层请求）约 2s 内收口。
    """
    eps = ["%s/cors" % _BASE] + ["%s/p%d" % (_BASE, i) for i in range(39)]
    _stub_all(monkeypatch, 0.2, _ACAO_STAR)
    try:
        findings = await asyncio.wait_for(
            CORSEngine().scan(_BASE + "/", session=None, endpoints=eps),
            timeout=6.0,
        )
    except asyncio.TimeoutError:
        pytest.fail(
            "scan() 跑 40 个端点超过外层 6s 上限 —— 生产上等价于被 "
            "asyncio.wait_for(90s) 取消、findings 全丢"
        )
    assert findings, "40 个端点全部带 ACAO: *，却一条 finding 都没有"
    assert any(f["url"] == "%s/cors" % _BASE for f in findings), findings[:3]


@pytest.mark.asyncio
async def test_budget_exhaustion_returns_partial_not_empty(monkeypatch):
    """红线：软预算用尽时只能"少几条"，绝不能"0 条"。"""
    eps = ["%s/cors" % _BASE] + ["%s/p%d" % (_BASE, i) for i in range(29)]
    _stub_all(monkeypatch, 0.5, _ACAO_STAR)
    monkeypatch.setattr(
        CORSEngine, "_scan_budget_s", classmethod(lambda cls, deadline=None: 2.0)
    )
    t0 = time.monotonic()
    findings = await CORSEngine().scan(_BASE + "/", session=None, endpoints=eps)
    elapsed = time.monotonic() - t0
    assert elapsed < 4.0, "预算 2.0s 却跑了 %.2fs（未在预算内收口）" % elapsed
    assert findings, "预算用尽时返回了 0 条 —— 已收集结果被丢弃"
    assert len(findings) < 30, "预算 2.0s 不可能跑完 30 个端点"


@pytest.mark.asyncio
async def test_suspected_cors_path_still_gets_config_finding(monkeypatch):
    """守卫：路径疑似 CORS 的端点必须仍被探测到（不能被预算截断在探测之外）。"""
    eps = ["%s/cors" % _BASE] + ["%s/plain%d" % (_BASE, i) for i in range(20)]
    _stub_all(monkeypatch, 0.0, _ACAO_STAR)
    findings = await CORSEngine().scan(_BASE + "/", session=None, endpoints=eps)
    types = {f["type"] for f in findings}
    assert "CORS 通配符配置" in types, findings[:3]
    assert any(f["url"] == "%s/cors" % _BASE for f in findings), findings[:3]


@pytest.mark.asyncio
async def test_findings_order_follows_endpoint_order(monkeypatch):
    """守卫：并发乱序完成不得改变输出顺序（对账 / 去重依赖稳定顺序）。"""

    async def _varying_get(url, **kwargs):
        tail = url.rsplit("/", 1)[-1]
        idx = 0 if not tail.startswith("p") else int(tail[1:])
        await asyncio.sleep(0.01 * (5 - idx % 5))
        return (200, "", dict(_ACAO_STAR))

    async def _varying_options(url, **kwargs):
        return (200, "", dict(_ACAO_STAR))

    monkeypatch.setattr(mod, "async_get", _varying_get)
    monkeypatch.setattr(mod, "async_options", _varying_options)
    eps = ["%s/cors" % _BASE] + ["%s/p%d" % (_BASE, i) for i in range(12)]
    findings = await CORSEngine().scan(_BASE + "/", session=None, endpoints=eps)
    seen = []
    for f in findings:
        if f["url"] not in seen:
            seen.append(f["url"])
    assert seen == eps, seen


@pytest.mark.asyncio
async def test_outer_cancellation_does_not_leak_pending_tasks(monkeypatch):
    """守卫：scan() 被外层取消时不得遗留无人 await 的任务（会刷 Task was destroyed）。"""
    eps = ["%s/cors" % _BASE] + ["%s/p%d" % (_BASE, i) for i in range(19)]
    _stub_all(monkeypatch, 0.4, _ACAO_STAR)
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(
            CORSEngine().scan(_BASE + "/", session=None, endpoints=eps),
            timeout=0.35,
        )
    await asyncio.sleep(0.05)  # 给取消传播一个调度窗口
    leaked = [
        t
        for t in asyncio.all_tasks()
        if t is not asyncio.current_task() and not t.done()
    ]
    assert not leaked, "scan() 被取消后仍遗留 %d 个未收尾任务" % len(leaked)
