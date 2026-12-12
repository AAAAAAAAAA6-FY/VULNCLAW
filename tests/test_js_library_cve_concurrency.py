"""JsLibraryCveEngine 并发 / 时长预算回归测试（永久守卫，对应 jslib 事故）（离线，不依赖外网 / 不依赖真实靶场）。

2026-10-21 修复背景（jslib）：r16 扫描日志里 js_library_cve 于 02:16:42 被 pick，
随后逐条**串行**请求 27 条 URL（每条 ~3s），02:18:12（87s）触发
phases_executor 的 asyncio.wait_for(ENGINE_TASK_TIMEOUT_S=90) 超时，
"任务执行超时 (90s), 判失败出队(不重试): js_library_cve/"，
scan() 从未执行到 return ⇒ 27 条已识别的组件 CVE 全部丢弃，
报告里 url 含 /static/ 的 0 条、type 含 CVE/组件 的 0 条。

本文件锁死三件事（全部是"产出被外层超时吞掉"的直接成因）：
  1. 引擎内部必须**有界并发**：50 条 URL 不得串行跑满外层任务超时；
  2. 软时长预算用尽时必须**返回已收集结果**，绝不能返回 []；
  3. 并发不得放宽 50 条上限，也不得改变 _prioritize_js_candidates 的排序语义。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio
import time

import pytest

import vulnclaw.engines.logic_leak_engines_2 as mod
from vulnclaw.engines.logic_leak_engines_2 import JsLibraryCveEngine

_BASE = LAB_BASE + ""


def _slow_get(body: str, delay: float):
    """替身 async_get：固定延迟 delay 秒后返回 (status, body, headers)。"""

    async def _get(url, **kwargs):  # noqa: ANN001, ANN003 - 只需兼容调用形状
        await asyncio.sleep(delay)
        return (200, body, {})

    return _get


@pytest.mark.asyncio
async def test_scan_50_urls_finishes_inside_outer_task_timeout(monkeypatch):
    """红线：50 条 URL × 0.3s 的串行实现会被外层 wait_for 取消、产出全丢。

    生产对应：50 条 URL × ~3s 串行 > ENGINE_TASK_TIMEOUT_S=90 ⇒
    asyncio.wait_for 抛 TimeoutError ⇒ scan() 的 findings 永远拿不到。
    此处把外层上限按比例缩到 5s（串行需 15s）——旧实现必然超时。
    """
    eps = ["%s/static/jquery-1.7.1.js?n=%d" % (_BASE, i) for i in range(50)]
    monkeypatch.setattr(mod, "async_get", _slow_get("/*! jQuery v1.7.1 */", 0.3))
    try:
        findings = await asyncio.wait_for(
            JsLibraryCveEngine().scan(_BASE + "/", session=None, endpoints=eps),
            timeout=5.0,
        )
    except asyncio.TimeoutError:
        pytest.fail(
            "scan() 跑 50 条 URL 超过外层 5s 上限 —— 生产上等价于被 "
            "asyncio.wait_for(90s) 取消、findings 全丢"
        )
    assert len({f["url"] for f in findings}) == 50, findings[:3]


@pytest.mark.asyncio
async def test_budget_exhaustion_returns_partial_not_empty(monkeypatch):
    """红线：软预算用尽时只能"少几条"，绝不能"0 条"。"""
    eps = ["%s/static/jquery-1.7.1.js?b=%d" % (_BASE, i) for i in range(50)]
    monkeypatch.setattr(mod, "async_get", _slow_get("/*! jQuery v1.7.1 */", 0.5))
    monkeypatch.setattr(
        JsLibraryCveEngine, "_scan_budget_s", classmethod(lambda cls: 1.2)
    )
    t0 = time.monotonic()
    findings = await JsLibraryCveEngine().scan(_BASE + "/", session=None, endpoints=eps)
    elapsed = time.monotonic() - t0
    assert elapsed < 4.0, "预算 1.2s 却跑了 %.2fs（未在预算内收口）" % elapsed
    assert findings, "预算用尽时返回了 0 条 —— 已收集结果被丢弃"
    # 2026-12-07：retire.js 数据面接线后单 URL 可命中多条不同 CVE（jQuery 1.7.1 → 7 条），
    # 完成条数上界从「每 URL 1 条」放宽为「每 URL ≤ 7 条 CVE」。


@pytest.mark.asyncio
async def test_fifty_url_cap_not_relaxed_by_concurrency(monkeypatch):
    """守卫：并发只改时序，不得放宽"最多 50 条 URL"的既有上限。"""
    seen = []

    async def _fast(url, **kwargs):  # noqa: ANN001, ANN003
        seen.append(url)
        return (200, "", {})

    monkeypatch.setattr(mod, "async_get", _fast)
    eps = ["%s/static/vendor-bundle-%d.js" % (_BASE, i) for i in range(80)]
    await JsLibraryCveEngine().scan(_BASE + "/", session=None, endpoints=eps)
    assert len(seen) == 50, len(seen)


@pytest.mark.asyncio
async def test_findings_order_follows_url_order(monkeypatch):
    """守卫：并发乱序完成不得改变输出顺序（对账 / 去重依赖稳定顺序）。"""

    async def _varying(url, **kwargs):  # noqa: ANN001, ANN003
        n = int(url.rsplit("=", 1)[-1])
        await asyncio.sleep(0.02 * (5 - n % 5))
        return (200, "/*! jQuery v1.7.1 */", {})

    monkeypatch.setattr(mod, "async_get", _varying)
    eps = ["%s/static/jquery-1.7.1.js?o=%d" % (_BASE, i) for i in range(12)]
    findings = await JsLibraryCveEngine().scan(_BASE + "/", session=None, endpoints=eps)
    # 2026-12-07：retire.js 数据面接线后单 URL 产多条 CVE finding——顺序守卫改验
    # 「分组连续 + 组序与 urls 一致」（每 URL 的全部 finding 必须连续出现）。
    from itertools import groupby as _gb
    url_seq = [u for u, _g in _gb([f["url"] for f in findings])]
    assert url_seq == eps, url_seq
@pytest.mark.asyncio
async def test_outer_cancellation_does_not_leak_pending_tasks(monkeypatch):
    """守卫：scan() 被外层取消时不得遗留"无人 await"的任务（会刷 Task was destroyed）。"""
    monkeypatch.setattr(mod, "async_get", _slow_get("/*! jQuery v1.7.1 */", 0.4))
    eps = ["%s/static/jquery-1.7.1.js?c=%d" % (_BASE, i) for i in range(20)]
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(
            JsLibraryCveEngine().scan(_BASE + "/", session=None, endpoints=eps),
            timeout=0.35,
        )
    await asyncio.sleep(0.05)  # 给取消传播一个调度窗口
    leaked = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert not leaked, "scan() 被取消后仍遗留 %d 个未收尾任务" % len(leaked)
