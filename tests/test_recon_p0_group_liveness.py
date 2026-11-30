# -*- coding: utf-8 -*-
"""深侦察「组1 不得饿死组2」行为守卫（2026-10-18 P0）。

锁一次真实事故（靶场 127.0.0.1:8090，standard 档，RECALL 1/72=1.4%）：
  · `_deep_recon` 外层 `asyncio.wait_for` 到点发的是 `asyncio.CancelledError`
    （Python 3.8+ 继承 BaseException，**穿透 except Exception**）；
  · alive 是并发组1 gather 之外的**串行 await**，它被取消后 TimeoutError/CancelledError
    冒泡出 `run_group1()`，于是**并发组2（静态端点收割 + 爬虫 recon_iterative）整段不可达**；
  · 爬虫是靶场首页 17 个 href 的唯一来源 ⇒ 端点池空 ⇒ 95 个检测引擎全部盲打。

本文件锁三条行为（全部用真实 `_deep_recon_internal` 驱动，只把外部工具打桩）：
  ① alive 单步超时**不得**冒泡打断整段侦察 —— 并发组2 仍必须执行；
  ② 并发组1 抛异常**不得**跳过并发组2；
  ③ alive 超时必须**如实记缺口**（recon_gaps + alive_assets_measured=False），
     绝不能被当成「无存活资产」这一结论。
"""
import asyncio
import time
from types import MethodType

import pytest

from vulnclaw.ai.orchestration.phases import phases_recon as _pr
from vulnclaw.config.settings import settings


class _LogSpy:
    """记录 logger 调用，断言「日志里出现了哪一行」而不是靠肉眼。"""

    def __init__(self):
        self.lines = []

    def _rec(self, level, msg):
        self.lines.append(f"{level}: {msg}")

    def info(self, msg, *a, **k):
        self._rec('INFO', msg)

    def warning(self, msg, *a, **k):
        self._rec('WARNING', msg)

    def debug(self, msg, *a, **k):
        self._rec('DEBUG', msg)

    def error(self, msg, *a, **k):
        self._rec('ERROR', msg)

    def text(self):
        return chr(10).join(self.lines)

    def has(self, needle):
        return any(needle in ln for ln in self.lines)


ITER_URLS = [
    "http://t.example/xss?s=1",
    "http://t.example/sqli?id=1",
]


def _make_orch(target, spy):
    """造一个只满足 `_deep_recon_internal` 所用属性的最小 orchestrator。

    与生产一致：phase 函数用 MethodType 绑到实例上（等价 bind_phase_methods）。
    """

    class _O:
        pass

    o = _O()
    o.target = target
    o.session = None
    o._enable_ffuf = False
    o._nuclei_findings = 0
    o._recon_brief = {}
    o._deep_recon_done = []
    o._deep_recon_deadline = None
    o._add_finding = lambda *a, **k: None

    async def _collaborator():
        return None

    o._get_collaborator_domain = _collaborator
    o.iterated = []

    async def _explorer(seed_urls, max_rounds=8, crawled_by_us=None):
        o.iterated.append(list(seed_urls))
        return list(ITER_URLS)

    o._iterative_api_explorer = _explorer

    o._track_deep_step = MethodType(_pr._track_deep_step, o)

    return o


class _BriefBoom(dict):
    """brief 写入 `subdomains` 时抛异常 —— 复刻「组1 在所有 try 之外炸掉」的真实形态。

    组1 里 gather(return_exceptions=True) 与 alive 的双兜底都保护不到这一行，
    于是异常会一路冒泡出 `run_group1()`：这正是必须由外层兜底接住的路径。
    """

    def __setitem__(self, key, value):
        if key == 'subdomains':
            raise RuntimeError("group1 exploded while writing brief")
        super().__setitem__(key, value)


def _new_brief(target):
    """与 `_recon` 的 brief 初值同形（含 P0 新增的两个缺口字段）。"""
    return {
        "target": target, "domain": "t.example",
        "status": 200, "tech_stack": [], "url_params": [], "forms": [],
        "has_auth": False, "apis": [],
        "subdomains": [],
        "alive_assets": [], "nuclei_results": [], "js_endpoints": [],
        "crawled_endpoints": [], "open_ports": [], "found_dirs": [],
        "recon_gaps": [], "alive_assets_measured": None,
    }


@pytest.fixture()
def stub_tools(monkeypatch):
    """把 8 个外部工具全部打桩：除显式要求外一律**瞬间**返回。"""
    from vulnclaw.modules import recon as _rc
    from vulnclaw.modules import vuln_scanner as _vs

    async def _get(url, **kw):
        return 200, "<html><body>lab</body></html>", {}

    monkeypatch.setattr(_pr, 'async_get', _get)

    async def _subs(domain, compliant=False):
        return ["a.example"]

    monkeypatch.setattr(_rc, 'get_subdomains_async', _subs)

    async def _nuclei(*a, **k):
        return []

    monkeypatch.setattr(_vs, 'run_nuclei_async', _nuclei)

    def _ports(*a, **k):
        return []

    monkeypatch.setattr(_rc, 'port_scan', _ports)

    class _Collector:
        def __init__(self, *a, **k):
            pass

        async def collect(self, **kw):
            return ["http://t.example/static-only"]

    monkeypatch.setattr(_rc, 'EndpointCollector', _Collector)
    monkeypatch.setattr(settings, 'asset_surface_enabled', False)
    return _rc


@pytest.mark.asyncio
async def test_alive_single_step_timeout_still_runs_group2(monkeypatch, stub_tools):
    """① alive 串行 await 卡死到时间片到点 ⇒ 并发组2（爬虫）仍必须跑。

    回归信号：并发组2 不可达 ⇒ crawled_endpoints 为空、首页链接一次都进不了端点池。
    """
    import vulnclaw.modules.recon as _rc

    def _slow_alive(subs, *a, **k):
        time.sleep(30)
        return []

    monkeypatch.setattr(_rc, 'alive_scan', _slow_alive)
    monkeypatch.setattr(settings, 'recon_enum_timeout_s', 180)

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    orch = _make_orch('http://t.example', spy)
    orch._deep_recon_deadline = time.time() + 2  # 压缩预算，让 alive 单步切片到点
    brief = _new_brief(orch.target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    # 组2 真的跑了：爬虫被调用，且结果合流进 crawled_endpoints
    assert orch.iterated, '并发组2 的爬虫根本没被调用 —— 组2 又被组1 饿死了'
    urls = {e['url'] for e in brief['crawled_endpoints']}
    assert set(ITER_URLS) <= urls, f'迭代端点没进端点池: {urls}'
    assert 'http://t.example/static-only' in urls, '静态收割端点也没进池'

    assert spy.has('[并发组2] 启动'), '日志缺 [并发组2] 启动'
    assert spy.has('[并发组2] 完成') or spy.has('[并发组2] 未完整结束'), '日志缺 [并发组2] 收尾行'
    assert spy.has('alive 单步超时'), 'alive 超时的如实告警被吞掉了（不得静默）'


@pytest.mark.asyncio
async def test_group1_exception_still_runs_group2(monkeypatch, stub_tools):
    """② 并发组1 直接抛异常（不是超时）⇒ 并发组2 仍必须跑。

    回归信号：组1 异常冒泡跳过组2 ⇒ 端点池空、引擎盲打。
    """

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    orch = _make_orch('http://t.example', spy)
    orch._deep_recon_deadline = time.time() + 60
    brief = _BriefBoom(_new_brief(orch.target))

    await _pr._deep_recon_internal(orch, brief, 't.example')

    assert orch.iterated, '组1 抛异常后并发组2 没跑'
    urls = {e['url'] for e in brief['crawled_endpoints']}
    assert set(ITER_URLS) <= urls
    assert spy.has('[并发组2] 启动')
    assert spy.has('[并发组1] 未完整结束'), '组1 异常未被如实告警（不得静默吞掉）'
    steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'group1' in steps, f'组1 异常没有记入 recon_gaps: {brief["recon_gaps"]}'


@pytest.mark.asyncio
async def test_alive_timeout_records_gap_not_zero_assets(monkeypatch, stub_tools):
    """③ alive 超时必须如实记缺口，且**不得**被表达成「没有存活资产」。

    alive_assets=[] 与「真没有」同形，所以另给 alive_assets_measured=False +
    recon_gaps 里的 alive 条目；两者缺一都算回归。
    """
    import vulnclaw.modules.recon as _rc

    def _slow_alive(subs, *a, **k):
        time.sleep(30)
        return []

    monkeypatch.setattr(_rc, 'alive_scan', _slow_alive)
    monkeypatch.setattr(settings, 'recon_enum_timeout_s', 180)

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    orch = _make_orch('http://t.example', spy)
    orch._deep_recon_deadline = time.time() + 2
    brief = _new_brief(orch.target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    assert brief['alive_assets_measured'] is False, (
        'alive 超时后 alive_assets_measured 仍是 None/True ⇒ 下游会把“没测”当成“没有”')
    gap_steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'alive' in gap_steps, f'alive 缺口未记入 recon_gaps: {brief["recon_gaps"]}'
    assert spy.has('alive 单步超时'), '日志缺 alive 超时的如实告警'


@pytest.mark.asyncio
async def test_alive_completed_marks_measured_true(monkeypatch, stub_tools):
    """对照：alive 真跑完 ⇒ measured=True 且没有 alive 缺口（不许反向误报）。

    """
    import vulnclaw.modules.recon as _rc

    monkeypatch.setattr(_rc, 'alive_scan', lambda subs, *a, **k: [])

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    orch = _make_orch('http://t.example', spy)
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(orch.target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    assert brief['alive_assets_measured'] is True
    gap_steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'alive' not in gap_steps, f'alive 明明跑完了却记了缺口: {brief["recon_gaps"]}'



def test_cancelled_step_is_not_counted_as_done() -> None:
    """④ 被取消（外层预算到点）既不计账本、也记缺口 —— 否则超时告警会谎报覆盖度。"""

    class _Stub:
        _deep_recon_done = []
        _recon_brief = {'recon_gaps': []}

    stub = _Stub()

    async def _hang():
        await asyncio.sleep(5)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(_cancel_it(stub, _hang()))

    assert stub._deep_recon_done == [], (
        f'被取消的步骤被记成已完成，会让超时告警谎报覆盖度: {stub._deep_recon_done}')
    steps = {g.get('step') for g in stub._recon_brief['recon_gaps']}
    assert 'nuclei' in steps, f'被取消的步骤没有记缺口: {stub._recon_brief["recon_gaps"]}'


async def _cancel_it(stub, coro):
    task = asyncio.ensure_future(_pr._track_deep_step(stub, 'nuclei', coro))
    await asyncio.sleep(0)
    task.cancel()
    await task
