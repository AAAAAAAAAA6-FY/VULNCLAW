# -*- coding: utf-8 -*-
"""并发组2 的「静默取消」守卫（2026-10-20 P0）。

锁一次实测事故（R12 那轮 standard 扫描 06-08→06-14）：日志里**一行
"🔎 well-known 探测" 都没有**（该语句在 phases_recon.py:954 是无条件打印、零命中也打
「命中 0」⇒ 连一行都没有只能是那整个 await 被取消），而同一次运行里 06:01:29→06:03:58
仍有完整的 A→B→C 候选爆发（同进程、同一段代码路径）。也就是说：**探测被取消了，
但日志和 recon_gaps 里没有任何痕迹**，事后无法区分「跑了但零命中」和「根本没跑完」。

机制（本文件用 §1 机械坐实，不靠嘴说）：asyncio.gather(..., return_exceptions=True)
把被取消的子任务**作为 CancelledError 实例**收进结果列表；而 CancelledError 自 Py3.8
起继承 **BaseException**、**不是 Exception** ⇒ 旧代码 isinstance(result, Exception)
判不到它（:997），except Exception（:999）也捕不到从 gather 冒出来的取消 ⇒ 静默。

本文件锁四条不变量：
  ① 取消必须留痕：WARNING 点名到步 + recon_gaps 记一条 CancelledError 缺口；
  ② 取消**不得**被降级成普通返回值（不得伪装成「跑了、零命中」）；
  ③ 零命中与被取消必须可区分（缺口字段才有意义）；
  ④ 其它 BaseException（KeyboardInterrupt / SystemExit）必须继续向上抛，绝不一起吞。
"""
import asyncio
import threading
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
        self.lines.append(level + ": " + msg)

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


def _make_orch(target):
    """只满足 _deep_recon_internal 所用属性的最小 orchestrator（结构与生产一致）。"""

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
    o.iterated = []

    async def _collaborator():
        return None

    o._get_collaborator_domain = _collaborator

    async def _explorer(seed_urls, max_rounds=8, crawled_by_us=None):
        o.iterated.append(list(seed_urls))
        return list(ITER_URLS)

    o._iterative_api_explorer = _explorer
    o._track_deep_step = MethodType(_pr._track_deep_step, o)
    return o


def _new_brief(target):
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
    """把组1 用到的外部工具全部打桩：一律瞬间返回。"""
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

    monkeypatch.setattr(_rc, 'port_scan', lambda *a, **k: [])

    class _Collector:
        def __init__(self, *a, **k):
            pass

        async def collect(self, **kw):
            return ['http://t.example/static-only']

    # 必须打桩：未打桩时 collect() 会真调 cdncheck/gau/katana，单个用例白等 30s+
    # （实测取消时机根本落不到组2，§4 用例会误判为「没记缺口」）。
    monkeypatch.setattr(_rc, 'EndpointCollector', _Collector)
    monkeypatch.setattr(settings, 'asset_surface_enabled', False)
    return _rc


# ============ §1 机制坐实（红态自证：旧判据为什么漏） ============

@pytest.mark.asyncio
async def test_gather_collects_cancelled_child_as_baseexception_not_exception():
    """gather(return_exceptions=True) 把被取消的子任务收成 **CancelledError 实例**。

    而 CancelledError 不是 Exception ⇒ :997 的旧判据 isinstance(result, Exception)
    与 :999 的 except Exception 都看不见它。这一条把「静默」的前因机械钉死：
    红态下它就是旧代码会静默的那条路径。
    """
    async def _cancelled_probe():
        asyncio.current_task().cancel()
        await asyncio.sleep(3600)

    async def _ok():
        return "ok"

    results = await asyncio.gather(_ok(), _cancelled_probe(), return_exceptions=True)

    assert len(results) == 2
    cancel_res = results[1]
    assert isinstance(cancel_res, asyncio.CancelledError), (
        "gather 未把取消收成 CancelledError 实例: " + type(cancel_res).__name__)
    # 旧代码的判据在这里就是 False —— 这就是静默的直接原因。
    assert isinstance(cancel_res, Exception) is False, (
        "CancelledError 竟成了 Exception ⇒ :997 的旧判据本就能抓到，本守卫的前提失效")
    assert isinstance(cancel_res, BaseException) is True


# ============ §2 取消必须留痕 ============

@pytest.mark.asyncio
async def test_cancelled_probe_records_warning_and_gap(monkeypatch, stub_tools):
    """① well-known 探测被取消 ⇒ 必须 WARNING 点名 + recon_gaps 记一条 CancelledError。

    回归信号（= R12 现场形态）：既无 WARNING 又无缺口记录 ⇒ 该轮探测被静默取消。
    """
    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    async def _cancelled_probe(*a, **k):
        # 复刻真实形态：探测协程在内部 await 处被取消（外层预算回收 / 内层 wait_for 到点）。
        asyncio.current_task().cancel()
        await asyncio.sleep(3600)

    monkeypatch.setattr(stub_tools, 'probe_wellknown_paths', _cancelled_probe)

    orch = _make_orch('http://t.example')
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(orch.target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    assert spy.has('well-known 探测'), (
        "取消的探测没有点名告警（与 :962 同风格的 WARNING 必须出现）:" + spy.text())
    assert 'CancelledError' in spy.text(), (
        "告警没带 CancelledError 标签，事后无法区分「跑了零命中」与「被取消」:" + spy.text())

    gaps = brief['recon_gaps']
    gap = next((g for g in gaps if g.get('step') == 'well-known 探测'), None)
    assert gap is not None, "被取消的探测没有记入 recon_gaps: " + str(gaps)
    assert 'CancelledError' in gap.get('reason', ''), (
        "缺口理由没带 CancelledError 标签: " + str(gap))


@pytest.mark.asyncio
async def test_cancelled_probe_is_not_faked_as_zero_hit_run(monkeypatch, stub_tools):
    """② 取消**不得**被转成普通返回值伪装成「跑了、零命中」。

    "🔎 well-known 探测" 那行是零命中也会无条件打印的：它出现 = 探测真的跑完并返回了；
    它不出现 + 有取消缺口 = 根本没跑完。两条信号必须能同时成立。
    """
    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    async def _cancelled_probe(*a, **k):
        asyncio.current_task().cancel()
        await asyncio.sleep(3600)

    monkeypatch.setattr(stub_tools, 'probe_wellknown_paths', _cancelled_probe)

    orch = _make_orch('http://t.example')
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(orch.target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    assert spy.has('🔎 well-known 探测') is False, (
        "探测被取消了却打印出「跑了」的汇总行 ⇒ 取消被伪装成了零命中成功:" + spy.text())
    assert spy.has('CancelledError'), '取消没有任何 WARNING 痕迹'


@pytest.mark.asyncio
async def test_zero_hit_run_and_cancelled_run_are_distinguishable(monkeypatch, stub_tools):
    """③ 对照组：探测**真的跑完**且零命中 ⇒ 无 CancelledError 缺口、且有零命中汇总行。

    这是「可观测」的反面证明：如果零命中也报取消，缺口字段就失去了区分力。
    """
    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    async def _zero_hit(*a, **k):
        return {"paths": [], "candidates": 20, "hits": 0, "elapsed_s": 0.1, "reason": None}

    monkeypatch.setattr(stub_tools, 'probe_wellknown_paths', _zero_hit)

    orch = _make_orch('http://t.example')
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(orch.target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    assert spy.has('🔎 well-known 探测'), '真跑完却缺零命中汇总行'
    assert 'CancelledError' not in spy.text(), '零命中被误报成取消（缺口就失去区分力）'
    gap_steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'well-known 探测' not in gap_steps, "零命中却记了缺口: " + str(brief['recon_gaps'])


# ============ §3 其它 BaseException 必须继续向上抛 ============

def _run_in_thread(coro_factory, timeout_s=60.0):
    """在独立线程 + 独立事件循环里跑一个协程工厂，返回它逃出 run_until_complete 的异常。

    为什么必须换线程（本文件实测踩到，不写下来必被后人「优化」掉）：
    asyncio 的 Task 对 KeyboardInterrupt / SystemExit 的处理是**连 run_until_complete
    一起穿透**（实测：只在 asyncio.run 外面才抓到）⇒ 它们不会回到 await 那个调用点
    ⇒ 在 pytest 主循环里用 pytest.raises 去 await 根本抓不到，只会把整个 pytest 进程
    打断（实测退出码 2 + KeyboardInterrupt 横幅，后面的用例一个都不跑）。
    放进线程后异常停在该线程的 run_until_complete 处，主进程只收到一个普通返回值。

    返回值：(escaped_exception_or_None, 正常返回的结果或 None)。
    """
    box = {}

    def _worker():
        loop = asyncio.new_event_loop()
        try:
            box['error'] = None
            box['result'] = loop.run_until_complete(coro_factory())
        except BaseException as exc:  # noqa: BLE001 - 这里就是要观察它逃出去
            box['error'] = exc
        finally:
            try:
                loop.close()
            except BaseException:  # noqa: BLE001 - 关不掉也不能影响断言
                pass

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    th.join(timeout_s)
    assert not th.is_alive(), f"被测协程 {timeout_s:.0f}s 未结束（用例本身写坏了）"
    return box.get('error'), box.get('result')


def test_keyboard_interrupt_child_still_propagates(monkeypatch, stub_tools):
    """④ KeyboardInterrupt 不得被一起吞掉：必须继续冒泡出 _deep_recon_internal。

    这是 fail-fast 契约（与 tests/test_output_persist_guards.py 的
    test_every_except_baseexception_reraises 同一立场）：救 CancelledError 不得
    顺手把 Ctrl+C 也吃掉。旧判据 isinstance(result, Exception) 恰好碰不到 KI，
    新代码加了 elif BaseException: raise —— 这条锁住「不得顺手一起吞」。
    """
    monkeypatch.setattr(_pr, 'logger', _LogSpy())

    async def _ki_probe(*a, **k):
        raise KeyboardInterrupt('ctrl-c from well-known probe')

    monkeypatch.setattr(stub_tools, 'probe_wellknown_paths', _ki_probe)

    orch = _make_orch('http://t.example')
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(orch.target)

    escaped, _res = _run_in_thread(
        lambda: _pr._deep_recon_internal(orch, brief, 't.example'))
    assert isinstance(escaped, KeyboardInterrupt), (
        'KeyboardInterrupt 被吞了（Ctrl+C 失效 / fail-fast 被破坏）: ' + repr(escaped))
    assert not isinstance(escaped, asyncio.CancelledError), (
        'KeyboardInterrupt 竟被当成取消降级处理')


def test_system_exit_child_still_propagates(monkeypatch, stub_tools):
    """⑤ SystemExit 同理：救 CancelledError 不得吞掉进程退出请求。"""
    monkeypatch.setattr(_pr, 'logger', _LogSpy())

    async def _exit_probe(*a, **k):
        raise SystemExit(3)

    monkeypatch.setattr(stub_tools, 'probe_wellknown_paths', _exit_probe)

    orch = _make_orch('http://t.example')
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(orch.target)

    escaped, _res = _run_in_thread(
        lambda: _pr._deep_recon_internal(orch, brief, 't.example'))
    assert isinstance(escaped, SystemExit), (
        'SystemExit 被吞了（进程退出请求丢失）: ' + repr(escaped))
    assert getattr(escaped, 'code', None) == 3, 'SystemExit 的退出码被改写: ' + repr(escaped)


# ============ §4 外层预算回收整段取消：留痕 + 取消语义不丢 ============

@pytest.mark.asyncio
async def test_whole_group2_cancel_records_gap_and_still_raises(monkeypatch, stub_tools):
    """⑥ 外层预算回收（整个 gather 的 await 被取消）⇒ 记缺口**并**原样重抛。

    语义不丢：_deep_recon 的 wait_for 需要把这个 CancelledError 收成 TimeoutError，
    冒泡被吞反而会让超时告警谎报覆盖度。

    取消时机用**日志驱动**而不是 sleep 定时：组1 在本仓库真实耗时可达 30s+（.codebuddy
    记录与 tests/test_recon_p0_group_liveness.py 的预算压缩手法都是为此），
    定时 cancel 大概率落在组1 或组外，取消根本到不了组2 ⇒ 用例会误判成「没记缺口」。
    """
    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    orch = _make_orch('http://t.example')

    async def _hang_explorer(seed_urls, max_rounds=8, crawled_by_us=None):
        await asyncio.sleep(3600)
        return []

    orch._iterative_api_explorer = _hang_explorer
    orch._deep_recon_deadline = time.time() + 600
    brief = _new_brief(orch.target)

    task = asyncio.ensure_future(_pr._deep_recon_internal(orch, brief, 't.example'))
    deadline = time.time() + 45
    while not spy.has('[并发组2] 启动'):
        assert not task.done(), (
            "组2 都没启动就结束了，取消无从谈起（用例本身写坏了）: " + spy.text()[-500:])
        assert time.time() < deadline, (
            "45s 内组2 未启动（用例本身写坏了）: " + spy.text()[-500:])
        await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    gap_steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'group2' in gap_steps, "整段被取消没有记缺口: " + str(brief['recon_gaps'])
    assert 'CancelledError' in spy.text(), (
        "整段被取消没有任何 WARNING 痕迹:" + spy.text())
