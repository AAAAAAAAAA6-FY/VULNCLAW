# -*- coding: utf-8 -*-
"""单目标存活闸门守卫（2026-10-19 P0）。

锁一次真实事故（_runtime_cache/tmp/r7_standard.log，--profile standard，目标
http://127.0.0.1:8090 **靶场已死**）：

    [01:54:16] Nuclei 启动: target=http://127.0.0.1:8090 severity=critical,high timeout=599s
    [01:54:53] ~ [02:03:53]  连续心跳，期间零网络活动
    [02:04:15] nuclei 超时 (599s)
    [02:04:15] ✅ [并发组1] 完成，耗时 599.83s
    [02:04:15] 📡 [2/10] 跳过存活探测（无子域名）
    ✅发现 0 个存活资产，耗时 0.00s

两个叠加的缺陷（本文件逐条锁死）：

  ① recon_alive() 开头 'if not subs: return []' —— 把「没有子域名」错当成
     「没有目标」。单目标 / IP 靶机（_host_is_ip 为真时子域名枚举直接返回 []）
     **永远不会被存活探测**，于是「目标死没死」这个信息从头到尾没人测。
  ② recon_nuclei() 没有任何可达性前置检查，且与 subdomains 同在并发组1 ⇒ 目标已死
     也照样按 min(nuclei_run_timeout, 剩余×0.5, deep_recon_nuclei_timeout_s)≈599s
     盲跑模板，独吞整段深度侦察预算。

锁定的行为：
  (a) 无子域名时**仍对主目标**做存活探测（且不得把完整 URL 喂给 alive_scan —— 它内部
     clean_subdomain 会剥掉端口，http://127.0.0.1:8090 会变成 127.0.0.1）；
  (b) 目标不可达时 nuclei **不被调用**，并如实写明跳过原因与耗时；
  (c) 目标可达时 nuclei 行为不变（severity/预算口径与原来一致）。
"""
import time
from types import MethodType

import pytest

from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）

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


def _make_orch(target):
    """造一个只满足 _deep_recon_internal 所用属性的最小 orchestrator。"""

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


def _new_brief(target):
    """与 _recon 的 brief 初值同形。"""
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
    """把外部工具全部打桩：除显式要求外一律**瞬间**返回。

    默认 async_get 返回 200 ⇒ 目标「可达」，这样 (c) 与既有回归都走原路径。
    """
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


def _no_subdomains(monkeypatch):
    """单目标形态：子域名枚举返回空（IP 靶机在 recon_subdomains 里就是这条路）。"""
    from vulnclaw.modules import recon as _rc

    async def _subs(domain, compliant=False):
        return []

    monkeypatch.setattr(_rc, 'get_subdomains_async', _subs)


def _probe_stub(monkeypatch, response, sink=None):
    """替换 async_get：response 是本轮所有请求的统一答复；sink 记录 (url, kwargs)。"""

    async def _get(url, **kw):
        if sink is not None:
            sink.append((url, dict(kw)))
        return response

    monkeypatch.setattr(_pr, 'async_get', _get)


def _nuclei_spy(monkeypatch, sink):
    from vulnclaw.modules import vuln_scanner as _vs

    async def _nuclei(target, severity=None, timeout=None, tech_stack=None, **kw):
        sink.append({'target': target, 'severity': severity,
                     'timeout': timeout, 'tech_stack': tech_stack})
        return []

    monkeypatch.setattr(_vs, 'run_nuclei_async', _nuclei)


# --------------------------------------------------------------------------- #
# (a) 无子域名 ⇒ 仍必须对主目标做存活探测
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_no_subdomains_still_probes_main_target(monkeypatch, stub_tools):
    """单目标没有子域名 ≠ 没有目标：主目标必须被探测，端口不得被剥掉。"""
    import vulnclaw.modules.recon as _rc

    def _alive_must_not_be_called(*a, **k):
        raise AssertionError(
            'alive_scan 被喂了完整 target URL —— clean_subdomain 会剥掉端口(8090)，'
            '探测的就不是同一个服务了')

    monkeypatch.setattr(_rc, 'alive_scan', _alive_must_not_be_called)
    _no_subdomains(monkeypatch)

    probed = []
    _probe_stub(monkeypatch, (200, "<html><body>lab</body></html>", {}), probed)

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    target = LAB_BASE
    orch = _make_orch(target)
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(target)

    await _pr._deep_recon_internal(orch, brief, '127.0.0.1')

    urls = [u for u, _kw in probed]
    assert target in urls, f'无子域名时主目标根本没被探测（探测过的 URL: {urls}）'
    assert brief['subdomains'] == []
    assert brief['alive_assets_measured'] is True, (
        '主目标探测跑完了却没标记 measured=True')
    alive_urls = [a.get('url') if isinstance(a, dict) else a for a in brief['alive_assets']]
    assert target in alive_urls, f'存活资产里没有主目标: {brief["alive_assets"]}'
    assert spy.has('主目标'), '日志里看不出「对主目标做了存活探测」'


@pytest.mark.asyncio
async def test_no_subdomains_dead_target_yields_zero_assets(monkeypatch, stub_tools):
    """对照：无子域名 + 主目标不可达 ⇒ 存活资产 0，且 measured 仍为 True（真的测过了）。"""
    _no_subdomains(monkeypatch)
    _probe_stub(monkeypatch, (0, '[REQUEST-FAILED] Connection refused', {}))

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    target = LAB_BASE
    orch = _make_orch(target)
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(target)

    await _pr._deep_recon_internal(orch, brief, '127.0.0.1')

    assert brief['alive_assets'] == [], brief['alive_assets']
    assert brief['alive_assets_measured'] is True, (
        '「探测过且不可达」必须与「没测」区分开：这里 measured 应为 True')
    assert spy.has('不可达'), '主目标不可达没有如实写进日志'


# --------------------------------------------------------------------------- #
# (b) 目标不可达 ⇒ nuclei 不得被调用（且要写明跳过原因与耗时）
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_dead_target_skips_nuclei(monkeypatch, stub_tools):
    """目标已死 ⇒ nuclei 一次都不能被调用，整段侦察必须秒级返回。"""
    _no_subdomains(monkeypatch)
    _probe_stub(monkeypatch, (0, '[REQUEST-FAILED] Connection refused', {}))

    nuclei_calls = []
    _nuclei_spy(monkeypatch, nuclei_calls)

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    target = LAB_BASE
    orch = _make_orch(target)
    orch._deep_recon_deadline = time.time() + 60
    brief = _new_brief(target)

    t0 = time.time()
    await _pr._deep_recon_internal(orch, brief, '127.0.0.1')
    elapsed = time.time() - t0

    assert nuclei_calls == [], (
        f'目标不可达仍然盲跑 nuclei（{nuclei_calls}）—— 这就是 599s 的来源')
    assert elapsed < 10.0, f'不可达目标下整段侦察耗时 {elapsed:.2f}s，仍未收敛'
    assert brief['nuclei_results'] == []
    assert spy.has('跳过 Nuclei'), '跳过 nuclei 没有写日志（不得静默）'
    assert spy.has('不可达'), '跳过 nuclei 的日志没写原因'
    gap_steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'nuclei' in gap_steps, f'nuclei 没跑却没记缺口: {brief["recon_gaps"]}'


# --------------------------------------------------------------------------- #
# (c) 目标可达 ⇒ nuclei 行为不变
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_reachable_target_runs_nuclei_unchanged(monkeypatch, stub_tools):
    """可达时维持现状：severity 仍为 critical,high，预算仍受 deep_recon_nuclei_timeout_s 约束。"""
    nuclei_calls = []
    _nuclei_spy(monkeypatch, nuclei_calls)

    spy = _LogSpy()
    monkeypatch.setattr(_pr, 'logger', spy)

    target = 'http://t.example'
    orch = _make_orch(target)
    orch._deep_recon_deadline = time.time() + 300
    brief = _new_brief(target)

    await _pr._deep_recon_internal(orch, brief, 't.example')

    # 2026-11-19 起 recon 有**两条** nuclei 线，职责不同（旧断言写死 1 次已不成立）：
    #   ① CVE 线：severity=critical,high，,不许收窄；预算受 deep_recon_nuclei_timeout_s 约束；
    #   ② 暴露面板线：只跑 panels/misconfiguration/exposures，且**必须带 info**（面板多为 info 级），
    #      否则引擎会看到「覆盖了但没命中」⇒ 闭嘴 ⇒ 假干净。
    # 2026-11-22：recon 实际有**三条** nuclei 线（第三条按协议分支），
    # 断言停在 2 次是守卫过期于代码（实测 3 次：CVE/面板/低档）。
    # 2026-11-22（medium 档定向线）：recon 现在有**四条** nuclei 线 ⇒ 断言 4 次：
    #   ④ medium 定向线：severity=medium（单 token ⇒ 不被档位收窄逻辑改写），目录固定为
    #      http/vulnerabilities / default-logins / iot / cnvd / fuzzing / takeovers
    #      ⇒ 这些 medium 档模板今天**没有任何一条线覆盖**（CVE 线只有 critical,high，
    #      面板线只有三个暴露目录，低档线只有 low,info）⇒ 属于「工具从没看过这一类」。
    # 2026-11-24（R11 守卫更新）：2026-11-23 落地的 **net 多协议面线**是第 ⑤ 条
    # （severity 五档全量 + target=origin host:port、预算下限 45）⇒ 断言 5 次。
    assert len(nuclei_calls) == 5, f'nuclei 调用次数异常（应为 CVE 线 + 面板线 + medium 线 + 低档/TLS 线 + net 线各 1）: {nuclei_calls}'
    # spy 只记录 target/severity/timeout/tech_stack ⇒ 用 severity **精确**区分各线；
    #   ① CVE 线      severity=critical,high
    #   ② 暴露面板线   severity=critical,high,medium,low,info 且 target 是 http(s) URL
    #   ③ medium 线   severity=medium
    #   ④ 低档/TLS 线  severity=low,info（http 目标走低档文件线，https 目标走 TLS 索引线）
    #   ⑤ net 线      severity 五档全量 且 target 是 **host:port**（无 scheme）
    # ⚠ 面板线与 net 线的 severity 相同 ⇒ 必须再按 target 形态区分，否则互相拿错 ⇒ 假红/假绿。
    cve_calls = [c for c in nuclei_calls if str(c.get('severity')) == 'critical,high']
    panel_calls = [c for c in nuclei_calls if str(c.get('severity')) == 'critical,high,medium,low,info'
                   and str(c.get('target', '')).startswith('http')]
    net_calls = [c for c in nuclei_calls if str(c.get('severity')) == 'critical,high,medium,low,info'
                 and not str(c.get('target', '')).startswith('http')]
    med_calls = [c for c in nuclei_calls if str(c.get('severity')) == 'medium']
    low_calls = [c for c in nuclei_calls if str(c.get('severity')) == 'low,info']
    assert (len(cve_calls) == 1 and len(panel_calls) == 1 and len(med_calls) == 1
            and len(low_calls) == 1 and len(net_calls) == 1), nuclei_calls
    net = net_calls[0]
    assert net['target'] == 't.example:80', net  # net 线吃 origin host:port（非 URL）
    assert net['timeout'] == 45, net  # net 线预算下限 max(45, min(0.3*nuc_to, 120))

    call = cve_calls[0]
    assert call['target'] == target
    assert call['severity'] == 'critical,high', call
    assert isinstance(call['timeout'], int) and call['timeout'] > 0, call

    panel = panel_calls[0]
    assert panel['target'] == target, panel
    assert 'info' in str(panel['severity']), ('面板线必须含 info，否则 info 级面板被过滤成假干净', panel)

    # 第四条线（medium 定向线）：必须真的以单 token 'medium' 跑一次（否则 medium 档仍是盲区）。
    med = med_calls[0]
    assert med['target'] == target, med
    assert str(med['severity']) == 'medium', (
        'medium 线必须是单 token medium：多 token 会被档位收窄逻辑改写（cve_nuclei.py:839-848）', med)
    assert isinstance(med['timeout'], int) and med['timeout'] > 0, med

    # 第三线（低档文件线 / TLS 索引线）：http 目标走低档文件线。
    low = low_calls[0]
    assert low['target'] == target, low
    assert str(low['severity']) == 'low,info', ('低档/TLS 线必须带 info，否则 info 级事实被滤掉', low)
    # spy 未记录 template_dirs（见 _nuclei_spy），面板线的目录断言由
    # tests/test_tool_hit_index.py::test_producers_pass_degraded 与索引切片用例覆盖。
    assert call['timeout'] <= int(settings.deep_recon_nuclei_timeout_s or 600), call
    assert spy.has('Nuclei CVE 扫描'), '可达路径的 nuclei 启动日志丢了'
    assert not spy.has('跳过 Nuclei'), '可达目标被误判成不可达'
    gap_steps = {g.get('step') for g in brief['recon_gaps']}
    assert 'nuclei' not in gap_steps, f'可达路径却记了 nuclei 缺口: {brief["recon_gaps"]}'
