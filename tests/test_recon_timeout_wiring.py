# -*- coding: utf-8 -*-
"""recon 超时接线守卫（2026-10-20）。

锁一次**配置项死配置**类缺陷：deep_recon 系列 timeout 在 settings.py 里声明了，
调用点却写死超时（或干脆不传 timeout 让工具吃自己的默认值），导致在配置里调大/调小
都不生效 —— 「声明了没人读」正是 AGENTS.md 第四节明文禁止的死配置。

本文件锁死三件事：

  1. ``phases_recon.recon_nuclei`` 调 ``run_nuclei_async`` 必须显式传 ``timeout=``，
     且该值来自 settings 系字段（deep_recon_nuclei_timeout_s / nuclei_run_timeout /
     剩余预算三者取 min），不是裸 120、也不是 None（None = 吃 run_nuclei_async 自己
     的默认超时，配置项同样失效）；
  2. ``dag/executor.execute_recon_ffuf_node`` 与 ``execute_recon_nuclei_node`` 不得
     硬编码 ``timeout=120``，改读 settings（recon_ffuf_timeout_s / nuclei_run_timeout）；
  3. settings.py 里每个 ``deep_recon_*_timeout_s`` 字段都至少有一个真实读点
     （静态扫描，防新增死配置）。
"""
import re
from pathlib import Path

import pytest

from vulnclaw.config.settings import settings
from vulnclaw.dag import executor as _exec_mod
from vulnclaw.dag.context import DAGContext
from vulnclaw.dag.graph import DAGNode, NodeType

_ROOT = Path(__file__).resolve().parents[1]
_EXECUTOR = _ROOT / "src" / "vulnclaw" / "dag" / "executor.py"
_SETTINGS = _ROOT / "src" / "vulnclaw" / "config" / "settings.py"


# --------------------------------------------------------------------------- #
# 1) phases_recon.recon_nuclei 必须把 settings 口径的 timeout 传给 run_nuclei_async
# --------------------------------------------------------------------------- #
class _LogSpy:
    """最小 logger 替身（phases_recon 的 logger 是模块级全局）。"""

    def info(self, msg, *a, **k):
        pass

    def warning(self, msg, *a, **k):
        pass

    def debug(self, msg, *a, **k):
        pass

    def error(self, msg, *a, **k):
        pass


def _make_orch(target):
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
        return []

    o._iterative_api_explorer = _explorer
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


def _stub_common(monkeypatch, pr, rc, nuclei_sink):
    """打桩到「目标可达 + 无子域名 + nuclei 立即空返回」。"""
    async def _get(url, **kw):
        return 200, "<html><body>lab</body></html>", {}

    monkeypatch.setattr(pr, "async_get", _get)

    async def _subs(domain, compliant=False):
        return []

    monkeypatch.setattr(rc, "get_subdomains_async", _subs)

    def _ports(*a, **k):
        return []

    monkeypatch.setattr(rc, "port_scan", _ports)

    async def _nuclei(target, severity=None, timeout=None, tech_stack=None, **kw):
        nuclei_sink.append({"target": target, "severity": severity,
                           "timeout": timeout, "tech_stack": tech_stack})
        return []

    from vulnclaw.modules import vuln_scanner as _vs
    monkeypatch.setattr(_vs, "run_nuclei_async", _nuclei)
    monkeypatch.setattr(pr, "logger", _LogSpy())
    monkeypatch.setattr(settings, "asset_surface_enabled", False)


@pytest.mark.asyncio
async def test_recon_nuclei_passes_settings_timeout(monkeypatch):
    """可达目标：run_nuclei_async 必须收到显式 timeout，且来自 settings 口径。

    口径（phases_recon.recon_nuclei）：
        min(nuclei_run_timeout, 剩余预算x0.5, deep_recon_nuclei_timeout_s)
    """
    import time as _time
    from types import MethodType

    from vulnclaw.ai.orchestration.phases import phases_recon as pr
    from vulnclaw.modules import recon as rc

    monkeypatch.setattr(settings, "nuclei_run_timeout", 900)
    monkeypatch.setattr(settings, "deep_recon_nuclei_timeout_s", 400)

    sink = []
    _stub_common(monkeypatch, pr, rc, sink)

    target = "http://t.example"
    orch = _make_orch(target)
    # 剩余预算 600s => 一半 300s，是三者里最小的一档
    orch._deep_recon_deadline = _time.time() + 600
    orch._track_deep_step = MethodType(pr._track_deep_step, orch)
    brief = _new_brief(target)

    await pr._deep_recon_internal(orch, brief, "t.example")

    # 同上：四条线（CVE/面板/medium/低档）⇒ 按 severity **精确**取 CVE 线再验预算收敛。
    cve = [c for c in sink if str(c.get("severity")) == "critical,high"]
    assert len(cve) == 1, f"CVE 线应恰好 1 次调用（四条线共 {len(sink)} 次）: {sink}"
    call = cve[0]
    assert call["timeout"] is not None, (
        "run_nuclei_async 没收到 timeout —— 工具会退回自己的默认值，"
        "settings.deep_recon_nuclei_timeout_s / nuclei_run_timeout 全部失效")
    assert isinstance(call["timeout"], int), call
    assert call["timeout"] <= int(settings.deep_recon_nuclei_timeout_s), (
        f'timeout={call["timeout"]} 超过 deep_recon_nuclei_timeout_s 天花板，配置项被无视')
    assert call["timeout"] <= int(settings.nuclei_run_timeout), call
    assert call["timeout"] <= 300, (
        f'timeout={call["timeout"]} 未受剩余预算收敛（剩余 600s => 一半 300s）')


@pytest.mark.asyncio
async def test_recon_nuclei_timeout_follows_deep_recon_setting(monkeypatch):
    """天花板真正生效：剩余预算给足时，timeout 必须等于 deep_recon_nuclei_timeout_s。"""
    import time as _time
    from types import MethodType

    from vulnclaw.ai.orchestration.phases import phases_recon as pr
    from vulnclaw.modules import recon as rc

    monkeypatch.setattr(settings, "nuclei_run_timeout", 5000)
    monkeypatch.setattr(settings, "deep_recon_nuclei_timeout_s", 123)

    sink = []
    _stub_common(monkeypatch, pr, rc, sink)

    target = "http://t.example"
    orch = _make_orch(target)
    # 剩余预算 1e6s => 一半 5e5，远大于 123 => 由 deep_recon_nuclei_timeout_s 决定
    orch._deep_recon_deadline = _time.time() + 1_000_000
    orch._track_deep_step = MethodType(pr._track_deep_step, orch)
    brief = _new_brief(target)

    await pr._deep_recon_internal(orch, brief, "t.example")

    # 2026-11-19：recon 有两条 nuclei 线（CVE 线 + 暴露面板线）。本条只钉 CVE 线：
    # 它的 timeout 必须由 deep_recon_nuclei_timeout_s 决定。面板线预算另有口径（≤ 一半）。
    # 2026-11-22：recon 现有**四条线**（CVE/面板/medium/低档）⇒ 必须按 severity 精确匹配；
    # 旧判据「不含 info」会把 medium 线（severity=medium）一起收进来 ⇒ CVE 线变成 2 次。
    cve = [c for c in sink if str(c.get("severity")) == "critical,high"]
    assert len(cve) == 1, f'CVE 线应恰好 1 次调用（四条线共 {len(sink)} 次）: {sink}'
    assert cve[0]["timeout"] == 123, (
        f'deep_recon_nuclei_timeout_s=123 没有传导到 run_nuclei_async'
        f'（实际 {cve[0]["timeout"]}）—— 配置项死配置')


# --------------------------------------------------------------------------- #
# 2) dag/executor 的 RECON-FFUF / RECON-NUCLEI 不得硬编码 timeout=120
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_recon_ffuf_node_reads_settings_timeout(monkeypatch):
    """execute_recon_ffuf_node 必须把 settings.recon_ffuf_timeout_s 传给 run_ffuf_async。"""
    from vulnclaw.modules.vuln_scanner import directory_ffuf as ffuf_mod

    monkeypatch.setattr(settings, "recon_ffuf_timeout_s", 4321)

    calls = []

    async def _ffuf(target, concurrency=None, timeout=None, **kw):
        calls.append({"target": target, "concurrency": concurrency, "timeout": timeout})
        return ["/admin/"]

    monkeypatch.setattr(ffuf_mod, "run_ffuf_async", _ffuf)

    node = DAGNode(
        node_id="ffuf-1", node_type=NodeType.RECON_FFUF, name="ffuf",
        target="http://example.com", params={"prefix": ""},
    )
    await _exec_mod.execute_recon_ffuf_node(node, DAGContext())

    assert len(calls) == 1, calls
    assert calls[0]["timeout"] == 4321, (
        f'recon_ffuf_timeout_s=4321 未传导到 run_ffuf_async（实际 {calls[0]["timeout"]}）'
        " —— 硬编码超时 = 配置项死配置")


def _code_only(body: str) -> str:
    """去掉注释行与日志行后剩下的真代码（用于魔法数字断言）。"""
    out = []
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "logger." in stripped:
            continue
        out.append(line)
    return "\n".join(out)


def test_executor_ffuf_node_no_hardcoded_120():
    """源码级断言：RECON-FFUF 节点真代码里不得再出现裸 timeout=120。"""
    src = _EXECUTOR.read_text(encoding="utf-8")
    body = _code_only(src.split("async def execute_recon_ffuf_node")[1].split("async def ")[0])
    assert not re.search(r"timeout\s*=\s*120\b", body), (
        "execute_recon_ffuf_node 仍硬编码 timeout=120（run_ffuf_async 默认值）")
    assert "settings.recon_ffuf_timeout_s" in body, (
        "execute_recon_ffuf_node 没有读 settings.recon_ffuf_timeout_s")


@pytest.mark.asyncio
async def test_recon_nuclei_node_reads_settings_timeout(monkeypatch):
    """execute_recon_nuclei_node 同型：不得再吃 run_nuclei_async 的默认 120。"""
    from vulnclaw.modules.vuln_scanner import cve_nuclei as nuc_mod

    monkeypatch.setattr(settings, "nuclei_run_timeout", 8765)

    calls = []

    async def _nuclei(target, **kw):
        calls.append({"target": target, **kw})
        return []

    monkeypatch.setattr(nuc_mod, "run_nuclei_async", _nuclei)

    node = DAGNode(
        node_id="nuc-1", node_type=NodeType.RECON_NUCLEI, name="nuc",
        target="http://example.com", params={"prefix": ""},
    )
    await _exec_mod.execute_recon_nuclei_node(node, DAGContext())

    assert len(calls) == 1, calls
    # 2026-11-16 clamp contract: the DAG recon node caps the env value at 600s
    # (NUCLEI_RUN_TIMEOUT=20000 is a deep-recon decision that must NOT leak
    # into this node's wall clock); min(env, 600) is the expected passthrough.
    assert calls[0].get("timeout") == min(8765, 600), (
        f'nuclei_run_timeout=8765 未按 min(env,600) 传导到 run_nuclei_async（实际 {calls[0].get("timeout")}）'
        " —— 钳制丢失 = DAG 节点挂死面回归")


def test_executor_nuclei_node_no_hardcoded_120():
    """源码级断言：RECON-NUCLEI 节点真代码里不得再出现裸 timeout=120。"""
    src = _EXECUTOR.read_text(encoding="utf-8")
    body = _code_only(src.split("async def execute_recon_nuclei_node")[1].split("async def ")[0])
    assert not re.search(r"timeout\s*=\s*120\b", body), (
        "execute_recon_nuclei_node 仍硬编码 timeout=120")
    assert "settings.nuclei_run_timeout" in body, (
        "execute_recon_nuclei_node 没有读 settings.nuclei_run_timeout")


# --------------------------------------------------------------------------- #
# 3) settings 里每个 deep_recon_*_timeout_s 都必须有真实读点
# --------------------------------------------------------------------------- #
def test_every_deep_recon_timeout_has_a_read_point():
    """死配置守卫：声明了却没人读的 timeout 字段必须为空集。"""
    text = _SETTINGS.read_text(encoding="utf-8")
    fields = set(re.findall(r"^\s*(deep_recon_\w*timeout_s)\s*:", text, re.M))
    assert fields, "没从 settings.py 解析到任何 deep_recon_*_timeout_s 字段"

    srcs = []
    for p in (_ROOT / "src").rglob("*.py"):
        if "config/settings.py" in p.as_posix():
            continue
        srcs.append(p.read_text(encoding="utf-8"))

    unread = []
    for f in sorted(fields):
        patterns = [
            rf"settings\.{f}\b",
            rf'getattr\(\s*(?:settings|_st)\s*,\s*[\'"]{f}[\'"]',
        ]
        if not any(re.search(pat, s) for pat in patterns for s in srcs):
            unread.append(f)
    assert not unread, f"死配置（声明了没人读）: {unread}"
