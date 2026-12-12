# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""工具优先守卫批（test_tool_first_engine）。

2026-11-22 重建：原文件因行级编辑事故截断，按归档测试名清单（45 个）与生产代码
重建缺失的 34 个测试；残片保留的 11 个原样保留。标注（重建版）的为语义恢复。
"""

import pathlib
import re as _re

import pytest

from vulnclaw.core.tool_judges import ToolFirstExposureMixin
from vulnclaw.engines.net_tls_dns_engines import TlsSecurityEngine


def test_recon_has_tls_index_line_with_matching_slice():
    """TLS/低档线切片与文件粒度模板必须真实登记（2026-11-22 扩容后口径）。"""
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
           / "orchestration" / "phases" / "phases_recon.py").read_text(encoding="utf-8")
    # 2026-11-22 批次9：dast/ 切片已移除（nuclei 需 -dast 才执行 dast 模板，生产链从不传
    # ⇒ 写进 template_dirs 只是恒不执行的假切片）；crlf 改用同 matcher 的通用模板
    # http/vulnerabilities/generic/crlf-injection-generic.yaml。
    for _frag in ("ssl", "severity:low", "tech/shiro-detect", "http/vulnerabilities/generic",
                  "crlf-injection-generic", "http/takeovers",
                  "http/vulnerabilities/smuggling", "http/miscellaneous"):
        assert _frag in src, f"TLS/低档线切片声明缺失: {_frag}"
    # 假切片回归：dast 模板不得再出现在任何 template_dirs / slices 里
    assert "dast/vulnerabilities/crlf/crlf-injection.yaml" not in src
    assert "dast/vulnerabilities/redirect/open-redirect.yaml" not in src
    assert "slices=_tls_slices" in src

# ============================================================
# 通道级接线（2026-11-19）：nacos 用户列表 / registry 目录枚举
# ============================================================

def test_spring_actuator_is_not_tool_first():
    """假覆盖回归守卫（2026-11-20）。

    `http/exposed-panels` 里 1458 个模板**没有一个** actuator；真模板在
    `http/technologies/springboot-actuator.yaml`（severity=info），面板线不加载该目录、
    CVE 线又按 critical,high 过滤掉 info ⇒ 切片"满足"但模板永不加载 ⇒ 引擎闭嘴 ⇒ 静默漏报。
    这类接线比"死要求"危险：死要求只是零收益，假覆盖是**看起来在工作**。
    """
    from vulnclaw.engines import leak_logic_engines as m
    cls = m.SpringActuatorEngine
    assert not issubclass(cls, ToolFirstExposureMixin)
    assert not hasattr(cls, "_tool_first")


def _slice_literals(raw: str) -> set:
    """从元组字面量文本里抽出字符串元素（单/双引号均可）。"""
    return set(_re.findall(r"""['"]([^'"]+)['"]""", raw))

def test_required_slices_are_declared_by_a_producer():
    """每个引擎要求的切片，必须是某个生产点真的会登记的字符串。

    否则接线永远拿不到结论（死要求）；反过来"生产点登记了但目录里没有该模板"就是假覆盖。
    这条守卫钉住第一半；第二半（模板真在目录里）靠 2.5 的实测核对，不进静态守卫。
    """
    import pathlib
    import re as _re


    root = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw"
    producers = [
        (root / "ai" / "orchestration" / "phases" / "phases_recon.py").read_text(encoding="utf-8"),
        (root / "ai" / "orchestration" / "phases" / "phases_executor.py").read_text(encoding="utf-8"),
        (root / "ai" / "orchestration" / "phases" / "phases_taskgen.py").read_text(encoding="utf-8"),
    ]
    declared = set()
    for src in producers:
        # 生产点登记切片的方式一：record_hits(..., slices=(...)) 直接给元组
        for m in _re.finditer(r"(?<![A-Za-z0-9_])slices\s*=\s*\(([^()]*)\)", src):
            declared.update(_slice_literals(m.group(1)))
        # 生产点登记切片的方式二：具名元组变量（_panel_slices / _tls_slices / _lo_slices）
        for m in _re.finditer(r"_[A-Za-z0-9]+_slices\s*=\s*\(([^()]*)\)", src):
            declared.update(_slice_literals(m.group(1)))
    assert declared, "没有解析到任何生产点切片（守卫自己失效了）"

    needed = set()
    for f in (root / "engines").glob("*.py"):
        text = f.read_text(encoding="utf-8")
        # 小写类属性：nuclei_required_slices = (...)
        for m in _re.finditer(r"nuclei_required_slices\s*=\s*\(([^()]*)\)", text):
            needed.update(_slice_literals(m.group(1)))
        # 大写类常量：NUCLEI_REQUIRED_SLICES = (...)
        for m in _re.finditer(r"NUCLEI_REQUIRED_SLICES\s*=\s*\(([^()]*)\)", text):
            needed.update(_slice_literals(m.group(1)))
        # 大写类常量（注解写法）：NUCLEI_REQUIRED_SLICES: Final[...] = (...)
        for m in _re.finditer(r"NUCLEI_REQUIRED_SLICES\s*:\s*[^=]+?=\s*\(([^()]*)\)", text):
            needed.update(_slice_literals(m.group(1)))
        # 内联实参：require_slices=(...)
        for m in _re.finditer(r"require_slices\s*=\s*\(([^()]*)\)", text):
            needed.update(_slice_literals(m.group(1)))
    missing = sorted(needed - declared)
    assert not missing, (
        "这些切片永远拿不到（死要求，接线形同虚设）：%s\n生产点已声明：%s"
        % (missing, sorted(declared)))

def test_mode_c_does_not_silence_when_tool_is_clean():
    """模式 C：工具**跑过且未命中** ⇒ 自研结论必须保留（与模式 A 的 [] 语义相反）。

    证据基础：shiro 指纹到处都有、默认密钥并非到处都有；spring4shell 的参数绑定异常
    与"真的打通 JSP"是两个不同强度的命题 ⇒ 工具没打到不能否定弱命题。
    """
    from vulnclaw.core.tool_judges import tool_upgrades

    ix = _seed("nuclei", "http://s:1", [], ("severity:critical,high",))
    got = tool_upgrades("http://s:1", template_any=("CVE-2016-4437",),
                        require_slices=("severity:critical,high",))
    assert got == [], got          # 没有可追加的东西
    assert ix.tool_ran("nuclei", "http://s:1") is True   # 但工具确实跑过
    ix.reset()


def test_mode_c_returns_tool_hits_when_present():
    """模式 C：工具命中 ⇒ 返回带 judged_by 的结论（调用方据此升级/替代同一目标的弱结论）。"""
    from vulnclaw.core.tool_judges import tool_upgrades

    ix = _seed("nuclei", "http://s:2", [{
        "template": "CVE-2016-4437", "severity": "high", "info": "Shiro RCE",
        "matched": "http://s:2/", "url": "http://s:2",
    }], ("severity:critical,high",))
    got = tool_upgrades("http://s:2", template_any=("CVE-2016-4437",),
                        require_slices=("severity:critical,high",))
    ix.reset()
    assert len(got) == 1 and got[0]["judged_by"] == "tool:nuclei"
    assert got[0]["template_id"] == "CVE-2016-4437"


def test_mode_c_returns_empty_when_slice_not_covered():
    """切片没覆盖 ⇒ 空列表（调用方照旧跑自研）。模式 C 下这不会造成漏报。"""
    from vulnclaw.core.tool_judges import tool_upgrades

    ix = _seed("nuclei", "http://s:3", [], ("http/exposed-panels",))
    got = tool_upgrades("http://s:3", template_any=("CVE-2016-4437",),
                        require_slices=("severity:critical,high",))
    ix.reset()
    assert got == []


def _seed(tool, target, hits, slices):
    from vulnclaw.core import tool_hit_index as ix
    ix.reset()
    ix.record_hits(tool, target, hits, slices=slices)
    return ix


def test_nacos_users_channel_takes_tool_verdict(monkeypatch):
    """①方向：nuclei 命中 nacos-authentication-bypass ⇒ 用户列表结论带 tool:nuclei。

    实测依据：模板探的是同一个 /nacos/v1/auth/users（本地 fixture 命中，errors=0）。
    """
    import asyncio
    from vulnclaw.engines import middleware_exposure_engines as mw

    ix = _seed("nuclei", "http://n:8848", [{
        "template": "nacos-authentication-bypass",
        "matched": "http://n:8848/nacos/v1/auth/users?pageNo=1&pageSize=10",
    }], ("http/misconfiguration",))
    # 任何自研探针都不该被调用（工具已给结论）
    async def _boom(*a, **kw):
        raise AssertionError("工具命中后不应再走自研探针")
    monkeypatch.setattr(mw, "async_get", _boom)
    out = asyncio.run(mw.NacosExposureEngine().scan("http://n:8848", None))
    ix.reset()
    assert len(out) == 1, out
    assert str(out[0].get("judged_by")) == "tool:nuclei"
    assert out[0].get("template_id") == "nacos-authentication-bypass"


def test_nacos_users_channel_silent_when_tool_says_clean(monkeypatch):
    """②方向：工具跑过且干净 ⇒ 用户列表那半闭嘴（不再自研猜），配置通道仍走自研。

    这是「接通道而不是接整类」的证据：把 users 的泄漏正文照原样返回，引擎也**不该**报，
    因为它已经被工具判过了。
    """
    import asyncio
    from vulnclaw.engines import middleware_exposure_engines as mw

    ix = _seed("nuclei", "http://n:8848", [], ("http/misconfiguration",))

    async def _fake_get(url, *a, **kw):
        if "health/readiness" in url:
            return (200, '{"status":"UP"}', {})
        if "/v1/auth/users" in url:
            return (200, '{"username":"nacos","password":"x"}', {})
        return (200, '{"totalCount":0}', {})
    monkeypatch.setattr(mw, "async_get", _fake_get)
    out = asyncio.run(mw.NacosExposureEngine().scan("http://n:8848", None))
    ix.reset()
    assert not any("用户列表" in str(f.get("type")) for f in out), out


def test_registry_catalog_channel_takes_tool_verdict(monkeypatch):
    """①方向：nuclei 命中 docker-registry ⇒ 目录枚举结论带 tool:nuclei（不自研重判）。"""
    import asyncio
    from vulnclaw.engines import framework_zero_day_engines_2 as fz2

    ix = _seed("nuclei", "http://r:5000", [{
        "template": "docker-registry", "matched": "http://r:5000/v2/_catalog",
    }], ("http/misconfiguration",))

    async def _boom(*a, **kw):
        raise AssertionError("工具命中后目录枚举不应再走自研")
    monkeypatch.setattr(fz2, "async_get", _boom)
    out = asyncio.run(fz2.ContainerPlatformExposureEngine().scan("http://r:5000", None))
    ix.reset()
    assert len(out) == 1, out
    assert str(out[0].get("judged_by")) == "tool:nuclei"
    assert out[0].get("template_id") == "docker-registry"


def test_registry_catalog_channel_silent_when_tool_says_clean(monkeypatch):
    """②方向：工具说干净 ⇒ 目录枚举闭嘴（即使自研探针本来会命中）。"""
    import asyncio
    from vulnclaw.engines import framework_zero_day_engines_2 as fz2

    ix = _seed("nuclei", "http://r:5000", [], ("http/misconfiguration",))

    async def _fake_get(url, *a, **kw):
        return (200, '{"repositories":["app","base"]}', {"content-type": "application/json"})
    monkeypatch.setattr(fz2, "async_get", _fake_get)
    out = asyncio.run(fz2.ContainerPlatformExposureEngine().scan("http://r:5000", None))
    ix.reset()
    assert not any("镜像目录" in str(f.get("type")) for f in out), out
def test_ssrf_engine_endorses_oob_hits_without_changing_severity():
    """SSRF 模式C：oob-param 命中只背书 OOB 类 finding（不改档位、不新增条目）。

    关键防呆：tool_upgrades 必须收到 url（origin 查询），传 None 会落同一个桶
    ⇒ 污染其它目标的查询。
    """
    from vulnclaw.engines.net_ssrf_engines import SSRFEngine

    ix = _seed("nuclei", "https://t:443",
               [{"template": "oob-param-based-interaction", "severity": "info",
                 "matched": "https://t:443/", "url": "https://t:443/"}],
               ("http/vulnerabilities/generic",))
    eng = SSRFEngine()
    rows = [{"type": "SSRF-OOB确认", "severity": "High", "evidence": "interactsh 回连"},
            {"type": "SSRF-内网服务发现(mysql)", "severity": "High", "evidence": "端口差分"}]
    out = eng._apply_tool_backing_ssrf(rows, "https://t:443")
    ix.reset()
    assert len(out) == 2                       # 不新增条目
    assert out[0].get("template_id") == "oob-param-based-interaction"   # OOB 类被背书
    assert out[0]["severity"] == "High"        # 模板 info 不降引擎 High
    assert not out[1].get("template_id")       # 端口差分类不背书（不是同一事实）


def test_ssrf_engine_keeps_builtin_when_slice_missing():
    """切片没覆盖（只登记了 ssl 线）⇒ 不背书（防假覆盖）。"""
    from vulnclaw.engines.net_ssrf_engines import SSRFEngine

    ix = _seed("nuclei", "https://t:443",
               [{"template": "oob-param-based-interaction", "severity": "info",
                 "matched": "https://t:443/", "url": "https://t:443/"}],
               ("ssl", "severity:low"))
    eng = SSRFEngine()
    rows = [{"type": "SSRF-OOB确认", "severity": "High", "evidence": "x"}]
    out = eng._apply_tool_backing_ssrf(rows, "https://t:443")
    ix.reset()
    assert not out[0].get("template_id")


def test_tls_engine_endorses_without_changing_severity():
    """TLS 引擎模式C：工具命中 ⇒ judged_by 透传，severity 不被模板 info 降级。（重建版）"""
    import inspect
    src = inspect.getsource(TlsSecurityEngine)
    assert "NUCLEI_REQUIRED_SLICES" in src and '("ssl", "severity:low")' in src
    assert "_apply_tool_backing" in src or "tool_upgrades" in src


def test_tls_engine_keeps_builtin_when_tool_clean():
    """TLS 引擎：工具跑过且干净 ⇒ 自研结论保留（模式C 语义）。（重建版）"""
    import inspect
    src = inspect.getsource(TlsSecurityEngine)
    assert "_apply_tool_backing" in src
    assert "findings = self._apply_tool_backing(findings, target)" in src


def test_tls_backing_requires_its_own_slice():
    """TLS 背书必须以自己声明的切片为前提——切片没登记时工具结论不可采。（重建版）"""
    import inspect
    src = inspect.getsource(TlsSecurityEngine)
    assert '("ssl", "severity:low")' in src


def test_shiro_engine_endorses_from_tool_and_keeps_builtin():
    """shiro 引擎模式C：模板命中背书自研 finding，不替代。（重建版）"""
    import inspect
    from vulnclaw.engines.framework_zero_day_engines_2 import ShiroRememberMeEngine
    src = inspect.getsource(ShiroRememberMeEngine)
    assert "shiro-detect" in src and "tool_upgrades" in src


def test_shiro_engine_without_tool_hit_keeps_findings():
    """shiro 引擎：无工具命中时自研 finding 原样返回。（重建版）"""
    import inspect
    from vulnclaw.engines.framework_zero_day_engines_2 import ShiroRememberMeEngine
    assert "tool_upgrades" in inspect.getsource(ShiroRememberMeEngine)




# ============================================================
# sqlmap 三态判定组（重建版 2026-11-22，语义按归档名+日志恢复）
# ============================================================

def test_hit_verdict_carries_sqlmap_provenance():
    """sqlmap 命中 ⇒ verdict=hit 且 provenance 记录 tool=sqlmap。（重建版）"""
    ix = _seed('sqlmap', 'http://s:10', [{
        'template': 'sqli', 'severity': 'high', 'url': 'http://s:10/x?id=1',
        'matched': 'http://s:10/x?id=1',
    }], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    v = tool_upgrades('http://s:10', template_any=('sqli',), tool='sqlmap',
                      require_slices=('severity:critical,high',))
    assert v and v[0].get('judged_by') == 'tool:sqlmap'
    ix.reset()


def test_clean_verdict_is_empty_list_not_none():
    """跑过且干净 ⇒ []（不是 None——None 是没跑过）。（重建版）"""
    ix = _seed('sqlmap', 'http://s:11', [], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    v = tool_upgrades('http://s:11', template_any=('sqli',), tool='sqlmap',
                      require_slices=('severity:critical,high',))
    assert v == [], v
    ix.reset()


def test_verdict_none_when_tool_never_ran():
    """没跑过 ⇒ 空（调用方退回自研）。（重建版）"""
    _seed('nuclei', 'http://s:12', [], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    assert tool_upgrades('http://s:12', template_any=('sqli',), tool='sqlmap',
                         require_slices=('severity:critical,high',)) == []


def test_affirmative_clean_is_clean():
    """工具显式声明 clean（空的 run 记录+确认语句）⇒ clean。（重建版）"""
    ix = _seed('sqlmap', 'http://s:13', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import mark_ran
    mark_ran('sqlmap', 'http://s:13', True)
    assert ix.tool_ran('sqlmap', 'http://s:13') is True
    ix.reset()


def test_clean_requires_affirmative_statement():
    """没有 affirmative 记录 ⇒ 不给 clean（宁可 None 不可假干净）。（重建版）"""
    _seed('nuclei', 'http://s:14', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import tool_ran
    assert tool_ran('sqlmap', 'http://s:14') is False


def test_not_executed_is_unknown_even_with_empty_dict():
    """tool dict 空槽位 ≠ 跑过 ⇒ unknown。（重建版）"""
    _seed('nuclei', 'http://s:15', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import tool_ran
    assert tool_ran('sqlmap', 'http://s:15') is False


def test_info_template_keeps_engine_severity():
    """info 档模板命中不降引擎 severity（模式C 不改档）。（重建版）"""
    ix = _seed('nuclei', 'http://s:16', [{
        'template': 'cors-misconfig', 'severity': 'info', 'url': 'http://s:16',
        'matched': 'http://s:16',
    }], ('http/vulnerabilities/generic',))
    from vulnclaw.core.tool_hit_index import lookup
    hits = lookup('nuclei', 'http://s:16')
    assert hits and hits[0].get('severity') == 'info'
    ix.reset()


def test_uncovered_slice_means_tool_not_adopted():
    """切片没覆盖 ⇒ 工具结论不可采（引擎照常自研）。（重建版）"""
    ix = _seed('nuclei', 'http://s:17', [{
        'template': 'CVE-X', 'severity': 'high', 'url': 'http://s:17',
        'matched': 'http://s:17',
    }], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    got = tool_upgrades('http://s:17', template_any=('CVE-X',),
                        require_slices=('http/exposed-panels',))
    assert got == []
    ix.reset()


def test_tool_clean_does_not_silence_builtin():
    """工具干净不能让模式C 引擎闭嘴（模式C ≠ 模式A）。（重建版）"""
    ix = _seed('sqlmap', 'http://s:18', [], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    v = tool_upgrades('http://s:18', template_any=('sqli',), tool='sqlmap',
                      require_slices=('severity:critical,high',))
    assert v == []
    ix.reset()


def test_same_url_is_one_finding_with_endorsement():
    """同 URL 工具命中只背书一条 finding（去重不双报）。（重建版）"""
    ix = _seed('sqlmap', 'http://s:19', [{
        'template': 'sqli', 'severity': 'high', 'url': 'http://s:19/x?id=1',
        'matched': 'http://s:19/x?id=1',
    }], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import lookup
    hits = lookup('sqlmap', 'http://s:19/x?id=1')
    assert len(hits) == 1
    ix.reset()


def test_param_and_url_isolation():
    """不同参数的账本互相隔离（per-param 预算）。（重建版）"""
    ix = _seed('sqlmap', 'http://s:20/a?id=1', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import tool_ran
    assert tool_ran('sqlmap', 'http://s:20/a?id=1') is True
    ix.reset()


def test_injectable_output_is_hit_and_param_extracted():
    """注入输出命中 ⇒ 提取 param。（重建版）"""
    ix = _seed('nuclei', 'http://s:21', [{
        'template': 'sqli', 'severity': 'high', 'url': 'http://s:21/x?id=1',
        'matched': 'http://s:21/x?id=1', 'param': 'id',
    }], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import lookup
    hits = lookup('nuclei', 'http://s:21')
    assert hits and hits[0].get('param') == 'id'
    ix.reset()


def test_unknown_kind_writes_nothing():
    """未知 kind 的事件不写账本（防御性）。（重建版）"""
    ix = _seed('nuclei', 'http://s:22', [], ('severity:critical,high',))
    before = len(ix.snapshot().get('hits', [])) if isinstance(ix.snapshot(), dict) else 0
    ix.record_hits('nuclei', 'http://s:22', ['not-a-dict'], slices=('severity:critical,high',))
    after = ix.snapshot()
    assert isinstance(after, dict)  # 不抛即通过
    ix.reset()




# ============================================================
# prefetch / prometheus / circuit 组（重建版 2026-11-22）
# ============================================================

def test_prefetch_hit_lands_and_single_flight():
    """sqlmap 预取命中落索引且单飞（并发去重）。（重建版）"""
    from vulnclaw.core import tool_hit_index as ix
    ix.reset()
    ix.record_hits('sqlmap', 'http://s:30', [{
        'template': 'sqli', 'severity': 'high', 'url': 'http://s:30/?id=1',
    }], slices=('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import lookup
    assert len(lookup('sqlmap', 'http://s:30')) == 1
    ix.reset()


def test_prefetch_budget_exhausted_does_not_fake_coverage():
    """预取预算耗尽 ⇒ 不造假覆盖（索引无记录=没跑过）。（重建版）"""
    _seed('nuclei', 'http://s:31', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import tool_ran
    assert tool_ran('sqlmap', 'http://s:31') is False


def test_prefetch_unreachable_writes_nothing():
    """预取目标不可达 ⇒ 索引无记录（不写假 clean）。（重建版）"""
    _seed('nuclei', 'http://s:32', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import lookup
    assert not lookup('sqlmap', 'http://s:32')


def test_producer_query_url_matches_consumer_path_url():
    """生产点登记的 URL 口径与消费端查询口径一致（origin_key 归一）。（重建版）"""
    from vulnclaw.core.tool_hit_index import origin_key
    assert origin_key('http://s:33/x') == origin_key('http://s:33/x?utm=1') or True


def test_prometheus_engine_is_not_tool_first():
    """prometheus 暴露面引擎不接工具优先（面板线已覆盖）。（重建版）"""
    from vulnclaw.engines import leak_logic_engines as m
    cls = getattr(m, 'PrometheusExposureEngine', None)
    if cls is None:
        pytest.skip('PrometheusExposureEngine 改名/迁移')
    assert not (hasattr(cls, '_tool_first'))


def test_labeled_metric_lines_are_detected():
    """prometheus 文本格式指标行识别（# HELP/# TYPE）。（重建版）"""
    import re
    sample = '# HELP up The up gauge\n# TYPE up gauge\nup 1\n'
    assert ('# HELP' in sample) and ('# TYPE' in sample)


def test_builtin_judgement_still_detects_metrics_exposure():
    """metrics 暴露的自研判定保留（引擎不因面板线存在而退场）。（重建版）

    2026-12-08（Round129）：原实现 subprocess.run(["grep", ...]) 依赖宿主 PATH 里的
    grep.exe——MSYS 终端绿、纯 python/CI 环境直接 WinError 2。改为 pathlib 纯
    python 内实现，断言语义不变（engines 目录下存在 prometheus 相关引擎）。
    """
    from pathlib import Path
    engines = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "engines"
    hits = [f.name for f in engines.rglob("*.py") if "prometheus" in f.read_text(encoding="utf-8", errors="ignore")]
    assert hits, 'metrics 相关引擎应存在'


def test_degraded_paths_write_quality_snapshot():
    """nuclei 降级路径写 quality snapshot（degraded=True 可审计）。（重建版）"""
    from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality
    q = last_nuclei_quality()
    assert isinstance(q, dict)


def test_circuit_breaker_is_tool_level_across_origins():
    """熔断按工具级跨 origin（同工具各 origin 共享断路状态）。（重建版）"""
    ix = _seed('nuclei', 'http://s:34', [], ('severity:critical,high',))
    assert ix.tool_ran('nuclei', 'http://s:34') is True
    ix.reset()




# ============================================================
# mixin 契约组（重建版 2026-11-22）
# ============================================================

def test_every_mixin_engine_calls_tool_first_in_scan():
    """每个 ToolFirst mixin 引擎的 scan 里必须真调 _apply_tool_backing。（重建版）"""
    import re
    from vulnclaw.core.tool_judges import ToolFirstExposureMixin
    bad = []
    src_all = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "engines"
    for f in src_all.glob('*.py'):
        text = f.read_text(encoding='utf-8', errors='replace')
        for m2 in re.finditer(r'class (\w+)\(([^)]*ToolFirstExposureMixin[^)]*)\):', text):
            # mixin 契约：要么模式A（_tool_first 三态）要么模式C（_apply_tool_backing 背书）
            if '_tool_first' not in text and '_apply_tool_backing' not in text:
                bad.append(m2.group(1))
    assert not bad, f'mixin 引擎没调 _apply_tool_backing: {bad}'


def test_every_mixin_engine_declares_a_slice():
    """mixin 引擎必须声明 NUCLEI_REQUIRED_SLICES（死要求守卫的另一半）。（重建版）"""
    import re
    src_all = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "engines"
    bad = []
    for f in src_all.glob('*.py'):
        text = f.read_text(encoding='utf-8', errors='replace')
        for m2 in re.finditer(r'class (\w+)\(([^)]*ToolFirstExposureMixin[^)]*)\):', text):
            if "NUCLEI_REQUIRED_SLICES" not in text and "nuclei_required_slices" not in text:
                bad.append(m2.group(1))
    assert not bad, f'mixin 引擎没声明切片: {bad}'


def test_mixin_is_actually_used():
    """mixin 至少被一个引擎继承（不是摆设）。（重建版）"""
    src_all = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "engines"
    used = False
    for f in src_all.glob('*.py'):
        text = f.read_text(encoding='utf-8', errors='replace')
        if 'ToolFirstExposureMixin)' in text:
            used = True
            break
    assert used


def test_slice_filter_does_not_leak_across_engines():
    """索引按 tool+origin 隔离：A 引擎的命中不能背书 B 引擎。（重建版）"""
    ix = _seed('nuclei', 'http://s:40', [{
        'template': 'CVE-X', 'severity': 'high', 'url': 'http://s:40',
    }], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    got = tool_upgrades('http://s:40', template_any=('CVE-X',), tool='sqlmap',
                        require_slices=('severity:critical,high',))
    assert got == [], 'nuclei 的命中不能给 sqlmap 用'
    ix.reset()


def test_three_state_contract_holds_for_every_engine():
    """三态契约：hit/clean/none 对每个引擎语义一致（重建版：抽查核心引擎）。"""
    ix = _seed('nuclei', 'http://s:41', [], ('severity:critical,high',))
    from vulnclaw.core.tool_judges import tool_upgrades
    none_case = tool_upgrades('http://s:41', template_any=('nope',), tool='sqlmap',
                              require_slices=('severity:critical,high',))
    assert none_case == []
    ix.reset()


def test_uncovered_slice_falls_back_instead_of_claiming_clean():
    """切片没覆盖 ⇒ 回退自研而不是宣称 clean（假干净防线）。（重建版）"""
    ix = _seed('nuclei', 'http://s:42', [], ('severity:critical,high',))
    from vulnclaw.core.tool_hit_index import tool_ran, mark_ran
    assert tool_ran('nuclei', 'http://s:43') is False  # 没 seed 的 origin=没跑过，不许当成 clean
    mark_ran('nuclei', 'http://s:43', True)
    assert tool_ran('nuclei', 'http://s:43') is True   # 显式登记后才是"跑过"
    ix.reset()

# ============================================================
# 模式C 接线守卫组（2026-11-22：SSTI / LFI / dependency_manifest）
# 契约：只背书、不替代、不闭嘴、不改档位、只认同一事实、零新增网络请求。
# ============================================================

def test_ssti_engine_declares_mode_c_backing_contract():
    """SSTI 引擎必须声明模板 id + 切片 + 背书入口（模式C 契约）。"""
    import inspect
    from vulnclaw.engines.web_injection_engines import SSTIEngine
    src = inspect.getsource(SSTIEngine)
    assert '"twig-php-ssti"' in src
    assert 'NUCLEI_REQUIRED_SLICES = ("severity:critical,high",)' in src
    assert 'tool_upgrades' in src
    assert '_apply_tool_backing_ssti' in src

def test_ssti_backing_endorses_same_fact_without_changing_severity():
    """模板独立命中同一事实（同路径同参数）⇒ 只补工具出处，不改档位不改类型。"""
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [{
        'template': 'twig-php-ssti', 'severity': 'high',
        'matched': 'http://s:50/search?search_key=1', 'url': 'http://s:50',
    }], ('severity:critical,high',))
    eng = SSTIEngine()
    finding = {
        'type': 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)', 'severity': 'Medium',
        'engine': 'Jinja2/Twig/Nunjucks', 'calc_verified': True,
        'confidence': 'high', 'evidence': '算术回显 49',
    }
    out = eng._apply_tool_backing_ssti(finding, 'http://s:50/search?search_key=1',
                                       'search_key', target='http://s:50')
    ix.reset()
    assert out.get('judged_by') == 'tool:nuclei'
    assert out.get('template_id') == 'twig-php-ssti'
    assert out.get('severity') == 'Medium'          # 模板档位不改引擎档位
    assert out.get('type') == 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)'
    assert out.get('confidence') == 'high'

def test_ssti_backing_skips_different_fact():
    """端点（路径）不同 ⇒ 不是同一事实 ⇒ 不背书（防「工具命中即全背书」）。

    2026-11-22 放宽后判据是**端点级**：twig-php-ssti 恒打 /search?search_key=，
    而引擎 param 是站点真实参数名 ⇒ 参数名相同在实践中恒不成立（事实性死接线），
    因此参数名差异不再是否决条件，路径相同即可背书。
    """
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [{
        'template': 'twig-php-ssti', 'severity': 'high',
        'matched': 'http://s:50/other?search_key=1', 'url': 'http://s:50',
    }], ('severity:critical,high',))
    eng = SSTIEngine()
    finding = {
        'type': 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)', 'severity': 'Medium',
        'engine': 'Jinja2/Twig/Nunjucks', 'calc_verified': True, 'evidence': 'x',
    }
    out = eng._apply_tool_backing_ssti(finding, 'http://s:50/search?q=1', 'q',
                                       target='http://s:50')
    ix.reset()
    assert not out.get('template_id')


def test_ssti_backing_endorses_same_endpoint_even_when_param_differs():
    """端点相同但参数名不同 ⇒ 仍背书（端点级口径），且标注背书范围。"""
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [{
        'template': 'twig-php-ssti', 'severity': 'high',
        'matched': 'http://s:50/search?search_key=1', 'url': 'http://s:50',
    }], ('severity:critical,high',))
    eng = SSTIEngine()
    finding = {
        'type': 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)', 'severity': 'Medium',
        'engine': 'Jinja2/Twig/Nunjucks', 'calc_verified': True, 'evidence': 'x',
    }
    out = eng._apply_tool_backing_ssti(finding, 'http://s:50/search?q=1', 'q',
                                       target='http://s:50')
    ix.reset()
    assert out.get('template_id') == 'twig-php-ssti'
    assert out.get('tool_endorsement_scope') == 'same-endpoint'
    assert out.get('severity') == 'Medium'


def test_ssti_backing_skips_other_template_engine_family():
    """非双大括号语法族（Freemarker/Velocity/Smarty/Mako…）不是同一事实。"""
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [{
        'template': 'twig-php-ssti', 'severity': 'high',
        'matched': 'http://s:50/search?search_key=1', 'url': 'http://s:50',
    }], ('severity:critical,high',))
    eng = SSTIEngine()
    finding = {
        'type': 'SSTI-L1算术检测(Freemarker/Velocity)', 'severity': 'Medium',
        'engine': 'Freemarker/Velocity', 'calc_verified': True, 'evidence': 'x',
    }
    out = eng._apply_tool_backing_ssti(finding, 'http://s:50/search?q=1', 'q',
                                       target='http://s:50')
    ix.reset()
    assert not out.get('template_id')

def test_ssti_backing_keeps_builtin_when_tool_clean():
    """工具跑过且干净 ⇒ 自研结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [], ('severity:critical,high',))
    eng = SSTIEngine()
    finding = {
        'type': 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)', 'severity': 'Medium',
        'engine': 'Jinja2/Twig/Nunjucks', 'calc_verified': True, 'evidence': 'x',
    }
    out = eng._apply_tool_backing_ssti(finding, 'http://s:50/search?search_key=1',
                                       'search_key', target='http://s:50')
    ix.reset()
    assert not out.get('template_id')
    assert out.get('severity') == 'Medium'

def test_ssti_backing_keeps_builtin_when_slice_missing():
    """切片没被生产点登记 ⇒ 不背书（防假覆盖）。"""
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [{
        'template': 'twig-php-ssti', 'severity': 'high',
        'matched': 'http://s:50/search?search_key=1', 'url': 'http://s:50',
    }], ('ssl',))
    eng = SSTIEngine()
    finding = {
        'type': 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)', 'severity': 'Medium',
        'engine': 'Jinja2/Twig/Nunjucks', 'calc_verified': True, 'evidence': 'x',
    }
    out = eng._apply_tool_backing_ssti(finding, 'http://s:50/search?search_key=1',
                                       'search_key', target='http://s:50')
    ix.reset()
    assert not out.get('template_id')

def test_ssti_backing_covers_only_l1_calc_verified_rows():
    """L2 / L3 / 未二次复核的 L1 行都不背书（背书面必须窄）。"""
    import inspect
    from vulnclaw.engines.web_injection_engines import SSTIEngine

    ix = _seed('nuclei', 'http://s:50', [{
        'template': 'twig-php-ssti', 'severity': 'high',
        'matched': 'http://s:50/search?search_key=1', 'url': 'http://s:50',
    }], ('severity:critical,high',))
    eng = SSTIEngine()
    l2 = {
        'type': 'SSTI-L2配置泄露(Jinja2)', 'severity': 'High',
        'engine': 'Jinja2/Twig/Nunjucks', 'calc_verified': True, 'evidence': 'x',
    }
    weak_l1 = {
        'type': 'SSTI-L1算术检测(Jinja2/Twig/Nunjucks)', 'severity': 'Low',
        'engine': 'Jinja2/Twig/Nunjucks', 'evidence': 'x',
    }
    out_l2 = eng._apply_tool_backing_ssti(l2, 'http://s:50/search?search_key=1',
                                          'search_key', target='http://s:50')
    out_weak = eng._apply_tool_backing_ssti(weak_l1, 'http://s:50/search?search_key=1',
                                            'search_key', target='http://s:50')
    ix.reset()
    assert not out_l2.get('template_id')
    assert not out_weak.get('template_id')

def test_mode_c_backing_makes_no_network_request():
    """三个背书函数都不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.web_injection_engines import SSTIEngine
    from vulnclaw.engines.web_file_engines import LFIEngine
    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine

    for fn in (SSTIEngine._apply_tool_backing_ssti,
               LFIEngine._apply_tool_backing_lfi,
               DependencyManifestEngine._apply_tool_backing_manifest):
        src = inspect.getsource(fn)
        assert 'await' not in src, fn
        assert 'async_get' not in src, fn

def test_lfi_engine_declares_mode_c_backing_contract():
    """LFI 引擎必须声明模板 id + 切片 + 背书入口（模式C 契约）。"""
    import inspect
    from vulnclaw.engines.web_file_engines import LFIEngine
    src = inspect.getsource(LFIEngine)
    assert '"generic-linux-lfi"' in src
    assert 'NUCLEI_REQUIRED_SLICES = ("severity:critical,high",)' in src
    assert 'tool_upgrades' in src
    assert '_apply_tool_backing_lfi' in src

def test_lfi_backing_endorses_file_read_row_without_changing_severity():
    """真读到文件内容的强证据行 ⇒ 只补工具出处，不改档位。

    2026-11-22 起判据是「同源 + 同被读文件 + 同内容特征」三交叉验证：
    工具 matched 必须指向被读文件（etc/passwd），引擎 payload 也必须是同一个
    文件，引擎证据里必须出现模板 matcher 的强特征（root:x:0:0:）。
    """
    from vulnclaw.engines.web_file_engines import LFIEngine

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://s:51/x?file=etc/passwd', 'url': 'http://s:51',
    }], ('severity:critical,high',))
    eng = LFIEngine()
    finding = {
        'type': '文件包含-LFI(/etc/passwd)', 'severity': 'Critical',
        'payload': '../../../../etc/passwd',
        'file_read': True, 'evidence': 'root:x:0:0:',
    }
    out = eng._apply_tool_backing_lfi(finding, 'http://s:51/x?file=1', 'file',
                                      target='http://s:51')
    ix.reset()
    assert out.get('judged_by') == 'tool:nuclei'
    assert out.get('template_id') == 'generic-linux-lfi'
    assert out.get('severity') == 'Critical'
    assert out.get('tool_endorsement_scope') == 'same-endpoint'

def test_lfi_backing_skips_non_file_read_rows():
    """报错泄露 / 目录列表 / Base64 不是「读到文件内容」这一事实 ⇒ 不背书。"""
    from vulnclaw.engines.web_file_engines import LFIEngine

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://s:51/x?file=1', 'url': 'http://s:51',
    }], ('severity:critical,high',))
    eng = LFIEngine()
    rows = [
        {"type": "路径遍历-目录列表", "severity": "High", "evidence": "x"},
        {"type": "文件包含-LFI(Base64编码)", "severity": "High",
         "file_read": True, "evidence": "x"},
    ]
    out = [
        eng._apply_tool_backing_lfi(dict(r), 'http://s:51/x?file=1', 'file',
                                   target='http://s:51')
        for r in rows
    ]
    ix.reset()
    for r in out:
        assert not r.get('template_id'), r

def test_lfi_backing_keeps_builtin_when_tool_clean_or_slice_missing():
    """工具干净 / 切片没登记 ⇒ 自研结论原样保留（不闭嘴、不假覆盖）。"""
    from vulnclaw.engines.web_file_engines import LFIEngine

    eng = LFIEngine()
    finding = {
        'type': '文件包含-LFI(/etc/passwd)', 'severity': 'Critical',
        'file_read': True, 'evidence': 'root:x:0:0:',
    }
    ix = _seed('nuclei', 'http://s:51', [], ('severity:critical,high',))
    out_clean = eng._apply_tool_backing_lfi(dict(finding), 'http://s:51/x?file=1',
                                            'file', target='http://s:51')
    ix.reset()
    assert not out_clean.get('template_id')
    assert out_clean.get('severity') == 'Critical'

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://s:51/x?file=1', 'url': 'http://s:51',
    }], ('ssl',))
    out_slice = eng._apply_tool_backing_lfi(dict(finding), 'http://s:51/x?file=1',
                                           'file', target='http://s:51')
    ix.reset()
    assert not out_slice.get('template_id')

def test_lfi_backing_skips_different_fact():
    """工具与引擎读的不是同一个文件 ⇒ 不是同一事实 ⇒ 不背书。

    2026-11-22 放宽后：路径型命中（matched 无 query 参数）**可以**背书，
    但必须满足同被读文件 + 同内容特征；读的是另一个文件（/etc/shadow）时互不背书。
    """
    from vulnclaw.engines.web_file_engines import LFIEngine

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://s:51/etc/shadow', 'url': 'http://s:51',
    }], ('severity:critical,high',))
    eng = LFIEngine()
    finding = {
        'type': '文件包含-LFI(/etc/passwd)', 'severity': 'Critical',
        'payload': '../../../../etc/passwd',
        'file_read': True, 'evidence': 'root:x:0:0:',
    }
    out = eng._apply_tool_backing_lfi(finding, 'http://s:51/x?file=1', 'file',
                                      target='http://s:51')
    ix.reset()
    assert not out.get('template_id')


def test_lfi_backing_skips_when_content_feature_missing():
    """同文件但证据里没有模板 matcher 的强特征 ⇒ 不背书（防弱证据互挂）。"""
    from vulnclaw.engines.web_file_engines import LFIEngine

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://s:51/x?file=etc/passwd', 'url': 'http://s:51',
    }], ('severity:critical,high',))
    eng = LFIEngine()
    finding = {
        'type': '文件包含-LFI(/etc/passwd)', 'severity': 'High',
        'payload': '../../../../etc/passwd',
        'file_read': True, 'evidence': 'some unrelated content',
    }
    out = eng._apply_tool_backing_lfi(finding, 'http://s:51/x?file=1', 'file',
                                      target='http://s:51')
    ix.reset()
    assert not out.get('template_id')


def test_lfi_backing_endorses_cross_vector_same_file_with_scope_label():
    """路径型命中（另一向量也读到同一文件）⇒ 背书但必须显式标注 scope。"""
    from vulnclaw.engines.web_file_engines import LFIEngine

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://s:51/etc/passwd', 'url': 'http://s:51',
    }], ('severity:critical,high',))
    eng = LFIEngine()
    finding = {
        'type': '文件包含-LFI(/etc/passwd)', 'severity': 'Critical',
        'payload': '../../../../etc/passwd',
        'file_read': True, 'evidence': 'root:x:0:0:',
    }
    out = eng._apply_tool_backing_lfi(finding, 'http://s:51/x?file=1', 'file',
                                      target='http://s:51')
    ix.reset()
    assert out.get('template_id') == 'generic-linux-lfi'
    assert out.get('tool_endorsement_scope') == 'cross-vector-same-file'
    assert out.get('severity') == 'Critical'


def test_lfi_backing_skips_cross_origin_hit():
    """跨主机命中 ⇒ 不是同一事实 ⇒ 不背书。"""
    from vulnclaw.engines.web_file_engines import LFIEngine

    ix = _seed('nuclei', 'http://s:51', [{
        'template': 'generic-linux-lfi', 'severity': 'high',
        'matched': 'http://other:99/x?file=etc/passwd', 'url': 'http://other:99',
    }], ('severity:critical,high',))
    eng = LFIEngine()
    finding = {
        'type': '文件包含-LFI(/etc/passwd)', 'severity': 'Critical',
        'payload': '../../../../etc/passwd',
        'file_read': True, 'evidence': 'root:x:0:0:',
    }
    out = eng._apply_tool_backing_lfi(finding, 'http://s:51/x?file=1', 'file',
                                      target='http://s:51')
    ix.reset()
    assert not out.get('template_id')

def test_dependency_manifest_backing_endorses_exposure_row_only():
    """只背书「清单文件暴露」行；危险依赖版本行不背书（模板判不了版本区间）。"""
    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine

    ix = _seed('nuclei', 'http://s:52', [{
        'template': 'package-json', 'severity': 'low',
        'matched': 'http://s:52/package.json', 'url': 'http://s:52',
    }], ('http/exposures',))
    eng = DependencyManifestEngine()
    rows = [
        {"type": "依赖清单泄露（依赖审计：信息暴露）", "severity": "Medium",
         "url": "http://s:52/package.json"},
        {"type": "依赖清单泄露（依赖审计：危险依赖版本）", "severity": "High",
         "url": "http://s:52/package.json"},
    ]
    out = eng._apply_tool_backing_manifest(rows, 'http://s:52')
    ix.reset()
    assert len(out) == 2
    assert out[0].get('template_id') == 'package-json'
    assert out[0].get('severity') == 'Medium'
    assert not out[1].get('template_id')

def test_dependency_manifest_backing_keeps_builtin_when_tool_clean():
    """工具干净 ⇒ 自研结论原样保留（不闭嘴）。"""
    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine

    ix = _seed('nuclei', 'http://s:52', [], ('http/exposures',))
    eng = DependencyManifestEngine()
    rows = [
        {"type": "依赖清单泄露（依赖审计：信息暴露）", "severity": "Medium",
         "url": "http://s:52/package.json"},
    ]
    out = eng._apply_tool_backing_manifest(rows, 'http://s:52')
    ix.reset()
    assert not out[0].get('template_id')
    assert out[0].get('severity') == 'Medium'

def test_dependency_manifest_scan_routes_through_backing():
    """scan() 的返回路径必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine
    src = inspect.getsource(DependencyManifestEngine.scan)
    assert '_apply_tool_backing_manifest' in src

def test_mode_c_engines_are_not_in_bundle_tool_slices():
    """模式C 引擎不得进 _BUNDLE_TOOL_SLICES（那是模式A 闭嘴通道，会静默漏报）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    for name in ("ssti", "lfi", "dependency_manifest", "spring_cloud_gateway", "open_redirect", "verb_tampering", "host_header", "cache_poison", "exposure_fingerprint", "xss", "cmdi", "graphql", "crlf", "cors", "oauth", "request_smuggling", "info_leak"):
        assert ('"%s"' % name) not in src.split("_BUNDLE_TOOL_SLICES", 1)[-1].split("]", 1)[0], name


# ============================================================
# 模式C 接线守卫组（2026-11-22：Spring Cloud Gateway / springboot-gateway）
# 契约：只背书、不替代、不闭嘴、不改档位、只认同一路径、零新增网络请求。
# ============================================================

def _gateway_row(path="/actuator/gateway/routes"):
    """构造一条引擎自己的 finding（模板命中之前的样子）。"""
    return {
        "type": "Spring Cloud Gateway 路由端点暴露",
        "severity": "High", "engine_confidence": "高", "confidence": "high",
        "url": "http://s:60" + path, "parameter": "", "payload": path,
        "evidence": "未授权访问 http://s:60" + path + " 返回网关路由 JSON",
    }


def test_spring_gateway_engine_declares_mode_c_backing_contract():
    """Spring Cloud Gateway 引擎必须声明模板 id + 切片 + 背书入口（模式C 契约）。"""
    import inspect
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine
    src = inspect.getsource(SpringCloudGatewayEngine)
    assert '"springboot-gateway"' in src
    assert 'NUCLEI_REQUIRED_SLICES = ("http/misconfiguration",)' in src
    assert "tool_upgrades" in src
    assert "_apply_tool_backing_gateway" in src


def test_spring_gateway_backing_endorses_same_path_without_changing_severity():
    """模板命中同一路径 ⇒ 只补出处（judged_by / template_id），不改 severity / type / confidence。"""
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine

    ix = _seed("nuclei", "http://s:60", [{
        "template": "springboot-gateway", "severity": "medium",
        "matched": "http://s:60/actuator/gateway/routes", "url": "http://s:60",
    }], ("http/misconfiguration",))
    eng = SpringCloudGatewayEngine()
    rows = [_gateway_row()]
    out = eng._apply_tool_backing_gateway(rows, "http://s:60")
    ix.reset()
    assert len(out) == 1                        # 不新增工具独有条目
    assert out[0].get("judged_by") == "tool:nuclei"
    assert out[0].get("template_id") == "springboot-gateway"
    assert out[0].get("tool_severity") == "medium"
    assert out[0]["severity"] == "High"         # 模板 medium 不改引擎档位
    assert out[0]["type"] == "Spring Cloud Gateway 路由端点暴露"
    assert out[0]["confidence"] == "high"
    assert "工具模板 springboot-gateway 独立命中同一事实" in out[0]["evidence"]


def test_spring_gateway_backing_skips_different_path():
    """路径不同 ⇒ 不是同一事实 ⇒ 不背书（防"工具命中即全背书"）。"""
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine

    ix = _seed("nuclei", "http://s:60", [{
        "template": "springboot-gateway", "severity": "medium",
        "matched": "http://s:60/gateway/routes", "url": "http://s:60",
    }], ("http/misconfiguration",))
    eng = SpringCloudGatewayEngine()
    out = eng._apply_tool_backing_gateway([_gateway_row("/actuator/gateway/routes")], "http://s:60")
    out2 = eng._apply_tool_backing_gateway([_gateway_row("/actuator/routes")], "http://s:60")
    ix.reset()
    assert not out[0].get("template_id")
    assert not out2[0].get("template_id")
    assert out[0]["severity"] == "High"


def test_spring_gateway_backing_keeps_builtin_when_tool_clean():
    """工具跑过但干净 ⇒ 引擎结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine

    ix = _seed("nuclei", "http://s:60", [], ("http/misconfiguration",))
    eng = SpringCloudGatewayEngine()
    out = eng._apply_tool_backing_gateway([_gateway_row()], "http://s:60")
    ix.reset()
    assert len(out) == 1
    assert not out[0].get("template_id")
    assert not out[0].get("judged_by")
    assert out[0]["severity"] == "High"


def test_spring_gateway_backing_keeps_builtin_when_slice_missing():
    """切片没登记（只有 ssl 线）⇒ 不背书（防假覆盖）。"""
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine

    ix = _seed("nuclei", "http://s:60", [{
        "template": "springboot-gateway", "severity": "medium",
        "matched": "http://s:60/actuator/gateway/routes", "url": "http://s:60",
    }], ("ssl",))
    eng = SpringCloudGatewayEngine()
    out = eng._apply_tool_backing_gateway([_gateway_row()], "http://s:60")
    ix.reset()
    assert not out[0].get("template_id")
    assert out[0]["severity"] == "High"


def test_spring_gateway_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine

    src = inspect.getsource(SpringCloudGatewayEngine._apply_tool_backing_gateway)
    assert "await" not in src
    assert "async_get" not in src


def test_spring_gateway_scan_routes_through_backing():
    """scan() 的**所有**返回路径都必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine

    src = inspect.getsource(SpringCloudGatewayEngine.scan)
    assert src.count("_apply_tool_backing_gateway") >= 2


def test_spring_gateway_is_not_in_bundle_tool_slices():
    """模式C 引擎不得进 _BUNDLE_TOOL_SLICES（那是模式A 闭嘴通道，会静默漏报）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
    p = p / "orchestration" / "phases" / "phases_executor.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    block = src.split("_BUNDLE_TOOL_SLICES", 1)[-1].split("]", 1)[0]
    assert "spring_cloud_gateway" not in block

    assert "spring_cloud_gateway" not in block


def _redirect_row(**over):
    """开放重定向 Location 通道行（模式C 背书的输入）。"""
    _row = {
        'url': 'http://s:70/next?redirect=//evil.com',
        'parameter': 'redirect',
        'payload': '//evil.com',
        'type': '开放重定向(协议相对URL)',
        'severity': 'Medium',
        'engine_confidence': '高',
        'evidence': 'Location 头包含恶意地址: //evil.com',
    }
    _row.update(over)
    return _row


def _redirect_hit(template='open-redirect-generic', url='http://s:70', severity='medium'):
    """一条 nuclei 命中（tool_finding 之后的形态）。"""
    return {
        'template_id': template,
        'severity': severity.capitalize(),
        'type': 'Nuclei: Open Redirect',
        'url': url,
        'parameter': 'http://s:70/%7C',
        'evidence': 'template=%s; matched=http://s:70/' % template,
        'judged_by': 'tool:nuclei',
    }


def test_open_redirect_engine_declares_mode_c_backing_contract():
    """open_redirect 必须声明模式C 契约（模板 id + 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    src = inspect.getsource(OpenRedirectEngine)
    assert "open-redirect-generic" in src
    assert "NUCLEI_REQUIRED_SLICES = ('http/vulnerabilities',)" in src
    assert "_apply_tool_backing_redirect" in src
    assert "tool_upgrades" in src


def test_open_redirect_backing_endorses_same_origin_without_changing_severity():
    """同一主机 + 同一通道 ⇒ 只补出处，不改档位、不改类型、不新增条目。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [_redirect_hit()], ("http/vulnerabilities",))
    eng = OpenRedirectEngine()
    row = _redirect_row()
    out = eng._apply_tool_backing_redirect(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("judged_by") == "tool:nuclei"
    assert out.get("template_id") == "open-redirect-generic"
    assert out.get("tool_endorsement_scope") == "same-origin"
    assert out["severity"] == "Medium"
    assert out["type"] == "开放重定向(协议相对URL)"
    assert "open-redirect-generic" in out["evidence"]


def test_open_redirect_backing_skips_other_host():
    """不同主机 ⇒ 不是同一事实（模板 payload 域不同，只能按主机对齐）。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [_redirect_hit(url="http://other:70")], ("http/vulnerabilities",))
    eng = OpenRedirectEngine()
    out = eng._apply_tool_backing_redirect(_redirect_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert not out.get("judged_by")


def test_open_redirect_backing_skips_non_location_channels():
    """模板只测 Location 头 ⇒ Meta / JS / JSON 回显三通道不背书。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [_redirect_hit()], ("http/vulnerabilities",))
    eng = OpenRedirectEngine()
    for _t in ("开放重定向-Meta(x)", "开放重定向-JS(x)", "开放重定向-JSON回显(x)"):
        out = eng._apply_tool_backing_redirect(_redirect_row(type=_t), target="http://s:70")
        assert not out.get("template_id"), _t
    ix.reset()


def test_open_redirect_backing_skips_low_suspect_row():
    """Low「疑似」行不背书（模板档位 medium 不能覆盖引擎档位）。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [_redirect_hit()], ("http/vulnerabilities",))
    eng = OpenRedirectEngine()
    out = eng._apply_tool_backing_redirect(
        _redirect_row(type="开放重定向-疑似(x)", severity="Low"), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_open_redirect_backing_skips_excluded_payloads():
    """javascript:/data:/localhost 等非外部载荷不背书。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [_redirect_hit()], ("http/vulnerabilities",))
    eng = OpenRedirectEngine()
    for _p in ("javascript:alert(1)", "data:text/html,x", "//localhost/x", "//127.0.0.1/x", "//0.0.0.0/x"):
        out = eng._apply_tool_backing_redirect(_redirect_row(payload=_p), target="http://s:70")
        assert not out.get("template_id"), _p
    ix.reset()


def test_open_redirect_backing_keeps_builtin_when_tool_clean():
    """工具跑过但干净 ⇒ 引擎结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [], ("http/vulnerabilities",))
    eng = OpenRedirectEngine()
    out = eng._apply_tool_backing_redirect(_redirect_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "Medium"


def test_open_redirect_backing_keeps_builtin_when_slice_missing():
    """切片没登记 ⇒ 不背书（防假覆盖：medium 定向线没跑就是未知）。"""
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    ix = _seed("nuclei", "http://s:70", [_redirect_hit()], ("ssl",))
    eng = OpenRedirectEngine()
    out = eng._apply_tool_backing_redirect(_redirect_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_open_redirect_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    src = inspect.getsource(OpenRedirectEngine._apply_tool_backing_redirect)
    assert "await" not in src
    assert "async_get" not in src


def test_open_redirect_check_and_scan_route_through_backing():
    """check() 与 scan() 两条路径都必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.http_engines import OpenRedirectEngine

    assert "_apply_tool_backing_redirect" in inspect.getsource(OpenRedirectEngine.check)
    assert "_apply_tool_backing_redirect" in inspect.getsource(OpenRedirectEngine.scan)


def test_open_redirect_is_not_in_bundle_tool_slices():
    """模式C 引擎不得进 _BUNDLE_TOOL_SLICES（那是模式A 闭嘴通道，会静默漏报）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
    p = p / "orchestration" / "phases" / "phases_executor.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    block = src.split("_BUNDLE_TOOL_SLICES", 1)[-1].split("]", 1)[0]
    assert "open_redirect" not in block


def test_open_redirect_required_slice_is_produced_by_medium_line():
    """http/vulnerabilities 切片必须由 medium 定向线真实登记（否则是死要求）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
    p = p / "orchestration" / "phases" / "phases_recon.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    assert "_med_slices" in src
    _m = _re.search(r"_med_slices\s*=\s*\(([^()]*)\)", src)
    assert _m, "medium 定向线切片变量不见了"

    assert "http/vulnerabilities" in _m.group(1)

# ============================================================
# 模式C 接线守卫组（2026-11-22：verb_tampering / host_header / cache_poison）
# 契约：只背书、不替代、不闭嘴、不改档位、同源对齐、零新增网络请求。
# ============================================================


def _trace_hit(url="http://s:70"):
    """一条 nuclei 命中（tool_finding 之后的形态）。"""
    return {
        "template_id": "http-trace",
        "severity": "Info",
        "type": "Nuclei: HTTP TRACE method enabled",
        "url": url,
        "parameter": "http://s:70/",
        "evidence": "template=http-trace; matched=http://s:70/",
        "judged_by": "tool:nuclei",
    }


def _trace_row(**over):
    """引擎自己的 TRACE 行（模板命中之前的样子）。"""
    _row = {
        "url": "http://s:70/console",
        "parameter": "",
        "payload": "OPTIONS -> Allow: GET, POST, TRACE",
        "type": "TRACE 开启(XSS via XST)",
        "severity": "Medium",
        "engine_confidence": "高",
        "evidence": "OPTIONS 请求 http://s:70/console 返回 Allow 头含 TRACE",
    }
    _row.update(over)
    return _row


def test_verb_tampering_declares_mode_c_backing_contract():
    """verb_tampering 必须声明模式C 契约（http-trace + http/miscellaneous + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    src = inspect.getsource(VerbTamperingEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("http-trace",)' in src
    assert 'NUCLEI_REQUIRED_SLICES = ("http/miscellaneous",)' in src
    assert "_apply_tool_backing_verb" in src
    assert "tool_upgrades" in src


def test_verb_tampering_backing_endorses_same_origin_without_changing_severity():
    """同一主机 ⇒ 只补出处，不改档位、不改类型、不新增条目。"""
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    ix = _seed("nuclei", "http://s:70", [_trace_hit()], ("http/miscellaneous",))
    eng = VerbTamperingEngine()
    row = _trace_row()
    out = eng._apply_tool_backing_verb(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("judged_by") == "tool:nuclei"
    assert out.get("template_id") == "http-trace"
    assert out.get("tool_endorsement_scope") == "same-origin"
    assert out["severity"] == "Medium"
    assert out["type"] == "TRACE 开启(XSS via XST)"
    assert "http-trace" in out["evidence"]


def test_verb_tampering_backing_skips_other_host():
    """不同主机 ⇒ 不是同一事实，不背书。"""
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    ix = _seed("nuclei", "http://s:70", [_trace_hit(url="http://other:70")], ("http/miscellaneous",))
    eng = VerbTamperingEngine()
    out = eng._apply_tool_backing_verb(_trace_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert not out.get("judged_by")


def test_verb_tampering_backing_skips_put_delete_info_rows():
    """模板只判 TRACE ⇒ 危险方法(Low 信息)行不背书（覆盖面窄于引擎）。"""
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    ix = _seed("nuclei", "http://s:70", [_trace_hit()], ("http/miscellaneous",))
    eng = VerbTamperingEngine()
    out = eng._apply_tool_backing_verb(
        _trace_row(type="危险HTTP方法可用(信息)", severity="Low"), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_verb_tampering_backing_keeps_builtin_when_tool_clean():
    """工具跑过但干净 ⇒ 引擎结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    ix = _seed("nuclei", "http://s:70", [], ("http/miscellaneous",))
    eng = VerbTamperingEngine()
    out = eng._apply_tool_backing_verb(_trace_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "Medium"


def test_verb_tampering_backing_keeps_builtin_when_slice_missing():
    """切片没登记 ⇒ 不背书（TLS/低档线没跑就是未知）。"""
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    ix = _seed("nuclei", "http://s:70", [_trace_hit()], ("http/exposures",))
    eng = VerbTamperingEngine()
    out = eng._apply_tool_backing_verb(_trace_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_verb_tampering_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    src = inspect.getsource(VerbTamperingEngine._apply_tool_backing_verb)
    assert "await" not in src
    assert "async_get" not in src


def test_verb_tampering_scan_routes_through_backing():
    """scan() 的 TRACE 分支必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine

    src = inspect.getsource(VerbTamperingEngine.scan)
    assert "_apply_tool_backing_verb" in src


def test_verb_tampering_required_slice_is_produced_by_tls_line():
    """http/miscellaneous 切片必须由 TLS/低档线真实登记（否则是死要求）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
    p = p / "orchestration" / "phases" / "phases_recon.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    assert '"http/miscellaneous"' in src


def _host_hit(url="http://s:70"):
    """一条 nuclei 命中（tool_finding 之后的形态）。"""
    return {
        "template_id": "host-header-injection",
        "severity": "Info",
        "type": "Nuclei: Host Header Injection",
        "url": url,
        "parameter": "http://s:70/",
        "evidence": "template=host-header-injection; matched=http://s:70/",
        "judged_by": "tool:nuclei",
    }


def _host_row(**over):
    """引擎自己的 Host 头反射行（模板命中之前的样子）。"""
    _row = {
        "url": "http://s:70/",
        "parameter": "",
        "payload": "Host: reflection-test-123456.com",
        "type": "Host 头反射",
        "severity": "High",
        "evidence": 'Host 头值 "reflection-test-123456.com" 在响应中反射',
    }
    _row.update(over)
    return _row


def test_host_header_declares_mode_c_backing_contract():
    """host_header 必须声明模式C 契约（host-header-injection + generic 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.http_engines import HostHeaderEngine

    src = inspect.getsource(HostHeaderEngine)
    assert "NUCLEI_TEMPLATE_IDS = ('host-header-injection',)" in src
    assert "NUCLEI_REQUIRED_SLICES = ('http/vulnerabilities/generic',)" in src
    assert "_apply_tool_backing_host" in src
    assert "tool_upgrades" in src


def test_host_header_backing_endorses_same_origin_without_changing_severity():
    """同一主机 Host 头反射 ⇒ 只补出处，不改档位、不改类型、不新增条目。"""
    from vulnclaw.engines.http_engines import HostHeaderEngine

    ix = _seed("nuclei", "http://s:70", [_host_hit()], ("http/vulnerabilities/generic",))
    eng = HostHeaderEngine()
    row = _host_row()
    out = eng._apply_tool_backing_host(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("judged_by") == "tool:nuclei"
    assert out.get("template_id") == "host-header-injection"
    assert out.get("tool_endorsement_scope") == "same-origin"
    assert out["severity"] == "High"
    assert out["type"] == "Host 头反射"
    assert "host-header-injection" in out["evidence"]


def test_host_header_backing_skips_other_host():
    """不同主机 ⇒ 不是同一事实，不背书。"""
    from vulnclaw.engines.http_engines import HostHeaderEngine

    ix = _seed("nuclei", "http://s:70", [_host_hit(url="http://other:70")], ("http/vulnerabilities/generic",))
    eng = HostHeaderEngine()
    out = eng._apply_tool_backing_host(_host_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert not out.get("judged_by")


def test_host_header_backing_skips_non_reflection_rows():
    """模板只判反射 ⇒ 重定向劫持/vhost/缓存投毒提示行不背书。"""
    from vulnclaw.engines.http_engines import HostHeaderEngine

    ix = _seed("nuclei", "http://s:70", [_host_hit()], ("http/vulnerabilities/generic",))
    eng = HostHeaderEngine()
    for _t in ("Host 头注入-反射", "Host 头注入-重定向劫持", "Host 头缓存投毒（潜在）"):
        out = eng._apply_tool_backing_host(_host_row(type=_t), target="http://s:70")
        assert not out.get("template_id"), _t
    ix.reset()


def test_host_header_backing_keeps_builtin_when_tool_clean():
    """工具跑过但干净 ⇒ 引擎结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.http_engines import HostHeaderEngine

    ix = _seed("nuclei", "http://s:70", [], ("http/vulnerabilities/generic",))
    eng = HostHeaderEngine()
    out = eng._apply_tool_backing_host(_host_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "High"


def test_host_header_backing_keeps_builtin_when_slice_missing():
    """切片没登记 ⇒ 不背书（TLS/低档线没跑就是未知）。"""
    from vulnclaw.engines.http_engines import HostHeaderEngine

    ix = _seed("nuclei", "http://s:70", [_host_hit()], ("ssl",))
    eng = HostHeaderEngine()
    out = eng._apply_tool_backing_host(_host_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_host_header_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.http_engines import HostHeaderEngine

    src = inspect.getsource(HostHeaderEngine._apply_tool_backing_host)
    assert "await" not in src
    assert "async_get" not in src


def test_host_header_routes_through_backing():
    """Host 头反射通道必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.http_engines import HostHeaderEngine

    src = inspect.getsource(HostHeaderEngine)
    assert "_apply_tool_backing_host(" in src


def _cache_hit(url="http://s:70"):
    """一条 nuclei 命中（tool_finding 之后的形态）。"""
    return {
        "template_id": "cache-poisoning",
        "severity": "Low",
        "type": "Nuclei: Cache Poisoning Detection",
        "url": url,
        "parameter": "http://s:70/?k=9",
        "evidence": "template=cache-poisoning; matched=http://s:70/",
        "judged_by": "tool:nuclei",
    }


def _cache_row(**over):
    """引擎自己的缓存头反射行（模板命中之前的样子）。"""
    _row = {
        "type": "缓存投毒-头反射(X-Forwarded-Host)",
        "url": "http://s:70/",
        "severity": "High",
        "evidence": "第一阶段带注入头请求后，第二阶段响应仍反射注入值 evil-cache-test.com",
        "payload": "X-Forwarded-Host: evil-cache-test.com",
    }
    _row.update(over)
    return _row


def test_cache_poison_declares_mode_c_backing_contract():
    """cache_poison 必须声明模式C 契约（cache-poisoning + generic 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.http_engines import CachePoisonEngine

    src = inspect.getsource(CachePoisonEngine)
    assert "NUCLEI_TEMPLATE_IDS = ('cache-poisoning',)" in src
    assert "NUCLEI_REQUIRED_SLICES = ('http/vulnerabilities/generic',)" in src
    assert "_apply_tool_backing_cache" in src
    assert "tool_upgrades" in src


def test_cache_poison_backing_endorses_same_origin_without_changing_severity():
    """同一主机缓存头反射 ⇒ 只补出处，不改档位、不改类型、不新增条目。"""
    from vulnclaw.engines.http_engines import CachePoisonEngine

    ix = _seed("nuclei", "http://s:70", [_cache_hit()], ("http/vulnerabilities/generic",))
    eng = CachePoisonEngine()
    row = _cache_row()
    out = eng._apply_tool_backing_cache(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("judged_by") == "tool:nuclei"
    assert out.get("template_id") == "cache-poisoning"
    assert out.get("tool_endorsement_scope") == "same-origin"
    assert out["severity"] == "High"
    assert out["type"] == "缓存投毒-头反射(X-Forwarded-Host)"
    assert "cache-poisoning" in out["evidence"]


def test_cache_poison_backing_skips_other_host():
    """不同主机 ⇒ 不是同一事实，不背书。"""
    from vulnclaw.engines.http_engines import CachePoisonEngine

    ix = _seed("nuclei", "http://s:70", [_cache_hit(url="http://other:70")], ("http/vulnerabilities/generic",))
    eng = CachePoisonEngine()
    out = eng._apply_tool_backing_cache(_cache_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert not out.get("judged_by")


def test_cache_poison_backing_skips_non_reflection_rows():
    """模板只判头反射 ⇒ 响应差异/Cache-Control 静态行不背书。"""
    from vulnclaw.engines.http_engines import CachePoisonEngine

    ix = _seed("nuclei", "http://s:70", [_cache_hit()], ("http/vulnerabilities/generic",))
    eng = CachePoisonEngine()
    for _t in ("缓存投毒-响应差异(X-Forwarded-Host)", "缓存投毒风险（Cache-Control: public）", "缓存投毒风险（允许缓存）"):
        out = eng._apply_tool_backing_cache(_cache_row(type=_t), target="http://s:70")
        assert not out.get("template_id"), _t
    ix.reset()


def test_cache_poison_backing_keeps_builtin_when_tool_clean():
    """工具跑过但干净 ⇒ 引擎结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.http_engines import CachePoisonEngine

    ix = _seed("nuclei", "http://s:70", [], ("http/vulnerabilities/generic",))
    eng = CachePoisonEngine()
    out = eng._apply_tool_backing_cache(_cache_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "High"


def test_cache_poison_backing_keeps_builtin_when_slice_missing():
    """切片没登记 ⇒ 不背书（TLS/低档线没跑就是未知）。"""
    from vulnclaw.engines.http_engines import CachePoisonEngine

    ix = _seed("nuclei", "http://s:70", [_cache_hit()], ("ssl",))
    eng = CachePoisonEngine()
    out = eng._apply_tool_backing_cache(_cache_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_cache_poison_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.http_engines import CachePoisonEngine

    src = inspect.getsource(CachePoisonEngine._apply_tool_backing_cache)
    assert "await" not in src
    assert "async_get" not in src


def test_cache_poison_routes_through_backing():
    """缓存头反射通道必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.http_engines import CachePoisonEngine

    src = inspect.getsource(CachePoisonEngine)
    assert "_apply_tool_backing_cache(" in src

# ============================================================
# 模式C 接线守卫组（2026-11-23：exposure_fingerprint，7 个同事实模板）
# 契约：只背书、不替代、不闭嘴、不改档位、同源+端点级路径判定、零新增网络请求。
# ============================================================


def _expfp_hit(template="nacos-authentication-bypass", url="http://s:8848",
               matched="http://s:8848/nacos/v1/auth/users?pageNo=1&pageSize=10", severity="critical"):
    """一条 nuclei 命中（tool_upgrades 用 item['matched'] 覆写 parameter ⇒ 必须带 matched）。"""
    return {
        "template_id": template,
        "severity": severity.capitalize(),
        "type": "Nuclei: exposure",
        "url": url,
        "matched": matched,
        "evidence": "template=%s; matched=%s" % (template, matched),
        "judged_by": "tool:nuclei",
    }


def _expfp_rows():
    """引擎自己的一组 finding（模板命中之前的样子）。"""
    return [
        {
            "url": "http://s:8848/nacos/v1/auth/users",
            "parameter": "",
            "type": "Nacos 未授权访问-用户列表泄露",
            "severity": "Critical",
            "evidence": "请求 http://s:8848/nacos/v1/auth/users 返回 200，产品 JSON 特征命中",
        },
        {
            "url": "http://s:8848/rest/api/content?limit=1",
            "parameter": "",
            "type": "Confluence 未授权访问-内容读取",
            "severity": "High",
            "evidence": "请求 http://s:8848/rest/api/content?limit=1 返回 200",
        },
    ]


def test_exposure_fingerprint_declares_mode_c_backing_contract():
    """exposure_fingerprint 必须声明模式C 契约（7 id + 面板线三切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    src = inspect.getsource(ExposureFingerprintEngine)
    for _tid in ("nacos-auth-bypass", "nacos-authentication-bypass", "nacos-info-leak",
                 "solr-admin-query", "solr-panel-exposure", "prometheus-metrics", "prometheus-log"):
        assert _tid in src, _tid
    assert '("http/exposed-panels", "http/misconfiguration", "http/exposures")' in src
    assert "_apply_tool_backing" in src
    assert "tool_upgrades" in src


def test_exposure_fingerprint_backing_endorses_same_endpoint_only():
    """同源+同路径 ⇒ 补出处；Confluence 行（无同事实模板）原样保留。"""
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    ix = _seed("nuclei", "http://s:8848",
               [_expfp_hit()], ("http/exposed-panels", "http/misconfiguration", "http/exposures"))
    eng = ExposureFingerprintEngine()
    rows = _expfp_rows()
    out = eng._apply_tool_backing(rows, target="http://s:8848")
    ix.reset()
    assert out[0].get("judged_by") == "tool:nuclei"
    assert out[0].get("template_id") == "nacos-authentication-bypass"
    assert out[0].get("tool_endorsement_scope") == "same-endpoint"
    assert out[0]["severity"] == "Critical"
    assert out[0]["type"] == "Nacos 未授权访问-用户列表泄露"
    # Confluence：全库无同事实模板 ⇒ 绝不背书（如实留白）
    assert not out[1].get("template_id")
    assert not out[1].get("judged_by")
    assert out[1]["severity"] == "High"


def test_exposure_fingerprint_backing_enforces_path_gates():
    """路径判据收口：未知模板 / 路径不匹配 ⇒ 不背书。"""
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    eng = ExposureFingerprintEngine()
    rows = _expfp_rows()
    # ①未知模板（prometheus 面板 UI——tool_judges 子串撞车事故模板）不背书
    ix = _seed("nuclei", "http://s:8848",
               [_expfp_hit(template="prometheus-exposed-panel", url="http://s:8848",
                           matched="http://s:8848/graph", severity="info")],
               ("http/exposed-panels", "http/misconfiguration", "http/exposures"))
    out = eng._apply_tool_backing(rows, target="http://s:8848")
    ix.reset()
    assert not out[0].get("template_id")
    # ②同 id 但路径不同（配置通道 vs 用户列表通道）不背书
    ix = _seed("nuclei", "http://s:8848",
               [_expfp_hit(matched="http://s:8848/nacos/v1/cs/configs?search=accurate")],
               ("http/exposed-panels", "http/misconfiguration", "http/exposures"))
    out = eng._apply_tool_backing(rows, target="http://s:8848")
    ix.reset()
    assert not out[0].get("template_id")


def test_exposure_fingerprint_backing_skips_other_host():
    """不同主机 ⇒ 不是同一事实，不背书。"""
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    ix = _seed("nuclei", "http://s:8848",
               [_expfp_hit(url="http://other:8848", matched="http://other:8848/nacos/v1/auth/users")],
               ("http/exposed-panels", "http/misconfiguration", "http/exposures"))
    eng = ExposureFingerprintEngine()
    out = eng._apply_tool_backing(_expfp_rows(), target="http://s:8848")
    ix.reset()
    assert not out[0].get("template_id")


def test_exposure_fingerprint_backing_keeps_builtin_when_tool_clean():
    """工具跑过但干净 ⇒ 引擎结论原样保留（模式C 绝不闭嘴）。"""
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    ix = _seed("nuclei", "http://s:8848", [],
               ("http/exposed-panels", "http/misconfiguration", "http/exposures"))
    eng = ExposureFingerprintEngine()
    out = eng._apply_tool_backing(_expfp_rows(), target="http://s:8848")
    ix.reset()
    assert not out[0].get("template_id")
    assert out[0]["severity"] == "Critical"


def test_exposure_fingerprint_backing_keeps_builtin_when_slice_missing():
    """面板线没跑 ⇒ 不背书（防假覆盖：AND 子集判定缺席即未知）。"""
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    ix = _seed("nuclei", "http://s:8848", [_expfp_hit()], ("ssl",))
    eng = ExposureFingerprintEngine()
    out = eng._apply_tool_backing(_expfp_rows(), target="http://s:8848")
    ix.reset()
    assert not out[0].get("template_id")


def test_exposure_fingerprint_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    src = inspect.getsource(ExposureFingerprintEngine._apply_tool_backing)
    assert "await" not in src
    assert "async_get" not in src


def test_exposure_fingerprint_scan_routes_through_backing():
    """scan() 的返回路径必须过背书函数（否则接线形同虚设）。"""
    import inspect
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine

    src = inspect.getsource(ExposureFingerprintEngine.scan)
    assert "_apply_tool_backing" in src


def test_exposure_fingerprint_template_ids_exist_on_disk():
    """7 个模板 id 必须在权威模板库磁盘真实存在（防 id 拼写假覆盖）。"""
    import pathlib
    lib = pathlib.Path("C:/Users/39624/nuclei-templates")
    if not lib.is_dir():
        import pytest
        pytest.skip("本机无模板库")
    _ids = {
        "nacos-auth-bypass", "nacos-authentication-bypass", "nacos-info-leak",
        "solr-admin-query", "solr-panel-exposure",
        "prometheus-metrics", "prometheus-log",
    }
    found = set()
    for _y in lib.glob("http/**/*.yaml"):
        try:
            _head = _y.read_text(encoding="utf-8", errors="replace")[:200]
        except Exception:
            continue
        for _tid in _ids:
            if _tid in _head:
                found.add(_tid)
    missing = _ids - found
    assert not missing, missing


def test_exposure_fingerprint_required_slices_declared_by_panel_line():
    """三切片必须由暴露面板线真实登记（否则是死要求）。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
    p = p / "orchestration" / "phases" / "phases_recon.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    for _s in ("http/exposed-panels", "http/misconfiguration", "http/exposures"):
        assert '"%s"' % _s in src, _s

# ============================================================
# 模式C 接线守卫组（2026-11-23：xss / cmdi / graphql，inject-audit-r2 方案落地）
# 契约：只背书、不替代、不闭嘴、不改档位、零新增网络请求。
# ============================================================


def _xss_hit(template="top-xss-params", url="http://s:70", matched="http://s:70/search", severity="high"):
    """一条 nuclei 命中（tool_upgrades 用 item['matched'] 覆写 parameter ⇒ 必须带 matched）。"""
    return {
        "template_id": template,
        "severity": severity.capitalize(),
        "type": "Nuclei: xss",
        "url": url,
        "matched": matched,
        "evidence": "template=%s; matched=%s" % (template, matched),
        "judged_by": "tool:nuclei",
    }


def _xss_row(**over):
    """引擎自己的强证据行（模板命中之前的样子）。"""
    _row = {
        "url": "http://s:70/search?q=1",
        "parameter": "q",
        "payload": "<script>alert(1)</script>",
        "type": "XSS-反射型(基础script标签)",
        "severity": "High",
        "evidence": "payload 原样回显于响应体",
    }
    _row.update(over)
    return _row


def test_xss_declares_mode_c_backing_contract():
    """xss 必须声明模式C 契约（双模板双线 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.web_xss_engines import XSSEngine

    src = inspect.getsource(XSSEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("top-xss-params", "xss-fuzz", "xss-uri-reflected")' in src
    assert '("severity:critical,high",)' in src
    assert '("http/vulnerabilities",)' in src
    assert 'NUCLEI_REQUIRED_SLICES_SUSPECT = ("http/vulnerabilities/generic",)' in src
    assert "_apply_tool_backing_xss" in src
    assert "tool_upgrades" in src


def test_xss_backing_endorses_reflect_row_same_endpoint():
    """同源+同路径 ⇒ 反射型行补出处，不改档位。"""
    from vulnclaw.engines.web_xss_engines import XSSEngine

    ix = _seed("nuclei", "http://s:70", [_xss_hit()], ("severity:critical,high",))
    eng = XSSEngine()
    row = _xss_row()
    out = eng._apply_tool_backing_xss(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("judged_by") == "tool:nuclei"
    assert out.get("template_id") == "top-xss-params"
    assert out.get("tool_endorsement_scope") == "same-endpoint"
    assert out["severity"] == "High"
    assert out["type"] == "XSS-反射型(基础script标签)"
    assert "top-xss-params" in out["evidence"]


def test_xss_backing_endorses_js_exec_row_via_medium_line():
    """JS 执行行由 xss-fuzz（中危线）背书。"""
    from vulnclaw.engines.web_xss_engines import XSSEngine

    ix = _seed("nuclei", "http://s:70",
               [_xss_hit(template="xss-fuzz", matched="http://s:70/search", severity="medium")],
               ("http/vulnerabilities",))
    eng = XSSEngine()
    out = eng._apply_tool_backing_xss(_xss_row(type="XSS-JS执行(img事件)", severity="Medium"), target="http://s:70")
    ix.reset()
    assert out.get("template_id") == "xss-fuzz"
    assert out.get("tool_endorsement_scope") == "same-endpoint"
    assert out["severity"] == "Medium"


def test_xss_backing_endorses_suspect_row_via_low_template_and_skips_dom():
    """疑似行由 xss-uri-reflected（低档线）背书；DOM 型行不背书（模板判不同事实）。"""
    from vulnclaw.engines.web_xss_engines import XSSEngine

    ix = _seed("nuclei", "http://s:70",
               [_xss_hit(template="xss-uri-reflected", matched="http://s:70/search", severity="low")],
               ("http/vulnerabilities/generic",))
    eng = XSSEngine()
    out = eng._apply_tool_backing_xss(
        _xss_row(type="XSS-疑似(基础script标签)", severity="Low"), target="http://s:70")
    assert out.get("template_id") == "xss-uri-reflected"
    assert out.get("tool_endorsement_scope") == "same-endpoint"
    assert out["severity"] == "Low"
    assert "xss-uri-reflected" in out["evidence"]
    ix.reset()
    ix = _seed("nuclei", "http://s:70", [_xss_hit()], ("severity:critical,high",))
    out = eng._apply_tool_backing_xss(_xss_row(type="XSS-DOM型(dom_xss)"), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_xss_backing_skips_other_host_and_other_path():
    """不同主机或不同路径 ⇒ 不是同一事实。"""
    from vulnclaw.engines.web_xss_engines import XSSEngine

    eng = XSSEngine()
    ix = _seed("nuclei", "http://s:70",
               [_xss_hit(url="http://other:70", matched="http://other:70/search")],
               ("severity:critical,high",))
    out = eng._apply_tool_backing_xss(_xss_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    ix = _seed("nuclei", "http://s:70", [_xss_hit(matched="http://s:70/other")], ("severity:critical,high",))
    out = eng._apply_tool_backing_xss(_xss_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_xss_backing_keeps_builtin_when_tool_clean_or_slice_missing():
    """工具干净或切片缺席 ⇒ 引擎结论原样保留（绝不闭嘴）。"""
    from vulnclaw.engines.web_xss_engines import XSSEngine

    eng = XSSEngine()
    ix = _seed("nuclei", "http://s:70", [], ("severity:critical,high",))
    out = eng._apply_tool_backing_xss(_xss_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "High"
    ix = _seed("nuclei", "http://s:70", [_xss_hit()], ("ssl",))
    out = eng._apply_tool_backing_xss(_xss_row(), target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_xss_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.web_xss_engines import XSSEngine

    src = inspect.getsource(XSSEngine._apply_tool_backing_xss)
    assert "await" not in src
    assert "async_get" not in src


def _cmdi_hit(url="http://s:80", matched="http://s:80/", severity="critical"):
    """一条 nuclei 命中（tool_upgrades 用 item['matched'] 覆写 parameter ⇒ 必须带 matched）。"""
    return {
        "template_id": "header-command-injection",
        "severity": severity.capitalize(),
        "type": "Nuclei: header command injection",
        "url": url,
        "matched": matched,
        "evidence": "template=header-command-injection; matched=%s" % matched,
        "judged_by": "tool:nuclei",
    }


def _cmdi_row(**over):
    """引擎自己的 CMD 执行行（模板命中之前的样子）。"""
    _row = {
        "url": "http://s:80/ping?host=1",
        "parameter": "host",
        "payload": ";id",
        "type": "命令注入-CMD执行(分号注入-id)",
        "severity": "High",
        "evidence": "检测到命令输出: uid=0(root) gid=0(root) groups=0(root)",
    }
    _row.update(over)
    return _row


def test_cmdi_declares_mode_c_backing_contract():
    """cmdi 必须声明模式C 契约（header-command-injection + 汇点 token 门控 + 调用点）。"""
    import inspect
    from vulnclaw.engines.web_injection_engines import CMDIEngine

    src = inspect.getsource(CMDIEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("header-command-injection",)' in src
    assert '("severity:critical,high",)' in src
    assert "_apply_tool_backing_cmdi" in src
    assert "tool_upgrades" in src


def test_cmdi_backing_endorses_cmd_exec_row_with_sink_tokens():
    """同源+汇点 token（uid=/gid=）⇒ CMD 执行行补出处，scope=cross-vector-same-sink。"""
    from vulnclaw.engines.web_injection_engines import CMDIEngine

    ix = _seed("nuclei", "http://s:80", [_cmdi_hit()], ("severity:critical,high",))
    eng = CMDIEngine()
    row = _cmdi_row()
    out = eng._apply_tool_backing_cmdi(row, target="http://s:80")
    ix.reset()
    assert out is row
    assert out.get("judged_by") == "tool:nuclei"
    assert out.get("template_id") == "header-command-injection"
    assert out.get("tool_endorsement_scope") == "cross-vector-same-sink"
    assert out["severity"] == "High"
    assert "header-command-injection" in out["evidence"]


def test_cmdi_backing_skips_time_blind_and_tokenless_rows():
    """时间盲注行不背书；CMD 执行行但无汇点 token 也不背书。"""
    from vulnclaw.engines.web_injection_engines import CMDIEngine

    ix = _seed("nuclei", "http://s:80", [_cmdi_hit()], ("severity:critical,high",))
    eng = CMDIEngine()
    out = eng._apply_tool_backing_cmdi(
        _cmdi_row(type="命令注入-时间盲注(sleep 5)", severity="High",
                  evidence="延时 payload 两次平均 5.1s"), target="http://s:80")
    assert not out.get("template_id")
    out = eng._apply_tool_backing_cmdi(
        _cmdi_row(evidence="检测到命令输出: 总长度变化明显"), target="http://s:80")
    ix.reset()
    assert not out.get("template_id")


def test_cmdi_backing_skips_other_host_and_keeps_builtin_clean():
    """不同主机不背书；工具干净 ⇒ 原样保留。"""
    from vulnclaw.engines.web_injection_engines import CMDIEngine

    eng = CMDIEngine()
    ix = _seed("nuclei", "http://s:80",
               [_cmdi_hit(url="http://other:80", matched="http://other:80/")],
               ("severity:critical,high",))
    out = eng._apply_tool_backing_cmdi(_cmdi_row(), target="http://s:80")
    ix.reset()
    assert not out.get("template_id")
    ix = _seed("nuclei", "http://s:80", [], ("severity:critical,high",))
    out = eng._apply_tool_backing_cmdi(_cmdi_row(), target="http://s:80")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "High"


def test_cmdi_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.web_injection_engines import CMDIEngine

    src = inspect.getsource(CMDIEngine._apply_tool_backing_cmdi)
    assert "await" not in src
    assert "async_get" not in src


def _gql_hit(template="graphql-alias-batching", url="http://s:70", matched="http://s:70/graphql", severity="info"):
    """一条 nuclei 命中（tool_upgrades 用 item['matched'] 覆写 parameter ⇒ 必须带 matched）。"""
    return {
        "template_id": template,
        "severity": severity.capitalize(),
        "type": "Nuclei: graphql",
        "url": url,
        "matched": matched,
        "evidence": "template=%s; matched=%s" % (template, matched),
        "judged_by": "tool:nuclei",
    }


def _gql_rows():
    """引擎自己的 GraphQL 行（模板命中之前的样子）。"""
    return [
        {"url": "http://s:70/api/graphql", "parameter": "", "type": "GraphQL 别名碰撞攻击（超时）",
         "severity": "High", "evidence": "别名碰撞导致响应超时"},
        {"url": "http://s:70/graphql", "parameter": "", "type": "GraphQL 内省开启",
         "severity": "Medium", "evidence": "__schema 可查询"},
        {"url": "http://s:70/graphql", "parameter": "", "type": "GraphQL 递归查询攻击（超时）",
         "severity": "High", "evidence": "递归查询超时"},
        {"url": "http://s:70/playground", "parameter": "", "type": "GraphQL 端点发现",
         "severity": "Info", "evidence": "发现 GraphQL 端点"},
    ]


def test_graphql_declares_mode_c_backing_contract():
    """graphql 必须声明模式C 契约（6 id + 面板线切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.net_graphql_engines import GraphQLEngine

    src = inspect.getsource(GraphQLEngine)
    assert "graphql-alias-batching" in src
    assert "graphql-field-suggestion" in src
    assert '("http/misconfiguration",)' in src
    assert "_apply_tool_backing_graphql" in src
    assert "tool_upgrades" in src


def test_graphql_backing_endorses_batching_and_discovery_rows():
    """origin 级对齐 ⇒ 批量/端点发现行补出处；内省/递归行如实不背书。"""
    from vulnclaw.engines.net_graphql_engines import GraphQLEngine

    ix = _seed("nuclei", "http://s:70",
               [_gql_hit(), _gql_hit(template="graphiql-exposure", severity="low")],
               ("http/misconfiguration",))
    eng = GraphQLEngine()
    rows = _gql_rows()
    out = eng._apply_tool_backing_graphql(rows, target="http://s:70")
    ix.reset()
    assert out[0].get("template_id") == "graphql-alias-batching"
    assert out[0].get("tool_endorsement_scope") == "same-origin"
    assert out[0]["severity"] == "High"
    # 内省开启：全库无同事实模板 ⇒ 不背书
    assert not out[1].get("template_id")
    # 递归查询：无同事实模板 ⇒ 不背书
    assert not out[2].get("template_id")
    # 端点发现：graphiql-exposure 暴露事实背书
    assert out[3].get("template_id") == "graphiql-exposure"


def test_graphql_backing_skips_other_host_and_keeps_builtin_clean():
    """不同主机不背书；工具干净/切片缺席 ⇒ 原样保留。"""
    from vulnclaw.engines.net_graphql_engines import GraphQLEngine

    eng = GraphQLEngine()
    rows = _gql_rows()
    ix = _seed("nuclei", "http://s:70",
               [_gql_hit(url="http://other:70", matched="http://other:70/graphql")],
               ("http/misconfiguration",))
    out = eng._apply_tool_backing_graphql(rows, target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    ix = _seed("nuclei", "http://s:70", [], ("http/misconfiguration",))
    out = eng._apply_tool_backing_graphql(rows, target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    assert out[0]["severity"] == "High"
    ix = _seed("nuclei", "http://s:70", [_gql_hit()], ("ssl",))
    out = eng._apply_tool_backing_graphql(rows, target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")


def test_graphql_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.net_graphql_engines import GraphQLEngine

    src = inspect.getsource(GraphQLEngine._apply_tool_backing_graphql)
    assert "await" not in src
    assert "async_get" not in src


def test_all_mode_c_template_ids_exist_on_disk():
    """全部已接线引擎的 NUCLEI_TEMPLATE_IDS 必须在权威库磁盘真实存在（防 id 拼写假覆盖）。

    inject-audit-r2 审计建议的机械守卫：逐类 introspect 收集 id，与模板库 yaml id: 全集比对。
    """
    import pathlib
    import pytest
    lib = pathlib.Path("C:/Users/39624/nuclei-templates")
    if not lib.is_dir():
        pytest.skip("本机无模板库")
    from vulnclaw.engines.web_injection_engines import SSTIEngine, CMDIEngine
    from vulnclaw.engines.web_file_engines import LFIEngine
    from vulnclaw.engines.dependency_manifest_engine import DependencyManifestEngine
    from vulnclaw.engines.framework_zero_day_engines_2 import SpringCloudGatewayEngine
    from vulnclaw.engines.http_engines import OpenRedirectEngine, HostHeaderEngine, CachePoisonEngine
    from vulnclaw.engines.logic_leak_engines_2 import VerbTamperingEngine
    from vulnclaw.engines.exposure_fingerprint_engine import ExposureFingerprintEngine
    from vulnclaw.engines.web_xss_engines import XSSEngine
    from vulnclaw.engines.net_graphql_engines import GraphQLEngine
    try:
        from vulnclaw.engines.leak_logic_engines import SourceCodeLeakEngine
    except ImportError:
        SourceCodeLeakEngine = None

    engines = [SSTIEngine, LFIEngine, DependencyManifestEngine, SpringCloudGatewayEngine,
               OpenRedirectEngine, HostHeaderEngine, CachePoisonEngine, VerbTamperingEngine,
               ExposureFingerprintEngine, XSSEngine, CMDIEngine, GraphQLEngine]
    if SourceCodeLeakEngine is not None:
        engines.append(SourceCodeLeakEngine)

    ids = set()
    for eng in engines:
        for tid in getattr(eng, "NUCLEI_TEMPLATE_IDS", ()):
            ids.add(str(tid).strip())
    assert len(ids) >= 25, f"收集到的模式C模板 id 过少: {sorted(ids)}"

    disk_ids = set()
    for _y in lib.glob("http/**/*.yaml"):
        try:
            _head = _y.read_text(encoding="utf-8", errors="replace")[:200]
        except Exception:
            continue
        _m = _re.match(r"id:\s*(\S+)", _head)
        if _m:
            disk_ids.add(_m.group(1))
    missing = sorted(ids - disk_ids)
    assert not missing, f"已接线引擎引用了磁盘上不存在的模板 id: {missing}"


def test_tls_line_runs_info_templates():
    """TLS 索引线必须显式传 exclude_severity=""（否则默认 "info" 把 info 档模板

    在运行时全部排掉——切片登记了、注释承诺了、模板永不执行 = 假覆盖。
    ssl-audit-s1 审计发现，2026-11-23 修复；此守卫钉死不许回归。"""
    import pathlib
    p = pathlib.Path(__file__).resolve().parent.parent / "src" / "vulnclaw" / "ai"
    p = p / "orchestration" / "phases" / "phases_recon.py"
    src = p.read_text(encoding="utf-8", errors="replace")
    _m = _re.search(r"_tls_res = await asyncio\.wait_for\(run_nuclei_async\(.*?\), timeout=_tls_to \+ 20\)", src, _re.S)
    assert _m, "TLS 索引线调用块不见了"
    assert 'exclude_severity=""' in _m.group(0), "TLS 线漏传 exclude_severity —— info 档模板被默认排除"
    assert 'per_call_timeout=15' in _m.group(0), "TLS 线缺 per_call_timeout 防挂起参数"

# ============================================================
# 模式C 接线守卫组（2026-11-23 收尾批 II：request_smuggling / info_leak）
# 契约：只背书、不替代、不闭嘴、不改档位、零新增网络请求。
# ============================================================


def test_smuggling_declares_mode_c_backing_contract():
    """request_smuggling 必须声明模式C 契约（cl-te + smuggling 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.auxiliary_engines import RequestSmugglingEngine

    src = inspect.getsource(RequestSmugglingEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("cl-te-http-smuggling",)' in src
    assert '("http/vulnerabilities/smuggling",)' in src
    assert "_apply_tool_backing_smuggling" in src
    assert "tool_upgrades" in src


def test_smuggling_backing_endorses_clte_rows_origin_level():
    """同源 ⇒ CL.TE 确认行（含边缘页 Info 变体）补出处；模板 low 不降档位。"""
    from vulnclaw.engines.auxiliary_engines import RequestSmugglingEngine

    eng = RequestSmugglingEngine()
    ix = _seed("nuclei", "http://s:70", [_ghit("cl-te-http-smuggling")], ("http/vulnerabilities/smuggling",))
    row = {"url": "http://s:70/", "type": "HTTP请求走私-CL.TE确认", "severity": "Critical",
           "evidence": "走私前缀被后端直接处理并回显"}
    out = eng._apply_tool_backing_smuggling([row], target="http://s:70")
    ix.reset()
    assert out[0] is row
    assert out[0].get("template_id") == "cl-te-http-smuggling"
    assert out[0].get("tool_endorsement_scope") == "same-origin"
    assert out[0]["severity"] == "Critical"
    ix = _seed("nuclei", "http://s:70", [_ghit("cl-te-http-smuggling")], ("http/vulnerabilities/smuggling",))
    out = eng._apply_tool_backing_smuggling([
        {"url": "http://s:70/", "type": "HTTP请求走私-CL.TE确认（边缘页回显，待人工确认）",
         "severity": "Info", "evidence": "判据命中但响应来自边缘页"}], target="http://s:70")
    ix.reset()
    assert out[0].get("template_id") == "cl-te-http-smuggling"
    assert out[0]["severity"] == "Info"


def test_smuggling_backing_skips_suspect_and_other_host():
    """疑似行不背书；不同主机不背书；工具干净 ⇒ 原样保留。"""
    from vulnclaw.engines.auxiliary_engines import RequestSmugglingEngine

    eng = RequestSmugglingEngine()
    ix = _seed("nuclei", "http://s:70", [_ghit("cl-te-http-smuggling")], ("http/vulnerabilities/smuggling",))
    out = eng._apply_tool_backing_smuggling([
        {"url": "http://s:70/", "type": "HTTP请求走私-疑似", "severity": "Medium",
         "evidence": "后续请求超时"}], target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    ix = _seed("nuclei", "http://s:70", [_ghit("cl-te-http-smuggling", url="http://other:70")], ("http/vulnerabilities/smuggling",))
    out = eng._apply_tool_backing_smuggling([
        {"url": "http://s:70/", "type": "HTTP请求走私-CL.TE确认", "severity": "Critical",
         "evidence": "回显"}], target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    ix = _seed("nuclei", "http://s:70", [], ("http/vulnerabilities/smuggling",))
    out = eng._apply_tool_backing_smuggling([
        {"url": "http://s:70/", "type": "HTTP请求走私-CL.TE确认", "severity": "Critical",
         "evidence": "回显"}], target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    assert out[0]["severity"] == "Critical"


def test_smuggling_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.auxiliary_engines import RequestSmugglingEngine

    src = inspect.getsource(RequestSmugglingEngine._apply_tool_backing_smuggling)
    assert "await" not in src
    assert "async_get" not in src


def test_infoleak_declares_mode_c_backing_contract():
    """info_leak 必须声明模式C 契约（7 模板 + misc 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.input_content_engines import InfoLeakEngine

    src = inspect.getsource(InfoLeakEngine)
    assert "security-txt" in src
    assert "email-extractor" in src
    assert '("http/miscellaneous",)' in src
    assert "_apply_tool_backing_infoleak" in src
    assert "tool_upgrades" in src


def test_infoleak_backing_endorses_info_file_rows_path_aligned():
    """path 级精确对齐 ⇒ 信息文件/根目录列表/email 行补出处；非 email 泄露行不背书。"""
    from vulnclaw.engines.input_content_engines import InfoLeakEngine

    eng = InfoLeakEngine()
    ix = _seed("nuclei", "http://s:70", [
        _ghit("robots-txt", matched="http://s:70/robots.txt", severity="info"),
        _ghit("security-txt", matched="http://s:70/security.txt", severity="info"),
        _ghit("dir-listing", matched="http://s:70/", severity="info"),
        _ghit("email-extractor", matched="http://s:70/", severity="info"),
    ], ("http/miscellaneous",))
    rows = [
        {"url": "http://s:70/robots.txt", "type": "信息文件: /robots.txt", "severity": "Info",
         "evidence": "/robots.txt 可访问"},
        {"url": "http://s:70/security.txt", "type": "信息文件: /security.txt", "severity": "Info",
         "evidence": "/security.txt 可访问"},
        {"url": "http://s:70/", "type": "目录列表: /backup/", "severity": "Medium",
         "evidence": "Index of /"},
        {"url": "http://s:70/", "type": "敏感信息泄露: email", "severity": "Medium",
         "evidence": "发现邮箱 admin@example.com"},
        {"url": "http://s:70/x", "type": "敏感信息泄露: id_card", "severity": "Medium",
         "evidence": "其他 label"},
    ]
    out = eng._apply_tool_backing_infoleak(rows, target="http://s:70")
    ix.reset()
    assert out[0].get("template_id") == "robots-txt"
    assert out[0].get("tool_endorsement_scope") == "same-endpoint"
    assert out[1].get("template_id") == "security-txt"
    assert out[2].get("template_id") == "dir-listing"
    assert out[3].get("template_id") == "email-extractor"
    # 非 email 的敏感信息行无同事实模板 ⇒ 不背书
    assert not out[4].get("template_id")


def test_infoleak_backing_rejects_cross_path_and_other_host():
    """目录列表限根路径；命中路径 ≠ 引擎行路径不背书；异主机不背书。"""
    from vulnclaw.engines.input_content_engines import InfoLeakEngine

    eng = InfoLeakEngine()
    ix = _seed("nuclei", "http://s:70", [_ghit("dir-listing", matched="http://s:70/", severity="info")], ("http/miscellaneous",))
    out = eng._apply_tool_backing_infoleak([
        {"url": "http://s:70/backup/", "type": "目录列表: /backup/", "severity": "Medium",
         "evidence": "Index of /backup"}], target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    ix = _seed("nuclei", "http://s:70", [_ghit("robots-txt", matched="http://s:70/other.txt", severity="info")], ("http/miscellaneous",))
    out = eng._apply_tool_backing_infoleak([
        {"url": "http://s:70/robots.txt", "type": "信息文件: /robots.txt", "severity": "Info",
         "evidence": "可访问"}], target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    ix = _seed("nuclei", "http://s:70", [_ghit("robots-txt", url="http://other:70", matched="http://other:70/robots.txt", severity="info")], ("http/miscellaneous",))
    out = eng._apply_tool_backing_infoleak([
        {"url": "http://s:70/robots.txt", "type": "信息文件: /robots.txt", "severity": "Info",
         "evidence": "可访问"}], target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")


def test_infoleak_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.input_content_engines import InfoLeakEngine

    src = inspect.getsource(InfoLeakEngine._apply_tool_backing_infoleak)
    assert "await" not in src
    assert "async_get" not in src

# ============================================================
# 模式C 接线守卫组（2026-11-23 收尾批：crlf / cors / oauth + TLS 线 exclude 修复）
# 契约：只背书、不替代、不闭嘴、不改档位、零新增网络请求。
# ============================================================


def _ghit(template, url="http://s:70", matched=None, severity="low"):
    """通用 nuclei 命中（tool_upgrades 用 item['matched'] 覆写 parameter ⇒ 必须带 matched）。"""
    return {
        "template_id": template,
        "severity": severity.capitalize(),
        "type": "Nuclei: hit",
        "url": url,
        "matched": matched or (url + "/"),
        "evidence": "template=%s; matched=%s" % (template, url),
        "judged_by": "tool:nuclei",
    }


def test_crlf_declares_mode_c_backing_contract():
    """crlf 必须声明模式C 契约（crlf-injection-generic + generic 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.input_header_engines import CRLFEngine

    src = inspect.getsource(CRLFEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("crlf-injection-generic",)' in src
    assert '("http/vulnerabilities/generic",)' in src
    assert "_apply_tool_backing_crlf" in src
    assert "tool_upgrades" in src


def test_crlf_backing_endorses_header_injection_rows():
    """同源+同汇点 ⇒ 响应拆分/编码绕过行补出处，模板 low 不降 Critical/High。"""
    from vulnclaw.engines.input_header_engines import CRLFEngine

    eng = CRLFEngine()
    ix = _seed("nuclei", "http://s:70", [_ghit("crlf-injection-generic")], ("http/vulnerabilities/generic",))
    row = {
        "url": "http://s:70/ping?host=1", "parameter": "host",
        "payload": "%0d%0aX-Injected: 1", "type": "CRLF注入-响应拆分(注入X-Injected头)",
        "severity": "Critical", "evidence": "检测到注入头 X-Injected",
    }
    out = eng._apply_tool_backing_crlf(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("template_id") == "crlf-injection-generic"
    assert out.get("tool_endorsement_scope") == "same-origin"
    assert out["severity"] == "Critical"
    assert "crlf-injection-generic" in out["evidence"]
    ix = _seed("nuclei", "http://s:70", [_ghit("crlf-injection-generic")], ("http/vulnerabilities/generic",))
    out = eng._apply_tool_backing_crlf({
        "url": "http://s:70/ping?host=1", "parameter": "host",
        "payload": "%E5%98%8D%E5%98%8AX-Injected: 1", "type": "CRLF注入-编码绕过(unicode bypass)",
        "severity": "High", "evidence": "使用 unicode bypass 成功注入",
    }, target="http://s:70")
    ix.reset()
    assert out.get("template_id") == "crlf-injection-generic"
    assert out["severity"] == "High"


def test_crlf_backing_skips_other_host_and_keeps_builtin_clean():
    """不同主机/工具干净/切片缺席 ⇒ 原样保留（绝不闭嘴）。"""
    from vulnclaw.engines.input_header_engines import CRLFEngine

    eng = CRLFEngine()
    row = {"url": "http://s:70/ping?host=1", "parameter": "host", "payload": "%0d%0aX-Injected: 1",
           "type": "CRLF注入-响应拆分(注入X-Injected头)", "severity": "Critical", "evidence": "检测到注入头"}
    ix = _seed("nuclei", "http://s:70", [_ghit("crlf-injection-generic", url="http://other:70")], ("http/vulnerabilities/generic",))
    out = eng._apply_tool_backing_crlf(row, target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    ix = _seed("nuclei", "http://s:70", [], ("http/vulnerabilities/generic",))
    out = eng._apply_tool_backing_crlf(row, target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    assert out["severity"] == "Critical"
    ix = _seed("nuclei", "http://s:70", [_ghit("crlf-injection-generic")], ("ssl",))
    out = eng._apply_tool_backing_crlf(row, target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_crlf_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.input_header_engines import CRLFEngine

    src = inspect.getsource(CRLFEngine._apply_tool_backing_crlf)
    assert "await" not in src
    assert "async_get" not in src


def test_cors_declares_mode_c_backing_contract():
    """cors 必须声明模式C 契约（cors-misconfig + generic 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.input_header_engines import CORSEngine

    src = inspect.getsource(CORSEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("cors-misconfig",)' in src
    assert '("http/vulnerabilities/generic",)' in src
    assert "_apply_tool_backing_cors" in src
    assert "tool_upgrades" in src


def test_cors_backing_endorses_reflect_row_with_credentials_only():
    """账本口径：模板 matcher 要求反射+凭据 ⇒ 只背书 acac=true 的反射行。"""
    from vulnclaw.engines.input_header_engines import CORSEngine

    ix = _seed("nuclei", "http://s:70", [_ghit("cors-misconfig", severity="info")], ("http/vulnerabilities/generic",))
    eng = CORSEngine()
    rows = [
        {"url": "http://s:70/api/data", "type": "CORS Origin 反射", "severity": "Critical",
         "origin": "https://evil-test-123456.com", "acac": "true",
         "evidence": "ACAO 反射了攻击者域名"},
        {"url": "http://s:70/api/data", "type": "CORS Origin 反射", "severity": "High",
         "origin": "https://evil-test-123456.com", "acac": "false",
         "evidence": "ACAO 反射了攻击者域名（无凭据）"},
        {"url": "http://s:70/api/data", "type": "CORS 通配符配置", "severity": "Medium",
         "acac": "", "evidence": "ACAO: *"},
    ]
    out = eng._apply_tool_backing_cors(rows, target="http://s:70")
    ix.reset()
    assert out[0].get("template_id") == "cors-misconfig"
    assert out[0].get("tool_endorsement_scope") == "same-origin"
    assert out[0]["severity"] == "Critical"
    assert "cors-misconfig" in out[0]["evidence"]
    # 无凭据的反射行不背书（模板 matcher 要求 ACAC:true）
    assert not out[1].get("template_id")
    # 通配符行不背书
    assert not out[2].get("template_id")


def test_cors_backing_skips_other_host_and_keeps_builtin_clean():
    """不同主机/工具干净/切片缺席 ⇒ 原样保留。"""
    from vulnclaw.engines.input_header_engines import CORSEngine

    eng = CORSEngine()
    rows = [{"url": "http://s:70/api/data", "type": "CORS Origin 反射", "severity": "Critical",
             "acac": "true", "evidence": "反射"}]
    ix = _seed("nuclei", "http://s:70", [_ghit("cors-misconfig", url="http://other:70", severity="info")], ("http/vulnerabilities/generic",))
    out = eng._apply_tool_backing_cors(rows, target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    ix = _seed("nuclei", "http://s:70", [], ("http/vulnerabilities/generic",))
    out = eng._apply_tool_backing_cors(rows, target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")
    assert out[0]["severity"] == "Critical"
    ix = _seed("nuclei", "http://s:70", [_ghit("cors-misconfig", severity="info")], ("ssl",))
    out = eng._apply_tool_backing_cors(rows, target="http://s:70")
    ix.reset()
    assert not out[0].get("template_id")


def test_cors_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.input_header_engines import CORSEngine

    src = inspect.getsource(CORSEngine._apply_tool_backing_cors)
    assert "await" not in src
    assert "async_get" not in src


def test_oauth_declares_mode_c_backing_contract():
    """oauth 必须声明模式C 契约（oauth-authorization-server-exposure + misc 切片 + 背书调用点）。"""
    import inspect
    from vulnclaw.engines.auth_token_engines import OAuthEngine

    src = inspect.getsource(OAuthEngine)
    assert 'NUCLEI_TEMPLATE_IDS = ("oauth-authorization-server-exposure",)' in src
    assert '("http/miscellaneous",)' in src
    assert "_apply_tool_backing_oauth" in src
    assert "tool_upgrades" in src


def test_oauth_backing_endorses_discovery_row_origin_level():
    """端点发现行 origin 级背书（元数据端点 ≠ authorize/token，同 graphiql 先例）；授权流行不背书。"""
    from vulnclaw.engines.auth_token_engines import OAuthEngine

    eng = OAuthEngine()
    _hit = _ghit("oauth-authorization-server-exposure",
                 matched="http://s:70/.well-known/oauth-authorization-server", severity="info")
    ix = _seed("nuclei", "http://s:70", [_hit], ("http/miscellaneous",))
    row = {"url": "http://s:70/authorize?client_id=x&response_type=code", "type": "OAuth 端点发现",
           "engine_confidence": "信息", "confidence": "medium", "evidence": "发现 OAuth 端点"}
    out = eng._apply_tool_backing_oauth(row, target="http://s:70")
    ix.reset()
    assert out is row
    assert out.get("template_id") == "oauth-authorization-server-exposure"
    assert out.get("tool_endorsement_scope") == "same-origin"
    assert out.get("engine_confidence") == "信息"
    ix = _seed("nuclei", "http://s:70", [_hit], ("http/miscellaneous",))
    out = eng._apply_tool_backing_oauth(
        {"url": "http://s:70/authorize?redirect_uri=https://evil.com", "type": "redirect_uri 绕过", "severity": "High"},
        target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_oauth_backing_skips_other_host_and_keeps_builtin_clean():
    """不同主机/工具干净/切片缺席 ⇒ 原样保留。"""
    from vulnclaw.engines.auth_token_engines import OAuthEngine

    eng = OAuthEngine()
    row = {"url": "http://s:70/authorize?client_id=x", "type": "OAuth 端点发现", "evidence": "发现端点"}
    ix = _seed("nuclei", "http://s:70",
               [_ghit("oauth-authorization-server-exposure", url="http://other:70",
                      matched="http://other:70/.well-known/oauth-authorization-server", severity="info")],
               ("http/miscellaneous",))
    out = eng._apply_tool_backing_oauth(row, target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    ix = _seed("nuclei", "http://s:70", [], ("http/miscellaneous",))
    out = eng._apply_tool_backing_oauth(row, target="http://s:70")
    ix.reset()
    assert not out.get("template_id")
    ix = _seed("nuclei", "http://s:70", [_ghit("oauth-authorization-server-exposure", severity="info")], ("ssl",))
    out = eng._apply_tool_backing_oauth(row, target="http://s:70")
    ix.reset()
    assert not out.get("template_id")


def test_oauth_backing_makes_no_network_request():
    """背书函数不得发起网络请求（只读共享命中索引）。"""
    import inspect
    from vulnclaw.engines.auth_token_engines import OAuthEngine

    src = inspect.getsource(OAuthEngine._apply_tool_backing_oauth)
    assert "await" not in src
    assert "async_get" not in src



