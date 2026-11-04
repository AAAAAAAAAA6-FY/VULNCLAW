# -*- coding: utf-8 -*-
"""R20 能力缺口回归测试（2026-10-21，capgap）。

R19 对账把 4 个端点记为 FN，逐条追到引擎层根因：

- /dom-xss     web_xss_engines.py:601 原硬门槛 len(html)<200 直接放弃，
               而真实 DOM 注入页常只有一两百字节 ⇒ 整片漏判；
               且 type「XSS-DOM型」不含对账脚本只认的 dom_xss 标记。
- /cmdi-blind   带外回环确认静默失效：check() 把闭包函数对象 _budget_left
               当成 float 传进预算闸门 → TypeError 被方法自己的
               except Exception 吞掉 ⇒ 盲打端点恒 NONE。
- /deser-dotnet check() 只判「注入后」响应，静态错误页注入前后完全一致
- /deser-pickle ⇒ 主动注入对比法永远落空；passive 特征表只有 gadget 指示词。

/ssrf 本轮只复查不改代码，这里放一条防回归钉死。
测试全部 mock，无网络。
"""
import pytest

from vulnclaw.engines.web_engines import XSSEngine
from vulnclaw.engines import deserialization as deser_mod
from vulnclaw.engines import web_injection_engines as cmdi_mod
from vulnclaw.engines.net_engines import SSRFEngine

# ============================================================
# 夹具：只保留判定所需的最小特征，不含任何靶场路径
# ============================================================

#: 真实 DOM 注入页的典型形态：短（<200B）但带完整 HTML 骨架 + location.hash→innerHTML
DOM_XSS_HTML = (
    '<!doctype html><html><body><h1>DOM XSS</h1><div id="out"></div>'
    '<script>document.getElementById("out").innerHTML='
    'decodeURIComponent(location.hash.slice(1));</script></body></html>'
)

#: 孤立片段（无 html/doctype 骨架）—— 信息量不足，仍应跳过
DOM_XSS_SHORT_FRAGMENT = "<script>eval(location.hash)</script>"

#: 命令盲打端点：任何输入都回同一句 200，无回显、无延迟差
BLIND_CMD_BODY = "<html><body>done</body></html>"

DOTNET_ERR_BODY = (
    "<pre>System.Runtime.Serialization.SerializationException: "
    "TypeLoadException: could not load type</pre>"
)
PICKLE_ERR_BODY = "<pre>UnpicklingError: invalid load key, '\\x00'.</pre>"

#: 阴性对照：普通 200 页面，无任何 sink / 错误签名
SAFE_HTML = "<html><body><h1>Safe</h1><div>ok</div><p>nothing here</p></body></html>"

SSRF_METADATA_BODY = "<pre>metadata: instance-id=i-0a1b2c3d; host=internal-svc.local</pre>"


def _resp(body, status=200, headers=None):
    return (status, body, headers or {"Content-Type": "text/html"})


@pytest.mark.asyncio
async def test_dom_xss_short_html_document_still_analysed(monkeypatch):
    """短但完整的 HTML 文档（含 location.hash→innerHTML）必须被判定。"""

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(DOM_XSS_HTML)

    monkeypatch.setattr("vulnclaw.engines.web_xss_engines.async_get", _fake_async_get)

    f = await XSSEngine().check(
        url="http://t/dom", param="q",
        normal_resp=_resp(DOM_XSS_HTML),
        parsed_query="q=1", session=None,
    )
    assert f is not None, "短 HTML 文档里的 DOM sink 被长度门槛整片漏判"
    assert "dom_xss" in f["type"], f"type 缺机器可读 dom_xss 标记: {f['type']}"
    # 静态特征不是实锤：必须保持 Medium + low（tests/test_ai_plan_and_dom.py 的不变量）
    assert f["severity"] == "Medium"
    assert f["confidence"] == "low"
    assert "静态特征" in f["evidence"] and "人工复核" in f["evidence"]


@pytest.mark.asyncio
async def test_dom_xss_short_fragment_still_skipped():
    """无 HTML 骨架的孤立脚本片段信息量不足 —— 长度门槛必须仍然生效（防误报）。"""
    f = await XSSEngine()._maybe_dom_xss(
        "http://t/frag", "q", _resp(DOM_XSS_SHORT_FRAGMENT)
    )
    assert f is None, "孤立片段被当成完整页面分析 ⇒ 误报放大"


@pytest.mark.asyncio
async def test_dom_xss_off_switch_still_wins(monkeypatch):
    """开关关闭时，长度门槛与骨架判定都不得绕过开关。"""
    from vulnclaw.config import settings
    monkeypatch.setattr(settings, "xss_dom_static_scan", False, raising=False)
    f = await XSSEngine()._maybe_dom_xss(
        "http://t/dom2", "q", _resp(DOM_XSS_HTML)
    )
    assert f is None


@pytest.mark.asyncio
async def test_cmdi_blind_oob_confirm_receives_float_budget(monkeypatch):
    """带外回环确认必须真的发起，且拿到的是**浮点预算**而不是闭包函数对象。

    回归点：check() 曾把 def _budget_left() 的函数对象直接传进闸门，
    budget_left < _BUDGET_MIN_OOB_S 抛 TypeError 后被方法自己的
    except Exception 吞掉 → 带外确认静默永不执行（盲打端点恒 NONE）。
    """
    seen = {}

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(BLIND_CMD_BODY)

    async def _fake_run_oob_scan(engine_name, url, param, parsed_query, session,
                                 payload_templates, type_label, evidence_note,
                                 recommendation, oob_wait=12):
        seen["engine_name"] = engine_name
        seen["param"] = param
        seen["templates"] = list(payload_templates)
        seen["oob_wait"] = oob_wait
        return {
            "url": url,
            "type": f"{type_label}(本地回环实锤)",
            "severity": "Critical",
            "engine_confidence": "高",
            "evidence": evidence_note,
            "method": "cmdi",
        }

    monkeypatch.setattr(cmdi_mod, "async_get", _fake_async_get)
    # 脱离编排器单跑时不自建监听器（测试内不发任何真实请求）
    monkeypatch.setattr(
        "vulnclaw.core.oob_channel.maybe_enable_local_oob_for_target", lambda *a, **k: None)
    monkeypatch.setattr(
        "vulnclaw.engines.framework_zero_day_engines._run_oob_scan", _fake_run_oob_scan)

    f = await cmdi_mod.CMDIEngine().check(
        url="http://t/cmdi", param="cmd",
        normal_resp=_resp(BLIND_CMD_BODY),
        parsed_query="cmd=1", session=None,
    )
    assert seen, "带外回环确认从未被调用（预算闸门吃掉或异常被吞）"
    assert isinstance(seen["oob_wait"], int) and seen["oob_wait"] >= 3
    assert any("{OBS_HTTP}" in t for t in seen["templates"])
    assert f is not None and f["type"].startswith("命令注入")
    assert f["severity"] == "Critical"


@pytest.mark.asyncio
async def test_cmdi_oob_fail_closed_when_budget_short(monkeypatch):
    """剩余预算不足时不发任何带外请求（fail-closed，不抢编排层时间片）。"""
    import time as _t

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(BLIND_CMD_BODY)

    called = {"n": 0}

    async def _fake_run_oob_scan(*a, **k):
        called["n"] += 1
        return None

    monkeypatch.setattr(cmdi_mod, "async_get", _fake_async_get)
    monkeypatch.setattr(
        "vulnclaw.engines.framework_zero_day_engines._run_oob_scan", _fake_run_oob_scan)

    f = await cmdi_mod.CMDIEngine().check(
        url="http://t/cmdi2", param="cmd",
        normal_resp=_resp(BLIND_CMD_BODY),
        parsed_query="cmd=1", session=None,
        deadline=_t.monotonic() + 1.0,   # < _BUDGET_MIN_OOB_S (8s)
    )
    assert called["n"] == 0, "预算不足仍发起了带外请求"
    assert f is None


@pytest.mark.asyncio
async def test_cmdi_request_budget_shared_by_inband_and_oob(monkeypatch):
    """带内探针 + 带外回环**共用** self.max_payloads 这一份额度。

    回归点：带外阶段最初是在带内 max_payloads 跑满之后**额外**追加 4 个请求，
    把 tests/test_engines_core.py::test_cmdi_deep_no_false_positive 的
    "负例请求数 <= 10" 请求预算守卫顶爆（实测 12 = 8 带内 + 4 带外）。
    带外是一种判定手段，不是额外特权，因此必须在引擎内部计账。
    """
    import time as _t

    probes = {"inband": [], "oob": []}

    async def _fake_async_get(url, session=None, **kwargs):
        probes["inband"].append(str(url))
        return _resp(BLIND_CMD_BODY)

    async def _fake_run_oob_scan(engine_name, url, param, parsed_query, session,
                                 payload_templates, type_label, evidence_note,
                                 recommendation, oob_wait=12):
        probes["oob"].extend(payload_templates)
        return {
            "url": url,
            "type": f"{type_label}(本地回环实锤)",
            "severity": "Critical",
            "engine_confidence": "高",
            "evidence": evidence_note,
            "method": "cmdi",
        }

    monkeypatch.setattr(cmdi_mod, "async_get", _fake_async_get)
    monkeypatch.setattr(
        "vulnclaw.core.oob_channel.maybe_enable_local_oob_for_target", lambda *a, **k: None)
    monkeypatch.setattr(
        "vulnclaw.engines.framework_zero_day_engines._run_oob_scan", _fake_run_oob_scan)

    # max_payloads=8（pinned 守卫用的额度）以及默认 20，两档都必须守住总预算
    for max_payloads, expect_oob in ((8, 2), (20, 2)):
        probes["inband"].clear()
        probes["oob"].clear()
        eng = cmdi_mod.CMDIEngine()
        eng.max_payloads = max_payloads
        f = await eng.check(
            url="http://t/cmdi-budget", param="cmd",
            normal_resp=_resp(BLIND_CMD_BODY),
            parsed_query="cmd=1", session=None,
            deadline=_t.monotonic() + 60.0,
        )
        total = len(probes["inband"]) + len(probes["oob"])
        assert total <= max_payloads, (
            f"max_payloads={max_payloads} 时总请求 {total} 超预算 "
            f"（带内 {len(probes['inband'])} + 带外 {len(probes['oob'])}）"
        )
        assert len(probes["oob"]) == expect_oob, (
            f"max_payloads={max_payloads} 时带外请求数 {len(probes['oob'])} != {expect_oob}"
        )
        # 带外额度预留不得把带内饿死到 0：带内仍须留下探针
        assert len(probes["inband"]) >= 1, "带外预留把带内探针挤没了"
        assert f is not None and f["type"].startswith("命令注入")


@pytest.mark.asyncio
async def test_cmdi_budget_too_small_skips_oob_entirely(monkeypatch):
    """额度不足以同时容纳带内探针与带外回环时，fail-closed 不发带外请求。"""
    import time as _t

    calls = {"n": 0}

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(BLIND_CMD_BODY)

    async def _fake_run_oob_scan(*a, **k):
        calls["n"] += 1
        return None

    monkeypatch.setattr(cmdi_mod, "async_get", _fake_async_get)
    monkeypatch.setattr(
        "vulnclaw.engines.framework_zero_day_engines._run_oob_scan", _fake_run_oob_scan)

    eng = cmdi_mod.CMDIEngine()
    eng.max_payloads = 2          # <= _BUDGET_MIN_INBAND → 带外槽位为 0
    f = await eng.check(
        url="http://t/cmdi-tiny", param="cmd",
        normal_resp=_resp(BLIND_CMD_BODY),
        parsed_query="cmd=1", session=None,
        deadline=_t.monotonic() + 60.0,
    )
    assert calls["n"] == 0, "额度不足仍发起了带外请求"
    assert f is None, "盲打端点在带外被跳过时不应凭空出 finding"


@pytest.mark.asyncio
async def test_deser_dotnet_baseline_error_echo_check():
    """.NET 类接口：基线即序列化异常页 → check() 必须直接判定（无需注入对比）。"""
    f = await deser_mod.DeserializationEngine().check(
        url="http://t/dn", param="data",
        normal_resp=_resp(DOTNET_ERR_BODY, headers={}),
        parsed_query="data=1", session=None,
    )
    assert f is not None, ".NET 基线错误页未判定（主动注入对比法对该端点恒落空）"
    assert "反序列化" in f["type"]
    # 2026-10-30（8791 R5c）：.NET BinaryFormatter 可直接 RCE ⇒ Critical
    #（local_lab 8090 GT 对 /deser-dotnet 声明 min_severity=Critical）
    assert f["severity"] == "Critical"
    assert "基线" in f["evidence"]


@pytest.mark.asyncio
async def test_deser_pickle_baseline_error_echo_check():
    """python 类接口：基线即 UnpicklingError 静态页 → check() 必须直接判定。"""
    f = await deser_mod.DeserializationEngine().check(
        url="http://t/pk", param="data",
        normal_resp=_resp(PICKLE_ERR_BODY, headers={}),
        parsed_query="data=1", session=None,
    )
    assert f is not None, "pickle 基线错误页未判定"
    assert "反序列化" in f["type"]


@pytest.mark.asyncio
async def test_deser_scan_reports_baseline_error_echo(monkeypatch):
    """scan() 的被动分支同样要能识别静态错误页（原来只认 gadget 指示词）。"""

    async def _fake_async_get(url, session=None, **kwargs):
        return _resp(PICKLE_ERR_BODY, headers={})

    async def _fake_safe_request(*a, **k):
        return None

    monkeypatch.setattr(deser_mod, "async_get", _fake_async_get)
    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    findings = await deser_mod.DeserializationEngine().scan("http://t/pk", session=None)
    types = [x["type"] for x in findings]
    assert any("基线错误回显" in t for t in types), f"scan() 未报基线错误回显: {types}"
    assert all("反序列化" in t for t in types)


@pytest.mark.asyncio
async def test_deser_safe_page_no_false_positive(monkeypatch):
    """阴性对照：普通 200 页面既不判 check() 也不判基线错误回显。"""

    # 基线判定不命中时会落到主动注入循环，必须同样断网（本文件零网络）
    async def _fake_safe_request(*a, **k):
        return None

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)
    eng = deser_mod.DeserializationEngine()
    f = await eng.check(
        url="http://t/safe", param="data",
        normal_resp=_resp(SAFE_HTML, headers={}),
        parsed_query="data=x", session=None,
    )
    assert f is None, f"普通页面被误判为反序列化: {f}"
    assert eng._match_baseline_error_echo(SAFE_HTML) is None


@pytest.mark.asyncio
async def test_ssrf_not_regressed(monkeypatch):
    """/ssrf 本轮未改代码 —— 钉死它仍能判，防上面几处改动误伤。"""

    async def _fake_async_get(url, session=None, **kwargs):
        if "127.0.0.1" in url or "localhost" in url:
            return _resp(SSRF_METADATA_BODY)
        return _resp("<pre>fetched: ok</pre>")

    monkeypatch.setattr("vulnclaw.engines.net_ssrf_engines.async_get", _fake_async_get)
    f = await SSRFEngine().check(
        url="http://t/ssrf", param="url",
        normal_resp=_resp("<pre>fetched: </pre>"),
        parsed_query="url=http://example.com/", session=None,
    )
    assert f is not None and "SSRF" in f["type"], f"SSRF 能力回归: {f}"
