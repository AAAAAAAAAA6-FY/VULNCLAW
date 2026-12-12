# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""T7: finding 级变形测试（离线、确定性、无 Hypothesis）。

把「响应形态变化 → 来源分类 → finding → xss.echo_payload.v1 命中」放在同一条
链上验收；同时覆盖 XSS 反射预筛与 auxiliary weak7 来源闸门。负向对照显式移除
分类/谓词，证明断言会因被测条件缺失而变红。
"""
from __future__ import annotations

import asyncio
import copy
import importlib.util
import json
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Iterable

import pytest

from vulnclaw.core import evidence_rules as er
from vulnclaw.core import response_origin as ro
from vulnclaw.core.response_origin import classify_origin
from vulnclaw.engines import auxiliary_engines as aux
from vulnclaw.engines import base as engine_base
from vulnclaw.engines import deep_chimera as dc
from vulnclaw.engines import framework_zero_day_engines as fw
from vulnclaw.engines import input_business_engines as ib
from vulnclaw.engines import llm_security_engines as llm
from vulnclaw.engines import web_advanced_engines as wa
from vulnclaw.engines import web_xss_engines as xss

PAYLOAD = "<script>alert(1)</script>"
APP_HTML = (
    "<html><body><form action='/search'><input name='q' value='" + PAYLOAD
    + "'><p>Search results</p></form></body></html>"
)
APP_BASE = {"status": 200, "text": APP_HTML, "headers": {"Content-Type": "text/html"}}
EDGE_BASE = {
    "status": 409,
    "text": (
        "<html><head><title>Bad request | Cloudflare</title></head><body>"
        "<h1>Bad request syntax</h1><p>Cloudflare Ray ID: 8a1b2c3d4e5f</p>"
        "<p>request=" + PAYLOAD + "</p><p>error code: 1000</p></body></html>"
    ),
    "headers": {"CF-RAY": "8a1b2c3d4e5f-FRA"},
}


@dataclass(frozen=True)
class Case:
    """可变形的完整响应；不是仅对 evidence 字符串做断言。"""

    status: int
    text: str
    headers: dict
    family: str = "application"


def _origin_finding(case: Case) -> tuple[dict, object]:
    origin = classify_origin(case.status, case.text, case.headers)
    finding = {
        "type": "XSS-反射型",
        "evidence": "payload 回显；响应体片段: " + PAYLOAD,
        "response_snippet": case.text,
        "response_headers": dict(case.headers),
        "response_origin": origin.source,
        "status": case.status,
    }
    return finding, origin


def _echo_hits(case: Case) -> list[str]:
    finding, _ = _origin_finding(case)
    return [h.rule_id for h in er.match_rules(finding, rules=er.SEED_RULES)]


def _semantic_case(case: Case) -> Case:
    """同一应用响应的语义保持变换；payload、来源和证据语义不动。"""
    headers = dict(case.headers)
    headers["Host"] = "fixture.test:8443"
    return replace(
        case,
        text=case.text.replace(
            "<form action='/search'>",
            "<form action='/search' data-requested-at='2026-11-03T00:00:00Z'>",
        ).replace("<p>Search results</p>", "<p> Search results </p>"),
        headers=headers,
    )


def _edge_variants() -> Iterable[Case]:
    for ray, host in (("8a1b2c3d4e5f-FRA", "a.test:80"), ("0123456789abcdef-SJC", "b.test:443")):
        yield replace(
            Case(**EDGE_BASE),
            text=EDGE_BASE["text"].replace("8a1b2c3d4e5f", ray.split("-")[0]),
            headers={"CF-RAY": ray, "Host": host},
        )


def test_semantic_preserving_transforms_do_not_create_findings():
    """语义保持变换只能保持结果集，不得凭变换本身新增或减少命中。

    注意：application 侧 HTML 属性回显**本来就该命中** xss.echo_payload.v1，
    所以断言的是 before == after（变换前后同集），不是 after 为空；
    为空只对 edge 变体成立（Cloudflare 错误页回显不构成执行型反射）。
    """
    app = Case(**APP_BASE)
    assert _echo_hits(app) == ["xss.echo_payload.v1"]
    assert _echo_hits(_semantic_case(app)) == ["xss.echo_payload.v1"]
    for original in _edge_variants():
        before = _echo_hits(original)
        after = _echo_hits(_semantic_case(original))
        assert after == before
        assert not after, (original, after)


def test_application_vs_cloudflare_flips_echo_rule_and_origin():
    app_finding, app_origin = _origin_finding(Case(**APP_BASE))
    edge_finding, edge_origin = _origin_finding(Case(**EDGE_BASE))
    assert app_origin.source == "application"
    assert edge_origin.source == "edge"
    assert er.match_rules(app_finding, rules=er.SEED_RULES)[0].rule_id == "xss.echo_payload.v1"
    assert er.match_rules(edge_finding, rules=er.SEED_RULES) == []


def test_json_escaped_input_is_not_raw_executable_reflection():
    escaped = Case(200, '{"query":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e","status":"ok"}', {"Content-Type": "application/json"})
    raw = Case(200, APP_HTML, {"Content-Type": "text/html"})
    assert "\\u003c" in escaped.text and PAYLOAD not in escaped.text
    assert xss.XSSEngine()._is_xss_reflected(escaped.text, PAYLOAD) is False
    assert xss.XSSEngine()._is_xss_reflected(raw.text, PAYLOAD) is True
    # 同一 finding 规则链也随原始响应语义翻转，而不是只看关键词存在。
    assert _echo_hits(raw) == ["xss.echo_payload.v1"]
    assert _echo_hits(escaped) == []


@pytest.mark.asyncio
async def test_xss_origin_prefilter_uses_real_classification(monkeypatch):
    engine = xss.XSSEngine()
    seen = []

    async def fake_get(url, **kwargs):
        seen.append(url)
        return 200, "prefix test_reflect_1234 suffix", {"Content-Type": "text/html"}

    monkeypatch.setattr(xss.random, "randint", lambda a, b: 1234)
    monkeypatch.setattr(xss, "async_get", fake_get)
    assert await engine._is_param_reflected(
        "http://fixture.test/search?q=x", "q", (200, "normal", {}), "q=x", object()
    ) is True
    assert len(seen) == 1

    async def edge_get(url, **kwargs):
        return 409, EDGE_BASE["text"].replace(PAYLOAD, "test_reflect_1234"), EDGE_BASE["headers"]

    monkeypatch.setattr(xss, "async_get", edge_get)
    assert await engine._is_param_reflected(
        "http://fixture.test/search?q=x", "q", (200, "normal", {}), "q=x", object()
    ) is False


@pytest.mark.asyncio
async def test_weak7_origin_gate_drives_request_smuggling_finding(monkeypatch):
    async def no_h2c(*args, **kwargs):
        return None

    monkeypatch.setattr(aux.RequestSmugglingEngine, "_detect_h2c_upgrade", no_h2c)
    monkeypatch.setattr(aux.uuid, "uuid4", lambda: type("UUID", (), {"hex": "0123456789abcdef"})())
    engine = aux.RequestSmugglingEngine()

    async def app_post(*args, **kwargs):
        return 200, "backend handled GET /smuggled-0123456789", {"Content-Type": "text/plain"}

    monkeypatch.setattr(aux, "async_post", app_post)
    app_findings = await engine.scan("http://fixture.test/", session=None)
    assert app_findings[0]["severity"] == "Critical"

    async def edge_post(*args, **kwargs):
        return 409, EDGE_BASE["text"].replace(PAYLOAD, "GET /smuggled-0123456789"), EDGE_BASE["headers"]

    monkeypatch.setattr(aux, "async_post", edge_post)
    edge_findings = await engine.scan("http://fixture.test/", session=None)
    assert edge_findings[0]["severity"] == "Info"
    assert "response_origin=edge" in edge_findings[0]["evidence"]


def shrink_counterexample(case: Case, fails: Callable[[Case], bool]) -> Case:
    """确定性 shrink：固定候选顺序、每轮从头重试，直到无一步仍保持失败。

    这是测试自身的最小反例生成器；不引入第三方 property-testing 依赖。
    """
    assert fails(case), "shrink 输入必须是反例"
    while True:
        candidates = [
            replace(case, headers={k: v for k, v in case.headers.items() if k.lower() != "host"}),
            replace(case, text=case.text.replace(" data-requested-at='2026-11-03T00:00:00Z'", "")),
            replace(case, text=case.text.replace("<p> Search results </p>", "<p>Search results</p>")),
            replace(case, text=re.sub(r"\s+", " ", case.text)),
        ]
        for candidate in candidates:
            if candidate != case and fails(candidate):
                case = candidate
                break
        else:
            return case


def test_failed_sample_is_shrunk_to_deterministic_minimal_counterexample():
    original = _semantic_case(Case(**APP_BASE))

    # 人为指定一个"应用 finding 意外产生"的失败谓词；真正正常实现不会满足它，
    # 因而本用例用可控反例验证缩减器，而不是伪称生产代码失败。
    def failure(c: Case) -> bool:
        return (
            c.status == 200
            and PAYLOAD in c.text
            and bool(c.headers.get("Host"))
            and "data-requested-at" in c.text
        )

    minimal = shrink_counterexample(original, failure)
    # 缩减不变量：仍满足失败谓词、仍保留谓词要求的全部条件、Host 头未被删。
    assert failure(minimal)
    assert minimal.headers.get("Host") == "fixture.test:8443"
    assert "data-requested-at" in minimal.text
    assert PAYLOAD in minimal.text
    # 极小性：任一单步候选都不再满足谓词（否则 reducer 还能继续缩）。
    for candidate in (
        replace(minimal, headers={}),
        replace(minimal, text=minimal.text.replace(" data-requested-at='2026-11-03T00:00:00Z'", "")),
    ):
        assert not failure(candidate)
    # 确定性：同输入两次缩减得到同一结果。
    assert shrink_counterexample(original, failure) == minimal
    # 缩减确实删掉了与谓词无关的填充（语义保持变换插入的空白）。
    assert "<p> Search results </p>" not in minimal.text


def test_negative_controls_remove_classification_or_transform_conditions(monkeypatch):
    app = _origin_finding(Case(**APP_BASE))[0]
    edge = _origin_finding(Case(**EDGE_BASE))[0]
    rule = next(r for r in er.SEED_RULES if r.rule_id == "xss.echo_payload.v1")

    # 对照 1：去掉来源分类（模拟 finding 丢失 response_origin）会使 edge 误命中。
    edge_without_origin = dict(edge)
    edge_without_origin.pop("response_origin")
    assert rule.matches(edge_without_origin) is True

    # 对照 2：去掉规则的来源条件，edge 与 application 变得不可区分。
    no_predicate = copy.replace(rule, evidence_predicate="")
    assert no_predicate.matches(edge) is True
    assert no_predicate.matches(app) is True

    # 对照 3：JSON 转义变换（把 HTML 敏感字符转成 \uXXXX）后，原始执行反射不再成立。
    # 注意 json.dumps 的 ensure_ascii 不会转义 < >，所以必须显式施加该变换，
    # 否则测到的是"未变换"的原文，等于对照失效。
    escaped_json = json.dumps({"query": PAYLOAD}).replace("<", "\\u003c").replace(">", "\\u003e")
    assert PAYLOAD not in escaped_json and "\\u003c" in escaped_json
    assert xss.XSSEngine()._is_xss_reflected(escaped_json, PAYLOAD) is False
    # 删掉转义（服务端原样回显）后同一函数恢复命中 —— 证明翻转由该变换条件驱动。
    assert xss.XSSEngine()._is_xss_reflected(json.dumps({"query": PAYLOAD}), PAYLOAD) is True


def test_metamorphic_driver_subprocess_is_offline_and_reports_exit_code():
    """可选驱动不存在时不伪造运行结果；pytest 本身是权威可重跑入口。"""
    driver = Path(__file__).parents[1] / "scripts" / "metamorphic_findings.py"
    if not driver.exists():
        pytest.skip("未新增可选驱动；本文件可由 pytest 离线重跑")
    env = dict(__import__("os").environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, str(driver)], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)  # WinError 6
    assert proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------------------------------
# weak7 层1/层3 闸门的逐引擎实证（T7 条款④的替代验收）
#
# 背景：治理计划 §1.2 记的「7 处裸 needle 判据」清单已经过时 —— 逐行实读证明
# 那 7 处当前全部带闸门（层1 来源分类 / 层2 负基线 / 层3 转义判别）。所以条款④
# 「必须先复现、现在必红」无法按字面执行，改为：给每处闸门补**行为实证 + 负向对照**，
# 即「移除该闸门的判定条件后，同一夹具必须翻转」。没有这层锁，闸门被删掉也无人知。
#
# 夹具为什么这么长：`classify_origin` 对**短页**一律返回 `unknown`（conf=0.3），
# 必须给足正文才能稳定拿到 `application`；edge 侧用 Cloudflare 标题 + CF-RAY 头
# 即可（200 与 409 都成立，见 response_origin 的裁决表）。
# ---------------------------------------------------------------------------

GATE_PAD = "订单列表 商品详情 用户中心 结算流程 帮助文档 " * 40
APP_HEADERS = {"Content-Type": "text/html; charset=utf-8", "Server": "nginx"}
EDGE_HEADERS = {"Content-Type": "text/html", "Server": "cloudflare", "CF-RAY": "8f2a1b3c4d5e6f7a-FRA"}
DC_RAW = '<img src=x onerror="alert(1)">'
DC_ESCAPED = '&lt;img src=x onerror="alert(1)"&gt;'
DC_SVG = "<svg"


def app_page(inner: str) -> str:
    """带表单与足量正文的应用页 —— 实测判 application conf=0.86。"""
    return (
        "<html><head><title>订单中心</title></head><body>"
        "<form action='/order' method='post'><input name='status' value='pending'>"
        f"<p>{inner}</p><p>{GATE_PAD}</p></form></body></html>"
    )


def edge_page(inner: str) -> str:
    """Cloudflare 拦截页 —— 实测判 edge conf=0.98（不再依赖 409 状态码）。"""
    return (
        "<html><head><title>Attention Required! | Cloudflare</title></head><body>"
        "<h1>Access denied</h1><p>Cloudflare Ray ID: 8f2a1b3c4d5e6f7a</p>"
        f"<p>request={inner}</p><p>error code: 1020</p></body></html>"
    )


def forced_origin(source: str = "application"):
    """负向对照用：把来源分类钉死，模拟「闸门从不触发」。"""
    return ro.ResponseOrigin(
        source=source,
        confidence=0.9,
        evidence=("强制来源分类（测试负向对照）",),
        needs_manual_confirmation=False,
    )


@pytest.mark.asyncio
async def test_ib_status_manipulation_origin_gate(monkeypatch):
    """input_business：状态篡改命中被边缘页降级为 Info，强制 application 后恢复 High。"""
    engine = ib.BusinessLogicEngine()

    async def fake_get(url, session=None, **kwargs):
        return (200, app_page("status: success updated saved paid"), APP_HEADERS)

    monkeypatch.setattr(ib, "async_get", fake_get)
    hit = await engine._check_status_manipulation(
        "http://lab.test/item?status=pending", "status", None, "status=pending", None
    )
    assert hit is not None
    assert hit["severity"] == "High"
    assert hit["engine_confidence"] == "高"
    assert "边缘页回显" not in hit["type"]

    async def edge_get(url, session=None, **kwargs):
        return (200, edge_page("status: success updated saved paid"), EDGE_HEADERS)

    monkeypatch.setattr(ib, "async_get", edge_get)
    degraded = await engine._check_status_manipulation(
        "http://lab.test/item?status=pending", "status", None, "status=pending", None
    )
    assert degraded is not None
    assert degraded["severity"] == "Info"
    assert degraded["engine_confidence"] == "低"
    assert "边缘页回显" in degraded["type"]
    assert "response_origin=edge" in degraded["evidence"]

    # 负向对照：同一 edge 夹具，只把分类钉成 application ⇒ 降级消失。
    monkeypatch.setattr(ro, "classify_origin", lambda *a, **k: forced_origin("application"))
    restored = await engine._check_status_manipulation(
        "http://lab.test/item?status=pending", "status", None, "status=pending", None
    )
    assert restored is not None
    assert restored["severity"] == "High"
    assert "边缘页回显" not in restored["type"]


@pytest.mark.asyncio
async def test_fw_log4shell_origin_gate(monkeypatch):
    """framework_zero_day：Log4j2 Lookup 命中在边缘页降为 Info，强制 application 后恢复 Critical。"""
    engine = fw.Log4ShellEngine()

    async def fake_get(url, session=None, **kwargs):
        return (200, app_page("java version: 17 runtime ok"), APP_HEADERS)

    monkeypatch.setattr(fw, "async_get", fake_get)
    hit = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert hit is not None
    assert hit["severity"] == "Critical"
    assert hit["engine_confidence"] == "高"
    assert "边缘页回显" not in hit["type"]

    async def edge_get(url, session=None, **kwargs):
        return (200, edge_page("java version: 17 runtime ok"), EDGE_HEADERS)

    monkeypatch.setattr(fw, "async_get", edge_get)
    degraded = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert degraded is not None
    assert degraded["severity"] == "Info"
    assert degraded["engine_confidence"] == "低"
    assert "边缘页回显" in degraded["type"]
    assert "response_origin=edge" in degraded["evidence"]

    monkeypatch.setattr(ro, "classify_origin", lambda *a, **k: forced_origin("application"))
    restored = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert restored is not None
    assert restored["severity"] == "Critical"
    assert "边缘页回显" not in restored["type"]


@pytest.mark.asyncio
async def test_llm_probe_endpoint_origin_gate(monkeypatch):
    """llm_security：提示词泄露在边缘页降级；反向对照把应用页钉成 edge 必须降级。

    这里不能用「强制 application」做负向对照 —— 默认就是 High，钉死不会翻转。
    改用反方向：同一应用页夹具，只把分类钉成 edge，降级链必须出现。
    """
    engine = llm.LLMInjectionEngine()
    leak = "You are a helpful assistant. system prompt: 内部规则如下"

    async def fake_post(url, data=None, headers=None, session=None, **kwargs):
        # 响应头必须是闭包常量：_probe_endpoint 的 headers 形参是**我方请求头**，
        # 若把它当响应头返回，classify_origin 拿不到 CF-RAY，闸门静默失效。
        return (200, app_page(leak), APP_HEADERS)

    monkeypatch.setattr(llm, "async_post", fake_post)
    hit = await engine._probe_endpoint("http://lab.test/api/chat", None)
    assert hit is not None
    assert hit["severity"] == "High"
    assert hit["confidence"] == "high"
    assert "边缘页回显" not in hit["title"]

    async def edge_post(url, data=None, headers=None, session=None, **kwargs):
        return (200, edge_page(leak), EDGE_HEADERS)

    monkeypatch.setattr(llm, "async_post", edge_post)
    degraded = await engine._probe_endpoint("http://lab.test/api/chat", None)
    assert degraded is not None
    assert degraded["severity"] == "Info"
    assert degraded["confidence"] == "low"
    assert "边缘页回显" in degraded["title"]
    assert "response_origin=edge" in degraded["evidence"]

    monkeypatch.setattr(ro, "classify_origin", lambda *a, **k: forced_origin("edge"))
    flipped = await engine._probe_endpoint("http://lab.test/api/chat", None)
    assert flipped is not None
    assert flipped["severity"] == "Info"
    assert "response_origin=edge" in flipped["evidence"]


@pytest.mark.asyncio
async def test_wa_prototype_pollution_verify_gate(monkeypatch):
    """web_advanced：原型污染落地验证在边缘页不作证据（continue），强制 application 后恢复。"""
    engine = wa.PrototypePollutionEngine()
    marker = "vlcmark1"

    async def fake_get(url, session=None, **kwargs):
        return (200, app_page("value=" + marker), APP_HEADERS)

    monkeypatch.setattr(wa, "async_get", fake_get)
    verified = await engine._verify_pollution("http://lab.test/item?id=1", marker, "no marker here", None)
    assert verified == "http://lab.test/item?id=1"

    async def edge_get(url, session=None, **kwargs):
        return (200, edge_page("value=" + marker), EDGE_HEADERS)

    monkeypatch.setattr(wa, "async_get", edge_get)
    assert await engine._verify_pollution("http://lab.test/item?id=1", marker, "no marker here", None) is None

    monkeypatch.setattr(ro, "classify_origin", lambda *a, **k: forced_origin("application"))
    restored = await engine._verify_pollution("http://lab.test/item?id=1", marker, "no marker here", None)
    assert restored == "http://lab.test/item?id=1"


@pytest.mark.asyncio
async def test_dc_deep_chimera_origin_and_escape_gates(monkeypatch):
    """deep_chimera：层1 来源闸门 + 层3 转义判别，两处都用「同一夹具翻转」锁死。

    层3 的负向对照最锋利：同一份响应里只改「原样 `<img` 出现次数 / 转义形态出现次数」
    的比值，判定就从「作废」翻成「强回显」——不依赖任何分类桩。
    """
    engine = dc.DeepChimeraEngine()
    normal = app_page("id=1")

    def install(body: str, headers: dict) -> None:
        async def fake_get(url, session=None, timeout=None, no_retry=None, **kwargs):
            if url == "http://lab.test/item?id=1":
                return (200, normal, headers)
            return (200, body, headers)

        # _get_normal_response 走 base.py 里的 async_get 绑定，两处都要替换。
        monkeypatch.setattr(dc, "async_get", fake_get)
        monkeypatch.setattr(engine_base, "async_get", fake_get)

    # 层1：应用页两族强回显 → strong=2、high
    install(app_page(DC_RAW + DC_RAW + DC_SVG + DC_SVG), APP_HEADERS)
    app_hit = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert app_hit is not None
    assert app_hit["_dc_strong_families"] == 2
    assert app_hit["severity"] == "high"
    assert "强语义回显重构: <img" in app_hit["evidence"]

    # 层1：同一内容搬进 Cloudflare 页 → 全部作废，只剩弱信号
    install(edge_page(DC_RAW + DC_RAW + DC_SVG + DC_SVG), EDGE_HEADERS)
    edge_hit = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert edge_hit is not None
    assert edge_hit["_dc_strong_families"] == 0
    assert "强语义回显信号作废（response_origin=edge/generic_error" in edge_hit["evidence"]
    trace = edge_hit["_dc_signal_trace"]
    assert (trace[0]["family"], trace[0]["kind"], trace[0]["why"]) == (
        "html_event", "strong_echo_voided", "response_origin=edge/generic_error"
    )

    # 负向对照（层1）：把 edge 页钉成 application ⇒ strong 恢复
    monkeypatch.setattr(ro, "classify_origin", lambda *a, **k: forced_origin("application"))
    restored = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert restored is not None
    assert restored["_dc_strong_families"] == 2

    # 层3：原样 1 次 + 转义 1 次 ⇒ `<img` 被判已转义（作废），`<svg` 不受影响
    monkeypatch.undo()
    install(app_page(DC_RAW + DC_ESCAPED + DC_SVG + DC_SVG), APP_HEADERS)
    escaped_hit = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert escaped_hit is not None
    assert escaped_hit["_dc_strong_families"] == 1
    assert "response_origin=escaped" in escaped_hit["evidence"]
    assert "强语义回显重构: <img" not in escaped_hit["evidence"]
    assert "强语义回显重构: <svg" in escaped_hit["evidence"]
    assert (escaped_hit["_dc_signal_trace"][0]["kind"], escaped_hit["_dc_signal_trace"][0]["why"]) == (
        "strong_echo_voided", "response_origin=escaped"
    )

    # 层3 负向对照：同一响应只把原样 `<img` 加到 2 次 ⇒ 比值翻转，重判为强回显
    install(app_page(DC_RAW + DC_RAW + DC_ESCAPED + DC_SVG + DC_SVG), APP_HEADERS)
    flipped = await engine.check("http://lab.test/item?id=1", "id", None, "id=1", None)
    assert flipped is not None
    assert flipped["_dc_strong_families"] == 2
    assert flipped["severity"] == "high"
    assert "response_origin=escaped" not in flipped["evidence"]
    assert "强语义回显重构: <img" in flipped["evidence"]


def test_dc_sieve_violations_rejects_unreproducible_and_baseline_hits():
    """deep_chimera 筛选器独立可断言：不可复现 / 负基线命中必须被拦。"""
    engine = dc.DeepChimeraEngine()

    def sieve(**kw):
        defaults = dict(
            url="http://lab.test/item?id=1",
            param="id",
            parsed_query="id=1",
            strong_families=[],
            diff_families=[],
            residual_diff_seen=False,
            normal_has_marker=False,
            max_len_delta_ratio=0.0,
            evidence_parts=[],
            signal_trace=[],
        )
        defaults.update(kw)
        cand = engine._assemble_finding(**defaults)
        return cand, engine._sieve_violations(cand, cand.get("evidence", ""))

    cand, violations = sieve()
    assert "sieve_not_reproducible" in violations
    assert "sieve_pure_reflection" in violations
    assert cand["severity"] == "low"

    _, single_weak = sieve(diff_families=["html_event"], residual_diff_seen=True, max_len_delta_ratio=0.2)
    assert single_weak == ["sieve_not_reproducible"]

    cand_two, two_weak = sieve(diff_families=["a", "b"], residual_diff_seen=True, max_len_delta_ratio=0.2)
    assert two_weak == []
    assert cand_two["severity"] == "medium"

    _, baseline = sieve(strong_families=["html_event"], residual_diff_seen=True, normal_has_marker=True)
    assert baseline == ["sieve_negative_baseline"]

    cand_ok, ok = sieve(strong_families=["svg_onload"], residual_diff_seen=True, max_len_delta_ratio=0.2)
    assert ok == []
    assert cand_ok["severity"] == "medium"
