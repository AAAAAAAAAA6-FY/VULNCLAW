# -*- coding: utf-8 -*-
"""反序列化引擎「判据恒真」事故的回归测试（2026-11-08）。

事故
----
`src/vulnclaw/engines/deserialization.py` 的错误签名表里混进了**任意 JSON 接口
都会出现**的通用词（'Unexpected token' / 'SyntaxError' / 'ReferenceError' /
'is not a function' / 'deserializ' / 'Serializable' / 'cannot be cast to' …）
⇒ 任何返回 400 JSON 错误页的接口都会被判「反序列化注入 High」。

本文件钉死三层把关（引擎侧）：

1. **签名专有化**：通用词不得再出现在 NODE / JAVA 错误签名表里；
2. **反射排除**：注入 payload 被原样回显时，那段报错只算回显，不算反序列化证据；
3. **基线差分**：未注入时的基线响应已含同一错误签名 ⇒ 注入没造成差分 ⇒ 不报。

反向约束（防修成漏报）：真 gadget 形态（专有标记）必须**仍然**报出来，
且 type 含「反序列化注入」、severity == High。

全部离线（mock 掉 safe_request），零网络。
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest

from vulnclaw.engines.deserialization import DeserializationEngine


# ============================================================
# 夹具文本（纯离线，不含任何靶场路径）
# ============================================================

#: 典型 400 JSON 错误页（Node / Express 风格）—— 事故里被判 High 的元凶。
GENERIC_400_JSON = (
    '{"error":"Unexpected token in JSON at position 5",'
    '"status":400,"detail":"invalid request body"}'
)

#: 另一类通用 JS 错误页（同时含 SyntaxError / ReferenceError / is not a function）。
GENERIC_JS_ERROR = (
    '{"error":"SyntaxError: Unexpected token < in JSON at position 0",'
    '"hint":"ReferenceError: x is not a function"}'
)

#: Java 侧通用错误页（"cannot be cast to" 是任何 ClassCastException 都有的措辞）。
GENERIC_JAVA_ERROR = (
    '{"error":"java.lang.ClassCastException: class java.lang.String '
    'cannot be cast to class java.lang.Integer"}'
)

#: 真 gadget 形态 ①：Java 原生序列化专有异常类名 + 反序列化栈帧。
REAL_JAVA_GADGET = (
    'java.io.NotSerializableException: com.example.User '
    'at com.example.Deserializer.deserialize(Deserializer.java:42)'
)

#: 真 gadget 形态 ②：Jackson 反序列化专有异常（不含基线错误页特征，
#: 因此既能当正例，也能当「基线差分」的对照组）。
REAL_JACKSON_GADGET = (
    'com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException: '
    'token would be overwritten'
)

#: 真 gadget 形态 ③：node-serialize 原型污染。
REAL_NODE_GADGET = (
    "Error: Cannot create property 'x' on string 'y' "
    'at Object.unserialize (node_modules/node-serialize/index.js:1:1)'
)

#: 干净基线（无任何反序列化痕迹）。
CLEAN_BASELINE = '<html><body><h1>API</h1><p>ok</p></body></html>'


def _resp(body, status=200, headers=None):
    return (status, body, headers or {"Content-Type": "application/json"})


@pytest.fixture
def engine():
    return DeserializationEngine()


# ============================================================
# 1. 400 JSON 通用错误页 ⇒ 不报反序列化注入
# ============================================================
@pytest.mark.parametrize("body,tech", [
    (GENERIC_400_JSON, "node"),
    (GENERIC_JS_ERROR, "node"),
    (GENERIC_JAVA_ERROR, "java"),
    (GENERIC_400_JSON, "java"),
    (GENERIC_400_JSON, "python"),
])
def test_generic_400_json_error_is_not_deserialization(engine, body, tech):
    """事故形态：任何返回 400 JSON 错误页的接口都不该被判「反序列化注入」。"""
    payload = '{"@type":"java.lang.Runtime"}'
    assert engine._match_error_sig(body, tech, payload=payload) is False, (
        f"通用 400 错误页被当成了反序列化证据：{body!r}")


@pytest.mark.asyncio
async def test_generic_400_json_error_no_finding_via_check(engine, monkeypatch):
    """端到端：注入后接口吐 400 JSON 错误页 ⇒ check() 必须返回 None。"""

    async def _fake_safe_request(*a, **k):
        return _resp(GENERIC_400_JSON, status=400)

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    f = await engine.check(
        url="http://t/api", param="data",
        normal_resp=_resp(CLEAN_BASELINE), parsed_query="data=x", session=None,
    )
    assert f is None, f"400 JSON 错误页被判成了反序列化注入：{f}"


# ============================================================
# 2. 反射形态：注入 payload 被回显 ⇒ 只算回显，不算反序列化证据
# ============================================================
@pytest.mark.asyncio
async def test_echoed_payload_with_error_text_is_not_deserialization(engine, monkeypatch):
    """目标把注入的 payload 原样吐回 + 附带错误文本 ⇒ 不得报反序列化注入。"""

    async def _fake_safe_request(url, *a, **k):
        # 把目标实际收到的 payload 原样回显（外加一段错误文案）
        _q = parse_qs(urlparse(url).query)
        _echo = (_q.get("data") or [""])[0]
        return _resp(
            '<pre>java.io.NotSerializableException: bad input payload='
            + _echo + '</pre>', status=500)

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    f = await engine.check(
        url="http://t/api", param="data",
        normal_resp=_resp(CLEAN_BASELINE), parsed_query="data=x", session=None,
    )
    assert f is None, f"反射形态（payload 回显）被判成了反序列化注入：{f}"


def test_reflected_payload_text_is_echo_only(engine):
    """单元级：payload 原文出现在响应里 ⇒ 该报错只能算回显。"""
    payload = '{"@type":"java.lang.Runtime"}'
    body = ('<pre>java.io.NotSerializableException: bad input payload='
            + payload + '</pre>')
    assert engine._match_error_sig(body, "java", payload=payload) is False


# ============================================================
# 3. 基线差分：基线响应里已有同一错误签名 ⇒ 注入无差分 ⇒ 不报
# ============================================================
@pytest.mark.asyncio
async def test_baseline_same_error_page_is_not_injection(engine, monkeypatch):
    """未注入时就返回同样的错误页 ⇒ 注入没造成差分 ⇒ 不得报「反序列化注入」。"""

    async def _fake_safe_request(*a, **k):
        return _resp(REAL_JACKSON_GADGET, status=500)

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    f = await engine.check(
        url="http://t/api", param="data",
        normal_resp=_resp(REAL_JACKSON_GADGET, status=500),
        parsed_query="data=x", session=None,
    )
    assert f is None, f"基线即同一错误页（无差分）被判成了反序列化注入：{f}"


def test_baseline_diff_blocks_same_signature(engine):
    """单元级：基线已含同一错误签名 ⇒ 注入响应里的同一签名不算证据。"""
    payload = '{"@type":"java.lang.Runtime"}'
    assert engine._match_error_sig(
        REAL_JACKSON_GADGET, "java", payload=payload,
        baseline_text=REAL_JACKSON_GADGET,
    ) is False
    # 对照：基线不同 ⇒ 同一响应仍算证据（差分存在）
    assert engine._match_error_sig(
        REAL_JACKSON_GADGET, "java", payload=payload,
        baseline_text=CLEAN_BASELINE,
    ) is True


# ============================================================
# 4. 真 gadget 形态 ⇒ 仍然报「反序列化注入」且 severity High
# ============================================================
@pytest.mark.asyncio
@pytest.mark.parametrize("gadget", [REAL_JAVA_GADGET, REAL_JACKSON_GADGET])
async def test_real_gadget_still_reported_high(engine, monkeypatch, gadget):
    """反向约束：真 gadget 形态不能被修成漏报。"""

    async def _fake_safe_request(*a, **k):
        return _resp(gadget, status=500)

    monkeypatch.setattr("vulnclaw.core.scanner.safe_request", _fake_safe_request)

    f = await engine.check(
        url="http://t/api", param="data",
        normal_resp=_resp(CLEAN_BASELINE), parsed_query="data=x", session=None,
    )
    assert f, "真 gadget 形态漏报了"
    assert "反序列化注入" in str(f.get("type", "")), f"type 异常：{f.get('type')}"
    assert f.get("severity") == "High", f"严重级异常：{f.get('severity')}"


# ============================================================
# 5. 结构性守卫：签名表不得再含通用词 / 栈判定要求栈帧形态
# ============================================================
#: 事故前 NODE / JAVA 表里出现过的通用词（逐个列出，守卫用）。
BANNED_GENERIC_SIGS = {
    "Unexpected token",
    "SyntaxError",
    "ReferenceError",
    "is not a function",
    "cannot be cast to",
    "deserializ",
    "Serializable",
    "Could not read JSON",
    "ClassNotFoundException",
    "NoClassDefFoundError",
    "child_process",
}


@pytest.mark.parametrize("table_name", ["NODE_ERROR_SIGS", "JAVA_ERROR_SIGS"])
def test_error_sig_tables_have_no_generic_words(engine, table_name):
    """通用词留在签名表里 ⇒ 任何 400 JSON 错误页都会命中（事故根因）。"""
    table = getattr(engine, table_name)
    for entry in table:
        assert entry not in BANNED_GENERIC_SIGS, (
            f"{table_name} 里的通用词 {entry!r} 会让任意 400 JSON 错误页命中")


@pytest.mark.parametrize("blob,expected", [
    # 裸字样不再成立（原实现 'java'/'php'/'python'/'ruby' 裸子串即判栈）
    (GENERIC_400_JSON, False),
    ('{"error":"Unexpected token"} javascript', False),
    ('{"error":"php is not supported here"}', False),
    # 栈帧形态成立
    (REAL_JAVA_GADGET, True),
    ("at com.example.Foo.bar(Foo.java:1)", True),
    ("Caused by: java.lang.RuntimeException: boom", True),
])
def test_detect_stack_requires_frame_shape(engine, blob, expected):
    """栈判定要求栈帧/异常形态，裸字样不得成立。"""
    got = "java" in engine._detect_stack(blob)
    assert got is expected, f"栈判定异常：{blob!r} -> {engine._detect_stack(blob)}"


# ============================================================
# ysoserial.net 维度（2026-11-24 Top5-接线二）：.NET BinaryFormatter 真载荷
# 全部离线：run_tool / tool_available / async_get / safe_request 全 mock；
# 载荷只并入主动探测列表，findings.append 发射点数量不变（emitter 账本口径）。
# ============================================================

import asyncio

YSO_PAYLOAD = (
    "AAEAAAD/////AQAAAAAAAAAEAQAAAClTeXN0ZW0uV2luZG93cy5EYXRhLk9iamVjdERhdGFQcm92aWRlcgEAAAA="
)


def _fresh_dotnet_engine():
    from vulnclaw.engines.dotnet_deserialization import DotNetDeserializationEngine

    DotNetDeserializationEngine._YSOSERIAL_PROBED = False
    DotNetDeserializationEngine._YSOSERIAL_CACHE[:] = []
    return DotNetDeserializationEngine()


def test_ysoserial_unavailable_returns_empty(monkeypatch):
    """二进制缺失 ⇒ DEBUG 回退手搓特征判定：维度载荷为 []，不抛异常。"""
    import vulnclaw.core.tool_registry as tr

    E = _fresh_dotnet_engine()
    monkeypatch.setattr(tr, "tool_available", lambda name: False)
    payloads = asyncio.run(E._ysoserial_net_payloads())
    assert payloads == []
    assert E.PAYLOADS, "手搓 PAYLOADS 特征判定集必须保留"


def test_ysoserial_parses_stdout_into_payloads(monkeypatch):
    import vulnclaw.core.tool_registry as tr

    E = _fresh_dotnet_engine()
    calls = []

    async def fake_run_tool(name, args=None, timeout=None, **kwargs):
        calls.append((name, list(args or [])))
        return {"stdout": "\n" + YSO_PAYLOAD + "\n", "stderr": "", "returncode": 0}

    monkeypatch.setattr(tr, "tool_available", lambda name: True)
    monkeypatch.setattr(tr, "run_tool", fake_run_tool)
    payloads = asyncio.run(E._ysoserial_net_payloads())
    assert len(payloads) == 2
    assert all(p.startswith("AAEAAAD") for p, _ in payloads)
    assert "ysoserial.net" in payloads[0][1]
    assert calls and calls[0][0] == "ysoserial_net"
    assert "-f" in calls[0][1] and "BinaryFormatter" in calls[0][1]
    # 进程内只探测/生成一次：第二次直接吃类级缓存（run_tool 调用数不涨）
    again = asyncio.run(E._ysoserial_net_payloads())
    assert again == payloads
    assert len(calls) == 2


def test_dotnet_scan_merges_ysoserial_payload_and_reports(monkeypatch):
    """scan 主动探测使用 ysoserial.net 真载荷并命中既有错误签名判据（不新增发射点）。"""
    from vulnclaw.engines import dotnet_deserialization as mod
    import vulnclaw.core.scanner as scanner

    E = _fresh_dotnet_engine()
    E.PAYLOADS = []  # 隔离手搓集：确保命中的就是 ysoserial.net 载荷
    E._YSOSERIAL_PROBED = True
    E._YSOSERIAL_CACHE[:] = [
        (YSO_PAYLOAD, "ysoserial.net TextFormattingRunProperties (BinaryFormatter)")
    ]

    async def fake_async_get(target, session=None, timeout=None, **kwargs):
        return (200, "<html><body>welcome</body></html>", {})

    sent = []

    async def fake_safe_request(url, session, method="GET", timeout=None, **kwargs):
        sent.append(url)
        return (500, "System.Runtime.Serialization.SerializationException: boom", {})

    monkeypatch.setattr(mod, "async_get", fake_async_get)
    monkeypatch.setattr(scanner, "safe_request", fake_safe_request)
    findings = asyncio.run(E.scan("http://127.0.0.1:8080/api/import?data=x", None))
    assert any("ysoserial.net" in str(f.get("type")) for f in findings), findings
    assert any("AAEAAAD" in str(u) for u in sent)
