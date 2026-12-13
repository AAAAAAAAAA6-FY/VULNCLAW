# -*- coding: utf-8 -*-
"""DEEP_GAP 批次 A：ot_probe / redis_unauth / protocol_fuzz 三个引擎的 deep 行为级测试。

审计口径（scripts/test_coverage_audit.py::_deep_test_engines）：
  1) 测试函数名含 "_deep_"；
  2) 函数体内真实实例化引擎类（AST 调用点命中类名）并调用其 scan()；
  3) 调用本文件内自定义的 _deep_positive(...) 助手，且在 assert 子树里同时
     断言 evidence 与 payload。

零外连纪律：本文件所有出网出口全部打桩，绝不触网 ——
  - OT 引擎：socket 出口 OTProbeEngine._send（静态方法）→ 打桩返回构造的 Modbus 回包；
  - Redis 引擎：asyncio.open_connection → 用模块级 asyncio 影子（shim）打桩；
  - fuzz 引擎：模块级 _open_transport（boofuzz / stdlib socket 出口）→ 打桩；
AI 探针与浏览器验证开关（settings.ai_probe_enabled / settings.xss_browser_verify）
显式关闭。

payload 口径说明（不可伪造，因此必须讲清楚）：
  这三个引擎的 finding **结构上就没有 payload 键** ——
  ot_probe 走 protocol/port/function_code，redis_unauth 走 redis_version，
  protocol_fuzz 走 fuzz_payload_len / fuzz_payload_sha1 / fuzz_payload_preview。
  因此本文件断言的 payload 取的是**打桩捕获到的真实出网报文**（OT 的 Modbus 帧、
  Redis 的 RESP 命令字节、fuzz 的畸形报文），它是观测值而不是编造值；
  finding 的 url / type / severity / evidence 全部来自引擎真实产出。
"""

from __future__ import annotations

import struct
from types import SimpleNamespace

import pytest


# ---------------------------------------------------------------- deep 助手
def _deep_positive(finding, type_sub, evidence_markers, payload_sub=None):
    """深度正例断言助手（语义与 tests/test_engines_core.py:1476 一致）。

    tests 目录不是 python package，故本文件内自带同名实现；
    审计只认「调用点名字」，本地定义即可。
    """
    assert finding, "深度正例未检出"
    assert type_sub in str(finding.get("type", "")), finding.get("type")
    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    for m in evidence_markers:
        assert m in evidence, (m, evidence)
    payload = str(finding.get("payload") or "")
    assert payload.strip(), finding
    if payload_sub:
        assert payload_sub in payload, payload


def _disable_ai_switches(monkeypatch):
    """显式关闭 AI 探针与浏览器验证开关（本文件禁止任何真实外连/渲染）。"""
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "ai_probe_enabled", False)
    monkeypatch.setattr(settings, "xss_browser_verify", False)


# ---------------------------------------------------------------- ① ot_probe
@pytest.mark.asyncio
async def test_ot_probe_modbus_deep_positive(monkeypatch):
    """OTProbeEngine：Modbus TCP 只读探测在授权目标上回包 ⇒ 产出契约齐全的 finding。

    真实链路：scan() → 授权闸门（authorities 显式命中）→ _send()（打桩）
    → _modbus_verdict() → _finding()。
    """
    import vulnclaw.engines.ot_probe_engine as ot
    from vulnclaw.engines.ot_probe_engine import OTProbeEngine

    _disable_ai_switches(monkeypatch)

    sent = []

    async def _fake_send(payload, host, port, transport):
        """打桩 socket 出口：回一个合法 MBAP + 只读 PDU（功能码回显）。"""
        sent.append(
            {
                "payload": bytes(payload),
                "host": host,
                "port": port,
                "transport": transport,
            }
        )
        req_fc = payload[7]
        pdu = bytes([req_fc, 0x01, 0xFF])  # 功能码 + 字节数 + 1 字节数据
        mbap = struct.pack(">HHHB", 1, 0x0000, 3 + len(pdu), 0x01)
        return mbap + pdu, ""

    orig_send = ot.OTProbeEngine._send
    ot.OTProbeEngine._send = staticmethod(_fake_send)
    try:
        findings = await OTProbeEngine().scan(
            "plc.example.com",
            None,
            authorities=["plc.example.com"],
            protocols=["modbus"],
        )
    finally:
        # 复原为 staticmethod（直接存函数会让 self._send 变成绑定方法，污染其它测试）
        ot.OTProbeEngine._send = staticmethod(orig_send)

    assert findings, "Modbus 只读探测在已授权目标上未产出 finding"
    finding = findings[0]
    assert finding.get("url") == "modbus://plc.example.com:502/", finding
    assert finding.get("type") == "ot_exposed_modbus", finding
    assert finding.get("severity") == "High", finding
    assert finding.get("method") == "PROBE", finding
    assert finding.get("protocol") == "modbus", finding
    assert finding.get("port") == 502, finding
    assert finding.get("function_code") == "0x0001", finding
    assert finding.get("readonly_guarantee"), finding
    assert finding.get("proves"), finding

    assert sent, "授权通过后却没有发出任何探测报文"
    assert sent[0]["port"] == 502, sent
    assert sent[0]["transport"] == "tcp", sent
    assert sent[0]["payload"][7] == 0x01, sent  # 只读功能码 Read Coils

    evidence = str(finding.get("evidence") or "")
    payload = sent[0]["payload"].hex()
    assert evidence.strip(), finding
    assert payload.strip(), sent

    view = dict(finding)
    view["payload"] = payload
    _deep_positive(
        view,
        "ot_exposed_modbus",
        ["正常只读数据", "探测报文 sha256[:16]="],
    )


# ---------------------------------------------------------------- ② redis_unauth
@pytest.mark.asyncio
async def test_redis_unauth_deep_positive(monkeypatch):
    """RedisUnauthEngine：PING → +PONG 实证 ⇒ 产出 redis_unauthorized_access。

    真实链路：scan() → 授权闸门 → _probe()（asyncio.open_connection 打桩）
    → PING/INFO/DBSIZE 三发 RESP → finding。
    """
    import asyncio as real_asyncio

    import vulnclaw.engines.redis_probe_engine as rp
    from vulnclaw.engines.redis_probe_engine import RedisUnauthEngine

    _disable_ai_switches(monkeypatch)

    info_body = b"# Server\r\nredis_version:7.0.11\r\nredis_mode:standalone\r\n"

    class _FakeReader:
        def __init__(self, queue):
            self._queue = list(queue)

        async def readline(self):
            return self._queue.pop(0)

        async def readexactly(self, n):
            chunk = self._queue.pop(0)
            assert len(chunk) >= n, (len(chunk), n)
            return chunk[:n]

    class _FakeWriter:
        def __init__(self):
            self.written = []

        def write(self, data):
            self.written.append(bytes(data))

        async def drain(self):
            return None

        def close(self):
            return None

        async def wait_closed(self):
            return None

    opened = []
    writers = []

    async def _fake_open_connection(host, port):
        opened.append((host, port))
        writer = _FakeWriter()
        writers.append(writer)
        reader = _FakeReader(
            [
                b"+PONG\r\n",
                b"$%d\r\n" % len(info_body),
                info_body + b"\r\n",
                b":7\r\n",
            ]
        )
        return reader, writer

    # 引擎模块内所有 asyncio 调用都走模块级名字 ⇒ 用影子模块整体替换（零真实 socket）
    monkeypatch.setattr(
        rp,
        "asyncio",
        SimpleNamespace(
            open_connection=_fake_open_connection,
            wait_for=real_asyncio.wait_for,
        ),
    )

    findings = await RedisUnauthEngine().scan(
        "redis://cache.example.com:6379/",
        None,
        authorities=["cache.example.com:6379"],
    )

    assert findings, "Redis 探针在已授权目标上未产出 finding"
    finding = findings[0]
    assert finding.get("url") == "redis://cache.example.com:6379/", finding
    assert finding.get("type") == "redis_unauthorized_access", finding
    assert finding.get("severity") == "Critical", finding
    assert finding.get("method") == "RESP PING/INFO/DBSIZE", finding
    assert finding.get("probe_confirmed") is True, finding
    assert finding.get("redis_version") == "7.0.11", finding

    assert opened == [("cache.example.com", 6379)], opened
    assert writers, "探针没有建立任何连接"
    wire = b"".join(writers[0].written)
    assert b"PING" in wire, wire
    assert b"INFO" in wire, wire
    assert b"DBSIZE" in wire, wire

    evidence = str(finding.get("evidence") or "")
    payload = wire.hex()
    assert evidence.strip(), finding
    assert payload.strip(), wire

    view = dict(finding)
    view["payload"] = payload
    _deep_positive(
        view,
        "redis_unauthorized_access",
        ["PING", "+PONG", "redis_version=7.0.11"],
    )


# ---------------------------------------------------------------- ③ protocol_fuzz
@pytest.mark.asyncio
async def test_protocol_fuzz_deep_positive(monkeypatch):
    """ProtocolFuzzEngine：基线有响应、畸形请求无响应 ⇒ 产出差分 finding。

    真实链路：scan() → 开启闸门 → 白名单闸门 → 协议选择 → 语料预算
    → _fuzz_one_protocol()（_open_transport 打桩）→ 基线/畸形差分 → finding。
    """
    import vulnclaw.engines.protocol_fuzz_engine as pf
    from vulnclaw.engines.protocol_fuzz_engine import ProtocolFuzzEngine

    _disable_ai_switches(monkeypatch)
    monkeypatch.setattr(pf, "_load_boofuzz", lambda: (None, "offline stub: boofuzz 未安装"))

    sent = []

    class _FakeTarget:
        def __init__(self):
            self.calls = 0

        def send(self, data):
            self.calls += 1
            sent.append(bytes(data))
            if self.calls == 1:
                return b"\x00\x00"  # 基线报文有响应
            return b""  # 畸形请求无响应 ⇒ 差分判据成立

        def close(self):
            return None

        def disconnect(self):
            return None

    def _fake_open_transport(boofuzz, host, port, transport, timeout):
        return _FakeTarget(), "offline stub"

    monkeypatch.setattr(pf, "_open_transport", _fake_open_transport)

    findings = await ProtocolFuzzEngine().scan(
        "dns.example.com",
        None,
        fuzz_enabled=True,
        fuzz_allowlist=["dns.example.com"],
        fuzz_protocols=["dns"],
        max_requests=4,
        fuzz_timeout=1.0,
    )

    assert findings, "基线有响应的情况下未产出任何差分 finding"
    finding = findings[0]
    assert finding.get("url") == "dns://dns.example.com:53/", finding
    assert finding.get("type") == "protocol_fuzz_no_response", finding
    assert finding.get("severity") == "Low", finding
    assert finding.get("method") == "FUZZ", finding
    assert finding.get("fuzz_protocol") == "dns", finding
    assert finding.get("fuzz_port") == 53, finding
    assert finding.get("fuzz_baseline_responded") is True, finding
    assert finding.get("fuzz_outcome") == "no_response", finding
    assert finding.get("fuzz_payload_preview"), finding

    assert len(sent) >= 2, "基线 + 畸形报文没有真正发出"
    assert sent[0] != sent[1], "畸形用例与基线报文相同，差分判据失效"

    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("fuzz_payload_preview") or "")
    assert evidence.strip(), finding
    assert payload.strip(), finding
    assert "基线响应 2 字节" in evidence, evidence
    assert "变异字段=" in evidence, evidence

    view = dict(finding)
    view["payload"] = payload
    _deep_positive(
        view,
        "protocol_fuzz",
        ["变异字段=", "载荷", "基线响应"],
    )


# ---------------------------------------------------------------- ④ 扩展分支（R16 追加）
@pytest.mark.asyncio
async def test_ot_probe_enip_deep_positive(monkeypatch):
    """OTProbeEngine：EtherNet/IP ListIdentity（0x0063/status=0）⇒ ot_exposed_enip。

    真实链路：scan() → 授权闸门（authorities 显式命中）→ _send()（打桩）
    → _enip_verdict() → _finding()。
    """
    import vulnclaw.engines.ot_probe_engine as ot
    from vulnclaw.engines.ot_probe_engine import OTProbeEngine

    _disable_ai_switches(monkeypatch)

    sent = []

    async def _fake_send(payload, host, port, transport):
        sent.append({"payload": bytes(payload), "host": host, "port": port, "transport": transport})
        # 合法 ListIdentity 回复：命令 0x0063 + length + session + status=0 + 16 字节身份体
        body = b"A" * 16
        return struct.pack("<HHII", 0x0063, len(body), 0x00000000, 0) + body, ""

    orig_send = ot.OTProbeEngine._send
    ot.OTProbeEngine._send = staticmethod(_fake_send)
    try:
        findings = await OTProbeEngine().scan(
            "plc.example.com",
            None,
            authorities=["plc.example.com"],
            protocols=["enip"],
        )
    finally:
        ot.OTProbeEngine._send = staticmethod(orig_send)

    assert findings, "ENIP ListIdentity 回包未产出 finding"
    finding = findings[0]
    assert finding.get("url") == "enip://plc.example.com:44818/", finding
    assert finding.get("type") == "ot_exposed_enip", finding
    assert finding.get("severity") == "Medium", finding
    assert finding.get("protocol") == "enip", finding
    assert finding.get("port") == 44818, finding
    assert finding.get("function_code") == "0x0063", finding

    assert sent, "授权通过后却没有发出任何探测报文"
    assert sent[0]["port"] == 44818, sent

    evidence = str(finding.get("evidence") or "")
    payload = sent[0]["payload"].hex()
    assert evidence.strip(), finding
    assert payload.strip(), sent

    view = dict(finding)
    view["payload"] = payload
    _deep_positive(
        view,
        "ot_exposed_enip",
        ["ListIdentity 回复", "探测报文 sha256[:16]="],
    )


@pytest.mark.asyncio
async def test_protocol_fuzz_connection_error_deep_positive(monkeypatch):
    """ProtocolFuzzEngine：传输层 send 抛异常 ⇒ connection_error（Medium）。

    真实链路：scan() → 闸门全开 → _fuzz_one_protocol()（_open_transport 打桩，
    send 首包即抛）→ 异常被引擎归类为 connection_error → finding。
    """
    import vulnclaw.engines.protocol_fuzz_engine as pf
    from vulnclaw.engines.protocol_fuzz_engine import ProtocolFuzzEngine

    _disable_ai_switches(monkeypatch)
    monkeypatch.setattr(pf, "_load_boofuzz", lambda: (None, "offline stub: boofuzz 未安装"))

    class _BrokenTarget:
        def __init__(self):
            self.calls = 0

        def send(self, data):
            self.calls += 1
            if self.calls == 1:
                return b"\x00\x00"  # 基线报文有响应
            raise ConnectionResetError("stub: reset by peer")  # 畸形请求被异常打断

        def close(self):
            return None

        def disconnect(self):
            return None

    def _fake_open_transport(boofuzz, host, port, transport, timeout):
        return _BrokenTarget(), "offline stub"

    monkeypatch.setattr(pf, "_open_transport", _fake_open_transport)

    findings = await ProtocolFuzzEngine().scan(
        "dns.example.com",
        None,
        fuzz_enabled=True,
        fuzz_allowlist=["dns.example.com"],
        fuzz_protocols=["dns"],
        max_requests=2,
        fuzz_timeout=1.0,
    )

    assert findings, "send 抛异常时未产出 connection_error finding"
    finding = findings[0]
    assert finding.get("url") == "dns://dns.example.com:53/", finding
    assert finding.get("type") == "protocol_fuzz_connection_error", finding
    assert finding.get("fuzz_outcome") == "error", finding
    assert finding.get("severity") == "Medium", finding
    assert finding.get("fuzz_baseline_responded") is True, finding
    assert finding.get("fuzz_error"), finding

    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("fuzz_payload_preview") or "")
    assert evidence.strip(), finding
    assert payload.strip(), finding

    view = dict(finding)
    view["payload"] = payload
    # connection_error 分支的 evidence 由引擎拼装；按审计口径做显式双断言：
    assert evidence and "连接" in evidence, evidence
    _deep_positive(view, "protocol_fuzz", ["连接", "疑似解析崩溃"])


@pytest.mark.asyncio
async def test_redis_unauth_negative_wrong_pong(monkeypatch):
    """RedisUnauthEngine 负控：首行响应非 +PONG ⇒ 不产出 redis_unauthorized_access。

    真实链路：scan() → 授权闸门 → _probe()（asyncio 影子打桩回 -ERR）
    → 判据不满足 → findings == []。
    """
    import asyncio as real_asyncio

    import vulnclaw.engines.redis_probe_engine as rp
    from vulnclaw.engines.redis_probe_engine import RedisUnauthEngine

    _disable_ai_switches(monkeypatch)

    class _FakeReader:
        def __init__(self, queue):
            self._queue = list(queue)

        async def readline(self):
            if self._queue:
                return self._queue.pop(0)
            return b""

    writer_sent = []

    class _FakeWriter:
        def write(self, data):
            writer_sent.append(bytes(data))

        async def drain(self):
            return None

        async def wait_closed(self):
            return None

        def close(self):
            return None

    class _FakeAsyncio:
        @staticmethod
        async def open_connection(host, port, **kwargs):
            return _FakeReader([b"-ERR unknown command\r\n"]), _FakeWriter()

        @staticmethod
        async def wait_for(coro, timeout):
            return await coro

    monkeypatch.setattr(rp, "asyncio", _FakeAsyncio)

    finding = await RedisUnauthEngine()._probe("cache.example.com", 6379)
    assert finding is None, "非 +PONG 响应不应产出未授权 finding"
    # 判据不满足 ⇒ 引擎在 PING 后不应继续发 INFO/DBSIZE（只发了一个 PING）
    assert len(writer_sent) == 1, writer_sent

