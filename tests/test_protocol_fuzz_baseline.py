# -*- coding: utf-8 -*-
"""protocol_fuzz 基线实跑验收（2026-11-24 原始清单 #5 收口）。

端点：本地 UDP socket 直连 127.0.0.1:8053——共享 lab 的 `_start_udp_dns_fixture`
（合法 DNS 查询 → 合法 A 记录应答；非 DNS 载荷 → 原样回显）。共享 lab 不在场时，
本测试在临时端口起**同语义**应答器自闭环；不依赖 lab 存活，也绝不重启 lab。

验收口径（与 scripts/engine_baseline.py 的 protocol_fuzz lane 对齐）：
* TP≥1：开闸（scan kwargs 显式 fuzz_enabled + 白名单）后，差分判据至少产出 1 条
  finding——本靶点的确定性触发面：整包截断为 0 字节 ⇒ 应答器回 0 字节数据报 ⇒
  基线有响应、本例无响应 ⇒ protocol_fuzz_no_response；
* FP=0：全部 finding 都落在该协议端点（dns://host:port/）；且三闸默认关 / 空白名单 /
  目标不在白名单（无回环豁免）恒 0 产出；基线无响应的死端口 0 发包 0 产出。
"""
from __future__ import annotations

import asyncio
import socket
import threading

from vulnclaw.engines.protocol_fuzz_engine import ProtocolFuzzEngine

LAB_UDP_DNS = ("127.0.0.1", 8053)
# 合法 A 查询探针：id=0x1234 flags=0x0100 qd=1，www.example.com A IN
_DNS_PROBE = (
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
)


def _serve_udp_dns(sock, stop):
    """与 scripts/local_lab.py::_start_udp_dns_fixture 同语义的应答循环。"""
    sock.settimeout(0.2)
    while not stop.is_set():
        try:
            data, addr = sock.recvfrom(2048)
        except OSError:
            continue
        reply = None
        if len(data) >= 17 and data[4:6] == bytes([0, 1]):
            end = data.find(bytes([0]), 12)
            if 12 < end < len(data) - 4:
                qname = data[12:end + 1]
                hdr = bytes([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
                ans = bytes([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2])
                reply = data[0:2] + hdr + qname + bytes([0, 1, 0, 1]) + ans
        if reply is None:
            reply = data
        try:
            sock.sendto(reply, addr)
        except OSError:
            pass


def _endpoint_semantics_ok(host, port):
    """探测在场端点是否为预期的 DNS/回显双语义应答器（不盲信端口占用者）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    try:
        s.sendto(_DNS_PROBE, (host, port))
        dns_reply = s.recv(512)
        s.sendto(b"\xff" * 12, (host, port))
        echo_reply = s.recv(512)
    except OSError:
        return False
    finally:
        s.close()
    return len(dns_reply) >= 17 and dns_reply[2:4] == b"\x81\x80" and echo_reply == b"\xff" * 12


def _dead_udp_port():
    """取一个本进程刚释放的回环 UDP 端口（基线无响应 ⇒ 引擎必须 0 发包收尾）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _DnsEndpoint:
    """优先复用共享 lab 的 8053 应答器；不在场则起本地同语义应答器自闭环。"""

    def __init__(self):
        self.host = ""
        self.port = 0
        self.reused_lab = False
        self._sock = None
        self._stop = threading.Event()
        self._thread = None

    def __enter__(self):
        if _endpoint_semantics_ok(*LAB_UDP_DNS):
            self.host, self.port = LAB_UDP_DNS
            self.reused_lab = True
            return self
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(LAB_UDP_DNS)
            host, port = LAB_UDP_DNS
        except OSError:
            sock.close()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            host, port = sock.getsockname()
        self._sock = sock
        self.host, self.port = host, port
        self._thread = threading.Thread(target=_serve_udp_dns, args=(sock, self._stop), daemon=True)
        self._thread.start()
        assert _endpoint_semantics_ok(host, port), "本地应答器未按 DNS/回显双语义工作"
        return self

    def __exit__(self, *exc):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._sock is not None:
            self._sock.close()

    @property
    def target(self):
        # 裸 host:port：引擎把无 scheme 端点视为协议端点并沿用其显式端口。
        # （udp:// 不在 dns spec.schemes，会回落默认 53 端口——绝不能那样写。）
        return f"{self.host}:{self.port}"


def _scan(target, **kwargs):
    return asyncio.run(ProtocolFuzzEngine().scan(target, None, **kwargs))


def test_protocol_fuzz_real_run_tp_and_no_fp():
    """实跑：开闸后 TP≥1，且全部 finding 都落在协议端点上（FP=0）。"""
    with _DnsEndpoint() as ep:
        findings = _scan(
            ep.target,
            fuzz_enabled=True,
            fuzz_allowlist=("127.0.0.1",),
            fuzz_protocols=("dns",),
            fuzz_timeout=2.0,
        )
    assert isinstance(findings, list)
    assert len(findings) >= 1, (
        f"TP=0：差分判据零产出（端点 {ep.host}:{ep.port}，reused_lab={ep.reused_lab}）"
    )
    for f in findings:
        assert f.get("fuzz_protocol") == "dns"
        assert f.get("url") == f"dns://{ep.host}:{ep.port}/", f"finding 落点异常：{f.get('url')}"
        assert f.get("fuzz_outcome") in {"no_response", "error"}
        assert f.get("severity") in {"Low", "Medium"}
        assert f.get("fuzz_baseline_responded") is True, "差分前提（基线有响应）必须成立，否则判据是假的"
    kinds = sorted({str(f.get("type") or "") for f in findings})
    assert set(kinds) <= {"protocol_fuzz_no_response", "protocol_fuzz_connection_error"}, kinds
    # 本靶点的确定性触发面：整包截断为 0 字节 ⇒ 回 0 字节 ⇒ no_response
    assert "protocol_fuzz_no_response" in kinds, kinds


def test_protocol_fuzz_gates_closed_zero_findings():
    """FP 回归：默认三闸全关 / 空白名单 / 目标不在白名单 ⇒ 恒 0 发包 0 产出。"""
    with _DnsEndpoint() as ep:
        assert _scan(ep.target) == []
        assert _scan(ep.target, fuzz_enabled=True) == []
        assert _scan(
            ep.target,
            fuzz_enabled=True,
            fuzz_allowlist=("10.9.9.9",),  # 显式不含目标 ⇒ fail-closed（无回环豁免）
            fuzz_protocols=("dns",),
        ) == []


def test_protocol_fuzz_dead_endpoint_baseline_gate():
    """FP 回归：基线无响应（死端口）⇒ 不发畸形包、0 finding（「未执行 ≠ 没问题」口径）。"""
    findings = _scan(
        f"127.0.0.1:{_dead_udp_port()}",
        fuzz_enabled=True,
        fuzz_allowlist=("127.0.0.1",),
        fuzz_protocols=("dns",),
        fuzz_timeout=1.0,
    )
    assert findings == []