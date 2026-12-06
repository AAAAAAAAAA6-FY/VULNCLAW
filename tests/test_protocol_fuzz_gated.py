# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.
"""UNKNOWN_VULN_DETECTION.md 阶段 D 转正前置夹具：protocol_fuzz（guarded 类）闸门验证。

判据（docs/design/UNKNOWN_VULN_DETECTION.md:185-194 / :285）：
  * 显式启用 + 白名单 + 预算 ⇒ 真发请求，未知/异常结果必须携带原始字节与差异标注后再输出；
  * 不启用 ⇒ 引擎完全惰性（零流量、零连接）；
  * danger="guarded" 默认关语义零改动（本文件直接钉死常量，防回归）。

夹具：进程内 TCP 回显服务（threading + 127.0.0.1 临时端口），计数收到的字节数 /
报文数 / 连接数；无外网、无根目录新文件。引擎内置协议全为 UDP ⇒ 测试侧注入
自定义 TCP ProtocolSpec（monkeypatch _PROTOCOLS，不触碰引擎源码）。
本机 boofuzz 缺席 ⇒ 引擎按其降级契约走 stdlib socket 直发路径，降级可见性留痕
（warning）本身即断言对象之一——这是在验证闸门逻辑，不是假绿。
"""
from __future__ import annotations

import hashlib
import logging
import socket
import threading

import pytest

import vulnclaw.core.coverage as coverage_mod
from vulnclaw.engines import get_engine_class
from vulnclaw.engines import protocol_fuzz_engine as pfe
from vulnclaw.engines.protocol_fuzz_engine import (
    Field,
    ProtocolSpec,
    _baseline_case,
    _expand_cases,
)

HOST = "127.0.0.1"


class _TcpEchoFixture:
    """进程内 TCP 服务（127.0.0.1 临时端口）。

    mode:
      * "echo"          —— 收到什么回什么（正常对端）；
      * "baseline_only" —— 只回显基线报文，其余静默丢弃（制造 no_response 差异）；
      * "drop"          —— 全部丢弃（制造基线即无响应 ⇒ 不发畸形包的守卫路径）。
    计数器：bytes_rx（收到的字节数）/ packets（收到报文的次数）/ connections（连接数）。
    """

    def __init__(self, mode: str = "echo", baseline: bytes = b"") -> None:
        self.mode = mode
        self.baseline = baseline
        self.bytes_rx = 0
        self.packets = 0
        self.connections = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((HOST, 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            try:
                self._handle(conn)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        while not self._stop.is_set():
            try:
                data = conn.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data:
                return
            self.bytes_rx += len(data)
            self.packets += 1
            if self.mode == "echo":
                conn.sendall(data)
            elif self.mode == "baseline_only" and data == self.baseline:
                conn.sendall(data)
            # "drop" / baseline_only 的非基线报文：静默丢弃

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3)


@pytest.fixture()
def tcp_server():
    """可多次启动的进程内 TCP 夹具工厂；用例结束统一回收。"""
    started = []

    def _start(mode: str = "echo", baseline: bytes = b"") -> _TcpEchoFixture:
        srv = _TcpEchoFixture(mode=mode, baseline=baseline)
        started.append(srv)
        return srv

    yield _start
    for srv in started:
        srv.stop()


@pytest.fixture()
def tcp_spec(monkeypatch):
    """注入测试专用 TCP 协议规格（monkeypatch，退出自动还原；引擎源码零改动）。"""
    def _fields():
        return [
            Field("probe.magic", b"VC", "bytes", (bytes([0]),)),
            Field("probe.len", bytes([0, 4]), "u16",
                  (bytes([0, 0]), bytes([255, 255])),
            ),
            Field("probe.body", b"ping", "text"),
        ]

    spec = ProtocolSpec(
        "fuzztcp", "阶段D夹具：TCP 回显探针", 9, "tcp", ("fuzztcp",), _fields
    )
    monkeypatch.setitem(pfe._PROTOCOLS, spec.name, spec)
    return spec


@pytest.fixture()
def fresh_ledger(monkeypatch):
    """覆盖率账本是进程级单例 ⇒ 用例前重置，账本断言只看见本用例的留痕。"""
    monkeypatch.setattr(coverage_mod, "_LEDGER", None)


def _corpus(spec):
    """(基线报文字节, 全部变异用例)。与引擎同源函数，保证预期与实际逐字节可对账。"""
    baseline = _baseline_case(spec, HOST, 9)
    return baseline.data, _expand_cases(spec, HOST, 9)


async def _run_scan(spec, srv, **overrides):
    eng = pfe.ProtocolFuzzEngine()
    kwargs = {
        "fuzz_enabled": True,
        "fuzz_allowlist": [HOST],
        "fuzz_protocols": [spec.name],
        "fuzz_timeout": 0.8,
    }
    kwargs.update(overrides)
    return await eng.scan(f"{HOST}:{srv.port}", None, **kwargs)


# ---------------------------------------------------------------------------
# ① 默认关 = 引擎惰性，零流量
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_default_off_completely_inert(tcp_server, tcp_spec, caplog):
    """不带任何开关 kwargs ⇒ 立即返回 []，夹具 0 字节 0 连接，且 warning 留痕。"""
    srv = tcp_server()
    caplog.set_level(logging.INFO)
    eng = pfe.ProtocolFuzzEngine()
    findings = await eng.scan(f"{HOST}:{srv.port}", None)
    assert findings == []
    assert srv.bytes_rx == 0, "默认关时引擎发出了字节 ⇒ 默认关语义被破坏"
    assert srv.packets == 0
    assert srv.connections == 0
    assert "未显式开启" in caplog.text
    assert "未执行" in caplog.text
    # 红线钉死：默认关常量本身不得被改
    assert pfe.FUZZ_DEFAULT_ENABLED is False
    assert pfe.DEFAULT_FUZZ_ALLOWLIST == ()


# ---------------------------------------------------------------------------
# ①b 负控制：击穿闸门①（默认改 True）而闸门②仍在 ⇒ 依然零发包
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_default_on_without_allowlist_still_refuses(
    tcp_server, tcp_spec, fresh_ledger, caplog, monkeypatch
):
    """复刻模块 docstring 第 0 节承诺：只把开关改 True 而忘配白名单 ⇒ 结果仍是拒绝。"""
    monkeypatch.setattr(pfe, "FUZZ_DEFAULT_ENABLED", True)  # 测试侧击穿闸门①
    srv = tcp_server()
    caplog.set_level(logging.INFO)
    eng = pfe.ProtocolFuzzEngine()
    findings = await eng.scan(f"{HOST}:{srv.port}", None)
    assert findings == []
    assert srv.bytes_rx == 0
    assert "refusing" in caplog.text and "白名单" in caplog.text
    rows = coverage_mod.get_coverage_ledger()._rows
    assert any(
        r["engine"] == "protocol_fuzz" and r["status"] == "blocked" for r in rows
    ), "闸门②拒绝必须落覆盖率账本留痕"


# ---------------------------------------------------------------------------
# ② 显式启用 + 白名单命中 ⇒ 真发送，夹具计数 > 0；降级路径可见性留痕
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_enabled_allowlist_hit_really_sends(tcp_server, tcp_spec, caplog):
    srv = tcp_server("echo")
    caplog.set_level(logging.INFO)
    findings = await _run_scan(tcp_spec, srv)
    baseline, cases = _corpus(tcp_spec)
    # TCP 流传输边界：零长载荷（整包变异 truncate_to_0）不产生任何线上字节，
    # 引擎按差分契约把「线上无回包」落成 no_response 观察产物——这正是
    # 「未知/异常结果必须携带原始字节后再输出」判据在零长载荷上的形态。
    on_wire = [c for c in cases if c.data]
    expected = len(baseline) + sum(len(c.data) for c in on_wire)
    assert srv.connections >= 1
    assert srv.bytes_rx == expected > 0, "启用+白名单命中必须真发送（逐字节对账）"
    assert srv.packets == 1 + len(on_wire), "请求-响应严格串行 ⇒ 逐条对账"
    assert len(findings) == 1, "唯一 finding 必须是 TCP 零长载荷边界例"
    f0 = findings[0]
    assert f0["fuzz_field"] == "<whole_message>"
    assert f0["fuzz_mutation"] == "truncate_to_0"
    assert f0["fuzz_outcome"] == "no_response"
    assert f0["severity"] == "Low" and f0["confidence"] == "Low"
    # 零长载荷同样必须携带原始字节（空）+ 差异标注后再输出
    assert f0["fuzz_payload_len"] == 0
    assert f0["fuzz_payload_preview"] == ""
    assert f0["fuzz_payload_sha1"] == hashlib.sha1(b"").hexdigest()[:16]
    assert "无响应不等于已确认漏洞" in f0["evidence"]
    if pfe._load_boofuzz()[0] is None:
        # boofuzz 缺席 ⇒ 引擎降级 stdlib socket 直发，降级必须可见留痕（契约）
        assert "降级 stdlib socket" in caplog.text
        assert "不伪造源地址" in caplog.text


# ---------------------------------------------------------------------------
# ③ 原始字节与差异标注落在 finding（raw bytes / preview 字段）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_finding_carries_raw_bytes_and_diff_annotation(tcp_server, tcp_spec):
    """基线回显、畸形报文被丢弃 ⇒ no_response finding 必须携带原始字节+差异标注。"""
    baseline, _ = _corpus(tcp_spec)
    srv = tcp_server("baseline_only", baseline=baseline)
    findings = await _run_scan(tcp_spec, srv, max_requests=2, fuzz_timeout=0.6)
    _, cases = _corpus(tcp_spec)
    assert len(findings) == 2, f"预算内 2 条畸形都应产生观察产物，实际 {len(findings)}"
    for finding, case in zip(findings, cases[:2]):
        assert finding["fuzz_outcome"] == "no_response"
        assert finding["type"] == "protocol_fuzz_no_response"
        # 差异标注：字段路径 + 变异标签
        assert finding["fuzz_field"] == case.field
        assert finding["fuzz_mutation"] == case.mutation
        # 原始字节：sha1 + hex 预览（载荷 < 64B ⇒ 预览即全量原文）
        assert finding["fuzz_payload_sha1"] == hashlib.sha1(case.data).hexdigest()[:16]
        assert finding["fuzz_payload_len"] == len(case.data)
        raw = bytes.fromhex(finding["fuzz_payload_preview"])
        assert raw == case.data, "fuzz_payload_preview 必须还原出原始字节"
        assert "前缀=" in finding["evidence"] and case.data.hex() in finding["evidence"]
        assert "无响应不等于已确认漏洞" in finding["evidence"]
    # 基线确实被回显过 ⇒ 差分前提成立
    assert srv.bytes_rx == len(baseline) + sum(len(c.data) for c in cases[:2])


# ---------------------------------------------------------------------------
# ④ 预算上限 budget=N ⇒ 实际发送 ≤ N
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_budget_caps_actual_sends(tcp_server, tcp_spec, caplog):
    srv = tcp_server("echo")
    caplog.set_level(logging.INFO)
    findings = await _run_scan(tcp_spec, srv, max_requests=3)
    baseline, cases = _corpus(tcp_spec)
    assert len(cases) > 3, "语料必须大于预算才能验证截断"
    expected = len(baseline) + sum(len(c.data) for c in cases[:3])
    assert srv.bytes_rx == expected, "实际发送字节数必须等于 基线+前3条 ⇒ 预算闸门生效"
    assert srv.packets == 4
    assert findings == []
    assert "只发前 3 条" in caplog.text and "部分覆盖" in caplog.text
    # 干净跑措辞契约（「跑了没问题」与「没跑」必须是两句话）——本用例 findings==[]，
    # 引擎走「未观察到异常响应」分支：
    assert "未观察到异常响应" in caplog.text
    assert "不是" in caplog.text  # 不是「该协议无漏洞」


# ---------------------------------------------------------------------------
# ⑤ 白名单外目标 ⇒ 0 发送 + 可见降级留痕（账本 blocked）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_allowlist_miss_zero_sends_with_trail(
    tcp_server, tcp_spec, fresh_ledger, caplog
):
    srv = tcp_server()
    caplog.set_level(logging.INFO)
    findings = await _run_scan(tcp_spec, srv, fuzz_allowlist=["example.com"])
    assert findings == []
    assert srv.bytes_rx == 0 and srv.connections == 0, "白名单外一个字节都不能发"
    assert "不在显式白名单" in caplog.text and "未执行" in caplog.text
    rows = coverage_mod.get_coverage_ledger()._rows
    assert any(
        r["engine"] == "protocol_fuzz"
        and r["status"] == "blocked"
        and "not in explicit allowlist" in r["reason"]
        for r in rows
    ), "白名单拒绝必须落覆盖率账本（可见降级留痕）"


# ---------------------------------------------------------------------------
# ⑥ danger="guarded" 判定浮现（注册表 + 类属性 + 红线常量）
# ---------------------------------------------------------------------------
def test_danger_guarded_surfaced_and_semantics_untouched():
    cls = get_engine_class("protocol_fuzz")
    assert cls is pfe.ProtocolFuzzEngine, "引擎必须注册在 ENGINE_REGISTRY"
    assert cls.danger == "guarded", "guarded 判定必须从类属性浮现"
    assert cls.name == "protocol_fuzz"
    assert cls.requires_artifact is False
    # 红线：默认关语义零改动
    assert pfe.FUZZ_DEFAULT_ENABLED is False
    assert pfe.DEFAULT_FUZZ_ALLOWLIST == ()
    assert pfe.MAX_REQUESTS == 200
    assert pfe.MAX_REQUESTS_HARD_CAP == 500


# ---------------------------------------------------------------------------
# ⑦ 夹具正常回显边界例：跑通且干净完成（跑了没问题的措辞留痕）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_echo_boundary_clean_run(tcp_server, tcp_spec, caplog):
    srv = tcp_server("echo")
    caplog.set_level(logging.INFO)
    findings = await _run_scan(tcp_spec, srv)
    baseline, cases = _corpus(tcp_spec)
    on_wire = [c for c in cases if c.data]
    assert srv.bytes_rx == len(baseline) + sum(len(c.data) for c in on_wire) > 0
    assert srv.packets == 1 + len(on_wire)
    # 全部非空报文逐字节回显 ⇒ 唯一观察产物是 TCP 零长载荷边界（truncate_to_0），
    # 且它必须携带原始字节与差异标注——回显边界与判据同时验证。
    assert [f["fuzz_mutation"] for f in findings] == ["truncate_to_0"]
    for f in findings:
        assert f["fuzz_outcome"] == "no_response"
        assert f["fuzz_payload_len"] == 0 and f["fuzz_payload_preview"] == ""
        assert "无响应不等于已确认漏洞" in f["evidence"]
    assert "已完成" in caplog.text
    # 账目口径钉死（两个口径分开对账）：引擎日志的「实际发出 N 个」= 交给
    # socket 的条数（budget.commit 语义，sendall(b'') 也是一次发送尝试）= 全部
    # 变异用例数；线上字节数 = 非空报文（零长载荷不产生线上字节），上面已逐字节对账。
    assert f"实际发出 {len(cases)} 个畸形请求" in caplog.text
    # 观察到异常分支措辞契约：异常响应不等于已确认漏洞，每条都需人工复核
    assert "观察到 1 条异常" in caplog.text
    assert "每条都需人工复核" in caplog.text
    assert "异常响应" in caplog.text and "已确认漏洞" in caplog.text
    # 引擎措辞为「异常响应**不等于**已确认漏洞」，子串按语义两段匹配


# ---------------------------------------------------------------------------
# ⑦b 边界：基线无响应 ⇒ 不发任何畸形包（差分判据第一步守卫）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_baseline_unreachable_zero_malformed(tcp_server, tcp_spec, caplog):
    srv = tcp_server("drop")
    caplog.set_level(logging.INFO)
    findings = await _run_scan(tcp_spec, srv, fuzz_timeout=0.6)
    baseline, _ = _corpus(tcp_spec)
    assert findings == []
    assert srv.packets == 1, "基线无响应时只允许发基线这一条"
    assert srv.bytes_rx == len(baseline), "基线无响应 ⇒ 0 个畸形请求发出"
    assert "基线" in caplog.text and "未执行" in caplog.text
