# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SSRF TOCTOU 收窄（外部评审缺口 ③）的守卫测试 —— 2026-10-16。

被测能力（`src/vulnclaw/core/http_client.py`）：
  · `check_ssrf` 在**判定放行之前**把该 host 的解析结果钉住（`_first_resolved`
    + `_first_resolved_ts`，受 `_SSRF_PIN_TTL_S`=30s / `_SSRF_PIN_MAX`=1024 条双上界约束）。
  · `verify_ssrf_resolution_pin` 在**真正发出请求之前**复解析一次，与钉住结果
    不一致 ⇒ 先落台账（`kind="ssrf"`）再抛 `SSRFGuardError`。

为什么需要：`check_ssrf` 的判定点与真正 connect 之间隔着一段距离，而 DNS 是
**连接时**才被重新解析的 ⇒"判定时解析到公网、连接时解析到私网"的经典 rebinding
窗口（TOCTOU）原实现不覆盖（原实现只比"同 host 两次判定"的解析结果）。

本文件把五条硬约束钉在**真跑**上（不是"函数返回了 True"这类静态口径）：
  1. 默认（`SSRF_GUARD=0`）⇒ 复解析逻辑**完全不执行**：计数口径是"整条
     `_http2_request` 出站收口跑完"的 `socket.getaddrinfo` 调用次数 = 0。
  2. `SSRF_GUARD=1` + 解析稳定 ⇒ 放行，且同一次请求内解析次数**上界 = 2**
     （判定 1 次 + 复解析 1 次；"不得把 DNS 变成每请求多次"的量化断言）。
  3. `SSRF_GUARD=1` + 判定时公网、发送前私网 ⇒ **拦下**且**未发出请求**。
  4. 拦下时台账必须有一行 `kind="ssrf"` / `verdict="denied"`（落 `tmp_path`）。
  5. 钉住表**有上界**：TTL 过期即失效 + 条目数超 `_SSRF_PIN_MAX` 按插入顺序淘汰
     最旧（两条都测，见文末 B 组；不是二选一，因为"上界"是两条独立闸）。

外加接线守卫（防"声明了没接"）：`verify_ssrf_resolution_pin(url)` 必须真的挂在
`_http2_request` 出站收口，顺序 kill → egress → ssrf → budget → 复解析 → 发送。

**不连公网**：全部 DNS 走 monkeypatch 的假 `socket.getaddrinfo`；全部出站走假
client（`_session_manager.get_client` 被替换），因此本文件零网络、零真实连接。
**不写默认台账**：`policy_ledger.ledger_path` 在每个用例里被指向 `tmp_path`
（默认 `_runtime_cache/audit/` 一行都不会被本文件写入）。
"""
import asyncio
import json
import socket
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnclaw.core import http_client as HC  # noqa: E402
from vulnclaw.core import policy_ledger as PL  # noqa: E402
from vulnclaw.core.settings import settings as _settings  # noqa: E402

HTTP_CLIENT_SRC = ROOT / "src" / "vulnclaw" / "core" / "http_client.py"

#: 两个固定 IP：前者公网、后者私网（10.0.0.0/8）—— "判定公网 → 连接私网"的最小 rebinding。
PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "10.0.0.5"

_needs_httpx = pytest.mark.skipif(
    not HC.HTTPX_AVAILABLE, reason="httpx 未安装 ⇒ HTTP/2 出站收口不可达（本组用例不适用）"
)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    """每个用例：默认配置 + 钉住表清空 + 台账落 tmp_path（零顺序依赖、零默认目录写入）。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "0")
    monkeypatch.setattr(_settings, "ssrf_allow_private", "")
    monkeypatch.setattr(_settings, "egress_allowlist", "")
    monkeypatch.setattr(_settings, "kill_switch_file", "")
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 0)
    monkeypatch.setattr(PL, "ledger_path", lambda path=None: tmp_path / "policy_ledger.jsonl")
    HC.reset_ssrf_pin_cache()
    yield
    HC.reset_ssrf_pin_cache()


def _resolver(monkeypatch, sequence):
    """把 `socket.getaddrinfo` 换成"按调用次序返回固定 IP"的假实现，并记录调用。

    sequence 用完后**重复最后一个 IP**（"解析稳定"场景就是单元素序列）。
    返回 calls（每次调用的 host 列表）—— 这是"复解析到底跑没跑"的唯一证据口径。
    """
    calls = []
    seq = list(sequence)

    def fake(host, port, *args, **kwargs):
        calls.append(host)
        idx = min(len(calls) - 1, len(seq) - 1)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (seq[idx], 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return calls


class _FakeResponse:
    status_code = 200
    content = b"ok"
    headers = {"Content-Length": "2"}


class _FakeClient:
    """只记录"真的发出去了哪些请求"，不发任何网络流量。"""

    def __init__(self):
        self.sent = []

    async def request(self, method, url, **kwargs):
        self.sent.append((method, url))
        return _FakeResponse()


def _wire_fake_client(monkeypatch):
    client = _FakeClient()

    async def fake_get_client(target=None):
        return client

    monkeypatch.setattr(HC._session_manager, "get_client", fake_get_client)
    return client


def _ledger_rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


# ============================================================
# A. 默认零行为变化（`SSRF_GUARD=0`）
# ============================================================

def test_default_off_verify_is_noop_without_any_dns(monkeypatch):
    """默认关闭 ⇒ 复解析函数第一行返回：零 DNS、零台账、不抛。"""
    calls = _resolver(monkeypatch, [PRIVATE_IP])
    HC.verify_ssrf_resolution_pin("http://rebind.test/a")   # 不抛即通过
    assert calls == [], "默认配置下复解析逻辑不得执行（零 DNS）"


@_needs_httpx
def test_default_off_chokepoint_never_resolves(monkeypatch):
    """默认关闭 ⇒ 整条 httpx 出站收口跑完**零 DNS**（不是"只调一次函数"的口径）。"""
    calls = _resolver(monkeypatch, [PUBLIC_IP])
    client = _wire_fake_client(monkeypatch)
    out = asyncio.run(HC._http2_request("GET", "http://rebind.test/a"))
    assert calls == [], "默认配置下出站收口不得发生任何 DNS 解析，实为 " + str(calls)
    assert out is not None and out[0] == 200
    assert client.sent == [("GET", "http://rebind.test/a")], "默认配置下请求必须照常发出"


# ============================================================
# B. 钉住表的**上界**（TTL + 条目数，两条都测）
# ============================================================

def test_pin_ttl_expiry_drops_the_pin_and_re_resolves(monkeypatch):
    """上界闸之一：**TTL 过期 ⇒ 钉住项失效**，下次判定重新解析并重钉。

    测的是"TTL 过期后重新解析"这一条（不是条目数那一条）。
    """
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    calls = _resolver(monkeypatch, [PUBLIC_IP])
    HC.check_ssrf("http://ttl.test/a")
    assert "ttl.test" in HC._first_resolved, "判定放行必须留下钉住项"

    monkeypatch.setattr(HC, "_SSRF_PIN_TTL_S", 0.05)
    time.sleep(0.06)   # time.sleep 保证**至少**睡满 ⇒ 必然超过 TTL（不靠时序运气）
    assert HC._pinned_ips("ttl.test") is None, "TTL 过期后不得再返回钉住项"
    assert "ttl.test" not in HC._first_resolved, "过期项必须被就地清除（表不残留）"
    assert "ttl.test" not in HC._first_resolved_ts, "时刻表必须同步清除"

    HC.check_ssrf("http://ttl.test/a")   # 过期 ⇒ 重新解析 + 重钉
    assert len(calls) == 2, "过期后必须重新解析（实为 " + str(calls) + "）"
    assert "ttl.test" in HC._first_resolved


def test_pin_table_entry_cap_evicts_oldest(monkeypatch):
    """上界闸之二：**条目数超 `_SSRF_PIN_MAX` ⇒ 按插入顺序淘汰最旧**（表不无限增长）。

    测的是"条目数不无限增长"这一条（与上一条 TTL 各自独立）。
    """
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    monkeypatch.setattr(HC, "_SSRF_PIN_MAX", 4)
    _resolver(monkeypatch, [PUBLIC_IP])
    for i in range(10):
        HC.check_ssrf("http://h" + str(i) + ".test/a")
    assert len(HC._first_resolved) == 4, "条目数必须被 `_SSRF_PIN_MAX` 夹住"
    assert len(HC._first_resolved_ts) == 4, "时刻表必须与内容表同步淘汰"
    assert list(HC._first_resolved) == ["h" + str(i) + ".test" for i in range(6, 10)], (
        "淘汰必须按**插入顺序**：保留最近 4 条，且顺序与插入顺序一致"
    )


# ============================================================
# C. 复解析校验（真跑）：放行 / 拦截 / 解析次数上界
# ============================================================

def test_verify_passes_when_resolution_is_stable(monkeypatch):
    """`SSRF_GUARD=1` + 解析稳定 ⇒ 放行。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    calls = _resolver(monkeypatch, [PUBLIC_IP])
    HC.check_ssrf("http://stable.test/a")
    HC.verify_ssrf_resolution_pin("http://stable.test/a")   # 不抛即通过
    assert len(calls) == 2, "判定 1 次 + 复解析 1 次，实为 " + str(calls)


def test_verify_blocks_when_resolution_changed(monkeypatch):
    """`SSRF_GUARD=1` + 两次解析返回不同 IP ⇒ 被拦（同型异常）。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    _resolver(monkeypatch, [PUBLIC_IP, PRIVATE_IP])   # 判定公网 → 发送前私网
    HC.check_ssrf("http://rebind.test/a")             # 首次判定：公网，放行并钉住
    with pytest.raises(HC.SSRFGuardError) as ei:
        HC.verify_ssrf_resolution_pin("http://rebind.test/a")
    assert "复解析" in str(ei.value)
    assert isinstance(ei.value, Exception)


def test_verify_passes_without_pin_and_does_not_resolve(monkeypatch):
    """开关开着但**没有钉住项**（未走过判定 / 钉住已过期）⇒ 放行且不额外解析。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    calls = _resolver(monkeypatch, [PRIVATE_IP])
    HC.verify_ssrf_resolution_pin("http://nopin.test/a")
    assert calls == [], "无钉住项时不得发生 DNS 解析"


def test_verify_passes_when_re_resolution_fails(monkeypatch):
    """复解析失败 ⇒ 放行（与 `check_ssrf` 的"解析失败放行"同口径，交由连接层）。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    _resolver(monkeypatch, [PUBLIC_IP])
    HC.check_ssrf("http://gaierror.test/a")

    def boom(host, port, *args, **kwargs):
        raise socket.gaierror("dns down")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    HC.verify_ssrf_resolution_pin("http://gaierror.test/a")   # 不抛即通过


# ============================================================
# D. 出站收口（真跑 `_http2_request`）：拦截发生在**发送之前**
# ============================================================

@_needs_httpx
def test_chokepoint_allows_stable_resolution(monkeypatch):
    """`SSRF_GUARD=1` + 稳定 ⇒ 请求照发；解析次数上界 = 2（判定 1 + 复解析 1）。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    calls = _resolver(monkeypatch, [PUBLIC_IP])
    client = _wire_fake_client(monkeypatch)
    out = asyncio.run(HC._http2_request("GET", "http://stable.test/a"))
    assert out is not None and out[0] == 200
    assert client.sent == [("GET", "http://stable.test/a")]
    assert len(calls) == 2, "同一次请求内最多 2 次解析（判定 1 + 复解析 1），实为 " + str(calls)


@_needs_httpx
def test_chokepoint_blocks_rebinding_before_send(monkeypatch, tmp_path):
    """核心用例：判定公网 → 发送前私网 ⇒ 拦下，**传输层发送次数为 0**，且台账有 `kind="ssrf"` 行。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    calls = _resolver(monkeypatch, [PUBLIC_IP, PRIVATE_IP])
    client = _wire_fake_client(monkeypatch)
    out = asyncio.run(HC._http2_request("GET", "http://rebind.test/a"))
    assert out is None, "发送前复解析不一致必须被拦（返回 None 让调用方回退 aiohttp）"
    assert client.sent == [], "拦截必须发生在**发送之前**（传输层发送次数为 0）"
    assert len(calls) == 2

    ledger = tmp_path / "policy_ledger.jsonl"
    assert ledger.exists(), "拦截必须落台账（先落账、后抛）"
    rows = _ledger_rows(ledger)
    assert len(rows) == 1, "一次拦截 = 一行台账，实为 " + str(len(rows))
    assert rows[0]["kind"] == "ssrf"
    assert rows[0]["verdict"] == "denied"
    assert rows[0]["mode"] == "ssrf"
    assert "复解析" in rows[0]["reason"]


def test_ledger_row_is_written_before_the_raise(monkeypatch, tmp_path):
    """**先落账、后抛**的顺序契约：抛异常时台账行必须已经存在。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    _resolver(monkeypatch, [PUBLIC_IP, PRIVATE_IP])
    ledger = tmp_path / "policy_ledger.jsonl"
    HC.check_ssrf("http://rebind.test/a")
    try:
        HC.verify_ssrf_resolution_pin("http://rebind.test/a")
        raise AssertionError("复解析不一致本应被拦")
    except HC.SSRFGuardError:
        assert ledger.exists() and _ledger_rows(ledger), "抛异常时台账行必须已落盘"


def test_ledger_failure_does_not_block_the_verdict(monkeypatch):
    """台账自身异常不得阻断判定（沿用 `record_decision` 吞异常契约）。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    _resolver(monkeypatch, [PUBLIC_IP, PRIVATE_IP])

    def _boom(*a, **k):
        raise RuntimeError("ledger broken")

    monkeypatch.setattr(PL, "record_decision", _boom)
    HC.check_ssrf("http://rebind.test/a")
    with pytest.raises(HC.SSRFGuardError):
        HC.verify_ssrf_resolution_pin("http://rebind.test/a")


# ============================================================
# E. 接线守卫（防"声明了没接"/"接了但顺序错"）
# ============================================================

def test_recheck_is_wired_into_http2_egress_chokepoint():
    """静态守卫：复解析必须挂在 `_http2_request` 出站收口，且排在四道闸之后、发送之前。"""
    src = HTTP_CLIENT_SRC.read_text(encoding="utf-8")
    body = "\n".join(x for x in src.splitlines() if not x.strip().startswith("#"))
    assert "verify_ssrf_resolution_pin(url)" in body, "复解析必须被调用（不是只定义）"
    idx_kill = body.index("check_kill_switch(url)")
    idx_egress = body.index("check_egress(url)")
    idx_ssrf = body.index("check_ssrf(url)")
    idx_budget = body.index("check_request_budget(url)")
    idx_pin = body.index("verify_ssrf_resolution_pin(url)")
    idx_send = body.index("await client.request(")
    assert idx_kill < idx_egress < idx_ssrf < idx_budget < idx_pin < idx_send,         "顺序必须是 kill -> egress -> ssrf -> budget -> 复解析 -> 发送"


def test_only_one_dns_resolution_site_exists():
    """防"第二套解析实现"：`socket.getaddrinfo` 在 `http_client.py` 里只能有一处。"""
    src = HTTP_CLIENT_SRC.read_text(encoding="utf-8")
    body = "\n".join(x for x in src.splitlines() if not x.strip().startswith("#"))
    assert body.count("socket.getaddrinfo(") == 1,         "解析点必须唯一（判定与复解析共用 _resolve_ips，不得各写一套）"


def test_new_public_names_are_exported():
    assert "verify_ssrf_resolution_pin" in HC.__all__
    assert "reset_ssrf_pin_cache" in HC.__all__


def test_reset_clears_both_tables_in_place(monkeypatch):
    """`reset_ssrf_pin_cache` 必须**就地**清空（既有夹具持有的对象引用不失效）。"""
    monkeypatch.setattr(_settings, "ssrf_guard", "1")
    _resolver(monkeypatch, [PUBLIC_IP])
    HC.check_ssrf("http://reset.test/a")
    held = HC._first_resolved
    HC.reset_ssrf_pin_cache()
    assert HC._first_resolved is held, "不得换对象（否则外部持有的引用会看到旧数据）"
    assert HC._first_resolved == {} and HC._first_resolved_ts == {}
