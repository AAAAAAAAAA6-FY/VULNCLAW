# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""GT 负样本端点 /safe 的误报回归保护（2026-10-20）。

背景（R10 报告实证）
--------------------
`scripts/local_lab.py` 的 `EXPECTED_FINDINGS["negatives"]` 声明 `/safe` 为
「正常端点，不应出现任何 finding」。R10 报告在该端点上产出 2 条误报：

1. `CRLF注入-响应拆分(基础CRLF)` severity=Critical engine=crlf
   —— 判据只看**响应体**是否包含注入特征串，被 lab 端点把参数值原样包进
      `<pre>...</pre>` 的回显骗过。真正的 CRLF 响应拆分必须体现为**响应头被注入**
      （攻击者控制的换行/头字段进入 Set-Cookie / Location / 自定义头）。
2. `IDOR候选参数` severity=Info engine=idor
   —— 判据只看「参数名叫 id」，缺少任何「候选性」证据就产出噪音。

本文件是这两个误报的**唯一**回归堤坝（不新增生产文件）：
- 用例 1/2 锁 CRLF 判据的两侧：body 回显不得定 Critical；头真被注入必须仍能检出。
- 用例 3/4 锁 IDOR 判据的两侧：普通 /safe 响应零 finding；真候选场景仍可产出。
"""
import asyncio

import pytest


LAB_SAFE_BODY = (
    "<html><body><h1>Safe Page</h1><p>no vulnerability here</p></body></html>"
)
# /safe 对任意查询参数的处理：参数值可能被原样回显进 <pre>，但**响应头始终干净**。
LAB_SAFE_HEADERS = {"Content-Type": "text/html; charset=utf-8", "Server": "local_lab"}


def _echo_body(value: str) -> str:
    """模拟 lab 的 **回显陷阱**：把请求参数（含 %0d%0a 的语义载荷）原样塞进 <pre>。"""
    return "<html><body><pre>cmd=" + value + "</pre></body></html>"


def _patch_crlf_http(monkeypatch, attack_resp):
    """把 CRLF 引擎实际发出的请求全部打桩成同一个 canned 响应。

    引擎走的是 `input_header_engines.async_get`（模块级名）⇒ 打桩该名即可，
    不触网、不依赖 local_lab 是否在跑。
    """
    import vulnclaw.engines.input_header_engines as mod

    async def _fake_async_get(url, session=None, headers=None, timeout=None,
                              no_retry=False, **kwargs):
        return attack_resp

    monkeypatch.setattr(mod, "async_get", _fake_async_get)
    return mod


def _run_crlf(mod, url, param, normal_resp=LAB_SAFE_BODY):
    engine = mod.CRLFEngine()
    return asyncio.run(engine.check(
        url, param, (200, normal_resp, dict(LAB_SAFE_HEADERS)), "", None,
    ))


# ============================================================
# 用例 1：响应体回显 payload、响应头干净 ⇒ 不得定 Critical/High
# ============================================================
def test_crlf_body_echo_only_is_not_critical(monkeypatch):
    """红→绿核心用例：/safe 的 <pre> 回显不得把 CRLF 引擎骗成响应拆分 Critical。"""
    payload_echo = "cmd=\r\nX-Test: injected"
    mod = _patch_crlf_http(
        monkeypatch,
        (200,
         # 攻击响应体里带有大量"注入特征串"，但这是服务端**回显**，不是头被注入
         _echo_body(payload_echo) + "<pre>Set-Cookie: session=evil</pre>",
         dict(LAB_SAFE_HEADERS)),  # ← 响应头干净：没有任何注入头
    )
    finding = _run_crlf(mod, "http://127.0.0.1:8090/safe", "id")

    if finding is None:
        return
    sev = str(finding.get("severity") or "")
    assert sev not in ("Critical", "High"), (
        f"响应体回显被误判为高危 CRLF（severity={sev}, type={finding.get('type')}）"
        f" evidence={finding.get('evidence')!r}"
    )
    assert "响应头包含注入内容" not in str(finding.get("evidence") or ""), (
        f"响应头干净时不得声称'响应头包含注入内容': {finding.get('evidence')!r}"
    )
    # 弱证据只能是"仅回显"语义，且必须自陈未证实
    assert finding.get("confirmed") is not True, "回显不是确认证据"
    assert finding.get("is_candidate") is False, "仅回显不得占确认漏斗候选分母"


# ============================================================
# 用例 2：响应头真的被注入 ⇒ 必须仍能检出（判据没被废掉）
# ============================================================
def test_crlf_real_header_injection_still_detected(monkeypatch):
    """反向锁：改动不得把 CRLF 判据做成永假。"""
    mod = _patch_crlf_http(
        monkeypatch,
        (200, LAB_SAFE_BODY, {
            "Content-Type": "text/html",
            # 攻击者控制的 CRLF 真的落到了响应头里
            "Set-Cookie": "session=evil; Path=/",
            "X-Test": "injected",
        }),
    )
    finding = _run_crlf(mod, "http://127.0.0.1:8090/safe", "id")

    assert finding is not None, "响应头被注入却未检出（判据被废掉）"
    assert str(finding.get("severity") or "") in ("Critical", "High"), (
        f"头注入必须定高危，实际 {finding.get('severity')}"
    )
    assert "响应头" in str(finding.get("evidence") or ""), (
        f"头注入的证据必须以响应头为依据: {finding.get('evidence')!r}"
    )
    names = " ".join(finding.get("injected_headers") or []).lower()
    assert "set-cookie" in names or "x-test" in names, (
        f"injected_headers 未列出真正的注入头: {finding.get('injected_headers')!r}"
    )


# ============================================================
# 用例 3：普通 /safe 响应 + 参数 id ⇒ IDOR 引擎零 finding
# ============================================================
def test_idor_no_finding_on_plain_safe_parameter(monkeypatch):
    """/safe 的响应体没有任何身份/隐私标记 ⇒ 「参数名叫 id」不构成 finding。"""
    from vulnclaw.engines.auth_idor_engines import IDOREngine

    engine = IDOREngine()

    async def _boom(*a, **k):  # 顺序 ID 扫描不该被触发（无判定依据）
        raise AssertionError("不应发起相邻 ID 探测：该端点无任何候选依据")

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _boom)
    res = asyncio.run(engine.scan("http://127.0.0.1:8090/safe?id=1", None))
    assert not res, f"/safe 是 GT 负样本，IDOR 不得产出 finding: {res}"

    cand = asyncio.run(engine.check(
        "http://127.0.0.1:8090/safe?id=1", "id",
        (200, LAB_SAFE_BODY, dict(LAB_SAFE_HEADERS)), "id=1", None,
    ))
    assert cand is None, f"仅凭参数名 id 不得产 finding: {cand}"


# ============================================================
# 用例 4：真候选场景仍能产出（功能没被屏蔽）
# ============================================================
def test_idor_still_reports_real_candidate(monkeypatch):
    """基线响应含属主私有标记（邮箱）⇒ 仍是候选，必须产出。"""
    from vulnclaw.engines.auth_idor_engines import IDOREngine

    engine = IDOREngine()
    body = '{"order_id": 1001, "owner_email": "alice@example.com"}'
    cand = asyncio.run(engine.check(
        "http://127.0.0.1:8090/orders?id=1001", "id",
        (200, body, {"Content-Type": "application/json"}), "id=1001", None,
    ))
    assert cand is not None, "响应含私有标记的真候选被屏蔽了"
    assert cand.get("type") == "IDOR候选参数"
    assert cand.get("is_candidate") is True


# ============================================================
# 用例 5（2026-10-21）：空值 + 基线不可用 ⇒ 不得产出候选（红→绿）
# ============================================================
def test_idor_empty_value_without_baseline_is_silent(monkeypatch):
    """自注入空参数的零证据噪音：/safe（无查询串）+ normal_resp=None 必须零 finding。

    实测口径：26 份 local_lab 报告 152/152 条 IDOR候选参数 的 value 全为空
    （id 115 / file 20 / user 11 / product 6），其中 143 条走「基线取不到 ⇒
    维持原行为」分支（marks is None）。该形态在负样本 /safe 上产出 12 条误报，
    占 R10 严格口径 FP 的 12/22=55%，是最大单一 FP 来源。
    """
    from vulnclaw.engines.auth_idor_engines import IDOREngine

    async def _boom(*a, **k):  # 无基线时不得发起网络探测
        raise AssertionError("空值 + 无基线不得发起任何探测")

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _boom)
    engine = IDOREngine()
    # 无查询串 ⇒ original_value=None ⇒ value=''；normal_resp=None ⇒ 基线不可用
    cand = asyncio.run(engine.check(
        "http://127.0.0.1:8090/safe", "id", None, None, None,
    ))
    assert cand is None, f"空值 + 无基线不得产出候选（自注入参数噪音）: {cand}"

    # 反向锁 1：带真实参数值的候选仍可产出（功能没被废掉）
    cand2 = asyncio.run(engine.check(
        "http://127.0.0.1:8090/orders?id=1001", "id", None, None, None,
    ))
    assert cand2 is not None, "带值候选（id=1001）被误屏蔽"
    assert cand2.get("is_candidate") is True

    # 反向锁 2：基线含私有标记时，空值参数仍可产出（有证据背书）
    body = '{"order_id": 1001, "owner_email": "alice@example.com"}'
    cand3 = asyncio.run(engine.check(
        "http://127.0.0.1:8090/orders", "file",
        (200, body, {"Content-Type": "application/json"}), None, None,
    ))
    assert cand3 is not None, "基线有私有标记时空值候选被误屏蔽"


def test_idor_adjacency_scan_still_works(monkeypatch):
    """相邻 ID 越权（BOLA）证明路径仍可用：id=1 → id=2 返回他人资源。"""
    import vulnclaw.engines.auth_idor_engines as mod_idor

    engine = mod_idor.IDOREngine()

    async def _fake_async_get(url, session=None, headers=None, timeout=None,
                              no_retry=False, **kwargs):
        if "id=1" in str(url) and "id=2" not in str(url):
            return (200, '{"user": "alice", "email": "alice@example.com"}', {})
        return (200, '{"user": "bob", "email": "bob@example.com"}', {})

    monkeypatch.setattr("vulnclaw.core.utils.async_get", _fake_async_get)
    res = asyncio.run(engine.scan("http://127.0.0.1:8090/orders?id=1", None))
    assert res, "相邻 ID 越权路径被屏蔽了（真漏洞必须仍能产出）"
    assert any("IDOR" in str(f.get("type") or "") for f in res), res
