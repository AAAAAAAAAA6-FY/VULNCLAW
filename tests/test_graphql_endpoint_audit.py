# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""GraphQL 端点判据收紧 + 别名 DoS 超时链路 审计（boundaries-r2 / evidence-continue）。

离线、不触网：monkeypatch 模块级 ``async_post`` 返回 canned ``(status, text, {})``。

== Task1 守卫（_is_graphql_endpoint 判据收紧，2026-10-05）==

覆盖 lead 裁定表 + 两个权威 fixture 正/反例：
  - 正例：graphql.yaml:244 ``{"data":{"__typename":"Query"}}``、graphql.yaml:228（含 __typename）
  - 反例：api_security.yaml:76 ``{"ok":true}``
  - 修复点（新旧逻辑反向）：SPA HTML（旧 FP→新 TN）、400+errors（旧 FN→新 TP）
  - 已知残留（本轮不改）：``{"data":null,...}`` / ``{"status":404,"data":null}`` 仍 True
    （data:null 是合法 GraphQL 响应，要求非 null 会引入假阴性，属产品决策）

== Task2 实测（_test_graphql_alias_dos 单次超时→Critical，只测不改）==

记录触发最少条件与"无任何复现/去重"的事实：
  - 仅 1 次 async_post（别名碰撞查询），无重试/复现/去重；
  - 超时阈值 = GRAPHQL_TIMEOUT（10s）；
  - 命中：``is_timeout_result(resp)`` 为真 ⇒ 返回 (0, "Timeout after ...s", {})；
  - 产出 severity=Critical / confidence=高，evidence 仅含超时文本，**无原生信号**。
"""
import pytest

import vulnclaw.engines.api_security_engines as mod
from vulnclaw.engines.api_security_engines import APISecurityEngine


def _stub_post(monkeypatch, status, text):
    async def fake_async_post(url, **kwargs):
        return (status, text, {})
    monkeypatch.setattr(mod, "async_post", fake_async_post)


@pytest.mark.asyncio
async def test_graphql_endpoint_judge(monkeypatch):
    """_is_graphql_endpoint 判据：TP/FN/FP/TN 全用例（离线）。"""
    engine = APISecurityEngine()
    cases = [
        # (name, status, body, expected, 备注)
        ("real_gql_typename", 200, '{"data":{"__typename":"Query"}}', True, "正例 graphql.yaml:244"),
        ("real_gql_400_errors", 400, '{"errors":[{"message":"Unknown query"}]}', True, "修复旧 FN"),
        ("spa_html_scoped_css", 200, '<html><body><div data-v-1a2b3c="x"></div></body></html>', False, "修复旧 FP"),
        ("data_null_errors", 200, '{"data":null,"errors":[{"message":"404"}]}', True, "合法报错响应（null data 必伴随 errors）"),
        ("status_404_data_null", 200, '{"status":404,"data":null}', False, "2026-11-16 残留修复：裸 data:null 无 errors 非规范响应"),
        ("error_not_found", 200, '{"error":"not found"}', False, "反例"),
        ("ok_true", 200, '{"ok":true}', False, "反例 api_security.yaml:76"),
        ("empty_body", 200, '', False, "反例"),
        ("plain_html_no_typename", 200, '<html><body>home</body></html>', False, "反例"),
    ]
    for name, status, body, expected, note in cases:
        _stub_post(monkeypatch, status, body)
        got = await engine._is_graphql_endpoint("http://x/graphql", session=None)
        assert got is expected, f"{name}: 期望 {expected}，实际 {got}（{note}）"


@pytest.mark.asyncio
async def test_alias_dos_single_timeout_returns_critical(monkeypatch):
    """Task2：单次超时 ⇒ Critical/高，且证据无原生信号。

    最少触发条件：1 次 async_post 返回超时元组 (0, "Timeout after ...s", {})，
    即 ``is_timeout_result`` 为真；无重试、无复现、无去重。
    """
    engine = APISecurityEngine()
    calls = {"n": 0}

    async def fake_post(url, **kwargs):
        calls["n"] += 1
        # async_post 超时契约：返回 (0, "Timeout after ...s", {})，不抛异常
        # 见 core/utils.is_timeout_result：超时是「返回 status=0」而非抛异常
        return (0, "Timeout after 10.05s", {})

    monkeypatch.setattr(mod, "async_post", fake_post)
    result = await engine._test_graphql_alias_dos("http://x/graphql", session=None)

    assert result is not None, "单次超时应产出 finding"
    assert result["severity"] == "Critical"
    assert result["confidence"] == "高"
    assert calls["n"] == 1, "仅一次请求，无复现/去重"
    # 证据仅为描述性文本（"…别名查询导致超时"），不含原生信号；注意源码 evidence
    # 不带 "Timeout after" 字面量，只含中文"超时"——印证无 rule_hit/OOB/独立复现。
    assert "超时" in result["evidence"]
    for key in ("rule_hit", "oob_confirmed", "exploit_reproduced", "exploited", "reproduced"):
        assert result.get(key) is not True, f"超时不应自带原生信号 {key}"


@pytest.mark.asyncio
async def test_alias_dos_no_double_probe_on_timeout(monkeypatch):
    """Task2：超时即返回，不会对同一端点重复探测（无'复现'步骤）。"""
    engine = APISecurityEngine()
    seen = []

    async def fake_post(url, **kwargs):
        seen.append(url)
        return (0, "Timeout after 10.05s", {})

    monkeypatch.setattr(mod, "async_post", fake_post)
    await engine._test_graphql_alias_dos("http://x/graphql", session=None)
    assert len(seen) == 1, "超时链路只发一次请求"
