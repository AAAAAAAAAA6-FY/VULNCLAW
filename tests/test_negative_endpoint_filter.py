# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""负样本端点拦截器回归（2026-10-20，F5）。

锁两个缺陷的**两侧**：

缺陷 1（子串误伤）：旧实现 ``any(n in _url for n in _neg)`` 是子串判定，
负样本 ``/safe`` 会吞掉 ``/safety``、``/safe-mode``、``/unsafe``、
以及参数值里含 ``/safe`` 的真漏洞（``/api?next=/safe``）。
⇒ 用例 a-g 锁 ``_negative_endpoint_hit`` 的精确口径（path 全等 + 条目 query 子集）。

缺陷 2（无条件丢弃）：旧实现连 Critical 都只留一行 INFO 就 return，
与 ``scripts/eval_prf.py`` 自己写的「把失败伪装成干净，是最危险的自欺」相悖。
⇒ 用例 h/i 锁分级：弱证据仍丢（``/safe`` 的 CRLF 误报不得复活），
   强证据必须入库并带 ``negative_endpoint_anomaly`` 标记（让人看得见）。
"""
import pytest


def _hit(url, neg):
    from vulnclaw.ai.orchestration.orchestrator import _negative_endpoint_hit
    return _negative_endpoint_hit(url, neg)


# ============================================================
# 用例 a-g：匹配口径（缺陷 1 的核心回归）
# ============================================================
def test_a_exact_path_hits():
    """a) ``/safe`` 与负样本 ``/safe`` ⇒ 命中。"""
    assert _hit("http://h/safe", ["/safe"]) is True


def test_b_trailing_slash_normalized():
    """b) 末尾斜杠归一：``/safe/`` 与 ``/safe`` ⇒ 命中。"""
    assert _hit("http://h/safe/", ["/safe"]) is True


def test_c_prefix_path_not_hit():
    """c) **核心回归**：``/safety`` 与 ``/safe`` ⇒ 不命中（旧实现会误伤）。"""
    assert _hit("http://h/safety", ["/safe"]) is False


def test_d_safe_mode_not_hit():
    """d) ``/safe-mode`` 与 ``/safe`` ⇒ 不命中。"""
    assert _hit("http://h/safe-mode", ["/safe"]) is False


def test_e_query_value_not_hit():
    """e) 参数值里出现 ``/safe`` 不算命中（``/api?next=/safe``）。"""
    assert _hit("http://h/api?next=/safe", ["/safe"]) is False


def test_f_entry_with_query_hits():
    """f) 条目带 ``?q=``（值任意）且被测 url 带该参数 ⇒ 命中。"""
    assert _hit("http://h/safe-escaped?q=1", ["/safe-escaped?q="]) is True


def test_g_entry_with_query_missing_param_not_hit():
    """g) 被测 url 缺该参数 ⇒ 不命中（条目 query 必须是被测 query 的子集）。"""
    assert _hit("http://h/safe-escaped", ["/safe-escaped?q="]) is False


def test_h2_entry_query_value_must_match_when_given():
    """补充：条目给了**具体值** ⇒ 值也必须对上（``id=1`` 不匹配 ``id=2``）。"""
    assert _hit("http://h/safe-param?id=2", ["/safe-param?id=1"]) is False
    assert _hit("http://h/safe-param?id=1", ["/safe-param?id=1"]) is True


def test_h3_unparsable_url_returns_false():
    """补充：解析异常/空值返回 False —— 解析失败绝不能变成丢 finding 的理由。"""
    assert _hit("", ["/safe"]) is False
    assert _hit("http://h/safe", []) is False


# ============================================================
# 用例 h/i：分级（缺陷 2 的核心回归）
# ============================================================
@pytest.fixture
def orch_with_neg(monkeypatch):
    """造一个只够跑 ``_add_finding`` 的最小 orchestrator，并把负样本清单设为 ``/safe``。"""
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    from vulnclaw.core.settings import settings

    monkeypatch.setattr(settings, "negative_endpoints", "/safe", raising=False)
    o = V100Orchestrator.__new__(V100Orchestrator)
    o.findings = []
    o._finding_keys = set()
    o._seen_ut = set()
    o._seen_st = set()
    o._funnel = {}
    o._bandit = None
    o._checkpoint = None
    o._pending_verify = []
    return o


def test_h_weak_evidence_on_negative_endpoint_dropped(orch_with_neg):
    """h) 弱证据（severity=Info, confirmed=False）命中负样本 ⇒ **不入库**。

    这是「不得让 /safe 重新产出 finding」的红线：lab 的 CRLF 误报正是
    severity=Info / confirmed=False 的弱证据，必须仍被丢弃。
    """
    orch_with_neg._add_finding({
        "url": "http://h/safe", "parameter": "id", "type": "CRLF注入-响应拆分(基础CRLF)",
        "method": "GET", "severity": "Info", "confirmed": False, "evidence": "echo-body-only",
    })
    assert orch_with_neg.findings == [], (
        f"弱证据命中负样本端点必须被丢弃，实际入库 {len(orch_with_neg.findings)} 条："
        f"{orch_with_neg.findings}"
    )


def test_i_strong_evidence_on_negative_endpoint_kept_and_flagged(orch_with_neg):
    """i) 强证据（severity=Critical）命中负样本 ⇒ **入库**且带异常标记。

    旧实现会静默吞掉这条 —— 生产里一个真 Critical 落在名叫 safe 的路径上就消失了。
    """
    f = {
        "url": "http://h/safe", "parameter": "id", "type": "SQL注入(布尔盲注)",
        "method": "GET", "severity": "Critical", "confirmed": True, "evidence": "boolean-diff",
    }
    orch_with_neg._add_finding(f)
    assert len(orch_with_neg.findings) == 1, (
        f"强证据命中负样本端点必须入库（负样本清单可能过期），实际 {len(orch_with_neg.findings)} 条"
    )
    assert orch_with_neg.findings[0].get("negative_endpoint_anomaly") is True, (
        "强证据命中负样本端点必须打 negative_endpoint_anomaly 标记，否则报告里看不出来"
    )


def test_i2_critical_without_confirmed_flag_still_kept(orch_with_neg):
    """i2) ``confirmed`` 缺失但 severity=Critical ⇒ 仍按强证据保留（不靠单一字段）。"""
    orch_with_neg._add_finding({
        "url": "http://h/safe", "parameter": "id", "type": "命令注入",
        "method": "GET", "severity": "Critical", "evidence": "cmd-output",
    })
    assert len(orch_with_neg.findings) == 1, "Critical 不得被负样本静默吞掉"
    assert orch_with_neg.findings[0].get("negative_endpoint_anomaly") is True


def test_j_non_negative_url_unaffected(orch_with_neg):
    """j) 非负样本 url 完全不受影响（含子串误伤回归：``/safety`` 必须照常入库）。"""
    orch_with_neg._add_finding({
        "url": "http://h/safety", "parameter": "id", "type": "SQL注入",
        "method": "GET", "severity": "Info", "confirmed": False, "evidence": "e-safety",
    })
    assert len(orch_with_neg.findings) == 1, (
        "``/safety`` 不是 ``/safe``，旧实现的子串判定会把它吞掉 —— 这正是缺陷 1"
    )
    assert not orch_with_neg.findings[0].get("negative_endpoint_anomaly"), (
        "未命中负样本的 finding 不应带 anomaly 标记"
    )
