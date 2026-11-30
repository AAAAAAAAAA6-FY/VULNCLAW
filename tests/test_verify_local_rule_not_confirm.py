# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""B/C 回归（2026-11-08）：本地规则兜底不是「AI 确认」，反序列化证据须能区分形态。

## B 缺陷本体

`verify_one` 的本地规则兜底（phases_verify.py，LLM 降级 / verify 预算耗尽时）把
`ai_result["confirmed"]` 置 True、`verification_method="local_rule:<marker>"`，
随后 confirm 分支无差别执行：

    vuln["severity"] = "High"
    vuln["confidence"] = "高"
    confirmed_count += 1

⇒ 纯文本关键词命中被记账成「多模型交叉验证确认的真漏洞」。真实扫描（testaspnet
2026-11-08，70 条 findings）里这是主要假阳性放大器之一。

修法与守卫：
  1. `verification_method` 以 `local_rule:` 开头 ⇒ 保留引擎原 severity（不抬 High），
     confidence 写「中（本地规则背书，待人工复核）」；
  2. 该条**不计入** `confirmed_count`（总结日志里的「已确认 N 条」）；
  3. 「真实漏洞」背书字面量与 `local_rule:` 前缀格式保持不变（既有守卫依赖）。

## C 缺陷本体

`_local_rule_verify` 的 deser 分支原先匹配 `反序列化错误`，而这是引擎 evidence 模板的
必然词（deserialization.py:296/330/389/412、dotnet_deserialization.py:217/260）
⇒ 对**任意**反序列化 finding 恒命中，族内零区分度。真实扫描里 4 条「反序列化注入-
基线错误回显」（注入前后响应一致，与注入无关）与若干被动指纹都被「本地规则确认」。

修法与守卫：`_deser_injection_evidence()` 按**形态**判别——
基线错误页（`的基线响应即出现`）与被动指纹（`发现反序列化特征`）不算注入证据；
真注入（`注入 … 反序列化错误回显`）与盲验证实锤（gadget / ysoserial / 反序列化异常类名）算。
`_local_rule_verify` 与 `_technical_signal_present` 共用同一函数，避免两张表口径分裂。

**全部离线**：`SafeExploit.auto_exploit` / `safe_verify_vulnerability` /
`_verify_candidate_families` 全换本地替身，零网络、零落盘。
"""
from __future__ import annotations

import asyncio
import logging
import re
import types

import pytest

from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key
from vulnclaw.ai.orchestration.phases import phases_verify as pv

URL = "http://fixture.local/api/deser/1"


def _vuln(**extra):
    v = {
        "type": "反序列化注入-python pickle",
        "url": URL,
        "parameter": "data",
        "severity": "Medium",
        "payload": "gASV...",
        "evidence": "参数 data 注入 python pickle 反序列化 后出现 python 反序列化错误回显",
        "curl_command": "curl -s " + URL,
    }
    v.update(extra)
    return v


class _FakePhase:
    """最小 verify 阶段替身：真跑 _verify_all_findings，外部依赖全部替身化。"""

    def __init__(self, vulns, local_rule="deser_error_marker", degraded=True):
        self._pending_verify = list(vulns)
        self.findings = []
        self.added = []
        self._finding_keys = set()
        self._confirmed_params = set()
        self._max_pending_verify = 8
        self.session = object()
        self._concurrency_semaphore = asyncio.Semaphore(2)
        self._collaborator_domain = None
        self._stream_touched_keys = set()
        self.rate_limiter = types.SimpleNamespace(current_qps=1.0)
        self._local_rule_value = local_rule
        self._degraded = degraded

    async def _verify_cross(self, vuln, model_count=3, preferred_model=None):  # noqa: ARG002
        return {"confirmed": True, "severity": "Critical", "confidence": "high",
                "votes": ["m1", "m2", "m3"], "verification_method": "llm_multi_vote"}

    def _llm_degraded(self):
        return self._degraded

    def _local_rule_verify(self, vuln):  # noqa: ARG002
        return self._local_rule_value

    def _should_upgrade_low_info(self, vuln):
        return pv._should_upgrade_low_info(vuln)

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    def _funnel_bump(self, *args, **kwargs):  # noqa: ARG002
        return None

    def _add_finding(self, finding, source=""):  # noqa: ARG002
        self.added.append({k: finding.get(k) for k in
                           ("url", "type", "parameter", "severity", "confidence", "ai_verdict")})
        key = finding_dedup_key(finding)
        if key not in self._finding_keys:
            self._finding_keys.add(key)
            self.findings.append(finding)


def _wire(monkeypatch):
    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": False, "method": "fixture_tech"}

    class _NoExploit:
        @staticmethod
        async def auto_exploit(vuln, session):  # noqa: ARG001
            return {"exploitable": False, "reason": "fixture_no_exploit"}

    for flag, val in (("filter_first_verify", False), ("cross_check_enabled", False),
                      ("verify_batch_ai", False), ("verify_evidence_pack", False),
                      ("verify_probe_before_ai", False),
                      ("candidate_family_verification", False), ("negative_endpoints", "")):
        monkeypatch.setattr(pv.settings, flag, val, raising=False)
    monkeypatch.setattr(pv, "SafeExploit", _NoExploit, raising=False)
    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech)


def _run(monkeypatch, caplog, phase):
    caplog.set_level(logging.INFO, logger="pentest_agent")
    _wire(monkeypatch)
    asyncio.run(pv._verify_all_findings(phase))
    return phase


def _confirmed_total(caplog):
    """从「验证收口口径」那行抠出已确认条数（真确认计数器的唯一出口）。"""
    hits = [r.getMessage() for r in caplog.records
            if "验证收口口径" in r.getMessage()]
    assert len(hits) == 1, hits
    m = re.search(r"已确认\*\* *(\d+) *条", hits[0])
    assert m, hits[0]
    return int(m.group(1))


# --------------------------------------------------------------------- B 用例
def test_local_rule_backed_is_not_counted_as_confirmed(monkeypatch, caplog):
    """B 红：本地规则兜底曾计入「已确认」⇒ 关键词命中被记账成 AI 确认。"""
    phase = _run(monkeypatch, caplog, _FakePhase([_vuln()]))

    assert len(phase.findings) == 1, phase.added
    assert _confirmed_total(caplog) == 0, "本地规则兜底不得计入 confirmed_count"


def test_local_rule_backed_keeps_engine_severity(monkeypatch, caplog):
    """B 红：本地规则兜底曾把 Medium 抬成 High + 置信度高。"""
    phase = _run(monkeypatch, caplog, _FakePhase([_vuln(severity="Medium")]))

    f = phase.findings[0]
    assert f["severity"] == "Medium", f["severity"]
    assert "待人工复核" in str(f["confidence"]), f["confidence"]
    assert str(f["confidence"]) != "高"


def test_local_rule_backed_keeps_endorsement_literal(monkeypatch, caplog):
    """守恒：改 B 不得移除「真实漏洞」背书字面量（终稿门与既有守卫依赖它）。"""
    phase = _run(monkeypatch, caplog, _FakePhase([_vuln()]))

    av = str(phase.findings[0].get("ai_verdict") or "")
    assert "真实漏洞" in av, av
    assert "本地规则确认" in av, av


def test_llm_confirmed_still_counts_and_stays_high(monkeypatch, caplog):
    """反向锁死：真 LLM 确认路径逐字不变 —— 采用 AI 给的 severity、置信度高、计入确认。

    故意让输入 severity=Medium 而桩返回 Critical：本地规则分支会**保留** Medium，
    LLM 分支会**采用** Critical ⇒ 两条断言同时证明「B 的分支没有把 LLM 路径改坏」。
    """
    phase = _run(monkeypatch, caplog, _FakePhase([_vuln(severity="Medium")], degraded=False))

    f = phase.findings[0]
    assert f["severity"] == "Critical", f["severity"]
    assert f["confidence"] == "高", f["confidence"]
    assert _confirmed_total(caplog) == 1


# --------------------------------------------------------------------- C 用例
_INJECTION_EV = "参数 data 注入 python pickle 反序列化 后出现 python 反序列化错误回显"
_BASELINE_EV = ("参数 data 的基线响应即出现 python 反序列化错误回显（unserialize(): Error at offset）；"
                "该接口错误页与注入无关（注入前后响应一致），判定依据为基线错误回显")
_PASSIVE_EV = "在响应/头中发现反序列化特征: php unserialize 关键字"
# 注意：措辞必须避开 _NEGATION 前置门（未发现/未检出/未触发/未成功/无回显…），
# 否则形态判据根本轮不到执行就被否掉。真实引擎文本见 deserialization.py:340。
_GADGET_EV = ("参数 data 注入 ysoserial CommonsCollections1 后出现 java 反序列化错误回显；"
              "经无害 gadget 盲验证（sleep 0 对照差异 5200ms）实锤反序列化可执行")


@pytest.mark.parametrize("evidence,expected", [
    (_INJECTION_EV, True),
    (_BASELINE_EV, False),
    (_PASSIVE_EV, False),
    (_GADGET_EV, True),
    ("", False),
])
def test_deser_injection_evidence_by_form(evidence, expected):
    """C 核心判据：只有「注入导致」的形态才算证据。"""
    assert pv._deser_injection_evidence(_vuln(evidence=evidence)) is expected


def test_local_rule_rejects_baseline_error_page():
    """C 红：基线错误页（注入前后一致）曾被「本地规则确认」——正是 4 条假阳性的来源。"""
    assert pv._local_rule_verify(None, _vuln(evidence=_BASELINE_EV)) == ""


def test_local_rule_rejects_passive_fingerprint():
    """C 红：被动指纹（没发过 payload）曾被「本地规则确认」。"""
    assert pv._local_rule_verify(None, _vuln(evidence=_PASSIVE_EV)) == ""


def test_local_rule_accepts_injection_and_gadget():
    """守恒：真注入与盲验证实锤仍须命中（不得把 C 修成漏报）。"""
    assert pv._local_rule_verify(None, _vuln(evidence=_INJECTION_EV)) == "deser_error_marker"
    assert pv._local_rule_verify(None, _vuln(evidence=_GADGET_EV)) == "deser_error_marker"


@pytest.mark.parametrize("evidence,expected", [
    (_INJECTION_EV, True),
    (_PASSIVE_EV, False),
])
def test_technical_signal_uses_same_form_criteria(evidence, expected):
    """两张表口径不得分裂：deser 分支必须走同一个 _deser_injection_evidence。"""
    assert pv._technical_signal_present(_vuln(evidence=evidence)) is expected


def test_technical_signal_has_same_deser_gate_as_local_rule():
    """源码级守卫：两个函数的 deser 分支都调 _deser_injection_evidence（口径同源）。

    为什么不断言 BASELINE 必须 False：`_technical_signal_present` 的职责是「保留待
    人工复核」，它比 `_local_rule_verify` 宽 —— 基线错误页仍会命中下方通用「注入 +
    error」分支，这是刻意的保守保留（宁可多留一条待人工看）。真正的不变量是
    **deser 分支本身**不能各写一套判据，否则改一处漏一处，恒真判据会从另一张表复活。
    """
    import inspect
    for fn in (pv._local_rule_verify, pv._technical_signal_present):
        src = inspect.getsource(fn)
        assert "_deser_injection_evidence(" in src, fn.__name__
        # 旧恒真关键词不得在**可执行行**上复活（注释里解释历史是允许的）。
        # `反序列化错误回显` 是带注入语义的合法子串，先摘掉再查。
        code = "\n".join(
            ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
        ).replace("反序列化错误回显", "")
        assert "反序列化错误" not in code, fn.__name__


def test_deser_confirmed_hard_flag_still_wins():
    """守恒：deser_confirmed 硬标志先于形态判据（盲验证成功的 finding 不得被形态过滤丢失）。"""
    v = _vuln(evidence=_BASELINE_EV, deser_confirmed=True)
    assert pv._local_rule_verify(None, v) == "engine_hard_flag"
