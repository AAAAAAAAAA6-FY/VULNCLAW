# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""P0-1 审计用例：一次 verify 输入 => _add_finding 只落库一次。

## 被审计的控制流（src/vulnclaw/ai/orchestration/phases/phases_verify.py::_verify_all_findings）

差分**明确否证**的降级分支落库一次后必须 continue，否则控制流继续落到同一个
「已确认」判定块末尾的通用落库块，造成：
同一条 finding 二次 _add_finding、verified_count +2、总结日志出现
Cross verification complete: N/M confirmed 的 N>M 不可能值、并给一条
**未确证**的 finding 打上「确认漏洞」标记。

## 本文件做什么

自带一套最小替身编排器 + monkeypatch，把 SafeExploit / safe_verify_vulnerability /
_verify_candidate_families 与相关 settings 开关全部换成本地替身（零网络、零落盘），然后断言：

1. 降级场景：1 条输入 => 1 次 _add_finding、1 条入库、0/1 confirmed；
2. 实锤场景：1 条输入 => 1 次 _add_finding、1 条入库、1/1 confirmed；
3. 混合场景：2 条输入 => 2 次落库、confirmed 数 <= 总数；
4. 降级条不得带「已确认」语义（severity/confidence/ai_verdict 文本）。

去重键一律走 orchestrator.finding_dedup_key（(url, parameter, type, method)，
全项目唯一真源），与真实 V100Orchestrator._add_finding 同口径。
"""
from __future__ import annotations

import asyncio
import logging
import re
import types

from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key
from vulnclaw.ai.orchestration.phases import phases_verify as pv

URL = "http://audit-fixture.local/product/detail"
URL2 = "http://audit-fixture.local/order/list"

# AI 投票：确认为真（severity=High => plan.do_exploit 为 True，进入 exploit 段）
AI_OK = {"confirmed": True, "severity": "High", "confidence": "高", "votes": ["a", "b"]}

# 差分明确否证（method 不属于 unsupported/error/fetch_failed => 允许降级）
EXPLOIT_DEMOTED = {
    "exploitable": True,
    "method": "payload_reflection",
    "evidence": "marker reflected in both variants",
    "differential": {"confirmed": False, "method": "payload_reflection"},
}

# 无差分否决 => 实锤路径
EXPLOIT_SOLID = {
    "exploitable": True,
    "method": "error_based",
    "evidence": "HTTP 500 :: SQL syntax error",
    "confidence": 100,
}


def _finding(url=URL, parameter="id"):
    return {
        "type": "SQL注入",
        "url": url,
        "parameter": parameter,
        "severity": "High",
        "payload": "1'",
        "evidence": "HTTP 500 :: SQL syntax error",
        "curl_command": "curl -s " + url + "?" + parameter + "=1%27",
    }


class _StubPhase:
    """最小编排器替身：只实现 _verify_all_findings 会用到的属性/方法，零 IO。

    _add_finding 同时记录「调用次数」(calls) 与「判重后实际入库」(findings)，
    两个面都断言：调用次数抓控制流重复，落库条数抓最终污染。
    """

    def __init__(self, vulns):
        self._pending_verify = list(vulns)
        self._max_pending_verify = 16
        self._stream_touched_keys = set()
        self.findings = []
        self.calls = []          # 每次 _add_finding 的入参快照
        self._keys = set()       # finding_dedup_key 判重集合
        self.session = object()
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._collaborator_domain = None
        self.rate_limiter = types.SimpleNamespace(current_qps=12.0)
        self.target = "http://audit-fixture.local"
        self.funnel = []

    async def _verify_cross(self, vuln, model_count=3, preferred_model=None):
        return dict(AI_OK)

    def _llm_degraded(self):
        return False

    def _should_upgrade_low_info(self, vuln):
        return pv._should_upgrade_low_info(vuln)

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    def _local_rule_verify(self, vuln):
        return None

    def _funnel_bump(self, name, delta=1, reason=""):
        self.funnel.append((name, delta, reason))

    def _add_finding(self, finding, source=""):
        self.calls.append(dict(finding))
        key = finding_dedup_key(finding)
        if key in self._keys:
            return
        self._keys.add(key)
        self.findings.append(finding)


def _patch_all(monkeypatch, exploits):
    for flag, value in (
        ("filter_first_verify", False),
        ("cross_check_enabled", False),
        ("verify_batch_ai", False),
        ("verify_evidence_pack", False),
        ("verify_probe_before_ai", False),
        ("candidate_family_verification", False),
        ("negative_endpoints", ""),
    ):
        monkeypatch.setattr(pv.settings, flag, value, raising=False)

    async def fake_exploit(vuln, session):
        return dict(exploits[vuln["url"]])

    async def fake_candidate_families(_self):
        return {"candidates": 0}

    async def fake_tech_verify(vuln, session, interactsh_domain=None):
        return {"exploitable": False, "method": "stub_tech"}

    monkeypatch.setattr(pv, "SafeExploit", types.SimpleNamespace(auto_exploit=fake_exploit))
    monkeypatch.setattr(pv, "safe_verify_vulnerability", fake_tech_verify)
    monkeypatch.setattr(pv, "_verify_candidate_families", fake_candidate_families)


def _run(monkeypatch, caplog, exploits, vulns):
    caplog.set_level(logging.INFO)
    _patch_all(monkeypatch, exploits)
    phase = _StubPhase(vulns)
    asyncio.run(pv._verify_all_findings(phase))
    return phase


def _summary(caplog):
    lines = [r.getMessage() for r in caplog.records if "Cross verification complete" in r.getMessage()]
    assert len(lines) == 1, "总结日志应恰好一条，实际 %d 条: %s" % (len(lines), lines)
    m = re.search(r": *(\d+)/(\d+) *confirmed", lines[0])
    assert m, lines[0]
    return int(m.group(1)), int(m.group(2))


def _logs(caplog):
    return [r.getMessage() for r in caplog.records]


# ---------------------------------------------------------------- 用例 1
def test_demoted_finding_persisted_exactly_once(monkeypatch, caplog):
    """差分否证降级：1 条输入 => _add_finding 只调用 1 次、只入库 1 条。"""
    phase = _run(monkeypatch, caplog, {URL: EXPLOIT_DEMOTED}, [_finding()])

    assert len(phase.calls) == 1, "落库被调用 %d 次（应 1 次）" % len(phase.calls)
    assert len(phase.findings) == 1, phase.findings


# ---------------------------------------------------------------- 用例 2
def test_demoted_finding_not_counted_as_confirmed(monkeypatch, caplog):
    """降级 = 未确证：不得进 confirmed 计数（N>M 是缺 continue 的字面症候）。"""
    _run(monkeypatch, caplog, {URL: EXPLOIT_DEMOTED}, [_finding()])

    confirmed, total = _summary(caplog)
    assert total == 1
    assert confirmed == 0, "降级条被算成 confirmed: %d/%d" % (confirmed, total)
    assert confirmed <= total


# ---------------------------------------------------------------- 用例 3
def test_demoted_finding_has_no_confirmed_banner(monkeypatch, caplog):
    """降级条不得打「确认漏洞」日志，只留它自己的降级日志。"""
    _run(monkeypatch, caplog, {URL: EXPLOIT_DEMOTED}, [_finding()])

    logs = _logs(caplog)
    bad = [m for m in logs if "确认漏洞" in m]
    assert bad == [], bad
    demote = [m for m in logs if "降级为疑似" in m]
    assert len(demote) == 1, demote


# ---------------------------------------------------------------- 用例 4
def test_demoted_finding_carries_suspect_semantics(monkeypatch, caplog):
    """降级条落库时语义必须已是「疑似待复核」，不是「已确认高危」。"""
    phase = _run(monkeypatch, caplog, {URL: EXPLOIT_DEMOTED}, [_finding()])

    f = phase.findings[0]
    assert f["severity"] == "Medium", f.get("severity")
    assert f["confidence"] == "中（差分级疑似，待人工复核）", f.get("confidence")
    assert f["ai_verdict"].startswith("待人工复核（三变体差分级为疑似"), f.get("ai_verdict")
    assert f.get("differential_method") == "payload_reflection"
    assert f.get("exploited") is None, "降级条不得打 exploited 标记"


# ---------------------------------------------------------------- 用例 5
def test_solid_finding_path_single_persist(monkeypatch, caplog):
    """实锤路径：1 条输入 => 1 次落库、1/1 confirmed（反向锁死正路未被误伤）。"""
    phase = _run(monkeypatch, caplog, {URL: EXPLOIT_SOLID}, [_finding()])

    assert len(phase.calls) == 1, phase.calls
    assert len(phase.findings) == 1
    assert _summary(caplog) == (1, 1)
    f = phase.findings[0]
    assert f["severity"] == "High", f.get("severity")
    assert f["exploited"] is True
    assert f.get("differential_method") is None


# ---------------------------------------------------------------- 用例 6
def test_mixed_batch_confirmed_never_exceeds_total(monkeypatch, caplog):
    """混合（1 降级 + 1 实锤）：2 条输入 => 2 次落库，confirmed <= 总数。"""
    vulns = [_finding(URL, "id"), _finding(URL2, "page")]
    phase = _run(monkeypatch, caplog,
                 {URL: EXPLOIT_DEMOTED, URL2: EXPLOIT_SOLID}, vulns)

    assert len(phase.calls) == 2, phase.calls
    assert len(phase.findings) == 2
    confirmed, total = _summary(caplog)
    assert total == 2
    assert confirmed == 1, "只有实锤那条该计入 confirmed: %d/%d" % (confirmed, total)
    assert confirmed <= total
