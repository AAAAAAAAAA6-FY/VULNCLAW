# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""报告计数 / 日志可信度回归（5 用例，2026-10-17）—— T5。

## 缺陷本体（改动前就存在：phases_verify._verify_all_findings 的差分降级分支）

三变体差分**明确否证**时，降级分支落库一次（_add_finding + verified_count += 1），
但**没有 continue** ⇒ 控制流继续落到同一个「已确认」判定块末尾的
通用「已确认」落库（_add_finding + verified_count += 1 + 「✅ 确认漏洞」日志）：

  * 同一条降级 finding 的 _add_finding 被调用**两次**（落库前判重拦掉了第二条，
    但计数与日志已经错了）；
  * verified_count **+2** ⇒ 总结日志出现 N>M 的不可能值（实测 "2/1 confirmed"）；
  * 降级 finding 被打上「✅ 确认漏洞」—— 它恰恰是**没有**确证的那一条。

## 修法（本文件守护它）

降级分支在落库**前**一次定死降级等级/置信度（Medium / 中（差分级疑似，待人工复核））
并 **continue**：

  1. 同一条 finding 只落库一次；
  2. 降级 finding **不计入** confirmed 计数、**不打**「✅ 确认漏洞」日志；
  3. 只保留它自己的 ⚠️ 降级日志（真人复核入口）；
  4. 非降级（实锤）路径**其余字段逐字不变**（用例 4 反向锁死）。2026-10-21 起唯一
   允许的差异是 ai_verdict：确认路径必须把「真实漏洞（…确认）」写回 finding，
   这是终结 pending_review.low_confidence 恒 100% 的最小改动（见
   tests/test_verify_confirm_writeback.py）。

**全部离线**：SafeExploit.auto_exploit / safe_verify_vulnerability /
_verify_candidate_families 全换本地替身，零网络、零落盘。
"""
from __future__ import annotations

import asyncio
import logging
import re
import types

from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key
from vulnclaw.ai.orchestration.phases import phases_verify as pv

URL = "http://fixture.local/api/orders/1"
URL2 = "http://fixture.local/api/users/2"

AI_CONFIRMED = {"confirmed": True, "severity": "High", "confidence": "高",
                "votes": ["m1", "m2", "m3"]}
# 差分**明确否证**（method 不在 unsupported/error/fetch_failed ⇒ 允许降级）
DEMOTE_EXPLOIT = {"exploitable": True, "method": "reflection",
                  "evidence": "marker echoed in both variants",
                  "differential": {"confirmed": False, "method": "reflection"}}
# 无差分 / 差分通过 ⇒ 实锤路径
GENUINE_EXPLOIT = {"exploitable": True, "method": "three_variant_signal",
                   "evidence": "id=1 -> HTTP 500 :: SQL syntax error", "confidence": 100}

_EXPLOIT_RESULTS: dict = {}


def _vuln(url=URL, parameter="id"):
    return {"type": "SQL注入", "url": url, "parameter": parameter, "severity": "High",
            "payload": "1", "evidence": "id=1 -> HTTP 500",
            "curl_command": "curl -s " + url + "?" + parameter + "=1%27"}


class _FakePhase:
    """最小编排器替身：属性/方法与真实 orchestrator 同名同义，零 IO。

    _add_finding 记账**每一次调用**（"落库几次"的可观测面），并按
    finding_dedup_key（四元组，全项目唯一真源）判重入库 —— 与
    V100Orchestrator._add_finding 同口径；High/Critical 一并登记 E4 早停台账。
    """

    def __init__(self, vulns):
        self._pending_verify = list(vulns)
        self.findings = []
        self.added = []                     # 每次 _add_finding 的现场快照
        self._finding_keys = set()
        self._confirmed_params = set()      # E4 早停台账（与真实实现同口径）
        self._max_pending_verify = 8
        self.session = object()
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._collaborator_domain = None
        self._stream_touched_keys = set()
        self.rate_limiter = types.SimpleNamespace(current_qps=9.9)

    async def _verify_cross(self, vuln, model_count=3, preferred_model=None):  # noqa: ARG002
        return dict(AI_CONFIRMED)

    def _llm_degraded(self):
        return False

    def _should_upgrade_low_info(self, vuln):
        return pv._should_upgrade_low_info(vuln)

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    def _local_rule_verify(self, vuln):  # noqa: ARG002
        return None

    def _funnel_bump(self, *args, **kwargs):  # noqa: ARG002
        return None

    def _add_finding(self, finding, source=""):  # noqa: ARG002
        self.added.append({k: finding.get(k) for k in
                           ("url", "type", "parameter", "severity", "confidence", "ai_verdict")})
        key = finding_dedup_key(finding)
        if key not in self._finding_keys:
            self._finding_keys.add(key)
            self.findings.append(finding)
            if str(finding.get("severity", "")).lower() in ("high", "critical"):
                self._confirmed_params.add(
                    (finding.get("url", ""), finding.get("parameter", "")))


def _wire(monkeypatch, results):
    """把所有出站/重型依赖换成替身（零网络）。"""
    _EXPLOIT_RESULTS.clear()
    _EXPLOIT_RESULTS.update(results)

    async def _fake_exploit(vuln, session):  # noqa: ARG001
        return dict(_EXPLOIT_RESULTS[vuln["url"]])

    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": False, "method": "fixture_tech"}

    for flag, val in (("filter_first_verify", False), ("cross_check_enabled", False),
                      ("verify_batch_ai", False), ("verify_evidence_pack", False),
                      ("verify_probe_before_ai", False),
                      ("candidate_family_verification", False), ("negative_endpoints", "")):
        monkeypatch.setattr(pv.settings, flag, val, raising=False)
    monkeypatch.setattr(pv, "SafeExploit", types.SimpleNamespace(auto_exploit=_fake_exploit))
    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech)


def _run(monkeypatch, caplog, results, vulns=None):
    """真跑 phases_verify._verify_all_findings（外部依赖全部已替身化）。"""
    caplog.set_level(logging.INFO, logger="pentest_agent")
    _wire(monkeypatch, results)
    phase = _FakePhase(vulns if vulns is not None else [_vuln()])
    asyncio.run(pv._verify_all_findings(phase))
    return phase


def _summary(caplog):
    """从总结日志抠出 (N, M)：Cross verification complete: N/M confirmed。"""
    hits = [r.getMessage() for r in caplog.records
            if "Cross verification complete" in r.getMessage()]
    assert len(hits) == 1, hits
    m = re.search(r": *(\d+)/(\d+) *confirmed", hits[0])
    assert m, hits[0]
    return int(m.group(1)), int(m.group(2))


def _messages(caplog):
    return [r.getMessage() for r in caplog.records]


def _confirmed_logs(caplog):
    return [m for m in _messages(caplog) if "✅ 确认漏洞" in m]


# ------------------------------------------------------------------ 用例 1
def test_demoted_finding_is_added_exactly_once(monkeypatch, caplog):
    """降级 finding ⇒ _add_finding 只被调用一次（修复前实测 2 次）。"""
    phase = _run(monkeypatch, caplog, {URL: DEMOTE_EXPLOIT})

    assert len(phase.added) == 1, phase.added
    assert len(phase.findings) == 1
    assert phase.added[0]["url"] == URL
    assert phase.added[0]["ai_verdict"].startswith("待人工复核（三变体差分级为疑似")
    # 顺带：落库时等级**已经**是 Medium ⇒ 降级 finding 不登记进 E4 早停台账。
    # 修复前第一次落库时 severity 还是 High ⇒ 台账被降级 finding 污染，后续
    # 「同类已确认 ⇒ 跳过剩余引擎」会因此早停掉同类真实检测。
    assert phase._confirmed_params == set(), phase._confirmed_params


# ------------------------------------------------------------------ 用例 2
def test_demoted_finding_is_not_counted_as_confirmed(monkeypatch, caplog):
    """降级 finding ⇒ 不计入 confirmed 计数（修复前实测 2/1）。"""
    _run(monkeypatch, caplog, {URL: DEMOTE_EXPLOIT})

    n, m = _summary(caplog)
    assert m == 1
    assert n == 0, "降级 finding 被计成 confirmed：%s/%s" % (n, m)


# ------------------------------------------------------------------ 用例 3
def test_demoted_finding_has_no_confirmed_log(monkeypatch, caplog):
    """降级 finding ⇒ 不打「✅ 确认漏洞」，日志只留 ⚠️ 降级那条。"""
    _run(monkeypatch, caplog, {URL: DEMOTE_EXPLOIT})

    assert _confirmed_logs(caplog) == []
    demote = [m for m in _messages(caplog) if "降级为疑似" in m]
    assert len(demote) == 1, demote      # 非空 ⇒ 上面的空断言不是「日志根本没跑」
    assert "SQL注入" in demote[0]


# ------------------------------------------------------------------ 用例 4
def test_genuine_path_behaviour_unchanged(monkeypatch, caplog):
    """实锤路径：1 次落库、1/1 confirmed、一次「✅ 确认漏洞」，且确认结论已写回 ai_verdict。

    2026-10-21：本用例原先锁死「非降级路径**不写** ai_verdict」（逐字不变）。那正是
    pending_review.low_confidence 恒 100% 的病根：确认路径不写 ai_verdict，终稿门
    _apply_final_review_gate 只读到 scan 阶段 Bundle 预检模板 "非漏洞"，命中 _doubt_markers
    ⇒ 实锤发现仍被判存疑。契约改为「确认路径必须写回真实漏洞」，其余断言不变。
    """
    phase = _run(monkeypatch, caplog, {URL: GENUINE_EXPLOIT})

    assert len(phase.added) == 1
    assert len(phase.findings) == 1
    assert _summary(caplog) == (1, 1)
    assert len(_confirmed_logs(caplog)) == 1

    f = phase.findings[0]
    assert (f["severity"], f["confidence"]) == ("High", "高")
    assert f["exploited"] is True
    assert f["exploit_method"] == "three_variant_signal"
    assert f["reproduced"] is True
    assert f["votes"] == AI_CONFIRMED["votes"]
    assert "differential_method" not in f      # 实锤路径不沾降级字段
    # 2026-10-21（verify 确认写回归一）：确认路径必须把确认结论写回 finding
    # 的 ai_verdict，否则终稿门只读到 scan 阶段的 Bundle 模板（"非漏洞"），
    # 实锤发现照样被降级进 pending_review ⇒ pending_review.low_confidence 恒 100%。
    # 这里反向锁死新契约：有写回、且写回的是确认语气（不是降级/待复核语气）。
    av = f.get("ai_verdict", "")
    assert av.startswith("真实漏洞"), av
    assert "待人工复核" not in av, av
    assert "非漏洞" not in av, av
    assert phase._confirmed_params == {(URL, "id")}


# ------------------------------------------------------------------ 用例 5
def test_summary_confirmed_count_never_exceeds_total(monkeypatch, caplog):
    """总结日志 N ≤ M：混合（1 降级 + 1 实锤）也不得出现 "2/1" 这类不可能值。"""
    phase = _run(monkeypatch, caplog, {URL: DEMOTE_EXPLOIT, URL2: GENUINE_EXPLOIT},
                 vulns=[_vuln(URL), _vuln(URL2, parameter="uid")])

    n, m = _summary(caplog)
    assert m == 2 and len(phase.findings) == 2
    assert n == 1, "只有实锤那条该计入 confirmed：%s/%s" % (n, m)
    assert n <= m, "出现 N>M 不可能值：%s/%s" % (n, m)
    assert "2/1 confirmed" not in " ".join(_messages(caplog))   # 修复前的字面症候