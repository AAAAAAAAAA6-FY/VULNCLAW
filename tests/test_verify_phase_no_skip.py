# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""verify 阶段「早退盲区」专线调查守卫（2026-10-21，窄任务单文件带红绿）。

调查对象：phases_verify._verify_all_findings 里的**两处提前 return** ——

    A. :1773  if not self._pending_verify: return （收尾验证队列为空）
    B. :1799+ if not pending_snapshot: return （pending 非空但全被 touched 过滤掉）

最初的怀疑是「这两处 return 让 verify 跳过真实验证，导致 pending_review 恒 100%」。
本文件把**真实语义**钉成可执行的判据（不是把怀疑写死），结论见每条用例 docstring：

  ① 主线：LLM 健康 + pending 非空未被吃掉 => 必须真发 LLM 交叉验证，调用数 == 条目数
     （受 verify_max_concurrent_ai 预算限制），严禁 0 调用。
  ② return A：pending 空 => 主交叉验证确实不跑（正确的空数据早退），但候选族收口
     必须已经跑过一次（:1765 的镜像调用在早退之前）。
  ③ return B：pending 全被 touched 吃掉 => 同样允许早退，收口仍须已跑。
  ④ 正常路径：head 镜像 + 尾部收口各一次（内部去重集合吸收重复劳动）。

为什么要把「没有缺陷」也钉成测试：AGENTS.md 第四节记录了本项目多次「测试全绿但功能
从未生效」。这里反向利用同一机制——把当前正确的行为冻住，一旦有人把 :1765 的镜像调用
删掉（或挪到早退之后），②/③ 立即转红。

全部离线：_verify_cross / safe_verify_vulnerability / SafeExploit.auto_exploit /
_verify_candidate_families 全部 monkeypatch 成记录器，零网络、零落盘。
"""
from __future__ import annotations

import asyncio

import pytest

from vulnclaw.ai.orchestration.phases import phases_verify as pv


IDOR_TYPE = "IDOR候选参数"


def _fkey(v):
    """与 orchestrator 同口径的最小去重键。"""
    return (str(v.get("url") or ""), str(v.get("parameter") or ""),
            str(v.get("type") or ""))


class _Counted:
    """调用计数器（真 LLM 交叉验证 / 候选族收口 / 技术验证 共用）。"""

    def __init__(self):
        self.cross = 0
        self.tech = 0
        self.exploit = 0
        self.candidate_family = 0

    async def do_cross(self, vuln, model_count=3, preferred_model=None):
        self.cross += 1
        return {"confirmed": False, "confidence": "low", "severity": "Low",
                "votes": [], "verification_method": "fixture-cross"}

    async def do_tech(self, vuln, session, interactsh_domain=None):
        self.tech += 1
        return {"exploitable": False, "method": "fixture"}

    async def do_exploit(self, vuln, session):
        self.exploit += 1
        return {"exploitable": False, "method": "fixture"}

    async def do_candidate_family(self, orch):
        self.candidate_family += 1
        return {"candidates": 0, "attempted": 0}


class _Sem:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


#: 一条普通（非候选族）finding：够资格进真验证队列。
_PLAIN = {
    "type": "SQL注入",
    "url": "http://fixture.local/p",
    "parameter": "id",
    "severity": "High",
    "evidence": "MySQL syntax error near ''",
    "payload": "' OR 1=1--",
    "engine_confidence": "高",
}


#: 一条候选族 finding（type 命中 _CANDIDATE_FAMILY_BY_TYPE）。
_CANDIDATE = {
    "type": IDOR_TYPE,
    "url": "http://fixture.local/api/u/2",
    "parameter": "id",
    "is_candidate": True,
}


class _StubOrch:
    """最小 orchestrator 替身：只提供被测函数真正读到的状态。

    绑定口径与 phases/__init__.py::bind_phase_methods 一致
    （_verify_all_findings 是模块级函数，按 MethodType 绑成方法）。
    """

    def __init__(self, pending=(), findings=(), touched=()):
        self._pending_verify = [dict(v) for v in pending]
        self.findings = [dict(v) for v in findings]
        self.session = None
        self._stream_touched_keys = set(touched)
        self._max_pending_verify = 2000
        self._concurrency_semaphore = _Sem()
        self._collaborator_domain = ""
        self.target = "http://fixture.local"
        self.rate_limiter = None
        self._cf_verified_keys = set()

    # —— staticmethod 口径（bind_phase_methods::_STATIC_METHODS）——
    _finding_verify_key = staticmethod(_fkey)
    _severity_verify_plan = staticmethod(pv._severity_verify_plan)
    _should_upgrade_low_info = staticmethod(pv._should_upgrade_low_info)

    # —— 实例口径（运行时可 patch）——
    _verify_cross_batch = pv._verify_cross_batch
    _local_rule_verify = pv._local_rule_verify
    _verify_all_findings = pv._verify_all_findings
    _llm_degraded = pv._llm_degraded
    _note_ai_call_result = pv._note_ai_call_result
    _ai_call_fail_streak_limit_degraded = pv._ai_call_fail_streak_limit_degraded
    _ai_degrade_exit = pv._ai_degrade_exit

    def _add_finding(self, vuln):
        self.findings.append(vuln)

    def _funnel_bump(self, *args, **kwargs):
        return None

    def _pending_review_add(self, **kwargs):
        return {"ok": True}


@pytest.fixture()
def counted(monkeypatch):
    """把四个外部依赖换成记录器，并把开关调到「可预测」的一档。"""
    c = _Counted()

    class _SE:
        auto_exploit = staticmethod(c.do_exploit)

    monkeypatch.setattr(pv, "safe_verify_vulnerability", c.do_tech, raising=True)
    monkeypatch.setattr(pv, "SafeExploit", _SE, raising=True)
    monkeypatch.setattr(pv, "_verify_candidate_families", c.do_candidate_family, raising=False)
    # 关掉旁路分流，让「多少条进真验证」完全由 return / 预算决定
    monkeypatch.setattr(pv.settings, "filter_first_verify", False, raising=False)
    monkeypatch.setattr(pv.settings, "cross_check_enabled", False, raising=False)
    monkeypatch.setattr(pv.settings, "verify_batch_ai", False, raising=False)
    monkeypatch.setattr(pv.settings, "verify_evidence_pack", False, raising=False)
    monkeypatch.setattr(pv.settings, "verify_probe_before_ai", False, raising=False)
    monkeypatch.setattr(pv.settings, "candidate_family_verification", False, raising=False)
    monkeypatch.setattr(pv.settings, "verify_max_concurrent_ai", 80, raising=False)
    monkeypatch.setattr(pv.settings, "verify_max_low_info_ai", 30, raising=False)
    return c


def _run(orch, counted):
    """驱动一遍收尾验证，并记录真 LLM 交叉验证次数。"""
    orch._verify_cross = counted.do_cross
    asyncio.run(orch._verify_all_findings())


# ---------------------------------------------------------------------------
# ① 主线：LLM 健康 + 队列非空 => 必须真验证（这是「没跳过」的唯一硬判据）
# ---------------------------------------------------------------------------
def test_healthy_pending_really_calls_llm_cross_verify(counted):
    """pending 非空且未被 touched 吃掉 => 每条都必须真跑一次 LLM 交叉验证。

    这是本文件的**核心防回退线**：若哪天有人在 :1773/:1814 之前塞了无条件早退，
    cross 调用数会从 N 掉到 0 —— 正是最初怀疑的「跳过真验证」形态。
    """
    orch = _StubOrch(pending=[dict(_PLAIN) for _ in range(5)])
    _run(orch, counted)

    assert counted.cross == 5, (
        "LLM 健康、pending 非空时却一条都没真验证（cross=%d）："
        "verify 阶段跳过了真实验证" % counted.cross
    )


def test_ai_budget_caps_not_skips_verification(counted):
    """AI 预算是「限速」不是「跳过」：超出配额的条目仍有结局（不静默消失）。"""
    orch = _StubOrch(pending=[dict(_PLAIN) for _ in range(100)])
    _run(orch, counted)

    assert counted.cross == 80, (
        "AI 预算应把真验证限到 80 次，实得 %d" % counted.cross
    )
    assert len(orch.findings) == 100, (
        "预算外的条目被静默丢弃（剩 %d/100）：未验证不等于不存在，必须留痕入 findings"
        % len(orch.findings)
    )


# ---------------------------------------------------------------------------
# ② return A 的真实语义：空队列早退，但候选族收口已在早退之前镜像跑过
# ---------------------------------------------------------------------------
def test_empty_pending_still_runs_candidate_family_before_return(counted):
    """pending 为空 => 主交叉验证确实不跑（空数据早退，正确）；

    但 _verify_candidate_families 必须在 return 之前已经跑过一次。
    :1765 的镜像调用就是为了补这个盲区：候选只存在于 self.findings 时，
    函数尾部的收口点走不到。删掉它 => 本用例转红。
    """
    orch = _StubOrch(pending=[], findings=[dict(_CANDIDATE)])
    _run(orch, counted)

    assert counted.cross == 0, "空队列时不应发起任何 LLM 交叉验证"
    assert counted.candidate_family == 1, (
        "早退盲区回归：候选族收口在 return A 之前未被调用（%d 次）"
        % counted.candidate_family
    )


# ---------------------------------------------------------------------------
# ③ return B 的真实语义：pending 全被 stream 吃掉 => 允许早退，收口仍须已跑
# ---------------------------------------------------------------------------
def test_all_touched_still_runs_candidate_family_before_return(counted):
    """pending 非空但全被 _stream_touched_keys 过滤掉 => 同样早退，
    收口点仍必须在 return 之前执行过一次。
    """
    plain = dict(_PLAIN)
    orch = _StubOrch(pending=[plain], findings=[dict(_CANDIDATE)],
                     touched={_fkey(plain)})
    _run(orch, counted)

    assert counted.cross == 0, "全被 touched 吃掉的条目不应重复跑 LLM 验证"
    assert counted.candidate_family == 1, (
        "早退盲区回归：候选族收口在 return B 之前未被调用（%d 次）"
        % counted.candidate_family
    )


# ---------------------------------------------------------------------------
# ④ 正常路径：head 镜像 + 尾部收口各一次（内部去重集合吸收重复劳动）
# ---------------------------------------------------------------------------
def test_normal_path_runs_candidate_family_twice(counted):
    """pending 非空 => head 镜像调用（:1765）与尾部收口（:2419）各执行一次，共 2 次。

    _verify_candidate_families 内部按 (url, param, family) 去重，第二次是零重复劳动；
    这里钉的是「两端调用都在」的结构。若有人删掉任一端，次数会从 2 掉到 1。
    """
    orch = _StubOrch(pending=[dict(_PLAIN)], findings=[dict(_CANDIDATE)])
    _run(orch, counted)

    assert counted.candidate_family == 2, (
        "候选族收口调用次数异常（期望 head+tail=2，实得 %d）"
        % counted.candidate_family
    )
    assert counted.cross == 1, "主线单条应真验证一次，实得 %d" % counted.cross
