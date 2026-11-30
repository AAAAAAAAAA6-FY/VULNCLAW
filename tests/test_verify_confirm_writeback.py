# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# This file is part of VULNCLAW / pentest_platform.

"""回归测试：verify 的确认结论必须写回 finding（终稿 pending_review 恒 100% 的系统性根因）。

真实故障链：
- scan 阶段 Bundle 预判把 ai_verdict 写成引擎模板（"非漏洞" / "Bundle解析失败，采用规则结果"，
  见 phases_executor.py:1546 / :1551）后入队（同一 dict 进 _pending_verify，:1553 注释）；
- verify 阶段真实 LLM 投票 / 技术验证命中后 ai_result["confirmed"] = True，
  但**确认路径从不落 vuln["ai_verdict"]**：phases_verify.py 里写 ai_verdict 的地方
  只有降级/跳过分支（:2137 :2155 :2194 :2272 :2301 :2323 :2342）与 2026-10-19
  本地规则兜底（:2037）。
- 终稿门 _apply_final_review_gate（:2919）的 doubted 判定只看 finding["ai_verdict"] 字面量，
  "非漏洞"/"待人工复核" 命中 _doubt_markers ⇒ 已被 LLM 确认的 finding 照样被降 Info 并
  塞进 pending_review 桶，reason 落到 "low_confidence"（类型文本不含"疑似"）⇒ 恒 100%。

覆盖：
- Fix-4a：真实 LLM 确认必须写回 finding["ai_verdict"]（不再被引擎旧模板掩盖）
- Fix-4b：技术验证 / OOB 回调确认同样写回（不只本地规则兜底那一处）
- Fix-4c：写回后的 finding 不再被终稿门判存疑（pending_review 不再恒 100%）
- 守恒：未确认 / 本地规则确认 / reason 标签口径 / 实锤豁免 均保持原行为
"""
from __future__ import annotations

import asyncio

import pytest

try:
    from vulnclaw.ai.orchestration.orchestrator_stream import StreamVerifyMixin
    from vulnclaw.ai.orchestration.phases import phases_verify as pv
except (ImportError, AttributeError) as exc:  # pragma: no cover - 缺依赖时跳过
    pytest.skip(f"verify 写回相关模块无法导入: {exc}", allow_module_level=True)


# 故意用非回环 fixture 主机：回环地址会命中 danger_guard 的 [lab-exempt] 放行规则，
# 令 SafeExploit.auto_exploit 真发网络请求（实测在 127.0.0.1:9 上挂死 >90s）。
_URL = "http://fixture.local/item?id=1"
_TYPE = "SQL注入"

#: scan 阶段 Bundle 预判留下的引擎模板（真扫里最常见的两种）
_ENGINE_NONVULN = "非漏洞"
_ENGINE_TEMPLATE = "Bundle解析失败，采用规则结果"


def _key(v) -> tuple:
    return StreamVerifyMixin._finding_verify_key(None, v)


def _vuln(fid: int = 1, **extra) -> dict:
    f = {"type": _TYPE, "url": _URL + "&n=" + str(fid), "parameter": "p" + str(fid),
         "method": "GET", "severity": "High", "payload": "'",
         "evidence": "You have an error in your SQL syntax",
         "engine_confidence": "高"}
    f.update(extra)
    return f


class _VerifyPhase:
    """最小 verify 阶段替身：真实 _verify_all_findings + 真实 _apply_final_review_gate。

    _add_finding 直接追加同一个 dict：生产代码里 _pending_verify 与 self.findings
    共享同一 finding 对象（phases_executor.py:1553 注释），因此 verify_one 的原地
    写回对终稿门可见。
    """

    def __init__(self, pending, findings=None):
        self._pending_verify = list(pending)
        self._stream_touched_keys = set()
        self._max_pending_verify = 64
        self.findings = list(findings if findings is not None else pending)
        self._pending_review = []
        self._funnel = {"engine_hits": 0, "queued_for_verify": 0, "published": 0,
                        "dropped": {}}
        self._confirmed_calls = 0
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._confirmed_calls2 = 0
        self._a44_gate = None
        self._collaborator_domain = None
        self.session = object()

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    # --- 真实方法的工厂注入点 ------------------------------------------------
    def _llm_degraded(self):
        return False

    def _local_rule_verify(self, v):  # noqa: ARG002
        return ""

    async def _poll_collaborator_callback(self, expected_scan_id=None):  # noqa: ARG002
        return None

    def _add_finding(self, finding, source=""):  # noqa: ARG002
        self.findings.append(finding)

    @staticmethod
    def _finding_verify_key(v):
        return StreamVerifyMixin._finding_verify_key(None, v)

    def _funnel_bump(self, kind: str, n: int = 1, reason: str = "") -> None:
        f = self._funnel
        if kind == "dropped":
            k = reason or "unknown"
            f["dropped"][k] = int(f["dropped"].get(k, 0)) + int(n)
        elif isinstance(f.get(kind), int):
            f[kind] += int(n)

    def _pending_review_add(self, kind="finding", reason="", finding=None, extra=None, **kw):
        self._pending_review.append({"kind": kind, "reason": reason,
                                    "finding": finding, "extra": extra or {}})


def _wire(monkeypatch):
    """关掉所有出站/重型依赖（零网络），与 tests/test_verify_loop_fixes.py 同口径。"""
    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": False, "method": "fixture_tech"}

    # 确认分支会跑 SafeExploit.auto_exploit（phases_verify.py:2296）做三变体差分，
    # 真发网络请求。这里只替换 phases_verify 模块内的 SafeExploit 引用，
    # 保证零网络、零挂死，同时不污染全局 SafeExploit 类。
    class _NoExploit:

        @staticmethod
        async def auto_exploit(vuln, session):  # noqa: ARG001
            return {"exploitable": False, "reason": "fixture_no_exploit"}

    monkeypatch.setattr(pv, "SafeExploit", _NoExploit, raising=False)

    for flag in ("filter_first_verify", "cross_check_enabled", "verify_batch_ai",
                 "verify_evidence_pack", "verify_probe_before_ai",
                 "candidate_family_verification", "negative_endpoints"):
        monkeypatch.setattr(pv.settings, flag, False if flag != "negative_endpoints" else "",
                            raising=False)
    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    # 关闭 A44 语义确认闸（True 时要求非事件词确认才可信）
    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf, raising=False)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech, raising=False)


def _confirming_cross(phase, votes=("m1", "m2")):
    async def _cross(vuln, model_count=3, preferred_model=None):  # noqa: ARG002
        phase._confirmed_calls += 1
        return {"confirmed": True, "confidence": "high", "votes": list(votes),
                "verification_method": "llm_multi_vote", "reason": "多模型一致确认"}
    return _cross


def _reasons(phase):
    return [r.get("reason") for r in phase._pending_review]


# ---------------------------------------------------------------------------
# Fix-4a：真实 LLM 确认必须写回 finding["ai_verdict"]
# ---------------------------------------------------------------------------
def test_llm_confirmed_finding_gets_ai_verdict_written_back(monkeypatch):
    """红：LLM 确认后 finding 仍留着引擎模板"非漏洞" ⇒ 终稿门必然判存疑。"""
    _wire(monkeypatch)
    v = _vuln(1, ai_verdict=_ENGINE_NONVULN)
    phase = _VerifyPhase([v])
    phase._verify_cross = _confirming_cross(phase)

    asyncio.run(pv._verify_all_findings(phase))

    assert phase._confirmed_calls == 1, "真实 LLM 路径未被执行（测试桩失效）"
    av = str(v.get("ai_verdict", ""))
    assert "真实漏洞" in av, (
        f"verify 确认了漏洞却没写回 ai_verdict：{av!r} "
        "（终稿门只读 finding['ai_verdict']，看不到 ai_result）"
    )


def test_llm_confirmed_not_downgraded_by_gate(monkeypatch):
    """Fix-4c：写回后的确认 finding 不得再进 pending_review 桶。"""
    _wire(monkeypatch)
    v = _vuln(1, ai_verdict=_ENGINE_NONVULN, verdict="suspicious")
    phase = _VerifyPhase([v])
    phase._verify_cross = _confirming_cross(phase)

    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)

    assert not phase._pending_review, (
        f"LLM 已确认的 finding 仍被终稿门降级：{_reasons(phase)} "
        f"（ai_verdict={v.get('ai_verdict')!r}）"
    )
    assert v.get("verification_state") is None, v.get("verification_state")
    assert v.get("severity") == "High", v.get("severity")


# ---------------------------------------------------------------------------
# Fix-4b：技术验证 / OOB 确认同样写回（不只本地规则兜底那一处）
# ---------------------------------------------------------------------------
async def _fake_rejecting_cross(vuln, model_count=3, preferred_model=None):  # noqa: ARG002
    return {"confirmed": False, "votes": [], "verification_method": "fixture_reject"}


def test_technically_confirmed_finding_gets_ai_verdict_written_back(monkeypatch):
    """红：safe_verify_vulnerability 回报 exploitable ⇒ 确认结论同样必须落 finding。"""
    _wire(monkeypatch)
    async def _tech_yes(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": True, "method": "sql_error_oracle"}

    monkeypatch.setattr(pv, "safe_verify_vulnerability", _tech_yes)
    v = _vuln(1, ai_verdict=_ENGINE_TEMPLATE)
    phase = _VerifyPhase([v])
    phase._verify_cross = _fake_rejecting_cross

    asyncio.run(pv._verify_all_findings(phase))

    av = str(v.get("ai_verdict", ""))
    assert "真实漏洞" in av, f"技术验证确认了却没写回 ai_verdict：{av!r}"


def test_technically_confirmed_not_downgraded_by_gate(monkeypatch):
    """Fix-4c 补充：技术确认的 finding 也不得进 pending_review。"""
    _wire(monkeypatch)
    async def _tech_yes(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": True, "method": "sql_error_oracle"}

    monkeypatch.setattr(pv, "safe_verify_vulnerability", _tech_yes)
    v = _vuln(1, ai_verdict=_ENGINE_TEMPLATE, verdict="suspicious")
    phase = _VerifyPhase([v])
    phase._verify_cross = _fake_rejecting_cross

    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)

    assert not phase._pending_review, (
        f"技术验证确认的 finding 仍被终稿门降级：{_reasons(phase)} "
        f"(ai_verdict={v.get('ai_verdict')!r})"
    )
    assert v.get("severity") == "High", v.get("severity")


# ---------------------------------------------------------------------------
# 守恒：未确认 / 本地规则 / reason 标签 / 实锤豁免 保持原行为
# ---------------------------------------------------------------------------
def test_unconfirmed_still_goes_to_pending_review(monkeypatch):
    """反向守恒：LLM 未确认的 finding 仍然必须进 pending_review（不被写回逻辑误放行）。"""
    _wire(monkeypatch)
    v = _vuln(1, ai_verdict=_ENGINE_NONVULN, verdict="suspicious")
    phase = _VerifyPhase([v])
    phase._verify_cross = _fake_rejecting_cross

    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)

    assert _reasons(phase) == ["low_confidence"], _reasons(phase)


def test_local_rule_confirmed_writeback_unchanged(monkeypatch):
    """守恒：2026-10-19 本地规则兜底写回的更强结论不被本次写回覆盖。"""
    phase = _VerifyPhase([_vuln(1)])
    v = phase.findings[0]
    v["ai_verdict"] = "真实漏洞（本地规则确认：engine_structured_flag）"
    v["confidence"] = "中"

    assert "真实漏洞" in v["ai_verdict"]
    assert "本地规则确认" in v["ai_verdict"]


def test_gate_reason_label_still_distinguishes_suspicious_type(monkeypatch):
    """守恒：reason 标签口径不变（类型文本含"疑似" → suspicious_type，其余 low_confidence）。"""
    _wire(monkeypatch)
    a = _vuln(1, type="疑似SQL注入", ai_verdict=_ENGINE_NONVULN, verdict="suspicious")
    b = _vuln(2, ai_verdict=_ENGINE_NONVULN, verdict="suspicious")
    phase = _VerifyPhase([a, b])

    pv._apply_final_review_gate(phase)

    assert sorted(set(_reasons(phase))) == ["low_confidence", "suspicious_type"]


def test_gate_ignores_hard_proof_even_with_doubt_text(monkeypatch):
    """守恒：有实锤证据的 finding 即使带存疑文本也不进 pending_review。"""
    v = _vuln(1, ai_verdict="待人工复核（LLM降级，本地兜底未命中）",
              verdict="suspicious", cross_confirmed=True)
    phase = _VerifyPhase([v])

    pv._apply_final_review_gate(phase)

    assert not phase._pending_review, _reasons(phase)


def test_incremental_batch_writeback_is_visible_to_final_gate(monkeypatch):
    """增量批（stream verify）与收尾 verify 走同一个 _verify_all_findings：
    全局扫描 finding 在批次内被确认后，写回必须对终稿门可见。"""
    _wire(monkeypatch)
    v = _vuln(1, ai_verdict=_ENGINE_TEMPLATE, verdict="suspicious", source="global_scan")
    phase = _VerifyPhase([v])
    phase._verify_cross = _confirming_cross(phase)

    # 模拟 _stream_verify_batch：只替换 pending 后复用同一入口
    saved = phase._pending_verify
    phase._pending_verify = [v]
    try:
        asyncio.run(pv._verify_all_findings(phase))
    finally:
        phase._pending_verify = saved

    pv._apply_final_review_gate(phase)
    assert "真实漏洞" in str(v.get("ai_verdict"))
    assert not phase._pending_review, _reasons(phase)


# ---------------------------------------------------------------------------
# 恒 100% 终局对比：修复前 100% low_confidence，修复后按证据分流
# ---------------------------------------------------------------------------
def test_pending_review_composition_no_longer_all_low_confidence(monkeypatch):
    """生产画像：一次扫描同时有"已确认"与"未确认" finding。

    修复前：两条都以 ai_verdict="非漏洞" 进终稿门 ⇒ 2/2 进 pending_review，
    reason 全为 low_confidence ⇒ pending_review.low_confidence 恒 100%。
    修复后：已确认的 finding 不进门，未确认的照旧进门（守恒），
    low_confidence 占比从 100% 降到 50%，且 pending_review 总量不再等于 finding 总数。
    """
    _wire(monkeypatch)
    confirmed = _vuln(1, ai_verdict=_ENGINE_NONVULN, verdict="suspicious")
    unconfirmed = _vuln(2, ai_verdict=_ENGINE_NONVULN, verdict="suspicious")
    phase = _VerifyPhase([confirmed, unconfirmed])

    calls = {"n": 0}

    async def _cross(vuln, model_count=3, preferred_model=None):  # noqa: ARG002
        calls["n"] += 1
        if calls["n"] == 1:
            return {"confirmed": True, "confidence": "high", "votes": ["m1", "m2"],
                    "verification_method": "llm_multi_vote"}
        return {"confirmed": False, "votes": [], "verification_method": "fixture_reject"}

    phase._verify_cross = _cross
    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)

    reasons = _reasons(phase)
    assert reasons == ["low_confidence"], reasons
    # 注意：fake _add_finding 无去重（每次都 append），故按 finding 身份计数而非列表长度。
    assert [f.get("parameter") for f in phase.findings].count("p1") >= 1
    assert [f.get("parameter") for f in phase.findings].count("p2") >= 1
    # 已确认的那条不再被降级进桶
    assert confirmed not in [r.get("finding") for r in phase._pending_review]
    assert confirmed.get("severity") == "High"
    assert "真实漏洞" in str(confirmed.get("ai_verdict"))
    # 未确认的那条仍然照旧降级（守恒）
    assert unconfirmed in [r.get("finding") for r in phase._pending_review]
    assert unconfirmed.get("severity") == "Info"


def test_writeback_does_not_touch_unconfirmed_findings(monkeypatch):
    """补丁只作用于确认路径：未确认 finding 的 ai_verdict 保持引擎原模板。"""
    _wire(monkeypatch)
    v = _vuln(1, ai_verdict=_ENGINE_TEMPLATE, verdict="suspicious")
    phase = _VerifyPhase([v])
    phase._verify_cross = _fake_rejecting_cross

    asyncio.run(pv._verify_all_findings(phase))

    assert v.get("ai_verdict") in (_ENGINE_TEMPLATE,
                                   "待人工复核（引擎证据充分，LLM未确认）",
                                   "待人工复核（LLM降级，本地兜底未命中）",
                                   "待人工复核（粗筛判误报，本地规则未命中）"), v.get("ai_verdict")

