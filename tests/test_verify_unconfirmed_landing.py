# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# This file is part of VULNCLAW / pentest_platform.

"""回归测试：verify 阶段「未确认」finding 不得静默蒸发（R19 漏报根因修复）。

真实故障链（R19 实测 /struts2/action）：
- CORS 之外的第二个漏报端点。引擎产出「Struts2 OGNL注入(数学回显)」Critical，
  verify 阶段 _verify_cross 返回 insufficient_evidence（有效票 1/法定 2，2 路模型
  不可用）——该返回**恒不带** verification_method 键；
- 应用循环的未确认兜底分支（旧 phases_verify.py:2411-2420）只认
  `ai_result["verification_method"] == "local_fallback"`，于是既不 _add_finding，
  也不进 pending_review 台账 ⇒ finding 在 verify 阶段静默蒸发。

覆盖：
- Fix-A：insufficient_evidence / local_fallback ⇒ 保守保留落库 + 登记 verify_unconfirmed；
- Fix-B：真实非漏洞（有确认票的否定结论）⇒ 丢弃但补 ai_nonvuln 台账，不再静默；
- Fix-C：OGNL/SpEL 类型不得被通用「注入」分支截胡进 SQL 判据（规则表 + 技术信号）；
- Fix-D：annotate_chain_info 必须把回显判定写到顶层 echo_feature / has_response_diff
  （phases_verify._technical_signal_present 读的是顶层键）。
"""
from __future__ import annotations

import asyncio

import pytest

try:
    from vulnclaw.ai.v100.phases import phases_verify as pv
    from vulnclaw.engines.base import annotate_chain_info
    from vulnclaw.core.exploit_verify import SafeExploit
except (ImportError, AttributeError) as exc:  # pragma: no cover - 缺依赖时跳过
    pytest.skip(f"verify 落库相关模块无法导入: {exc}", allow_module_level=True)


_OGNL_TYPE = "Struts2 OGNL注入(数学回显)"
_OGNL_EVIDENCE = ("注入 OGNL `%{123+456}` 后响应回显运算结果 `579`（字面量消失、基线无）"
                  "—— OGNL 被服务端求值，可能可 RCE")
_LDAP_TYPE = "LDAP注入(通配符-全部匹配)"
_LDAP_EVIDENCE = "<pre>LDAPException: invalid search filter syntax</pre>"

#: 故意用非回环 fixture 主机：回环会命中 danger_guard 的 [lab-exempt] 放行规则
_URL = "http://fixture.local/struts2/action?method=x"


def _ognl_vuln(**extra) -> dict:
    f = {"type": _OGNL_TYPE, "url": _URL, "parameter": "method", "method": "GET",
         "payload": "%{123+456}", "evidence": _OGNL_EVIDENCE,
         "severity": "Critical", "engine_confidence": "高",
         "ai_verdict": "Bundle解析失败，采用规则结果"}
    f.update(extra)
    return f


def _neutral_vuln(**extra) -> dict:
    """中性 finding：本地规则与结构化技术信号**都不命中**的 type。

    只有这类 finding 才会走到应用循环的「未确认兜底」分支（现 phases_verify.py
    :2426），Fix-A / Fix-B 的台账语义必须在这条路径上验证。
    OGNL/LDAP fixture 会提前命中「引擎证据充分」保留分支（Fix-C 的效果），
    单独用它验证蒸发点会测错分支。
    """
    f = {"type": "内部信息泄露", "url": _URL, "parameter": "id", "method": "GET",
         "evidence": "响应体出现异常文本 abc123xyz", "severity": "High",
         "engine_confidence": "高", "ai_verdict": "Bundle解析失败，采用规则结果"}
    f.update(extra)
    return f


class _VerifyPhase:
    """最小 verify 阶段替身（与 tests/test_verify_confirm_writeback.py 同口径）。"""

    def __init__(self, pending, findings=None):
        self._pending_verify = list(pending)
        self._stream_touched_keys = set()
        self._max_pending_verify = 64
        self.findings = list(findings if findings is not None else pending)
        self._pending_review = []
        self._funnel = {"engine_hits": 0, "queued_for_verify": 0, "published": 0,
                        "dropped": {}}
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._a44_gate = None
        self._collaborator_domain = None
        self.burp_available = False
        self.session = object()

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    def _llm_degraded(self):
        return False

    def _local_rule_verify(self, vuln):
        return pv._local_rule_verify(self, vuln)

    async def _verify_with_burp_repeater(self, vuln):  # noqa: ARG002
        return {}

    async def _poll_collaborator_callback(self, expected_scan_id=None):  # noqa: ARG002
        return None

    def _add_finding(self, finding, source=""):  # noqa: ARG002
        self.findings.append(finding)

    @staticmethod
    def _finding_verify_key(v):
        from vulnclaw.ai.v100.orchestrator_stream import StreamVerifyMixin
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
    """零网络：关掉出站/重型依赖。"""
    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": False, "method": "fixture_tech"}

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
    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf, raising=False)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech, raising=False)


async def _insufficient_cross(vuln, model_count=3, preferred_model=None):  # noqa: ARG002
    """真实 _verify_cross 的「有效票不足」返回形态：恒不带 verification_method 键。"""
    return {"confirmed": False, "confidence": "unknown", "insufficient_evidence": True,
            "votes": [], "valid_votes": 1, "abstained": 2,
            "reason": "验证未能完成（有效票 1/法定 2，2 路模型不可用），不得据此判定为误报"}


async def _negative_cross(vuln, model_count=3, preferred_model=None):  # noqa: ARG002
    """有足够否定票的真实非漏洞结论。"""
    return {"confirmed": False, "confidence": "low", "votes": ["m1", "m2", "m3"],
            "reason": "多模型一致判定非漏洞"}


def test_insufficient_evidence_finding_is_landed_and_logged(monkeypatch):
    """Fix-A：证据不足的未确认 finding 必须落库（进最终 vulnerabilities）。"""
    _wire(monkeypatch)
    v = _neutral_vuln()
    phase = _VerifyPhase([v])
    phase._verify_cross = _insufficient_cross

    asyncio.run(pv._verify_all_findings(phase))

    assert v in phase.findings, (
        "证据不足的 finding 在 verify 阶段蒸发（旧实现只认 local_fallback 键）"
    )
    assert v.get("verify_insufficient_evidence") is True
    assert v.get("ai_verdict", "").startswith("待人工复核"), v.get("ai_verdict")


def test_insufficient_evidence_registers_pending_review_reason(monkeypatch):
    """Fix-A：同时登记 verify_unconfirmed 台账（REASONS 既有枚举，非自造）。"""
    _wire(monkeypatch)
    v = _neutral_vuln()
    phase = _VerifyPhase([v])
    phase._verify_cross = _insufficient_cross

    asyncio.run(pv._verify_all_findings(phase))

    reasons = [r.get("reason") for r in phase._pending_review]
    assert "verify_unconfirmed" in reasons, reasons


def test_true_negative_is_dropped_but_logged_as_ai_nonvuln(monkeypatch):
    """Fix-B：真实非漏洞丢弃，但必须补 ai_nonvuln 台账（不静默）。"""
    _wire(monkeypatch)
    v = _neutral_vuln()
    phase = _VerifyPhase([v])
    phase._verify_cross = _negative_cross

    asyncio.run(pv._verify_all_findings(phase))

    reasons = [r.get("reason") for r in phase._pending_review]
    assert "ai_nonvuln" in reasons, reasons
    assert phase._funnel["dropped"].get("verify_ai_nonvuln", 0) >= 1, phase._funnel


def test_ognl_type_not_hijacked_by_sql_branch():
    """Fix-C：含「注入」的 OGNL 类型必须走表达式求值判据，不被 SQL 分支截胡。"""
    v = {"type": _OGNL_TYPE, "evidence": _OGNL_EVIDENCE}
    assert pv._local_rule_verify(None, v) == "ognl_calc_marker"
    assert pv._technical_signal_present(v) is True


def test_ldap_type_still_hits_ldap_branch():
    """Fix-C 守恒：LDAP 分支优先级不得被 OGNL 分支挤掉。"""
    v = {"type": _LDAP_TYPE, "evidence": _LDAP_EVIDENCE}
    assert pv._local_rule_verify(None, v) == "ldap_error_marker"
    assert pv._technical_signal_present(v) is True


def test_sql_injection_rule_behaviour_unchanged():
    """Fix-C 守恒：纯 SQL 注入判据一字未动。"""
    v = {"type": "SQL注入", "evidence": "You have an error in your SQL syntax"}
    assert pv._local_rule_verify(None, v) == "sql_error_marker"
    assert pv._technical_signal_present(v) is True


def test_annotate_chain_info_writes_top_level_keys():
    """Fix-D：顶层 echo_feature / has_response_diff 必须落（phases_verify 读顶层）。"""
    f = annotate_chain_info({"type": _OGNL_TYPE, "evidence": _OGNL_EVIDENCE,
                             "status_code": 200}, _URL, "method")
    assert f["chain_info"]["echo_feature"] is True
    assert f["echo_feature"] is True
    assert f["has_response_diff"] is True


def test_annotate_chain_info_false_signal_stays_false():
    """Fix-D 守恒：`_evidence_echo_signal` 不得退化成恒 True（下游降级依赖 False）。"""
    f = annotate_chain_info({"type": "xss", "evidence": "普通叙述，无任何凭据"}, _URL, "q")
    assert f["chain_info"]["echo_feature"] is False
    assert f["echo_feature"] is False
    assert f["has_response_diff"] is False


def test_verify_ognl_uses_ognl_probe_syntax(monkeypatch):
    """Fix-C 配套：verify_ognl 必须用 %{a+b} 探针（通用 {{7*7}} 在 OGNL 端点无效）。"""
    seen = []

    async def _fake_get(test_url, session=None, timeout=None):  # noqa: ARG001
        # _build_test_url 会把载荷 URL 编码（%{123+456} → %25%7B123%2B456%7D），
        # 因此按解码后的查询参数匹配，而不是字面包含。
        import urllib.parse as _up
        q = _up.parse_qs(_up.urlsplit(test_url).query)
        payload = (q.get("method") or [""])[0]
        seen.append(payload)
        if payload == "%{123+456}":
            return (200, "<pre>value=579</pre>", {})
        return (200, "ok", {})

    monkeypatch.setattr("vulnclaw.core.exploit_verify.async_get", _fake_get)
    res = asyncio.run(SafeExploit.verify_ognl(_URL, "method", object()))

    assert seen[:1] == ["%{123+456}"], seen
    assert res["exploitable"] is True
    assert res["method"] == "calc_proof"
    assert "579" in res["evidence"]
