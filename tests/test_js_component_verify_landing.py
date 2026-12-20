# -*- coding: utf-8 -*-
"""jslib 落地回归测试：js_library_cve 识别到前端组件后必须真正进报告。

2026-10-21 修复背景（jslib）：r16 报告（report_http___127_0_0_1_8090_20261021_031653）
里 url 含 /static/ 的 finding **0 条**，而 r16_scan.log 有 27 行
"🔍 [JsLibCVE] ... 识别到前端库"。三层根因：
  F3 执行层：串行 27×~3s 撞 phases_executor 的 ENGINE_TASK_TIMEOUT_S=90
      ⇒ asyncio.wait_for 取消整个 scan()，已识别结果整体丢弃；
  F4 调度层：Low/Info 组件落 "skip_low" 档 ⇒ ai_verdict="低优先级，已跳过验证"；
  F5 终稿门：LLM 判 false 时组件无确定性背书 ⇒ ai_verdict 含"待人工复核"
      ⇒ _apply_final_review_gate 压进 pending_review / 降级 Info。

F3 由 tests/test_js_library_cve_concurrency.py 锁死；本文件锁死 F4/F5：
组件版本发现是**确定性事实**（库名+版本可直接读，是否低于安全版本由 CVE 表判定，
不需要 LLM 投票），因此既不该花 LLM 预算，也不该被"未确认"降级。
"""
from __future__ import annotations
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）

import asyncio

import pytest

# ⚠️ 2026-10-28 修正：本文件曾用 `try/except ImportError -> pytest.skip(...)`
# 包住下面两个 import。那个写法把**接口漂移**静默吞成了"跳过"：
#   `vulnclaw.ai.orchestration.orchestrator_stream` 后来被重构掉了，两个静态方法搬到
#   `vulnclaw.ai.orchestration.orchestrator`（`_finding_verify_key` / `_classify_finding_verdict`），
#   而本文件仍在 import 旧模块 ⇒ 每轮都 `0 collected`（EXIT=5），
#   **看起来"没红"，实际一条断言都没跑**。
# 这正是本仓库最危险的"守卫假绿"：skip 比失败更糟 —— 失败会有人修，skip 不会。
# 现在改为**硬导入**：接口再漂就当场 ImportError。
from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
from vulnclaw.ai.orchestration.phases import phases_verify as pv


# 这两个方法已从 `orchestrator_stream.StreamVerifyMixin` 搬到
# `orchestrator.V100Orchestrator`，保留同名引用以便下方断言路径不变。
StreamVerifyMixin = V100Orchestrator

import vulnclaw.engines.logic_leak_engines_2 as engine_mod
from vulnclaw.engines.logic_leak_engines_2 import JsLibraryCveEngine


_LIB = "jQuery"
_VER = "1.7.1"
_SAFE = "3.5.0"
_CVE = "CVE-2020-11022"
_JS_URL = LAB_BASE + "/static/jquery-1.7.1.js"


def _component_vuln(fid: int = 1, severity: str = "Medium", **extra) -> dict:
    """复刻 JsLibraryCveEngine 真实产出的 finding 形状（含新增结构化字段）。"""
    f = {
        "type": f"前端组件漏洞（组件 · {_CVE}）：{_LIB} {_VER}",
        "url": f"{_JS_URL}?n={fid}",
        "parameter": "",
        "method": "GET",
        "severity": severity,
        "evidence": (
            f"{_JS_URL} 暴露前端组件 {_LIB} {_VER}，低于安全版本 {_SAFE}，"
            f"命中 {_CVE}（已知组件 CVE）"
        ),
        "engine_confidence": "高",
        "confidence": "medium",
        "component_library": _LIB,
        "component_version": _VER,
        "component_safe_version": _SAFE,
        "component_cve": _CVE,
    }
    f.update(extra)
    return f


def _text_only_component_vuln(**extra) -> dict:
    """老报告形态：只有 type/evidence 文本，没有结构化组件字段。"""
    f = _component_vuln(**extra)
    for k in ("component_library", "component_version", "component_safe_version", "component_cve"):
        f.pop(k, None)
    return f


class _VerifyPhase:
    """_verify_all_findings / _apply_final_review_gate 所需的最小替身。"""

    def __init__(self, pending, findings=None):
        self._pending_verify = list(pending)
        self._stream_touched_keys = set()
        self._max_pending_verify = 64
        self.findings = list(findings if findings is not None else pending)
        self._pending_review = []
        self._funnel = {"engine_hits": 0, "queued_for_verify": 0, "published": 0, "dropped": {}}
        self._confirmed_calls = 0
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._a44_gate = None
        self._collaborator_domain = None
        self.burp_available = False
        self.session = object()
        self.target = LAB_BASE + ""

    def _severity_verify_plan(self, severity, vuln=None):
        return pv._severity_verify_plan(severity, vuln)

    def _llm_degraded(self):
        return False

    def _should_upgrade_low_info(self, v):
        return pv._should_upgrade_low_info(v)

    def _local_rule_verify(self, v):
        return pv._local_rule_verify(self, v)

    async def _verify_with_burp_repeater(self, vuln):
        return {}

    async def _poll_collaborator_callback(self, expected_scan_id=None):
        return None

    def _add_finding(self, finding, source=""):
        # 复刻生产 orchestrator.py:1719-1722：入库即分级，终稿门只认 verdict。
        try:
            finding["verdict"] = StreamVerifyMixin._classify_finding_verdict(finding)
        except Exception:
            pass
        self.findings.append(finding)

    @staticmethod
    def _finding_verify_key(v):
        return StreamVerifyMixin._finding_verify_key(None, v)

    def _funnel_bump(self, kind, n=1, reason=""):
        if kind == "dropped":
            self._funnel["dropped"][reason] = self._funnel["dropped"].get(reason, 0) + n
        else:
            self._funnel[kind] = self._funnel.get(kind, 0) + n

    def _pending_review_add(self, kind="finding", reason="", finding=None, extra=None, **kw):
        self._pending_review.append(
            {"kind": kind, "reason": reason, "finding": finding, "extra": extra or {}}
        )


def _wire(monkeypatch):
    for flag in (
        "filter_first_verify",
        "cross_check_enabled",
        "verify_batch_ai",
        "verify_evidence_pack",
        "verify_probe_before_ai",
        "candidate_family_verification",
        "negative_endpoints",
    ):
        monkeypatch.setattr(
            pv.settings, flag, "" if flag == "negative_endpoints" else False, raising=False
        )

    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):
        return {"exploitable": False, "method": "fixture_tech"}

    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf, raising=False)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech, raising=False)


def _counting_rejecting_cross(phase):
    async def _cross(vuln, model_count=3, preferred_model=None):
        phase._confirmed_calls += 1
        return {"confirmed": False, "votes": [], "verification_method": "fixture_reject"}

    return _cross


def _reasons(phase):
    return [r.get("reason") for r in phase._pending_review]


# ---------------------------------------------------------------------------
# 1) 标记函数本身：结构化字段 / 纯文本老报告都要认，且不得泛化到别的类型
# ---------------------------------------------------------------------------
def test_component_marker_recognizes_structured_finding():
    assert pv._component_version_marker(_component_vuln()) == "component_version_marker"


def test_component_marker_recognizes_text_only_finding():
    """老报告只留 type/evidence 文本，也必须被确定性背书识别（不能只认新字段）。"""
    assert pv._component_version_marker(_text_only_component_vuln()) == "component_version_marker"


def test_component_marker_not_generalized_to_info_leak():
    """守恒：信息泄露类 finding 不得被组件分支放行（SP29 既有负例口径）。"""
    v = {"type": "信息泄露", "evidence": "xxx"}
    assert pv._component_version_marker(v) == ""
    assert pv._technical_signal_present(v) is False


def test_component_marker_requires_cve_and_version():
    """缺 CVE 或缺版本号的"疑似使用某库"不得当作确定性事实。"""
    no_cve = _component_vuln(component_cve="CVE-待标注", type="前端组件漏洞（组件 · CVE-待标注）：jQuery 1.7.1")
    no_cve["evidence"] = "暴露前端组件 jQuery 1.7.1"
    assert pv._component_version_marker(no_cve) == ""
    no_ver = {"type": "前端组件漏洞：jQuery", "evidence": "暴露前端组件 jQuery"}
    assert pv._component_version_marker(no_ver) == ""


def test_component_local_rule_verify_returns_marker():
    assert pv._local_rule_verify(None, _component_vuln()) == "component_version_marker"
    assert pv._technical_signal_present(_component_vuln()) is True


# ---------------------------------------------------------------------------
# 2) 端到端：组件 finding 必须落地成"真实漏洞"，且不花 LLM 预算
# ---------------------------------------------------------------------------
def test_component_finding_lands_without_llm(monkeypatch):
    """红：旧代码里组件 finding 走 LLM 投票，判 false 后落成"待人工复核"甚至被丢弃。"""
    _wire(monkeypatch)
    v = _component_vuln()
    phase = _VerifyPhase([v])
    phase._verify_cross = _counting_rejecting_cross(phase)

    asyncio.run(pv._verify_all_findings(phase))

    av = str(v.get("ai_verdict", ""))
    assert "真实漏洞" in av, f"组件版本确定性发现未落地为真实漏洞：{av!r}"
    assert v.get("_verify_failed") is None
    assert phase._confirmed_calls == 0, (
        "组件版本是确定性事实，不应消耗 LLM 投票（当前仍走了 verify 档）"
    )


def test_component_finding_reports_versions(monkeypatch):
    """ai_verdict 必须带出库名/版本/安全版本/CVE，供报告与人工复核直接采信。"""
    _wire(monkeypatch)
    v = _component_vuln()
    phase = _VerifyPhase([v])
    asyncio.run(pv._verify_all_findings(phase))
    av = str(v.get("ai_verdict", ""))
    for token in (_LIB, _VER, _SAFE, _CVE):
        assert token in av, f"{token} 未写进 ai_verdict：{av!r}"


def test_component_low_severity_not_skipped_as_low_priority(monkeypatch):
    """红：Low 档组件（React/underscore/Vue/DOMPurify 常为 Low）在低优先级预算为 0 时
    被 skip_low 吞掉 ⇒ ai_verdict='低优先级，已跳过验证' ⇒ 报告里 0 条。"""
    _wire(monkeypatch)
    monkeypatch.setattr(pv.settings, "verify_max_low_info_ai", 0, raising=False)
    v = _component_vuln(severity="Low")
    phase = _VerifyPhase([v])

    asyncio.run(pv._verify_all_findings(phase))

    av = str(v.get("ai_verdict", ""))
    assert "低优先级" not in av, f"组件 finding 被 skip_low 跳过：{av!r}"
    assert "真实漏洞" in av, av


def test_component_finding_not_downgraded_by_final_gate(monkeypatch):
    """红：终稿门只看 ai_verdict，组件 finding 曾因含"待人工复核"被压进 pending_review。"""
    _wire(monkeypatch)
    v = _component_vuln(severity="High")
    phase = _VerifyPhase([v])
    phase._verify_cross = _counting_rejecting_cross(phase)

    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)

    assert "真实漏洞" in str(v.get("ai_verdict", "")), (
        f"组件 finding 未落地为真实漏洞：{v.get('ai_verdict')!r}"
    )
    assert not phase._pending_review, (
        f"组件 finding 被终稿门降级：{_reasons(phase)} (ai_verdict={v.get('ai_verdict')!r})"
    )
    assert v.get("verification_state") is None, v.get("verification_state")
    assert v.get("severity") == "High", v.get("severity")


def test_component_finding_low_severity_not_downgraded_by_final_gate(monkeypatch):
    _wire(monkeypatch)
    monkeypatch.setattr(pv.settings, "verify_max_low_info_ai", 0, raising=False)
    v = _component_vuln(severity="Low")
    phase = _VerifyPhase([v])
    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)
    assert not phase._pending_review, _reasons(phase)
    assert v.get("severity") == "Low", v.get("severity")


# ---------------------------------------------------------------------------
# 3) 守恒：非组件类型仍走原路径（不得被本次改动顺手放行）
# ---------------------------------------------------------------------------
def test_sql_finding_still_downgraded_when_llm_rejects(monkeypatch):
    _wire(monkeypatch)
    v = {
        "type": "SQL注入",
        "url": "http://127.0.0.1:9/item?id=1",
        "parameter": "id",
        "method": "GET",
        "severity": "High",
        "payload": "'",
        # 有引擎技术信号（走 tech_signal_retain 保守保留），但**不含 R17a 硬证据签名**
        # （"sql syntax" 等 DB 报错文本）——本 fixture 测的是"非组件 finding 不得被组件
        # 分支放行，verify 未背书时仍进 pending_review"的守恒护栏。
        "evidence": "响应 error（注入参数附近，无完整 SQL 报错签名）",
        "engine_confidence": "高",
    }
    phase = _VerifyPhase([v])
    phase._verify_cross = _counting_rejecting_cross(phase)

    asyncio.run(pv._verify_all_findings(phase))
    pv._apply_final_review_gate(phase)

    # 守恒（红绿同绿的防复用护栏）：非组件 finding 绝不得被组件分支放行
    assert pv._component_version_marker(v) == ""
    assert "真实漏洞" not in str(v.get("ai_verdict", "")), v.get("ai_verdict")
    assert _reasons(phase) == ["low_confidence"], _reasons(phase)


# ---------------------------------------------------------------------------
# 4) 引擎侧：finding 必须带结构化组件字段（背书不依赖文本解析的兜底）
# ---------------------------------------------------------------------------
def _fake_get(body: str, status: int = 200):
    async def _get(url, **kwargs):
        return (status, body, {})

    return _get


@pytest.mark.asyncio
async def test_engine_emits_component_structured_fields(monkeypatch):
    monkeypatch.setattr(engine_mod, "async_get", _fake_get("/*! jQuery v1.7.1 */"))
    findings = await JsLibraryCveEngine().scan(_JS_URL, session=None)
    # 2026-12-07：retire.js 数据面接线后单 URL 产多条 CVE——结构化字段断言改为
    # 在产出中定位目标组件（lib+ver 匹配）的那条。
    assert len(findings) >= 1, findings
    f = next(x for x in findings if x.get("component_library") == _LIB and x.get("component_version") == _VER)
    assert f.get("component_library") == _LIB
    assert f.get("component_version") == _VER
    assert str(f.get("component_cve", "")).startswith("CVE-")
    assert f.get("component_safe_version")
