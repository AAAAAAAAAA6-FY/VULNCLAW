# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""local_filter 产出的 finding 必须**声明证据种类**（2026-11-18 真实扫描断链）。

实测（demo.testfire.net，第 1 轮实扫）：
  引擎明明看见了原样回显（evidence 里就是 `<Img sRc=x OnerRor=aleRt(1)>`），
  但 finding 只写了一句 `检测到XSS特征: ...`，**没有任何 kinds**，于是
  `evidence_rules` 的硬证据规则 `xss.echo_payload.v1`
  （required_kinds = reflected_input + response_body）判空 —— 日志实锤：

      evidence_rules: rule xss.echo_payload.v1 requires kinds
      ['reflected_input', 'response_body'] but finding provides []

  结果：真反射被降级成 Info/待复核，GT 里 curl 复现的真漏洞判成漏报。

修法口径（本文件钉死）：
  · 响应里出现了可执行标签形态 ⇒ `response_body`（这一条永远成立）；
  · **只有**调用方给了 payload 且 payload 原样出现在响应里 ⇒ 才追加 `reflected_input`
    （否则「页面自带的 <script>」会被误声明成"我们注入的反射"，那是制造误报）；
  · 报错型 SQLi ⇒ `db_error` + `response_body`。
"""
from __future__ import annotations

from vulnclaw.ai.orchestration.local_filter import LocalFilter
from vulnclaw.core.evidence_rules import load_rules, match_rules

_PAYLOAD = "<script>alert(1)</script>"
_BODY_ECHO = "<div>Search Results</div><p>You searched for '" + _PAYLOAD + "'</p>"


def _hits(finding):
    return [h.rule_id for h in match_rules(finding, load_rules())]


def test_payload_echo_declares_reflected_input_and_rule_verifies():
    lf = LocalFilter()
    f = lf.quick_rule_check("query", _BODY_ECHO, "http://t/search.jsp", payload=_PAYLOAD)
    assert f and f["type"] == "XSS跨站脚本", f
    assert "reflected_input" in f["evidence_kinds"], f
    assert "response_body" in f["evidence_kinds"], f
    assert f["response_snippet"], "必须留下响应片段（规则/复核都靠它复算）"
    assert "xss.echo_payload.v1" in _hits(f), (
        "payload 原样回显时硬证据规则必须命中（否则又回到「引擎看见了却判空」）")


def test_page_own_script_is_not_declared_as_reflection():
    """没有 payload 时不得声明 reflected_input —— 页面自带脚本不是我们注入的反射。"""
    lf = LocalFilter()
    body = "<html><body><script>alert(1)</script></body></html>"
    f = lf.quick_rule_check("q", body, "http://t/", payload="")
    assert f and f["type"] == "XSS跨站脚本", f
    # required_kinds 是 ANY-of ⇒ 无条件塞 response_body 会让页面自带脚本也过反射规则。
    # 没有 payload 回显时 kinds 必须为空（保持修复前的保守口径）。
    assert f["evidence_kinds"] == [], f
    assert "xss.echo_payload.v1" not in _hits(f), (
        "没有注入串回显却通过反射规则 = 制造误报")


def test_sql_error_declares_db_error_kind():
    lf = LocalFilter()
    body = ("Microsoft OLE DB Provider for SQL Server error '80040e14' "
            "You have an error in your SQL syntax")
    f = lf.quick_rule_check("uid", body, "http://t/doLogin", payload="' or 1=1--")
    assert f and f["type"] == "SQL注入", f
    assert set(f["evidence_kinds"]) == {"db_error", "response_body"}, f
    assert "sqli.db_error_leak.v1" in _hits(f), (
        "报错指纹命中时 sqli.db_error_leak.v1 必须成立")


# ============================================================
# 引擎抓到的回显 = 技术确认（不靠 LLM 背书）
# ============================================================
# 2026-11-18 实测（demo.testfire.net 第 2 轮）：引擎在 search.jsp?query 上抓到真回显，
# 但同期 LLM 侧降级，StreamVerify 重验达上限后把这批 finding 放弃 ⇒ 真漏洞只能进待复核。
def test_engine_echo_marks_technical_confirmed():
    from vulnclaw.ai.orchestration.phases.phases_executor import _mark_echo_technical_proof

    f = {
        "type": "XSS-反射型(基础script标签(混淆))",
        "payload": "<scriPT>aLErT(1)</SCRipt>",
        "evidence": "[context=body] y:<br /><br /> <scriPT>aLErT(1)</SCRipt> </div>",
    }
    assert _mark_echo_technical_proof(f) is True
    assert f["technical_confirmed"] is True
    assert "echoed" in f["technical_proof"]


def test_missing_echo_does_not_claim_technical_proof():
    from vulnclaw.ai.orchestration.phases.phases_executor import _mark_echo_technical_proof

    f = {"type": "XSS-反射型", "payload": "<img src=x onerror=zzq>",
         "evidence": "[context=body] plain page without the payload"}
    assert _mark_echo_technical_proof(f) is False
    assert "technical_confirmed" not in f, "没回显还标技术确认 = 伪造背书"


def test_non_xss_type_is_not_promoted_by_echo():
    """回显只对反射型 XSS 有意义；SQLi/SSRF 的"回显"不构成技术确认。"""
    from vulnclaw.ai.orchestration.phases.phases_executor import _mark_echo_technical_proof

    f = {"type": "SQL注入-时间盲注(数值参数)", "payload": "1'", "evidence": "delay 1.8s 1'"}
    assert _mark_echo_technical_proof(f) is False
    assert "technical_confirmed" not in f
