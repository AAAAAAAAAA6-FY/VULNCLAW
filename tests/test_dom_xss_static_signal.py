"""R28：DOM 型 XSS 静态特征必须在 LLM 降级时仍被识别为技术信号。

病灶：web_xss_engines.detect_dom_xss 的 evidence 是「危险 sink 正则命中」
（如 "检测到 DOM XSS 特征: innerHTML\\s*="），不含 <script/onerror 等回显词，
⇒ phases_verify._local_rule_verify / _technical_signal_present 的 xss 分支恒不命中，
bundle 预检把 finding 压成 pending_review（ai_nonvuln）⇒ 对账记 FN。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）

from vulnclaw.ai.orchestration.phases.phases_verify import _local_rule_verify
from vulnclaw.ai.orchestration.phases.phases_verify import _technical_signal_present


def _dom_finding(evidence):
    return {
        "type": "XSS-DOM型(dom_xss)",
        "url": LAB_BASE + "/dom-xss",
        "parameter": "q",
        "severity": "Medium",
        "confidence": "low",
        "evidence": evidence,
    }


REAL_EV = "检测到 DOM XSS 特征: innerHTML\\s*=（**静态特征**：页面 JS 中存在危险 sink 与用户输入流的组合迹象；未经浏览器验证，需人工复核是否真能被外部输入触发）"


def test_dom_xss_static_signal_detected():
    """DOM 静态特征 finding 必须被判定为有技术信号。"""
    assert _technical_signal_present(_dom_finding(REAL_EV)) is True


def test_dom_xss_local_rule_matches():
    """本地规则必须返回 dom_xss 判据名，而非空串。"""
    assert _local_rule_verify(None, _dom_finding(REAL_EV)) in (
        "dom_xss_static_marker",
        "dom_xss_sink_marker",
    )


def test_dom_xss_sink_only_still_retained():
    """只有 sink、无 source 的静态特征也应保守保留（低置信但不丢）。"""
    assert _technical_signal_present(_dom_finding("检测到 DOM XSS 特征: eval\\s*(")) is True


def test_plain_xss_echo_still_detected():
    """回归：普通反射型 XSS 回显判据不受影响。"""
    v = {"type": "XSS-反射型", "evidence": "payload 回显: <script>alert(1)</script>"}
    assert _technical_signal_present(v) is True
    assert _local_rule_verify(None, v) == "xss_echo_marker"


def test_dom_xss_negated_evidence_not_matched():
    """回归：否定语境不得判命中。"""
    v = _dom_finding("未检测到 DOM XSS 特征: innerHTML")
    assert _local_rule_verify(None, v) == ""


def test_dom_xss_non_xss_type_not_matched():
    """回归：非 XSS 类型不因关键词被误判。"""
    v = {"type": "missing_security_headers", "evidence": "检测到 DOM XSS 特征: innerHTML\\s*="}
    assert _technical_signal_present(v) is False
