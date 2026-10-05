"""报告严重性口径一致性守卫（2026-10-03）。

**缺陷背景（已运行时实证）**：同一份报告数据里 `severity` 有多种大小写形式并存——
`core/vulnspec/builtin.py`（26+ 处）与 `modules/vuln_scanner/cross_verify.py:48` 用
**全小写** `"high"`/`"critical"`，`modules/collectors.py`、`auth_privilege.py` 用
**首字母大写**，还有 `"MEDIUM"` 这类全大写、`SEVERITY_RANK` 里甚至登记了中文档位。

而 `render_html` 用 `v.get('severity') == 'Critical'` **精确匹配首字母大写**，
`compact_report` 却用 `.lower()` 归一 ⇒ **两套口径**。

实测（混合大小写 5 条 finding，修复前）：

    compact_report.summary.by_severity = {critical:1, high:2, medium:1, low:0, info:1}
    render_html  severityValues       = 0, 1, 0, 0, 1

⇒ HTML 报告的严重性卡片与 Chart.js 图表里，**"严重"显示 0（实际 1）、"高"显示 1（实际 2）**，
报告自相矛盾，且**高危漏洞在图上"消失"**——用户看不出有多少严重问题。

修复：`normalize_vulns`（`compact_report` 与 `render_html` **都**先调它）里统一归一。
本文件把"三处口径必须一致"钉死。
"""

import re

import pytest


def _cards(html: str):
    """从 HTML 取 severityValues（critical, high, medium, low, info）。"""
    m = re.search(r"const severityValues = \[([^\]]*)\]", html)
    assert m, "未找到 severityValues（模板结构变了？）"
    return [int(x) for x in re.findall(r"\d+", m.group(1))]


# 混合大小写 + 中文 + 全大写：覆盖真实数据里已发现的所有变体
MIXED = [
    {"type": "sqli", "url": "https://e.com/a", "severity": "critical"},
    {"type": "xss", "url": "https://e.com/b", "severity": "High"},
    {"type": "ssrf", "url": "https://e.com/c", "severity": "high"},
    {"type": "lfi", "url": "https://e.com/d", "severity": "MEDIUM"},
    {"type": "xss", "url": "https://e.com/e", "severity": "Info"},
    {"type": "idor", "url": "https://e.com/f", "severity": "严重"},
    {"type": "csrf", "url": "https://e.com/g", "severity": " Low "},
]

# 与 MIXED 对应的期望分布（critical, high, medium, low, info）
EXPECTED = [2, 2, 1, 1, 1]


class TestSeverityNormalization:
    @pytest.mark.parametrize("raw,expected", [
        ("critical", "Critical"), ("Critical", "Critical"), ("CRITICAL", "Critical"),
        ("high", "High"), ("High", "High"), ("HIGH", "High"),
        ("medium", "Medium"), ("MEDIUM", "Medium"),
        ("low", "Low"), ("info", "Info"), ("  Info  ", "Info"),
        ("严重", "Critical"), ("高", "High"), ("中", "Medium"),
        ("低", "Low"), ("信息", "Info"),
        ("informational", "Info"), ("unknown", "Info"), ("whatever", "Info"),
    ])
    def test_normalize_severity(self, raw, expected):
        from vulnclaw.core.report_generator import normalize_severity
        assert normalize_severity(raw) == expected

    def test_normalize_vulns_canonicalizes_field(self):
        """归一后字段本身被改写（这是修复的落点）。"""
        from vulnclaw.core.report_generator import normalize_vulns
        out = normalize_vulns([dict(v) for v in MIXED])
        assert {v["severity"] for v in out} <= {"Critical", "High", "Medium", "Low", "Info"}

    def test_missing_severity_not_invented(self):
        """缺失 severity 时**不补字段**（保持既有"不计入任何档"的行为）。"""
        from vulnclaw.core.report_generator import normalize_vulns
        out = normalize_vulns([{"type": "x", "url": "https://e.com/z"}])
        assert "severity" not in out[0]

    def test_does_not_mutate_caller_data(self):
        """不得污染调用方原对象（`normalize_vulns` 契约：只增不改原数据）。"""
        from vulnclaw.core.report_generator import normalize_vulns
        src = {"type": "sqli", "url": "https://e.com/a", "severity": "critical"}
        normalize_vulns([src])
        assert src["severity"] == "critical", "归一化改动了调用方的原始 finding"


class TestReportSeverityConsistency:
    """核心回归：summary、HTML 卡片、图表三者必须一致。"""

    @staticmethod
    def _report():
        return {"target": "https://example.com", "vulnerabilities": [dict(v) for v in MIXED]}

    def test_html_cards_match_expected_distribution(self):
        from vulnclaw.core.report_generator import render_html
        assert _cards(render_html(self._report(), detail="full")) == EXPECTED

    def test_summary_matches_expected_distribution(self):
        from vulnclaw.core.report_generator import compact_report
        by = compact_report(self._report(), detail="full")["summary"]["by_severity"]
        assert [by[k] for k in ("critical", "high", "medium", "low", "info")] == EXPECTED

    def test_cards_sum_equals_total_vulnerabilities(self):
        """**核心不变式**：五张卡片之和 == 漏洞总数（否则报告自相矛盾）。"""
        from vulnclaw.core.report_generator import compact_report, render_html
        rep = self._report()
        total = compact_report(rep, detail="full")["summary"]["total_vulnerabilities"]
        cards = _cards(render_html(rep, detail="full"))
        assert sum(cards) == total, f"卡片合计 {sum(cards)} != 总数 {total}"

    def test_cards_agree_with_summary(self):
        """HTML 图表与 summary 逐档一致（修复前是 0/1/0/0/1 vs 1/2/1/0/1）。"""
        from vulnclaw.core.report_generator import compact_report, render_html
        rep = self._report()
        by = compact_report(rep, detail="full")["summary"]["by_severity"]
        expected = [by[k] for k in ("critical", "high", "medium", "low", "info")]
        assert _cards(render_html(rep, detail="full")) == expected

    def test_all_lowercase_input_is_fully_counted(self):
        """负面控制：全小写输入（vulnspec/builtin.py 的实际形态）也要正确计数。"""
        from vulnclaw.core.report_generator import render_html
        rep = {"target": "t", "vulnerabilities": [
            {"type": "a", "url": "https://e.com/1", "severity": "critical"},
            {"type": "b", "url": "https://e.com/2", "severity": "critical"},
            {"type": "c", "url": "https://e.com/3", "severity": "high"},
        ]}
        assert _cards(render_html(rep, detail="full")) == [2, 1, 0, 0, 0]
