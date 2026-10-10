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


class TestSortOrderHonoursKevAndCvssScore:
    """R3：排序键必须真的用上 `cvss_score`，且 KEV 命中要**穿过渲染层**。

    ⚠️ 两条都是 2026-10-10 复核实测出来的失效（不是我推断的）：
    ① `cvss` 键在本仓被**重载为向量串**（`"CVSS:3.1/..."`），`float()` 抛 ValueError
       被静默吞掉 ⇒ 次级排序恒为 0，同为 High 的 9.8 与 5.4 顺序完全不变；
    ② KEV 置顶只在 `phases_report` 里排过，过一遍本函数按严重度重排掉 ⇒
       HTML / Markdown / SARIF 里看不到置顶。
    """

    @staticmethod
    def _sorted(vulns):
        from vulnclaw.core.report_generator import normalize_vulns
        return normalize_vulns([dict(v) if isinstance(v, dict) else v for v in vulns])

    def test_higher_cvss_score_ranks_first_within_same_severity(self):
        weak = {"type": "a", "url": "https://e.com/weak", "severity": "High", "cvss_score": 5.4}
        strong = {"type": "b", "url": "https://e.com/strong", "severity": "High", "cvss_score": 9.8}
        out = self._sorted([weak, strong])
        assert [v["cvss_score"] for v in out] == [9.8, 5.4], "同档位内必须按 CVSS 分数降序"

    def test_vector_string_cvss_is_parsed_not_silently_zero(self):
        """`cvss` 是**向量串**时必须解析出分数，不能静默当 0。"""
        weak = {"type": "a", "url": "https://e.com/weak", "severity": "High",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}      # 6.5
        strong = {"type": "b", "url": "https://e.com/strong", "severity": "High",
                  "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}    # 9.8
        out = self._sorted([weak, strong])
        assert out[0]["url"].endswith("/strong"), (
            f"向量串没有被解析成分数（次级排序恒为 0）：{[v.get('cvss') for v in out]}"
        )

    @pytest.mark.parametrize("bad", ["CVSS:3.1/垃圾", "not-a-vector", {}, [], None, 0])
    def test_unparseable_cvss_does_not_crash(self, bad):
        """认不出的 `cvss` 一律不崩（且不得影响条目本身）。"""
        out = self._sorted([{"type": "a", "url": "https://e.com/x", "severity": "High", "cvss": bad}])
        assert len(out) == 1

    def test_kev_hit_outranks_higher_severity(self):
        """KEV 命中（已被真实攻击者利用）必须排在 Critical 之前，**穿过渲染层**仍然成立。"""
        kev_low = {"type": "a", "url": "https://e.com/kev", "severity": "Low",
                   "kev_known_exploited": True}
        plain_critical = {"type": "b", "url": "https://e.com/crit", "severity": "Critical"}
        out = self._sorted([plain_critical, kev_low])
        assert out[0]["url"].endswith("/kev"), (
            f"KEV 置顶没有穿过渲染层：{[v.get('severity') for v in out]}"
        )

    def test_dirty_entries_still_kept_and_last(self):
        """回归保护：脏数据**原样保留**且排最后。

        ⚠️ "排最后"是 **2026-10-10 起**的行为（此前排序键是 `(1, 0.0)`，实际会把
        脏数据插在 Critical 与档位 ≥1 的条目之间）。本条**不是**在保护某个历史
        契约 —— 它固定的是 2026-10-10 之后的有意行为；自始以来的约定只有
        "坏条目原样保留、不静默丢弃"这一条。
        """
        out = self._sorted([
            {"type": "a", "url": "https://e.com/x", "severity": "Low", "cvss_score": 1.0},
            "not-a-dict",
        ])
        assert len(out) == 2, "脏数据被静默删除了 ⇒ 下游按下标取值会错位"
        assert out[-1] == "not-a-dict", "脏数据必须排在最后"

    # ---- R3-2：区分"无法解析"与"真实 0 分" ----------------------------------
    #: Base 合法但带 Temporal 组（本仓只算 Base ⇒ 解析不了；这是"未知"，不是 0 分）
    TEMPORAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C"
    #: C/I/A 全 N ⇒ **真实 0 分**（与上面的"未知"必须可区分）
    ZERO_IMPACT_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

    def test_temporal_vector_is_unknown_not_zero(self):
        """R3-2：带 Temporal 组的合法 Base 向量 ⇒ **未知**，绝不能被当成 0 分。

        反向证明：把 `vulnclaw.core.cvss.parse_cvss_v31_base` 里
        "无法解析 ⇒ return None" 改成 `return (0.0, "None")` ⇒ 首条断言立刻变红。
        """
        from vulnclaw.core.report_generator import _numeric_cvss

        assert _numeric_cvss({"cvss": self.TEMPORAL_VECTOR}) is None, (
            "带 Temporal 组的向量被当成可算分（或当成 0 分）—— 高危会被排到末尾"
        )

        # 排序层面可观测：真 0 分属"可算分"（排前），未知排其后
        unknown = {"type": "u", "url": "https://e.com/unknown", "severity": "High",
                   "cvss": self.TEMPORAL_VECTOR}
        zero = {"type": "z", "url": "https://e.com/zero", "severity": "High",
                "cvss": self.ZERO_IMPACT_VECTOR}
        out = self._sorted([unknown, zero])
        assert [v["url"].rsplit("/", 1)[-1] for v in out] == ["zero", "unknown"], (
            f"未知分没有排在可算分的真 0 分之后：{[v['url'] for v in out]}"
        )

    def test_zero_impact_is_real_zero_and_differs_from_unknown(self):
        """R3-2：C/I/A 全 N 是**真实 0 分**，两条路径的结果必须**不同**（关键判据）。"""
        from vulnclaw.core.report_generator import _numeric_cvss

        zero = _numeric_cvss({"cvss": self.ZERO_IMPACT_VECTOR})
        unknown = _numeric_cvss({"cvss": self.TEMPORAL_VECTOR})
        assert zero == 0.0, "真实 0 分被当成了未知"
        assert unknown is None, "无法解析被当成了 0 分"
        assert zero != unknown, "两条语义不同的路径仍返回同一个值 ⇒ 区分没建立"

    def test_garbage_vector_is_unknown_and_does_not_crash(self):
        """R3-2：垃圾串 ⇒ 未知、不崩，且不得落进 0 分档。"""
        from vulnclaw.core.report_generator import _numeric_cvss

        for bad in ("garbage", "CVSS:3.1/垃圾", "", None):
            assert _numeric_cvss({"cvss": bad}) is None, f"{bad!r} 应判为未知"
        out = self._sorted([
            {"type": "g", "url": "https://e.com/g", "severity": "Low", "cvss": "garbage"},
        ])
        assert len(out) == 1
