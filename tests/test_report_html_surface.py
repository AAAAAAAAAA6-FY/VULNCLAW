# -*- coding: utf-8 -*-
"""tests/test_report_html_surface.py —— 证据质量卡 / 收尾关闸横幅的 HTML 呈现（2026-11-19）。

字段在 JSON 里存在，**不等于人能看到**：
`noise_breakdown` 与 `queue_admission` 由 phases_report 写进报告 JSON，但 HTML
概览区此前完全不呈现 ⇒ 浏览器里「确认 27 条 + 疑似 4 条」仍显示成「31 条漏洞」，
「本轮关闸拒收 12 条」一个字都没有。字段只对机器可见 = 人还是按老读法读报告。

本测试钉死四条纪律：
  ① 有字段 ⇒ 必须出现，且数字取自字段（不重算、不推断）；
  ② 缺字段（老报告）⇒ 整块不出现：不 KeyError、不印「0 条」冒充「已核对」；
  ③ closed=false ⇒ 关闸横幅不出现，**不留空壳**（关闸提示是风险信号，不是样板）；
  ④ 单个桶缺失 ⇒ 显示「—」（未知），不用 0 顶替。
"""

import pytest

from vulnclaw.core.report_generator import (
    _render_evidence_quality_card,
    _render_queue_admission_stop,
    render_html,
)

EVIDENCE_MARK = "证据质量"
STOP_MARK = "本轮在收尾窗口停止接新活"
CAVEAT = "属线索，需人工复核；不要当结论"

NOISE = {
    "confirmed": 27,
    "probe": 4,
    "info": 5,
    "other": 2,
    "total": 38,
    "probe_types": {"SSRF-OOB盲打待确认(DNS外带)": 3, "SQL注入-疑似(行为差异)": 1},
    "note": "confirmed=已验证/技术确认；probe=疑似/待确认（属线索不是结论）",
}

ADMISSION_CLOSED = {
    "available": True,
    "closed": True,
    "reason": "wall_tail_soft",
    "min_priority": 7,
    "rejected": 12,
    "deduped": 5,
    "param_rejected": 2,
    "note": "closed=true 表示本轮回合在收尾窗口停止接新活",
}


# ============================================================
# 四个组合：纯函数层
# ============================================================
class TestPureRenderersFourCombos:
    def test_combo_both_present(self):
        """两字段都有 ⇒ 两张块都在，数字逐字来自字段。"""
        noise_html = _render_evidence_quality_card({"noise_breakdown": NOISE})
        adm_html = _render_queue_admission_stop({"queue_admission": ADMISSION_CLOSED})

        assert EVIDENCE_MARK in noise_html
        for frag in ("确认 27 条", "疑似 4 条", "信息级 5 条", "未分类 2 条"):
            assert frag in noise_html, "证据质量卡缺 %r：%s" % (frag, noise_html[:400])
        assert CAVEAT in noise_html, "疑似旁边必须有「属线索，需人工复核；不要当结论」"
        assert "合计 38 条" in noise_html
        # 疑似明细可追（probe 不是结论，得能翻回具体类型）
        assert "SSRF-OOB盲打待确认(DNS外带)(3)" in noise_html

        assert ("本轮在收尾窗口停止接新活：原因=wall_tail_soft，拒收 12 条（已入账本）"
                in adm_html), adm_html
        assert "最低准入优先级=7" in adm_html and "本轮去重=5" in adm_html

    def test_combo_only_noise(self):
        """只有 noise ⇒ 出证据质量卡，关闸横幅整块不出现。"""
        report = {"noise_breakdown": NOISE}
        assert EVIDENCE_MARK in _render_evidence_quality_card(report)
        assert _render_queue_admission_stop(report) == "", "缺 queue_admission 时不许出横幅"

    def test_combo_only_admission(self):
        """只有 admission ⇒ 出关闸横幅，证据质量卡整块不出现。"""
        report = {"queue_admission": ADMISSION_CLOSED}
        assert STOP_MARK in _render_queue_admission_stop(report)
        assert _render_evidence_quality_card(report) == "", "缺 noise_breakdown 时不许出卡"

    def test_combo_neither(self):
        """都没有（老报告）⇒ 两个函数都返回空串，不崩。"""
        assert _render_evidence_quality_card({"target": "t"}) == ""
        assert _render_queue_admission_stop({"target": "t"}) == ""


# ============================================================
# denied-when-missing：缺字段不等于 0 条
# ============================================================
class TestMissingFieldNeverFakesZero:
    def test_missing_noise_returns_empty_not_zeros(self):
        html = _render_evidence_quality_card({"target": "t"})
        assert html == "", "缺字段必须整块消失，实际：%s" % html[:400]
        assert "确认 0 条" not in html

    def test_empty_and_dirty_noise_degrades(self):
        for bad in (None, [], "x", {}, 0, {"note": "只有说明没有数字"}):
            assert _render_evidence_quality_card({"noise_breakdown": bad}) == "", (
                "结构不对的 noise_breakdown=%r 不得渲染" % (bad,))

    def test_partial_bucket_shows_dash_not_zero(self):
        """只给部分桶 ⇒ 缺的那个显示「—」，不许印 0 条冒充。"""
        html = _render_evidence_quality_card(
            {"noise_breakdown": {"confirmed": 9, "total": 9}})
        assert "确认 9 条" in html
        assert "疑似 —" in html, html
        assert "疑似 0 条" not in html, "缺桶被印成 0 条（等于伪造统计）"

    def test_missing_total_does_not_print_sum(self):
        html = _render_evidence_quality_card(
            {"noise_breakdown": {"confirmed": 3, "probe": 1}})
        assert "合计" not in html, "total 缺失时不许自己加总冒充统计口径"

    def test_closed_false_leaves_no_shell(self):
        for closed in (False, 0, "false"):
            qa = dict(ADMISSION_CLOSED, closed=closed)
            assert _render_queue_admission_stop({"queue_admission": qa}) == "", (
                "closed=%r 时不许留空壳横幅" % (closed,))

    def test_missing_queue_admission_is_silent(self):
        for bad in (None, [], "closed", {}):
            assert _render_queue_admission_stop({"queue_admission": bad}) == ""

    def test_closed_true_accepts_string_truthy(self):
        """生产者可能把 closed 序列化成 "True" —— 别把真关闸静默吞掉。"""
        out = _render_queue_admission_stop(
            {"queue_admission": {"closed": "True", "reason": "budget", "rejected": 3}})
        assert STOP_MARK in out and "拒收 3 条" in out

    def test_reason_is_html_escaped(self):
        out = _render_queue_admission_stop(
            {"queue_admission": {"closed": True,
                                 "reason": "<script>alert(1)</script>", "rejected": 1}})
        assert "<script>" not in out
        assert "&lt;script&gt;" in out


# ============================================================
# 真模板接线：不是"写了个没人调用的函数"
# ============================================================
COMBOS = [
    ("both", {"noise_breakdown": NOISE, "queue_admission": ADMISSION_CLOSED}, True, True),
    ("only_noise", {"noise_breakdown": NOISE}, True, False),
    ("only_admission", {"queue_admission": ADMISSION_CLOSED}, False, True),
    ("neither", {}, False, False),
]


class TestTemplateWiring:
    @pytest.mark.parametrize("name,extra,expect_evidence,expect_stop", COMBOS)
    def test_render_html_matrix(self, name, extra, expect_evidence, expect_stop):
        html = render_html({"target": "t", "vulnerabilities": [], **extra}, detail="full")
        assert (EVIDENCE_MARK in html) is expect_evidence, (
            "组合 %s：证据质量卡出现=%s（期望 %s）" % (
                name, EVIDENCE_MARK in html, expect_evidence))
        assert (STOP_MARK in html) is expect_stop, (
            "组合 %s：关闸横幅出现=%s（期望 %s）" % (
                name, STOP_MARK in html, expect_stop))
        if not expect_evidence:
            assert "确认 27 条" not in html, "缺 noise_breakdown 却印出了具体条数"
            assert "确认 0 条" not in html
        if not expect_stop:
            assert "已入账本" not in html, "缺 queue_admission / closed=false 却留了空壳"

    def test_both_blocks_sit_in_overview_before_charts(self):
        html = render_html({"target": "t", "vulnerabilities": [], "noise_breakdown": NOISE,
                            "queue_admission": ADMISSION_CLOSED}, detail="full")
        i_total = html.index("漏洞总数")
        i_evidence = html.index(EVIDENCE_MARK)
        i_stop = html.index(STOP_MARK)
        i_charts = html.index("可视化统计")
        assert i_total < i_evidence < i_stop < i_charts, (
            "证据质量卡与关闸横幅必须在概览区、统计图之前（%d/%d/%d/%d）"
            % (i_total, i_evidence, i_stop, i_charts))

    def test_old_report_still_renders(self):
        """老报告（无两键）走完整 HTML 渲染不得抛异常、不得出现 0 条冒充。"""
        html = render_html({"target": "t", "vulnerabilities": [
            {"type": "XSS", "severity": "High", "url": "http://t/a", "evidence": "e"}]},
            detail="full")
        assert EVIDENCE_MARK not in html and STOP_MARK not in html
        assert "确认 0 条" not in html
