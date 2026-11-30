# -*- coding: utf-8 -*-
# tests/test_manual_review_report.py —— manual_review / engine_confidence 渲染进报告。
#
# 背景：auth_idor_engines 对「HTTP 探测无从判定」的 finding 落库时带
# manual_review=True + engine_confidence=待人工验证（裁决权降权给人工）。
# compact_report 的 safe_keys 白名单原本没有 manual_review ⇒ summary/compact
# JSON 报告丢失该信号；HTML 明细也没有可见标记 ⇒ 复核方看不到「这条要人来验」。
#
# 守卫三条：
#   1) JSON 透传：manual_review / engine_confidence 在 summary 与 compact 档不丢；
#   2) HTML：manual_review=True 的 finding 有 🔍待人工验证 徽标，统计卡有
#      「待人工验证: N」一行，普通 finding 不误挂徽标；
#   3) 零降权：无 manual_review 字段时徽标不出现、计数为 0。
import json

REPORT = {
    "target": "http://fixture.local",
    "vulnerabilities": [
        {
            "type": "IDOR-未授权访问",
            "severity": "High",
            "url": "http://fixture.local/api/users/1",
            "parameter": "user_id",
            "engine_confidence": "待人工验证",
            "manual_review": True,
        },
        {
            "type": "信息泄露",
            "severity": "Low",
            "url": "http://fixture.local/.env",
        },
    ],
}

BADGE = "🔍待人工验证"
STAT_CARD = '<div class="number" style="color:#fd7e14">{n}</div>待人工验证</div>'


def test_compact_report_passes_manual_review_fields():
    """JSON 透传：manual_review / engine_confidence 在 summary/compact 档不丢。"""
    from vulnclaw.core.report_generator import compact_report

    for detail in ("summary", "compact"):
        compact = compact_report(REPORT, detail=detail, max_findings=10)
        vulns = compact["vulnerabilities"]
        flagged = [v for v in vulns if v.get("manual_review")]
        assert len(flagged) == 1, json.dumps(vulns, ensure_ascii=False)
        assert flagged[0]["engine_confidence"] == "待人工验证"
        plain = [v for v in vulns if not v.get("manual_review")]
        assert len(plain) == 1
        assert plain[0]["type"] == "信息泄露"


def test_html_renders_manual_review_badge_and_stat():
    """HTML：徽标恰好挂在 manual_review=True 的 finding 上，统计卡计数正确。"""
    from vulnclaw.core.report_generator import render_html

    html = render_html(REPORT, max_findings=10)
    assert html.count(BADGE) == 1, "manual_review 徽标应恰好出现 1 次"
    assert STAT_CARD.format(n=1) in html, "统计卡缺少「待人工验证: 1」"

    empty = render_html(
        {"target": "http://fixture.local", "vulnerabilities": []}, max_findings=10
    )
    assert BADGE not in empty
    assert STAT_CARD.format(n=0) in empty