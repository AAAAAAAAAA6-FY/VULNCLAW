# -*- coding: utf-8 -*-
"""tests/test_sarif_evidence_properties.py —— SARIF 也要能区分「确认 / 疑似」。

动机：CI 与缺陷平台消费 SARIF，只看到 `results` 条数时无法判断一条是确认漏洞
还是 OOB/疑似线索；把报告侧已算好的 `noise_breakdown` / `queue_admission` 搬到
`invocations[0].properties` 里，且**缺失时不写**（老报告不得冒充 0 条）。
"""

from vulnclaw.core.report_generator import generate_sarif


def _base(**extra):
    data = {
        "target": "http://t/",
        "vulnerabilities": [
            {"type": "XSS(反射)", "severity": "High", "url": "http://t/s", "parameter": "q"},
            {"type": "SSRF-OOB盲打待确认(DNS外带)", "severity": "Medium",
             "url": "http://t/f", "parameter": "u"},
        ],
    }
    data.update(extra)
    return data


def _props(sarif):
    return sarif["runs"][0]["invocations"][0]["properties"]


def test_noise_breakdown_is_carried_when_present():
    sarif = generate_sarif(_base(noise_breakdown={
        "confirmed": 1, "probe": 1, "info": 0, "other": 0, "total": 2,
        "probe_types": {"SSRF-OOB盲打待确认(DNS外带)": 1}, "note": "x"}))
    nb = _props(sarif)["noise_breakdown"]
    assert nb["confirmed"] == 1 and nb["probe"] == 1 and nb["total"] == 2, nb


def test_queue_admission_is_carried_when_closed():
    sarif = generate_sarif(_base(queue_admission={
        "available": True, "closed": True, "reason": "wall_tail_hard",
        "min_priority": 99, "rejected": 17, "deduped": 3, "note": "x"}))
    qa = _props(sarif)["queue_admission"]
    assert qa == {"closed": True, "reason": "wall_tail_hard", "rejected": 17}, qa


def test_missing_fields_are_not_faked_as_zero():
    sarif = generate_sarif(_base())
    props = _props(sarif)
    assert "noise_breakdown" not in props, "老报告不得凭空出现 0 条噪声分桶"
    assert "queue_admission" not in props, "没有队列信息时不得冒充「已关闸/0 拒收」"


def test_unavailable_queue_snapshot_is_ignored():
    sarif = generate_sarif(_base(queue_admission={"available": False}))
    assert "queue_admission" not in _props(sarif)

def test_judge_provenance_is_carried_when_present():
    """2026-11-19：CI 侧要能回答「这些结论里有多少条是现成工具下的」。"""
    sarif = generate_sarif(_base(judge_provenance={
        "total": 2, "tool": 1, "builtin": 1, "unknown": 0,
        "tool_share": 0.5, "by_tool": {"nuclei": 1}}))
    jp = _props(sarif)["judge_provenance"]
    assert jp["tool"] == 1 and jp["builtin"] == 1 and jp["by_tool"] == {"nuclei": 1}
    assert abs(jp["tool_share"] - 0.5) < 1e-9


def test_html_card_renders_provenance():
    """人看的页面必须有「结论出处」卡；只有 JSON/SARIF 对机器可见 = 自嗨指标。"""
    from vulnclaw.core.report_generator import _render_judge_provenance_card
    html = _render_judge_provenance_card({"judge_provenance": {
        "total": 10, "tool": 4, "builtin": 5, "unknown": 1,
        "tool_share": 0.4, "by_tool": {"nuclei": 4}}})
    assert "结论出处" in html and "nuclei" in html
    assert "40%" in html


def test_html_card_absent_for_old_reports():
    """老报告没有该字段 ⇒ 空串（不出空壳卡、不伪造 0 条）。"""
    from vulnclaw.core.report_generator import _render_judge_provenance_card
    assert _render_judge_provenance_card({}) == ""
    assert _render_judge_provenance_card({"judge_provenance": {"total": 0}}) == ""


def test_judge_provenance_absent_is_not_faked():
    """没有出处统计（老报告/空结果）时不得凭空出现 tool=0 —— 那会被读成「全是自研」。"""
    assert "judge_provenance" not in _props(generate_sarif(_base()))
    assert "judge_provenance" not in _props(
        generate_sarif(_base(judge_provenance={"total": 0})))