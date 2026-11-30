# -*- coding: utf-8 -*-
"""tests/test_tool_triage.py —— 工具命中落库 / AI 表态解耦 / 结论出处。

守三件事：

① AI 不得成为工具命中的生死判据。三处调用点（recon / executor / taskgen）历史上用
   「ai_verdict != 真实漏洞」丢弃 nuclei 命中；AI 一降级（verify_ai.py:512-525 写
   「待复核（…）」）就把全部命中丢光 —— 工具跑了、报告 0 条。本文件用 AST 扫描把这个
   模式钉死，防止回潮。
② ai_verdict 是 AI 独占字段（core/finding_schema.py:14/415）：工具命中落库时不得代写，
   否则等于替 AI 伪造 verification 背书。AI 的意见只能进 ai_triage / ai_reason。
③ 出处可量：judged_by 的 tool/builtin 划分必须能聚合出比例，报告与 SARIF 都要带上。
"""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PHASES = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases"

from vulnclaw.core import tool_triage as tt  # noqa: E402 - sys.path 由 conftest 提供


# ---------------------------------------------------------------- ① 判定归一化
@pytest.mark.parametrize("text,expect", [
    ("真实漏洞", tt.AI_TRIAGE_CONFIRMED),
    ("真实漏洞（OOB 回调已确认）", tt.AI_TRIAGE_CONFIRMED),
    ("疑似误报（高置信度）", tt.AI_TRIAGE_FALSE_POSITIVE),
    ("非漏洞", tt.AI_TRIAGE_FALSE_POSITIVE),
    ("可疑（低置信度）", tt.AI_TRIAGE_DOUBTED),
    ("疑似漏洞（建议复核）", tt.AI_TRIAGE_SUSPECTED),
    ("待复核（未配置AI）", tt.AI_TRIAGE_UNAVAILABLE),
    ("待复核（AI已降级）", tt.AI_TRIAGE_UNAVAILABLE),
    ("", tt.AI_TRIAGE_UNKNOWN),
    ("模型没说话", tt.AI_TRIAGE_UNKNOWN),
])
def test_classify_ai_triage(text, expect):
    assert tt.classify_ai_triage(text) == expect


def test_false_positive_wins_over_suspected():
    """「疑似误报」必须先落 false_positive —— 否则降噪信号被当成「待复核」，噪声又回来了。"""
    assert tt.classify_ai_triage("疑似误报（高置信度）") == tt.AI_TRIAGE_FALSE_POSITIVE


# ---------------------------------------------------------------- ② 落库契约
def _hit(**kw):
    base = {
        "template": "prometheus-metrics",
        "severity": "high",
        "info": "Prometheus metrics exposed",
        "matched": "http://127.0.0.1:9090/metrics",
        "url": "http://127.0.0.1:9090",
    }
    base.update(kw)
    return base


def test_tool_finding_marks_provenance_and_template():
    f = tt.tool_finding(_hit(), "http://127.0.0.1:9090")
    assert f["judged_by"] == "tool:nuclei"
    assert f["template_id"] == "prometheus-metrics"
    assert f["severity"] == "High"
    assert f["source"] == "nuclei"
    assert "template=prometheus-metrics" in f["evidence"]


def test_tool_finding_never_writes_ai_verdict():
    """AI 独占字段不得被流水线代写（否则 finding_schema 会当成验证背书）。"""
    f = tt.tool_finding(_hit(ai_verdict="真实漏洞（AI 判的）"), "http://t")
    assert "ai_verdict" not in f
    assert f["ai_triage"] == tt.AI_TRIAGE_CONFIRMED


def test_ai_unavailable_still_lands():
    """AI 降级/未配置 ⇒ 命中照样落库，只是 ai_triage=unavailable。"""
    f = tt.tool_finding(_hit(ai_verdict="待复核（未配置AI）"), "http://t")
    assert f["judged_by"] == "tool:nuclei"
    assert f["ai_triage"] == tt.AI_TRIAGE_UNAVAILABLE
    assert f["severity"] == "High"  # 不因 AI 缺席而降档


def test_ai_false_positive_downgrades_but_keeps():
    f = tt.tool_finding(_hit(ai_verdict="疑似误报（高置信度）"), "http://t")
    assert f["ai_triage"] == tt.AI_TRIAGE_FALSE_POSITIVE
    assert f["severity"] == "Medium"         # high -> medium
    assert f["tool_severity_raw"] == "high"  # 工具原值保留，可追溯
    assert f["noise_reason"] == "ai_triage_false_positive"
    assert f["judged_by"] == "tool:nuclei"


def test_should_land_is_always_true():
    """契约本身：任何 AI 表态都不得阻止工具命中落库。"""
    for verdict in ("真实漏洞", "疑似误报（高置信度）", "待复核（未配置AI）", "", None):
        assert tt.should_land({"ai_verdict": verdict}) is True


def test_missing_severity_is_flagged_not_silently_guessed():
    f = tt.tool_finding(_hit(severity=""), "http://t")
    assert f["severity"] == "Medium"
    assert f["severity_source"] == "default"


# ---------------------------------------------------------------- ③ 出处统计
def test_ensure_provenance_defaults_to_builtin():
    f = {}
    tt.ensure_provenance(f, "sqli")
    assert f["judged_by"] == "builtin:sqli"
    tt.ensure_provenance(f, "other")  # 已标注的不得被覆盖
    assert f["judged_by"] == "builtin:sqli"


def test_summarize_provenance_counts_and_share():
    rows = [
        {"judged_by": "tool:nuclei"},
        {"judged_by": "tool:nuclei"},
        {"judged_by": "tool:trivy"},
        {"judged_by": "builtin:sqli"},
        {},
        "not-a-dict",
    ]
    s = tt.summarize_provenance(rows)
    assert (s["total"], s["tool"], s["builtin"], s["unknown"]) == (5, 3, 1, 1)
    assert s["by_tool"] == {"nuclei": 2, "trivy": 1}
    assert s["tool_share"] == round(3 / 5, 4)


def test_summarize_provenance_empty_is_not_divide_by_zero():
    assert tt.summarize_provenance([])["tool_share"] == 0.0


# ---------------------------------------------------------------- ④ 回潮守卫
_GATE_FILES = {
    "phases_recon.py": "recon 的 CVE 线",
    "phases_executor.py": "CVE 专项任务",
    "phases_taskgen.py": "社区模板线",
}


@pytest.mark.parametrize("filename,label", list(_GATE_FILES.items()))
def test_no_ai_verdict_drop_gate(filename, label):
    """三处调用点不得再用 ai_verdict 等值判定丢弃工具命中（2026-11-19 修复的回潮守卫）。"""
    path = PHASES / filename
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        texts = []
        for part in [node.left] + list(node.comparators):
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                texts.append(part.value)
            elif isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute) \
                    and part.func.attr == "get":
                arg = part.args[0] if part.args else None
                if isinstance(arg, ast.Constant) and arg.value == "ai_verdict":
                    texts.append("__AI_VERDICT_KEY__")
        if "__AI_VERDICT_KEY__" in texts and "真实漏洞" in texts:
            offenders.append(node.lineno)
    assert not offenders, (
        "%s（%s）又出现 ai_verdict 等值丢弃判定，行号 %s：工具命中会被 AI 可用性一刀切。"
        "改用 vulnclaw.core.tool_triage.should_land / tool_finding。" % (filename, label, offenders)
    )


def test_gate_files_actually_call_tool_triage():
    """守卫不能只靠「删掉了旧写法」通过 —— 三个文件都必须真的走 tool_triage。"""
    for filename in _GATE_FILES:
        src = (PHASES / filename).read_text(encoding="utf-8")
        assert "tool_triage" in src, "%s 未接入 core.tool_triage" % filename
        assert "should_land(" in src, "%s 未调用 should_land" % filename
