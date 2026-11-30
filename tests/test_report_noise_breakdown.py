# -*- coding: utf-8 -*-
"""tests/test_report_noise_breakdown.py —— 报告噪声分桶 + 队列准入快照。

两件事都必须守：
  ① **口径漂移**：报告侧的分桶标记与 scripts/gt_check.py 的标记必须是同一份
     语义（否则「报告说 4 条疑似、验收脚本说 2 条」——两个真相，比没有更糟）；
  ② **快照可解释**：报告要能回答「本轮队列为什么没跑完」，即闸门关没关、
     什么原因、拒了多少。三条都要能从报告里直接读出来。
"""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPORT_PHASE = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_report.py"
GT_CHECK = ROOT / "scripts" / "gt_check.py"


def _tuple_literal(path: Path, name: str):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == name:
                    return tuple(ast.literal_eval(node.value))
    return None


def test_probe_markers_do_not_drift():
    gt = _tuple_literal(GT_CHECK, "_PROBE_MARKERS")
    rep = _tuple_literal(REPORT_PHASE, "_NOISE_PROBE_MARKERS")
    assert gt, "gt_check 必须有 _PROBE_MARKERS（本守卫的前提）"
    assert rep, "报告侧必须有 _NOISE_PROBE_MARKERS"
    assert tuple(gt) == tuple(rep), (
        "疑似/待确认标记两边必须完全一致，实测 gt=%s vs report=%s" % (gt, rep))


def test_info_markers_do_not_drift():
    gt = _tuple_literal(GT_CHECK, "_INFO_MARKERS")
    rep = _tuple_literal(REPORT_PHASE, "_NOISE_INFO_MARKERS")
    assert gt and rep
    assert tuple(gt) == tuple(rep), (
        "信息级标记两边必须完全一致，实测 gt=%s vs report=%s" % (gt, rep))


def test_buckets_separate_confirmed_from_probe():
    from vulnclaw.ai.orchestration.phases.phases_report import _noise_breakdown

    findings = [
        {"type": "XSS(反射)", "verified": True},
        {"type": "XSS(反射)", "technical_confirmed": True},
        {"type": "SSRF-OOB盲打待确认(DNS外带)"},
        {"type": "SQL注入-疑似(行为差异)"},
        {"type": "安全头缺失"},
        {"type": "某种未知类型"},
    ]
    out = _noise_breakdown(findings)
    assert out["confirmed"] == 2, out
    assert out["probe"] == 2, "疑似/OOB 必须单独成桶，不许混进 confirmed"
    assert out["info"] == 1
    assert out["other"] == 1
    assert out["total"] == 6
    assert sum(out["probe_types"].values()) == 2
    assert "不是结论" in out["note"]


def test_empty_and_dirty_input_is_safe():
    from vulnclaw.ai.orchestration.phases.phases_report import _noise_breakdown

    assert _noise_breakdown(None)["total"] == 0
    assert _noise_breakdown([None, "x", 3])["total"] == 0, "非 dict 条目必须被跳过而不是崩"


def test_queue_admission_snapshot_reports_gate_state():
    from vulnclaw.ai.orchestration.phases.phases_report import _queue_admission_snapshot

    class _Q:
        def admission_state(self):
            return {"closed": True, "reason": "wall_tail_soft", "min_priority": 7, "rejected": 12}

        def get_stats(self):
            return {"total_deduped": 5, "total_param_rejected": 2}

    class _Orch:
        task_queue = _Q()

    snap = _queue_admission_snapshot(_Orch())
    assert snap["available"] is True
    assert snap["closed"] is True and snap["reason"] == "wall_tail_soft"
    assert snap["rejected"] == 12 and snap["deduped"] == 5
    assert "不是静默丢弃" in snap["note"]


def test_queue_admission_snapshot_survives_missing_queue():
    from vulnclaw.ai.orchestration.phases.phases_report import _queue_admission_snapshot

    class _Orch:
        pass

    snap = _queue_admission_snapshot(_Orch())
    assert snap["available"] is False, "没有队列时要如实说不存在，不许伪造已关闸"