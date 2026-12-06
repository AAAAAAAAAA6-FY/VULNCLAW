"""赏金导出脚手架守卫（goal 步骤④）。"""
import json, sys
from pathlib import Path

SYS = str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, SYS)

from scripts.bounty_export import _conf_num, _is_review_pending, load_findings, _code_block  # noqa: E402

_FENCE = "`" * 3


def test_conf_num_string_tiers():
    assert _conf_num("high") == 0.9
    assert _conf_num("medium") == 0.6
    assert _conf_num("中（引擎证据，待人工复核）") == 0.6
    assert _conf_num("low") == 0.3
    assert _conf_num(0.85) == 0.85
    assert _conf_num("garbage") == 0.0
    assert _conf_num(None) == 0.0


def test_review_pending_gates():
    assert _is_review_pending({"verdict": "pending_review"})
    assert _is_review_pending({"ai_verdict": "中（引擎证据，待人工复核）"})
    assert _is_review_pending({"ai_verdict": "预算已满，跳过"})
    assert not _is_review_pending({"verdict": "", "ai_verdict": "LLM确认"})


def test_load_findings_three_shapes_and_filter(tmp_path):
    # 1) dict findings 数组
    f1 = tmp_path / "r1.json"
    f1.write_text(json.dumps({"findings": [
        {"type": "T1", "severity": "High", "confidence": "high"},
        {"type": "T2", "severity": "Medium", "confidence": "medium", "verdict": "pending_review"},
        {"type": "T3", "severity": "Low", "confidence": 0.2},
    ]}, ensure_ascii=False), encoding="utf-8")
    confirmed, loose, dropped = load_findings(f1)
    assert [c["type"] for c in confirmed] == ["T1"]
    assert loose == [] and dropped == 2
    # 2) handoff items 数组（非 finding 元素 → dropped 不崩）
    f2 = tmp_path / "r2.json"
    f2.write_text(json.dumps({"items": [{"kind": "x", "what_happened": "y"}] * 3}), encoding="utf-8")
    confirmed2, loose2, dropped2 = load_findings(f2)
    assert confirmed2 == [] and dropped2 == 3
    # 3) 顶层 list
    f3 = tmp_path / "r3.json"
    f3.write_text(json.dumps([{"type": "T", "severity": "Critical", "confidence": "high"}]), encoding="utf-8")
    confirmed3, _, _ = load_findings(f3)
    assert len(confirmed3) == 1 and confirmed3[0]["severity"] == "Critical"


def test_code_block_fence_not_in_fstring():
    block = _code_block("payload-x", 100)
    lines = block.splitlines()
    assert lines[0] == _FENCE and lines[-1] == _FENCE and lines[1] == "payload-x"


def test_high_conf_loose_fallback():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "r.json"
        p.write_text(json.dumps({"findings": [
            {"type": "T", "severity": "High", "confidence": "medium", "verdict": "pending_review"},
        ]}, ensure_ascii=False), encoding="utf-8")
        confirmed, loose, dropped = load_findings(p)
        assert confirmed == [] and len(loose) == 1 and dropped == 0
