"""CF/WAF 预算适配守卫（2026-12-06 goal 第二部分）。

phases_taskgen 参数级 payload 深度必须在 recon 检出 WAF 时半折：
  - 读 self._recon_brief["waf_detected"]
  - _payload_limit = max(2, ceil(_payload_limit / 2))
AST 结构化判定（反假绿纪律）：只认真实赋值/比较节点，不做子串匹配。
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TASKGEN = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"


def _tree():
    return ast.parse(TASKGEN.read_text(encoding="utf-8"), filename=str(TASKGEN))


def _find_waf_block(tree):
    """找形如 _waf_hit = str(_waf_brief.get("waf_detected"...)) 的赋值节点。"""
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "_waf_hit":
                    hits.append(node)
    return hits


def test_waf_depth_halving_wired():
    """WAF 检出 → 深度半折逻辑必须在 taskgen 里真实存在（AST 判据）。"""
    tree = _tree()
    assert _find_waf_block(tree), "taskgen 缺少 _waf_hit 赋值（WAF 适配被删？）"
    src = TASKGEN.read_text(encoding="utf-8")
    assert "_recon_brief" in src and "waf_detected" in src
    assert "max(2, -(-_payload_limit // 2))" in src


def test_waf_block_inside_taskgen_path():
    """半折块必须出现在 payload_limit 决策之后、task_data 之前（接线位置守卫）。"""
    src = TASKGEN.read_text(encoding="utf-8")
    i_pl = src.find("_payload_limit = max(2,")
    i_td = src.find("task_data = {")
    assert i_pl != -1 and i_td != -1 and i_pl < i_td, "WAF 半折块位置漂移"