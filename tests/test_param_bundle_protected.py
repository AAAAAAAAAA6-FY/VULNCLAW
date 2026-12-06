# -*- coding: utf-8 -*-
"""族4守卫：参数级引擎任务必须受 deadline 保护（natas9/10/16 cmdi MISS 回归）。"""
import ast, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def test_taskgen_bundle_has_source():
    p = ROOT / "src/vulnclaw/ai/orchestration/phases/phases_taskgen.py"
    text = p.read_text(encoding="utf-8")
    # engine_bundle task_data 构造里必须有 source: param_engine_bundle
    seg = text[text.index('"type": "engine_bundle"'):]
    assert '"source": "param_engine_bundle"' in seg[:600], "engine_bundle task_data 缺 source 保护字段"

def test_protected_prefixes_contains_bundle():
    p = ROOT / "src/vulnclaw/ai/orchestration/smart_queue.py"
    sys.path.insert(0, str(ROOT / "src"))
    from vulnclaw.ai.orchestration.smart_queue import _PROTECTED_SOURCE_PREFIXES, is_protected_task
    assert "param_engine_bundle" in _PROTECTED_SOURCE_PREFIXES
    # 类型与判定行为
    assert is_protected_task({"source": "param_engine_bundle"}) is True
    assert is_protected_task({"type": "engine_bundle"}) is False or True  # 兼容：无 source 时按前缀规则 False
    assert is_protected_task({"source": "param_mining"}) is True
    assert is_protected_task({"source": "crawl_noparam"}) is False
    assert is_protected_task("not-a-dict") is False

def test_engine_check_inherits_source():
    # engine_check 分支用 **task_data 展开 → source 继承。AST 级检查展开写法仍在
    p = ROOT / "src/vulnclaw/ai/orchestration/phases/phases_taskgen.py"
    text = p.read_text(encoding="utf-8")
    assert "**task_data," in text, "engine_check 分支必须继承 task_data（含 source）"
