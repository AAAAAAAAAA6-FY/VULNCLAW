# -*- coding: utf-8 -*-
"""守卫：ctf_benchmark.score() confirm 口径 —— confidence 字符串档位 + verdict 门控。

2026-12-04 修复背景：报告 JSON 的 confidence 实际是字符串档位（"high"/"medium"），
旧 float() 口径恒抛被吞 → confirm_count 恒 0。此守卫防回归。
"""
import importlib.util
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_mod():
    spec = importlib.util.spec_from_file_location(
        "ctf_benchmark_guard", PROJECT_ROOT / "scripts" / "ctf_benchmark.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ctf_benchmark_guard"] = mod  # dataclass 解析需要
    spec.loader.exec_module(mod)
    return mod


_CH = {"id": "guard-x", "vuln_type": "cmdi_blind",
       "entry_url": "http://127.0.0.1:1/index.php?needle=1"}


def _score(vulns):
    mod = _load_mod()
    fake = Path(PROJECT_ROOT / "_runtime_cache" / "guard_confirm_fake.json")
    fake.parent.mkdir(parents=True, exist_ok=True)
    fake.write_text(json.dumps({"vulnerabilities": vulns}, ensure_ascii=False), encoding="utf-8")
    try:
        return mod.score(_CH, fake)
    finally:
        fake.unlink()


def test_string_confidence_tiers():
    """字符串档位 high>=0.8 计 confirm；medium/low 不计。"""
    sc = _score([
        {"type": "命令注入", "url": "http://127.0.0.1:1/index.php?needle=1",
         "confidence": "high", "verdict": "confirm", "ai_verdict": "真实漏洞"},
        {"type": "信息泄露", "url": "http://127.0.0.1:1/", "confidence": "medium"},
        {"type": "信息泄露", "url": "http://127.0.0.1:1/", "confidence": "low"},
    ])
    assert sc["confirms"] == 1, f"expected 1 confirm, got {sc['confirms']}"


def test_verdict_gate_blocks_pending_review():
    """high + pending_review 不计 confirm（防'待人工复核'冒充确认）。"""
    sc = _score([
        {"type": "命令注入", "url": "http://127.0.0.1:1/index.php?needle=1",
         "confidence": "high", "verdict": "pending_review"},
        {"type": "命令注入", "url": "http://127.0.0.1:1/index.php?needle=1",
         "confidence": "high", "ai_verdict": "中（引擎证据，待人工复核）"},
    ])
    assert sc["confirms"] == 0, f"expected 0, got {sc['confirms']}"


def test_numeric_confidence_fallback():
    """数值 confidence 兜底口径仍在（>=0.8 计）。"""
    sc = _score([
        {"type": "命令注入", "url": "http://127.0.0.1:1/index.php?needle=1",
         "confidence": 0.95, "verdict": "confirm"},
    ])
    assert sc["confirms"] == 1
