# -*- coding: utf-8 -*-
"""P2-10/P2-5 守卫：评测基建生成器幂等性 + 双账制对账脚本契约（2026-12-01）。"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent


def test_generator_idempotent(tmp_path):
    """两次运行输出逐字节一致（幂等）。"""
    out = _ROOT / "docs" / "reports" / "ENGINE_APPLICABILITY.md"
    h1 = out.read_bytes()
    r = subprocess.run([
        str(_ROOT / "venv" / "Scripts" / "python.exe"),
        str(_ROOT / "scripts" / "eval_infra_bootstrap.py"),
    ], stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
    assert r.returncode == 0, r.stderr[:300]
    h2 = out.read_bytes()
    assert h1 == h2, "生成器输出非幂等"


def test_all_101_engines_covered():
    """登记表覆盖全部注册引擎（101）。"""
    text = (_ROOT / "docs" / "reports" / "ENGINE_APPLICABILITY.md").read_text(encoding="utf-8")
    rows = [ln for ln in text.splitlines() if ln.startswith("| ")]
    # 表头行 = 含「can_detect」列名的第一行；分隔行已在生成器中不输出
    data_rows = [ln for ln in rows if "can_detect |" not in ln]
    assert len(data_rows) >= 101, f"登记行数不足: {len(data_rows)}"


def test_unverified_rate_reasonable():
    """UNVERIFIED 占比 < 35%（抽取逻辑适配后）。"""
    text = (_ROOT / "docs" / "reports" / "ENGINE_APPLICABILITY.md").read_text(encoding="utf-8")
    uv = text.count("| UNVERIFIED |")
    total = text.count("\n| ") - 2
    assert uv / max(total, 1) < 0.35, f"UNVERIFIED 占比过高: {uv}/{total}"


def test_reconcile_no_args_usage():
    """对账脚本无参 → usage 退出码 2。"""
    r = subprocess.run([
        str(_ROOT / "venv" / "Scripts" / "python.exe"),
        str(_ROOT / "scripts" / "dual_ledger_reconcile.py"),
    ], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert r.returncode == 2
    assert b"usage:" in r.stdout


def test_reconcile_overlap_detection(tmp_path):
    """两账键重叠 → exit 1（机械断言生效，RED 对照语义）。"""
    r1 = tmp_path / "r1.json"
    r2 = tmp_path / "r2.json"
    # 构造 coverage 与 budget 键重叠的报告
    r1.write_text(json.dumps({"budget": {"a": 1}, "coverage": {"budget.a": 2}}), encoding="utf-8")
    r2.write_text(json.dumps({"coverage": {"x": 1}}), encoding="utf-8")
    r = subprocess.run([
        str(_ROOT / "venv" / "Scripts" / "python.exe"),
        str(_ROOT / "scripts" / "dual_ledger_reconcile.py"),
        str(r1), str(r2),
    ], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert r.returncode == 1
    assert b"FAIL" in r.stdout


def test_reconcile_clean_pass(tmp_path):
    """键不重叠 + 无基线 → NO-BASELINE 显式输出 + exit 0。""";
    r1 = tmp_path / "r1.json"
    r2 = tmp_path / "r2.json"
    r1.write_text(json.dumps({"budget": {"a": 1}, "coverage": {"endpoints": 3}}), encoding="utf-8")
    r2.write_text(json.dumps({"budget": {"a": 2}, "coverage": {"endpoints": 3}}), encoding="utf-8")
    r = subprocess.run([
        str(_ROOT / "venv" / "Scripts" / "python.exe"),
        str(_ROOT / "scripts" / "dual_ledger_reconcile.py"),
        str(r1), str(r2),
    ], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert r.returncode == 0
    assert b"NO-BASELINE" in r.stdout