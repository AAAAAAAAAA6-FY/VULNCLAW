# -*- coding: utf-8 -*-
"""R16ap (2026-12-18): 两处判分/报告选择缺陷守卫。

1. 基准选报告不得只看「文件最新」，要按真实 findings 数择优。
   实测（natas-13）同一轮扫描落两份报告：早的完整报告（32 条真实发现）与
   后写的 partial 报告（0 条）——取最新会拿到空报告 ⇒ 真阳性被登记为 MISS。
2. PHP 类型混淆证据必须带**原始大小写**的成功响应片段，否则内容级严格判据
   （如 natas-24 的 "The credentials for the next level"）无法匹配 ⇒ 真阳性被判为仅宽松。
"""
from __future__ import annotations

import json
import runpy
import sys
import types
from pathlib import Path

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

_SCRIPT = _PROJECT / "scripts" / "ctf_benchmark.py"
ctf_benchmark = types.SimpleNamespace(**runpy.run_path(str(_SCRIPT), run_name="ctf_benchmark_for_test"))


def _write_report(tmp_path, name, n_vulns):
    vulns = [{"type": "x", "url": "http://h/"} for _ in range(n_vulns)]
    p = tmp_path / name
    p.write_text(json.dumps({"vulnerabilities": vulns}, ensure_ascii=False), encoding="utf-8")
    return p


def test_pick_best_report_prefers_more_findings(tmp_path):
    """① 候选报告按 findings 数择优（而非取最新」。"""
    old = _write_report(tmp_path, "report_old.json", 32)
    new = _write_report(tmp_path, "report_new.json", 0)
    import os
    os.utime(old, (1000000, 1000000))
    os.utime(new, (2000000, 2000000))
    picked = ctf_benchmark._pick_best_report([old, new])
    assert picked == old, f"应择 findings 更多的报告，实选 {picked.name}"


def test_pick_best_report_breaks_tie_by_mtime(tmp_path):
    """① findings 相同时取 mtime 更新的。"""
    a = _write_report(tmp_path, "report_a.json", 5)
    b = _write_report(tmp_path, "report_b.json", 5)
    import os
    os.utime(a, (1000000, 1000000))
    os.utime(b, (2000000, 2000000))
    picked = ctf_benchmark._pick_best_report([a, b])
    assert picked == b, "同 findings 数时应取更新的报告"


def test_type_juggling_evidence_keeps_original_case_snippet():
    """② 类型混淆证据必须带原始大小写的响应片段。"""
    from vulnclaw.engines.auth_token_engines import SessionEngine
    import inspect
    src = inspect.getsource(SessionEngine._probe_php_type_juggling)
    assert "body_raw" in src, "探针未保留原始响应正文（body_raw）"
    assert "_snippet" in src, "证据未拼接响应片段（_snippet）"
    assert "body_raw[" in src, "片段必须从原始正文截取（而非 lower() 后的）"
