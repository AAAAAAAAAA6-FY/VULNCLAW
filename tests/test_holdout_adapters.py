# -*- coding: utf-8 -*-
"""tests/test_holdout_adapters.py —— holdout 两条输入适配器的回归护栏

背景（为什么需要适配器，而不是手工构造输入）
-------------------------------------------
`eval_holdout.py` 的输入契约是 `{"tasks": {"<task_id>": {...}}}`，
而两个真实数据源的结构都不同：
  · 真实扫描报告 → 顶层 `vulnerabilities` 列表（`holdout_from_report.py`）
  · eval_prf 引擎线 → `results[0].tp_endpoints`（`holdout_from_eval_prf.py`）

⚠️ 这里有一条**血泪教训**要钉住：我曾手工构造带"漂亮差分证据"的输入，
跑出 `confirmed=4 / FP=0` —— 那是**自己出题自己打分**。
适配器的纪律是**只搬事实、不生成证据**；本文件把这条纪律写成断言。
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load(mod_name: str):
    """按文件路径导入 scripts/ 下的适配器（它们不在包里）。"""
    import importlib.util

    p = ROOT / "scripts" / f"{mod_name}.py"
    spec = importlib.util.spec_from_file_location(mod_name, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # type: ignore
    return m


def test_report_adapter_does_not_generate_evidence():
    """**核心纪律**：报告里没有的 evidence 不得被生成出来。"""
    m = _load("holdout_from_report")
    tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
    report = {"target": "http://t",
              "vulnerabilities": [{"url": "http://t/x", "type": "SQLi",
                                   "severity": "High", "parameter": "id"}]}
    payload = m.build_from_report(report, tasks)
    f = payload["tasks"]["t1"]["findings"][0]
    assert f["type"] == "SQLi" and f["severity"] == "High"
    assert "evidence" not in f, "报告没给 evidence，适配器绝不能编一个"


def test_report_adapter_preserves_evidence_when_present():
    """有 evidence 时必须**原样搬运**（不改写、不截断）。"""
    m = _load("holdout_from_report")
    tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
    ev = "差分: id=1'1 → 2 rows / id=1'2 → 0 rows"
    report = {"vulnerabilities": [{"url": "http://t/x", "type": "SQLi",
                                  "evidence": ev, "parameter": "id"}]}
    payload = m.build_from_report(report, tasks)
    assert payload["tasks"]["t1"]["findings"][0]["evidence"] == ev


def test_report_adapter_endpoint_matching_is_path_prefix():
    """任务归属按路径前缀匹配，不得把别的端点的 finding 算进来。"""
    m = _load("holdout_from_report")
    tasks = [{"task_id": "t1", "endpoint": "/logic/vuln/reset", "target": "http://t"},
             {"task_id": "t2", "endpoint": "/logic/reset", "target": "http://t"}]
    report = {"vulnerabilities": [
        {"url": "http://t/logic/vuln/reset", "type": "A", "evidence": "e1"},
        {"url": "http://t/other", "type": "B", "evidence": "e2"},
    ]}
    payload = m.build_from_report(report, tasks)
    assert len(payload["tasks"]["t1"]["findings"]) == 1
    assert payload["tasks"]["t2"]["status"] == "not_run"


def test_report_adapter_reads_identity_flag():
    """`identity_established` 必须从报告顶层读取（上一轮刚接的线）。"""
    m = _load("holdout_from_report")
    tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
    assert m.build_from_report({"identity_established": True}, tasks)[
        "tasks"]["t1"]["identity_established"] is True
    assert m.build_from_report({"identity_established": False}, tasks)[
        "tasks"]["t1"]["identity_established"] is False
    # 报告没有该键 ⇒ False（不假设已建立）
    assert m.build_from_report({}, tasks)["tasks"]["t1"]["identity_established"] is False


def test_report_adapter_handles_malformed_vulnerabilities():
    """`vulnerabilities` 不是列表时不得抛（真实报告可能是 null）。"""
    m = _load("holdout_from_report")
    tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
    for bad in (None, "x", 0, {}):
        payload = m.build_from_report({"vulnerabilities": bad}, tasks)
        assert payload["tasks"]["t1"]["status"] == "not_run"


def test_prf_adapter_does_not_generate_evidence():
    """eval_prf 适配器同样不得生成证据（只搬命中事实）。"""
    m = _load("holdout_from_eval_prf")
    tasks = [{"task_id": "t1", "endpoint": "/waf_sqli", "target": "http://t"}]
    payload = m.build_payload(tasks, ["/waf_sqli?id=1"])
    t = payload["tasks"]["t1"]
    assert t["status"] == "completed"
    # param 来自命中 URL 的 query（客观事实）。2026-12-03 P4 口径：
    # evidence 允许带"客观命中事实"摘要（hit URL + param），但不得伪造差分文本。
    if t["findings"]:
        ev = str(t["findings"][0].get("evidence", ""))
        if ev:
            assert "eval_prf engine hit:" in ev and "param=" in ev
            for forged in ("differ", "差分锚点", "diff_text=", "impersonated"):
                assert forged not in ev


def test_prf_adapter_identity_is_false_by_design():
    """引擎线不产出双身份基线 ⇒ 必须如实记 False，不假装建立过。"""
    m = _load("holdout_from_eval_prf")
    tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
    payload = m.build_payload(tasks, ["/x"])
    assert payload["tasks"]["t1"]["identity_established"] is False


def test_both_adapters_emit_eval_holdout_contract():
    """两个适配器都必须产出评测器能直接吃的结构（tasks 为 dict）。"""
    a = _load("holdout_from_report")
    b = _load("holdout_from_eval_prf")
    tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
    for payload in (a.build_from_report({}, tasks), b.build_payload(tasks, [])):
        assert isinstance(payload["tasks"], dict)
        assert isinstance(payload["budget"], dict)
        assert "_meta" in payload
