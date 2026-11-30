# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
"""独立裁决工作台**接线**回归锁（phases_report → core.adjudication）—— 6 例，全离线。

背景：`core/adjudication.py`（证据包 / 裁决台账 / 聚合视图 / 待裁决清单）此前
**全仓零调用点** ⇒ 报告里既没有“哪些 case 需要独立裁决”，也没有“证据够不够重建
case”的信号。本锁钉住接线本身（不是重新测工作台内部，那有 tests/test_adjudication.py）：

  1. 有 findings ⇒ 报告 dict 拿到 `adjudication_queue` / `adjudication_summary`；
     **并且**调用点确实在 `_generate_report` 内、且排在去重之后
     —— 本项目历史事故类型就是“测试全绿但功能从未生效”，所以用 AST 钉死调用点。
  2. 队列每条都带 `reconstructable` / `missing`，且值来自 `build_evidence_package`
     对**原始 finding** 的复算（不是常量、不是空表）。
  3. 队列**含低危 / 信息级**（Astra 强制：只抽高危＝抽样偏差，precision 变成自证）。
  4. 超上限截断，但 `total` 保留真实总数（防报告膨胀又不丢口径）。
  5. `build_evidence_package` 炸 ⇒ fail-open：报告本体不丢、且**不留半截键**。
  6. 回归：既有键语义未被改动；扫描器**绝不**调用 `record_adjudication`
     （裁决只能由独立复核者给，机器不得自填）。
"""
import ast
import inspect
from pathlib import Path

from vulnclaw.ai.orchestration.phases import phases_report as wiring
from vulnclaw.core import adjudication as adj


class _Orch:
    """最小 orchestrator 桩：接线函数只读 `findings`。"""

    def __init__(self, findings=None):
        self.findings = findings if findings is not None else []


def _finding(**over):
    """一条“证据齐全”的合成 finding（字段名对齐真实报告的 vuln 记录）。"""
    base = {
        "url": "https://t.example/api/user?id=1",
        "type": "SQL Injection",
        "parameter": "id",
        "payload": "' OR 1=1 -- -",
        "evidence": "MySQL syntax error near 'OR 1=1' at line 1",
        "baseline_comparison": "id=1 -> 200 len=812 ; id=1' -> 500 len=1290",
        "curl_command": "curl -s -i 'https://t.example/api/user?id=1%27'",
        "severity": "High",
    }
    base.update(over)
    return base


def _spread(n, severity="Medium"):
    """n 条 **case_id 互不相同**的 finding（url 唯一）。"""
    return [_finding(url=f"https://t.example/api/p{i}?id={i}", severity=severity)
            for i in range(n)]


def _run(cases, findings=None):
    report = {"vulnerabilities": list(cases)}
    wiring._attach_adjudication_queue(_Orch(findings), report)
    return report


# ----------------------------------------------------------------------
# 1) 报告拿到两个键 + 调用点确实接在 _generate_report 里去重之后
# ----------------------------------------------------------------------
def test_report_carries_adjudication_keys_and_call_site_is_wired():
    report = _run([_finding()])
    assert "adjudication_queue" in report, "报告缺少 adjudication_queue（接线没生效）"
    assert "adjudication_summary" in report, "报告缺少 adjudication_summary（接线没生效）"

    q = report["adjudication_queue"]
    assert q["total"] >= 1 and q["returned"] == len(q["items"]) <= q["total"]
    assert q["reconstructability_rate"] == round(q["reconstructable"] / q["total"], 4)
    assert report["adjudication_summary"]["queue"]["total"] == q["total"]

    # --- 调用点守卫：删掉 _generate_report 里的调用 ⇒ 本用例红 ---
    fn = next((n for n in ast.parse(Path(wiring.__file__).read_text(encoding="utf-8")).body
               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
               and n.name == "_generate_report"), None)
    assert fn is not None, "_generate_report 必须是模块级函数（嵌套定义永不绑定）"
    calls = {}
    for node in ast.walk(fn):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id not in calls):
            calls[node.func.id] = node.lineno
    assert "_attach_adjudication_queue" in calls, (
        "_generate_report 里没有调用 _attach_adjudication_queue：报告会静默不含裁决队列")
    assert "deterministic_dedupe" in calls, "去重调用点没找到（本守卫的前提变了）"
    assert calls["_attach_adjudication_queue"] > calls["deterministic_dedupe"], (
        "裁决队列必须在**去重之后**生成，否则同一漏洞会被算成多个 case")


# ----------------------------------------------------------------------
# 2) 每条都带 reconstructable / missing，且来自对原 finding 的证据包复算
# ----------------------------------------------------------------------
def test_queue_rows_expose_reconstructable_and_missing():
    full = _finding()
    thin = _finding(url="https://t.example/api/echo?q=9", type="Reflected XSS",
                    severity="Medium", parameter="q")
    thin.pop("evidence")  # 关键项 observed_evidence 缺失 ⇒ 不可重建
    report = _run([full, thin])
    items = report["adjudication_queue"]["items"]
    assert items, "≥Medium 应全量入列，队列不该为空"

    for row in items:
        assert isinstance(row.get("reconstructable"), bool), f"缺 reconstructable: {row}"
        assert isinstance(row.get("missing"), list), f"缺 missing: {row}"

    by_id = {r["case_id"]: r for r in items}
    pkg_full = adj.build_evidence_package(full)
    pkg_thin = adj.build_evidence_package(thin)
    assert by_id[pkg_full["case_id"]]["reconstructable"] is True
    assert by_id[pkg_full["case_id"]]["missing"] == pkg_full["missing"]
    assert by_id[pkg_thin["case_id"]]["reconstructable"] is False
    assert "observed_evidence" in by_id[pkg_thin["case_id"]]["missing"]


# ----------------------------------------------------------------------
# 3) 低危 / 信息级**必须**入样（Astra：只抽高危＝precision 自证）
# ----------------------------------------------------------------------
def test_queue_includes_low_and_info_strata():
    report = _run(_spread(6, "Critical") + _spread(3, "Low") + _spread(2, "Info"))
    items = report["adjudication_queue"]["items"]
    reasons = {r["reason"] for r in items}
    assert "high_consequence" in reasons, "≥Medium 必须全量入列"
    sevs = {r["severity"] for r in items}
    assert "Low" in sevs, "低危层没有入样（分层抽样退化成只抽高危）"
    assert "Info" in sevs, "信息级层没有入样（分层抽样退化成只抽高危）"
    assert all(r["reason"] == "stratified_sample"
               for r in items if r["severity"] in ("Low", "Info"))


# ----------------------------------------------------------------------
# 4) 超上限截断，但 total 保留真实总数
# ----------------------------------------------------------------------
def test_queue_truncates_items_but_keeps_real_total():
    report = _run(_spread(150, "Medium"))
    q = report["adjudication_queue"]
    assert wiring._ADJUDICATION_QUEUE_CAP == 100
    assert q["total"] == 150, "被截断的清单必须保留真实总数"
    assert q["returned"] == 100 and len(q["items"]) == 100
    assert q["truncated"] is True
    assert report["adjudication_summary"]["queue"]["total"] == 150
    assert report["adjudication_summary"]["queue"]["truncated"] is True


# ----------------------------------------------------------------------
# 5) 工作台炸 ⇒ fail-open：报告完好，且不留半截键
# ----------------------------------------------------------------------
def test_evidence_package_failure_is_fail_open(monkeypatch):
    def _boom(_finding):
        raise RuntimeError("工作台不可用（模拟）")

    monkeypatch.setattr(adj, "build_evidence_package", _boom)
    orch = _Orch([_finding()])
    report = {
        "target": "https://t.example",
        "vulnerabilities": [_finding()],
        "severity_stats": {"High": 1},
        "pending_review": [],
    }
    wiring._attach_adjudication_queue(orch, report)  # 不得抛出
    assert "adjudication_queue" not in report, "失败时留下了半截键"
    assert "adjudication_summary" not in report, "失败时留下了半截键"
    # 报告本体必须完好（“仍正常落盘”）
    assert report["target"] == "https://t.example"
    assert len(report["vulnerabilities"]) == 1
    assert report["pending_review"] == []


# ----------------------------------------------------------------------
# 6) 回归：既有键语义不动 + 绝不自行写裁决
# ----------------------------------------------------------------------
def test_existing_report_semantics_untouched_and_no_self_adjudication(monkeypatch):
    def _forbidden(*_a, **_k):
        raise AssertionError("扫描器不得自行写裁决（record_adjudication 只能人调）")

    monkeypatch.setattr(adj, "record_adjudication", _forbidden)
    # 源码级守卫：接线函数里根本不该出现 record_adjudication
    assert "record_adjudication" not in inspect.getsource(
        wiring._attach_adjudication_queue), "接线函数引用了 record_adjudication"

    vulns = [_finding(), _finding(url="https://t.example/b?id=2", severity="Low")]
    report = {
        "target": "https://t.example",
        "vulnerabilities": vulns,
        "pending_review": [{"reason": "manual"}],
        "pending_review_summary": {"manual": 1},
        "confirmation_funnel_summary": {"submitted": 3, "blocked": 1},
        "severity_stats": {"High": 1, "Low": 1},
        "dedupe_merged_count": 0,
    }
    snapshot = dict(report)
    # orch.findings 与 report["vulnerabilities"] 故意不同 ⇒ 必须优先用报告里的
    wiring._attach_adjudication_queue(_Orch([{"stale": True}]), report)

    for key, val in snapshot.items():
        assert report[key] == val, f"既有键 {key} 语义被改动"
    assert report["vulnerabilities"] is vulns, "不得替换 vulnerabilities 对象"
    assert all("reconstructable" not in v and "missing" not in v for v in vulns), (
        "不得把裁决字段写回原 finding")
    assert set(report) == set(snapshot) | {"adjudication_queue", "adjudication_summary"}, (
        f"多出/少了意料之外的键: {sorted(set(report) ^ (set(snapshot) | {'adjudication_queue', 'adjudication_summary'}))}")
    assert report["adjudication_queue"]["returned"] == 2, "应只覆盖报告里的 2 条 case"
