# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""tests/test_chain_verifier_plan.py — chain_verifier 第一砖（重验证计划）守卫。

锁死口径：
  V1 两阶段报告 ⇒ 每条候选一份计划，步骤数 == involved_findings 数，字段齐备
  V2 fail-closed：畸形输入 ⇒ []；坏候选 ⇒ 跳过不抛
  V3 候选 ≠ 漏洞：计划不改写 verdict/evidence_strength（static_only 不升级）
  V4 幂等：attach_verify_plans 重复调用不重写
  V5 接线：enrich_report 与 scan_runner 都必须真实调用 attach_verify_plans
"""
from pathlib import Path

import pytest

from vulnclaw.core.chain_orchestrator import aggregate_chains
from vulnclaw.core.chain_verifier_plan import (
    PLAN_VERSION,
    attach_verify_plans,
    build_verification_plans,
    execute_for_report,
)
from vulnclaw.core import http_client as HC
from vulnclaw.core import utils as U
from vulnclaw.core.settings import settings as _settings

HOST = "target-a.example"


def _two_stage_report() -> dict:
    return {"vulnerabilities": [
        {"type": "信息泄露", "url": "http://%s/openapi.json" % HOST, "severity": "low",
         "evidence": "openapi 文档暴露"},
        {"type": "弱口令", "url": "http://%s/login" % HOST, "severity": "medium",
         "evidence": "弱口令命中"},
    ]}


def test_v1_plans_built_for_each_candidate():
    """V1：候选 ⇒ 计划（步骤数 == involved 数，plan_version/chain_id 对齐）。"""
    report = _two_stage_report()
    cands = aggregate_chains(report)
    assert len(cands) == 1
    report["attack_chain_candidates"] = cands
    plans = build_verification_plans(report)
    assert len(plans) == 1
    plan = plans[0]
    assert plan["plan_version"] == PLAN_VERSION
    assert plan["chain_id"] == cands[0]["chain_id"]
    assert plan["pattern"] == "api_surface_takeover"
    assert len(plan["steps"]) == len(cands[0]["involved_findings"]) == 2
    for step in plan["steps"]:
        assert step["action"] == "revalidate_evidence"
        assert step["expect"]["evidence_still_reproducible"] is True
        assert step["url"]


def test_v2_fail_closed_on_bad_input():
    """V2：畸形输入 ⇒ []（fail-closed）。"""
    assert build_verification_plans(None) == []
    assert build_verification_plans("not-a-dict") == []
    assert build_verification_plans({"attack_chain_candidates": "bad"}) == []
    assert build_verification_plans({"attack_chain_candidates": [None, 1, "x"]}) == []
    assert build_verification_plans({"attack_chain_candidates": [{"chain_id": "x"}]}) == []


def test_v3_plan_never_upgrades_verdict():
    """V3：计划不携带任何升级语义——候选的 verdict/evidence_strength 原样保留。"""
    report = _two_stage_report()
    report["attack_chain_candidates"] = aggregate_chains(report)
    cand = report["attack_chain_candidates"][0]
    assert cand["verdict"] == "inconclusive"
    assert cand["evidence_strength"] == "static_only"
    attach_verify_plans(report)
    assert cand["verdict"] == "inconclusive"
    assert cand["evidence_strength"] == "static_only"
    assert cand["verify_plan"]["note"].count("永不升级") == 1


def test_v4_attach_is_idempotent():
    """V4：attach 重复调用不改写（幂等）。"""
    report = _two_stage_report()
    report["attack_chain_candidates"] = aggregate_chains(report)
    assert attach_verify_plans(report) == 1
    first = report["attack_chain_candidates"][0]["verify_plan"]
    assert attach_verify_plans(report) == 0
    assert report["attack_chain_candidates"][0]["verify_plan"] is first


def test_v5_wired_into_both_report_exits():
    """V5：enrich_report 与 scan_runner 都必须真实调用 attach_verify_plans。"""
    root = Path(__file__).resolve().parents[1]
    rg = (root / "src" / "vulnclaw" / "core" / "report_generator.py").read_text(encoding="utf-8")
    sr = (root / "src" / "vulnclaw" / "runners" / "scan_runner.py").read_text(encoding="utf-8")
    assert "attach_verify_plans" in rg, "report_generator 未接 verify_plan（接线回退）"
    assert "attach_verify_plans" in sr, "scan_runner 未接 verify_plan（接线回退）"

# ============================================================
# V10：流水线开关（R17）——VERIFY_CHAIN_CANDIDATES 默认关；scan_runner 门有序
# ============================================================
def test_v10_settings_switch_default_off_and_gate_ordered():
    """V10：设置项存在且默认关；scan_runner 门序 attach → 开关 → 执行（源码守卫）。"""
    from vulnclaw.config.settings import settings as _s
    assert hasattr(_s, "verify_chain_candidates"), "设置项未声明（配了也不生效）"
    assert _s.verify_chain_candidates is False, "执行层默认必须关（消耗请求预算，治理 opt-in）"
    root = Path(__file__).resolve().parents[1]
    sr = (root / "src" / "vulnclaw" / "runners" / "scan_runner.py").read_text(encoding="utf-8")
    assert "verify_chain_candidates" in sr, "scan_runner 未读开关（死配置回归）"
    assert "execute_for_report" in sr, "scan_runner 未接执行层（开关空转）"
    i_attach = sr.index("attach_verify_plans")
    i_gate = sr.index("verify_chain_candidates")
    i_exec = sr.index("execute_for_report")
    assert i_attach < i_gate < i_exec, "门序错误：attach 必须先于开关与执行"
    assert "chain_verify_executed" in sr, "执行计数未落 report（治理可见性缺失）"

# ============================================================
# V6-V8：执行层（R14）——真发请求 + staleness 记账；verdict 永不升级
# ============================================================
def _local_server(responses):
    """本机线程 HTTP 服务：path → (status, body)；未命中 ⇒ 404。返回 (server, port)。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _H(BaseHTTPRequestHandler):
        def _reply(self):
            path = self.path.split("?")[0]
            status, body = responses.get(path, (404, b"not-found"))
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _reply
        do_POST = _reply

        def log_message(self, *a, **k):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _quiet_guards(monkeypatch, tmp_path):
    monkeypatch.setattr(_settings, "http_max_requests_per_target", 50)
    monkeypatch.setattr(_settings, "http_budget_auto_enabled", False)
    monkeypatch.setattr(_settings, "kill_switch_file", str(tmp_path / "NO_KILL"))
    HC.reset_kill_switch_cache()
    U.reset_http_budget()


def test_v6_executor_revalidates_live_evidence(monkeypatch, tmp_path):
    """V6：证据仍在（本地真服务）⇒ evidence_present/stale=False；verdict 永不升级。

    注意：执行器会**真发请求**到 involved url ⇒ 夹具必须把两阶段 finding 的
    url 指向本机服务（target-a.example 是不可达假 host，改夹具不改执行器）。
    """
    import asyncio
    srv, port = _local_server({
        "/openapi.json": (200, "openapi 文档暴露 body".encode("utf-8")),
        "/login": (200, "弱口令命中 body".encode("utf-8")),
    })
    report = {"vulnerabilities": [
        {"type": "信息泄露", "url": "http://127.0.0.1:%d/openapi.json" % port,
         "severity": "low", "evidence": "openapi 文档暴露"},
        {"type": "弱口令", "url": "http://127.0.0.1:%d/login" % port,
         "severity": "medium", "evidence": "弱口令命中"},
    ]}
    report["attack_chain_candidates"] = aggregate_chains(report)
    attach_verify_plans(report)
    _quiet_guards(monkeypatch, tmp_path)
    try:
        cand = report["attack_chain_candidates"][0]
        before_verdict = cand["verdict"]
        n = asyncio.run(execute_for_report(report))
        assert n == 1
        vexec = cand["verify_exec"]
        assert vexec["revalidated"] == 2 and vexec["chain_evidence_stale"] is False, vexec
        assert cand["chain_evidence_stale"] is False
        assert cand["verdict"] == before_verdict == "inconclusive"  # 永不升级
    finally:
        srv.shutdown()
        srv.server_close()


def test_v7_executor_dual_criterion(monkeypatch, tmp_path):
    """V7（R19 双判据）：404 落点消失 ⇒ stale；200 但句式未复现 ⇒ needs_review；
    verdict 只保持不升降。involved url 必须指向本机真服务（假 host ⇒ unreachable）。
    """
    import asyncio
    srv, port = _local_server({
        "/openapi.json": (200, b"doc rotated - evidence gone"),
        "/login": (404, b"gone"),
    })
    report = {"vulnerabilities": [
        {"type": "信息泄露", "url": "http://127.0.0.1:%d/openapi.json" % port,
         "severity": "low", "evidence": "openapi 文档暴露"},
        {"type": "弱口令", "url": "http://127.0.0.1:%d/login" % port,
         "severity": "medium", "evidence": "弱口令命中"},
    ]}
    report["attack_chain_candidates"] = aggregate_chains(report)
    attach_verify_plans(report)
    _quiet_guards(monkeypatch, tmp_path)
    try:
        cand = report["attack_chain_candidates"][0]
        asyncio.run(execute_for_report(report))
        vexec = cand["verify_exec"]
        assert vexec["stale_count"] == 1 and vexec["chain_evidence_stale"] is True, vexec
        assert vexec["needs_review_count"] == 1, vexec  # 200 落点在、句式未复现 ⇒ 人工复核
        assert cand["chain_evidence_stale"] is True
        assert cand["verdict"] == "inconclusive"
        steps = {s["url"]: s for s in vexec["steps"]}
        rotated = steps["http://127.0.0.1:%d/openapi.json" % port]
        assert rotated["surface_alive"] is True and rotated["needs_review"] is True
        assert rotated["revalidation"] == "weak"
        gone = steps["http://127.0.0.1:%d/login" % port]
        assert gone["stale"] is True and gone["revalidation"] == "gone"
    finally:
        srv.shutdown()
        srv.server_close()


def test_v8_executor_fail_soft_on_unreachable(monkeypatch, tmp_path):
    """V8：目标不可达 ⇒ unreachable 计数、计划不中断、verdict 不变。"""
    import asyncio
    report = _two_stage_report()
    report["attack_chain_candidates"] = aggregate_chains(report)
    attach_verify_plans(report)
    _quiet_guards(monkeypatch, tmp_path)
    cand = report["attack_chain_candidates"][0]
    cand["verify_plan"]["steps"][0]["url"] = "http://127.0.0.1:9/nope"  # discard 端口必拒
    cand["verify_plan"]["steps"][1]["url"] = "http://127.0.0.1:9/nope2"
    asyncio.run(execute_for_report(report))
    vexec = cand["verify_exec"]
    assert vexec["unreachable_count"] == 2 and vexec["chain_evidence_stale"] is True, vexec
    assert cand["verdict"] == "inconclusive"

# ============================================================
# V9：staleness 渲染消费面（R15）——verify_exec 在场 ⇒ HTML/Markdown 展示记账
# ============================================================
def test_v9_render_shows_staleness_after_execution(monkeypatch, tmp_path):
    """V9：执行后 HTML/Markdown 显示重验证记账；未执行显示「等待执行」。"""
    import asyncio
    from vulnclaw.core.report_generator import generate_markdown_report, render_html
    import os as _os
    import tempfile as _tempfile
    srv, port = _local_server({
        "/openapi.json": (200, "openapi 文档暴露 body".encode("utf-8")),
        "/login": (200, "弱口令命中 body".encode("utf-8")),
    })
    report = {"vulnerabilities": [
        {"type": "信息泄露", "url": "http://127.0.0.1:%d/openapi.json" % port,
         "severity": "low", "evidence": "openapi 文档暴露"},
        {"type": "弱口令", "url": "http://127.0.0.1:%d/login" % port,
         "severity": "medium", "evidence": "弱口令命中"},
    ]}
    report["attack_chain_candidates"] = aggregate_chains(report)
    attach_verify_plans(report)
    _quiet_guards(monkeypatch, tmp_path)
    try:
        asyncio.run(execute_for_report(report))
        html = render_html(report)
        assert "重验证" in html and "revalidated=" in html
        assert "🟢 fresh" in html
        _fd, _path = _tempfile.mkstemp(suffix=".md")
        _os.close(_fd)
        try:
            generate_markdown_report(report, _path)
            text = open(_path, encoding="utf-8").read()
            assert "重验证：🟢 fresh" in text
        finally:
            _os.remove(_path)
    finally:
        srv.shutdown()
        srv.server_close()


def test_v9_render_unexecuted_shows_pending(monkeypatch):
    """未执行 ⇒ 如实显示「等待执行」（不冒充已验证）。"""
    from vulnclaw.core.report_generator import render_html
    report = _two_stage_report()
    report["attack_chain_candidates"] = aggregate_chains(report)
    attach_verify_plans(report)
    html = render_html(report)
    assert "verify_plan 已生成，等待执行" in html
    assert "🟢 fresh" not in html