# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""chain_orchestrator 守卫（2026-11-23 聚合层落地）。

锁死的口径（每条对应验收项）：
  C1 两阶段特征 ⇒ 对应模式命中；chain_id 稳定（同输入两次调用同指纹）
  C2 缺一环 ⇒ 不命中
  C3 畸形输入 ⇒ []（fail-closed）
  C4 负向：普通 200 页面不进任何链；单 finding 不得身兼两环
  C5 指纹复用：chain_id 与 chain_proof 判据指纹公式逐字节一致
     （测试侧 import 断言）；且生产文件不得出现被废弃的弱指纹函数名
     （与 tests/test_chain_no_dead_branch.py 同口径）
  C6 注册表守卫：CHAIN_PATTERNS ≥5 条，字段齐备，谓词可编译，key 唯一
  C7 host 聚合边界：跨 host 不成链
  C8 强度词汇复用：STRENGTH_*/VERDICT_* 必须来自 chain_proof（import 断言）
"""
import re
from pathlib import Path

import pytest

import vulnclaw.core.chain_proof as chain_proof
from vulnclaw.core.chain_proof import (
    STRENGTH_STATIC_ONLY,
    VERDICT_INCONCLUSIVE,
    claim_fingerprint,
)
from vulnclaw.core.chain_orchestrator import (
    CHAIN_ID_PREDICATE_VERSION,
    CHAIN_PATTERNS,
    MAX_INVOLVED_FINDINGS,
    aggregate_chains,
)

HOST = "target-a.example"

_EXPECT_TAIL = "候选需按 chain_verifier 验证，不构成漏洞结论。"


# ============================================================
# 夹具构造器
# ============================================================
def _doc_finding(host: str = HOST) -> dict:
    return {"type": "信息泄露", "title": "接口文档暴露",
            "url": "http://%s/openapi.json" % host, "severity": "low"}


def _weak_cred_finding(host: str = HOST) -> dict:
    return {"type": "弱口令", "title": "后台弱口令命中",
            "url": "http://%s/login" % host, "severity": "medium"}


def _two_stage_report(host: str = HOST) -> dict:
    return {"findings": [_doc_finding(host), _weak_cred_finding(host)]}


# ============================================================
# C1：两阶段特征命中 + chain_id 稳定
# ============================================================
def test_two_stage_report_hits_api_takeover_chain():
    got = aggregate_chains(_two_stage_report())
    assert len(got) == 1
    cand = got[0]
    assert cand["chain_candidate"] is True
    assert cand["pattern"] == "api_surface_takeover"
    assert cand["pattern_name"] == "接口面接管链"
    assert cand["hosts"] == [HOST]
    assert cand["chain_risk"] == "high"
    assert cand["evidence_strength"] == STRENGTH_STATIC_ONLY
    assert cand["verdict"] == VERDICT_INCONCLUSIVE
    assert len(cand["involved_findings"]) == 2
    assert cand["matched_evidence"] == ["接口文档暴露", "认证弱点"]
    assert cand["rationale"].endswith(_EXPECT_TAIL)


def test_chain_id_stable_across_calls():
    a = aggregate_chains(_two_stage_report())
    b = aggregate_chains(_two_stage_report())
    assert a == b
    assert re.fullmatch(r"[0-9a-f]{16}", a[0]["chain_id"])


# ============================================================
# C5：指纹复用——公式逐字节一致（测试侧 import 断言）+ 生产文件禁用弱指纹名
# ============================================================
def test_chain_id_matches_chain_proof_fingerprint_formula():
    got = aggregate_chains(_two_stage_report())
    expected = claim_fingerprint(
        "chain:api_surface_takeover|target-a.example",
        CHAIN_ID_PREDICATE_VERSION,
    )
    assert got[0]["chain_id"] == expected


def test_chain_id_varies_with_scope():
    a = aggregate_chains(_two_stage_report("host-a.example"))
    b = aggregate_chains(_two_stage_report("host-b.example"))
    assert a[0]["chain_id"] != b[0]["chain_id"]


def test_production_file_never_names_the_deprecated_weak_fingerprint():
    # 与 tests/test_chain_no_dead_branch.py 同口径：弱指纹已被废弃，
    # 生产文件（含注释/文档字符串）不得出现其函数名；公式复用走测试侧断言。
    module_path = (Path(__file__).resolve().parents[1]
                   / "src" / "vulnclaw" / "core" / "chain_orchestrator.py")
    text = module_path.read_text(encoding="utf-8")
    assert "claim_fingerprint" not in text


# ============================================================
# C8：强度词汇复用（import 断言）
# ============================================================
def test_strength_vocabulary_is_reused_from_chain_proof():
    import vulnclaw.core.chain_orchestrator as co

    assert co.STRENGTH_STATIC_ONLY is chain_proof.STRENGTH_STATIC_ONLY
    assert co.VERDICT_INCONCLUSIVE is chain_proof.VERDICT_INCONCLUSIVE


# ============================================================
# C2：缺一环 ⇒ 不命中
# ============================================================
def test_missing_one_link_no_candidate():
    assert aggregate_chains({"findings": [_doc_finding()]}) == []
    assert aggregate_chains({"findings": [_weak_cred_finding()]}) == []


# ============================================================
# C3：畸形输入 ⇒ []（fail-closed）
# ============================================================
@pytest.mark.parametrize("bad", [
    None, [], "report", 42, {},
    {"findings": None},
    {"findings": "not-a-list"},
    {"findings": {"a": 1}},
    {"findings": [None, 1, "x"]},
])
def test_malformed_inputs_fail_closed(bad):
    assert aggregate_chains(bad) == []


def test_envelope_keys_are_accepted():
    # 对齐 adjudication envelope 口径：vulnerabilities/results/issues 也可作为外壳
    for key in ("vulnerabilities", "results", "issues"):
        assert len(aggregate_chains({key: [_doc_finding(), _weak_cred_finding()]})) == 1


# ============================================================
# C4：负向——普通 200 页面不进任何链；单 finding 不得身兼两环
# ============================================================
def test_plain_200_page_never_chains():
    report = {"findings": [
        {"type": "info", "title": "首页", "url": "http://t.example/",
         "status": 200, "severity": "info"},
        {"type": "info", "title": "robots.txt", "url": "http://t.example/robots.txt",
         "severity": "info"},
    ]}
    assert aggregate_chains(report) == []


def test_single_finding_cannot_fill_two_slots():
    # 同一 finding 的 type 命中认证弱点、url 命中文档暴露 —— 一环一证铁律下不成链
    finding = {"type": "弱口令", "url": "http://%s/openapi.json" % HOST}
    assert aggregate_chains({"findings": [finding]}) == []


# ============================================================
# C6：CHAIN_PATTERNS 注册表守卫
# ============================================================
def test_chain_patterns_registry_guard():
    assert len(CHAIN_PATTERNS) >= 5
    keys = []
    for pattern in CHAIN_PATTERNS:
        for field in ("key", "name", "requires", "chain_risk", "rationale"):
            assert field in pattern and pattern[field], "模式缺字段 %s" % field
        assert isinstance(pattern["requires"], (tuple, list))
        assert len(pattern["requires"]) >= 2, "链模式至少两个谓词槽"
        for slot in pattern["requires"]:
            assert slot["field"] in ("type", "url", "any")
            assert slot["label"]
            re.compile(slot["regex"])  # 可编译
        assert pattern["chain_risk"] in ("critical", "high", "medium")
        keys.append(pattern["key"])
    assert len(keys) == len(set(keys)), "pattern key 必须唯一"


# ============================================================
# C7：host 聚合边界
# ============================================================
def test_cross_host_findings_do_not_chain():
    report = {"findings": [_doc_finding("host-a.example"),
                           _weak_cred_finding("host-b.example")]}
    assert aggregate_chains(report) == []


# ============================================================
# 其余模式的正向命中（覆盖规则表代表性条目）
# ============================================================
def test_oob_cmdi_chain_hits_critical():
    report = {"findings": [
        {"type": "oob_evidence", "url": "http://t.example/fetch", "severity": "high"},
        {"type": "CMDI", "url": "http://t.example/ping", "severity": "high"},
    ]}
    got = aggregate_chains(report)
    assert len(got) == 1
    assert got[0]["pattern"] == "oob_rce_confirmed"
    assert got[0]["chain_risk"] == "critical"


def test_upload_spread_chain_hits():
    report = {"findings": [
        {"type": "文件上传", "url": "http://t.example/upload", "severity": "medium"},
        {"type": "信息泄露", "url": "http://t.example/.env.bak", "severity": "low"},
    ]}
    got = aggregate_chains(report)
    assert len(got) == 1
    assert got[0]["pattern"] == "upload_landing_spread"


def test_graphql_introspection_chain_hits():
    report = {"findings": [
        {"type": "端点发现", "url": "http://t.example/graphql", "severity": "info"},
        {"type": "未授权introspection", "url": "http://t.example/graphql", "severity": "high"},
    ]}
    got = aggregate_chains(report)
    assert len(got) == 1
    assert got[0]["pattern"] == "graphql_unauth_schema"


def test_involved_findings_capped_at_20():
    findings = [
        {"type": "信息泄露", "url": "http://%s/openapi.json?i=%d" % (HOST, i),
         "severity": "low"}
        for i in range(30)
    ]
    findings.append(_weak_cred_finding())
    got = aggregate_chains({"findings": findings})
    assert len(got) == 1
    assert len(got[0]["involved_findings"]) == MAX_INVOLVED_FINDINGS == 20


# ============================================================
# C9：报告出口接线（2026-11-24 R8）——aggregate_chains 在 src/ 内必须有消费点
# ============================================================
def test_enrich_report_attaches_chain_candidates():
    """enrich_report 消费 aggregate_chains：两阶段报告 ⇒ attack_chain_candidates 出现且字段齐。"""
    from vulnclaw.core.report_generator import enrich_report
    report = {"vulnerabilities": [_doc_finding(), _weak_cred_finding()]}
    got = enrich_report(report)
    chains = got.get("attack_chain_candidates")
    assert isinstance(chains, list) and len(chains) == 1
    cand = chains[0]
    assert cand["chain_candidate"] is True
    assert cand["pattern"] == "api_surface_takeover"
    assert cand["evidence_strength"] == STRENGTH_STATIC_ONLY
    assert cand["verdict"] == VERDICT_INCONCLUSIVE


def test_enrich_report_without_chains_omits_key():
    """零命中 ⇒ 不写键（无链报告与既有输出逐字节不变，零回归）。"""
    from vulnclaw.core.report_generator import enrich_report
    report = {"vulnerabilities": [{"type": "XSS", "url": "http://%s/x" % HOST, "severity": "high"}]}
    got = enrich_report(report)
    assert "attack_chain_candidates" not in got


def test_report_generator_calls_aggregate_chains_source_guard():
    """源码守卫：report_generator 必须真实调用 aggregate_chains（接线回退即红）。"""
    src = (Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "report_generator.py").read_text(encoding="utf-8")
    assert "aggregate_chains" in src, "report_generator 未调用 aggregate_chains（接线回退）"
    assert "attack_chain_candidates" in src, "report_generator 未产出 attack_chain_candidates 键"

# ============================================================
# C10：渲染/compact 消费面（2026-11-24 R10）——候选进 HTML/Markdown/compact
# ============================================================
def test_render_html_renders_chain_section():
    """两阶段报告 ⇒ HTML 含攻击链候选区（模式名 + static_only + 验证口径随行）。"""
    from vulnclaw.core.report_generator import render_html
    html = render_html({"vulnerabilities": [_doc_finding(), _weak_cred_finding()], "target": "http://%s" % HOST})
    assert "攻击链候选" in html
    assert ("接口面接管链" in html) or ("api_surface_takeover" in html)
    assert "static_only" in html
    assert "chain_verifier" in html


def test_render_html_no_chain_no_section():
    """无链报告 ⇒ HTML 不出现候选区（零回归）。"""
    from vulnclaw.core.report_generator import render_html
    html = render_html({"vulnerabilities": [{"type": "XSS", "url": "http://%s/x" % HOST, "severity": "high"}]})
    assert "攻击链候选" not in html


def test_markdown_renders_chain_section():
    """两阶段报告 ⇒ Markdown 含攻击链候选区。"""
    from vulnclaw.core.report_generator import generate_markdown_report
    import os as _os
    import tempfile as _tempfile
    report = {"vulnerabilities": [_doc_finding(), _weak_cred_finding()], "target": "http://%s" % HOST}
    _fd, _path = _tempfile.mkstemp(suffix=".md")
    _os.close(_fd)
    try:
        generate_markdown_report(report, _path)
        text = open(_path, encoding="utf-8").read()
        assert "攻击链候选" in text
        assert ("接口面接管链" in text) or ("api_surface_takeover" in text)
    finally:
        _os.remove(_path)


def test_compact_report_passes_chain_key_through():
    """compact 三档透传报告级 attack_chain_candidates 键（R1 白名单只管逐 finding 键）。"""
    from vulnclaw.core.report_generator import compact_report
    chains = aggregate_chains(_two_stage_report())
    report = {"vulnerabilities": [_doc_finding(), _weak_cred_finding()], "attack_chain_candidates": chains}
    for detail in ("summary", "compact", "full"):
        out = compact_report(report, detail=detail)
        got = out.get("attack_chain_candidates")
        assert isinstance(got, list) and len(got) == 1, "compact %s 丢失链候选键" % detail
