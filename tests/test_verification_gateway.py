# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""验证网关 + 审计凭证链 回归测试。

覆盖：
- 归一化：SARIF 2.1 / findings JSON / 中文严重级别名
- 去重合并与多源佐证
- 证据分诊（无证据降级）
- 本地规则层（SQL 错误证据 → verified）
- 置信度与状态阈值
- 审计凭证链：出证 / 审计校验 / 篡改检测 / HMAC 验签
- run_gateway 端到端（临时 SARIF 输入 → verified.sarif + receipt，全离线）
- PR 评论 markdown 构建（E3.3 的可测半边）
"""
# build_pr_markdown 在 scripts/pr_comment.py（scripts 不在 src 包内），
# 用路径导入以保持"纯增量不挪文件"。
import importlib.util as _ilu
import json
from pathlib import Path as _Path

import pytest

import vulnclaw.core.verification_gateway as gw
from vulnclaw.core.audit_receipt import build_receipt_chain, verify_receipt_chain

_SCRIPT = _Path(__file__).resolve().parents[1] / "scripts" / "pr_comment.py"
_spec = _ilu.spec_from_file_location("pr_comment", _SCRIPT)
pr_comment = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(pr_comment)


# ============================================================
# 归一化
# ============================================================
_SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "strix"}},
        "results": [
            {
                "ruleId": "sqli",
                "level": "error",
                "message": {"text": "SQL error near ' AND"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "http://t/a"}}}],
                "properties": {"parameter": "id", "payload": "' AND 1=1--"},
            },
            {
                "ruleId": "xss",
                "level": "warning",
                "message": {"text": "reflected"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "http://t/b"}}}],
            },
        ],
    }],
}


def test_normalize_sarif():
    findings, fmt = gw.normalize_input(_SARIF)
    assert fmt == "sarif"
    assert len(findings) == 2
    f0 = findings[0]
    assert f0["type"] == "sqli" and f0["severity"] == "high"  # level error → high
    assert f0["url"] == "http://t/a" and f0["parameter"] == "id"
    assert f0["source"] == "strix"
    assert findings[1]["severity"] == "medium"  # warning → medium


def test_normalize_findings_json_both_shapes():
    lst, fmt1 = gw.normalize_input([{"type": "xss", "url": "http://t/", "severity": "高危"}])
    assert fmt1 == "json_list" and lst[0]["severity"] == "high"
    wrapped, fmt2 = gw.normalize_input({"findings": [{"type": "sqli", "url": "http://t/"}]})
    assert fmt2 == "json_findings" and wrapped[0]["type"] == "sqli"


def test_normalize_severity_aliases():
    assert gw.normalize_severity("CRITICAL") == "critical"
    assert gw.normalize_severity("高危") == "high"
    assert gw.normalize_severity("warning") == "medium"
    assert gw.normalize_severity("不懂的级别") == "info"


# ============================================================
# 去重佐证 + 分诊 + 规则 + 评分
# ============================================================
def test_dedup_and_corroboration():
    merged = gw.dedup_and_corroborate([
        {"type": "sqli", "url": "http://t/a", "parameter": "id", "severity": "high",
         "evidence": "err", "source": "strix"},
        {"type": "SQLI", "url": "http://t/a", "parameter": "id", "severity": "critical",
         "evidence": "", "source": "proxy"},
        {"type": "xss", "url": "http://t/b", "parameter": "", "severity": "low",
         "evidence": "x", "source": "strix"},
    ])
    sqli = next(f for f in merged if f["type"].lower() == "sqli")
    assert sqli["corroboration"] == 2 and set(sqli["sources"]) == {"strix", "proxy"}
    assert sqli["severity"] == "critical"  # 双源冲突取高
    assert len(merged) == 2


def test_triage_downgrades_missing_evidence():
    f = gw.static_triage({"type": "x", "url": "u", "severity": "high", "evidence": ""})
    assert f["evidence_missing"] is True
    assert f["severity"] == "medium"  # 降一档
    f2 = gw.static_triage({"type": "x", "url": "u", "severity": "high", "evidence": "err near"})
    assert f2["evidence_present"] is True and f2["severity"] == "high"


def test_rule_hit_boosts_to_verified():
    f = gw.static_triage({
        "type": "sqli", "url": "http://t/a", "parameter": "", "severity": "high",
        "evidence": "MySQL server version for the right syntax to use near",
        "sources": ["x"], "corroboration": 1,
    })
    hit = gw._rule_verify(f)
    f["rule_hit"] = hit
    f["confidence"] = gw.score_confidence(f)
    f["status"] = gw.status_of(f)
    assert f["rule_hit"]  # evidence 带报错关键词 → 规则命中
    assert f["status"] == "verified"


def test_confidence_ordering():
    strong = gw.score_confidence({"evidence_present": True, "rule_hit": True,
                                  "corroboration": 2, "probe_confirmed": True})
    weak = gw.score_confidence({"evidence_present": False, "corroboration": 1})
    assert strong >= 95 and weak <= 40


# ============================================================
# 审计凭证链
# ============================================================
_RECORDS = [{"type": "sqli", "url": "http://t/a", "status": "verified", "confidence": 95},
            {"type": "xss", "url": "http://t/b", "status": "likely", "confidence": 60}]


def test_receipt_roundtrip_and_tamper_detection():
    rc = build_receipt_chain(_RECORDS, meta={"input": "x.sarif"})
    ok, reason = verify_receipt_chain(rc, _RECORDS)
    assert ok, reason
    # 篡改一条记录 → 暴露
    tampered = [dict(_RECORDS[0]), dict(_RECORDS[1])]
    tampered[0]["confidence"] = 1
    ok2, reason2 = verify_receipt_chain(rc, tampered)
    assert not ok2 and "篡改" in reason2
    # 删除一条 → 暴露
    ok3, _ = verify_receipt_chain(rc, _RECORDS[:1])
    assert not ok3


def test_receipt_hmac_signature():
    rc = build_receipt_chain(_RECORDS, secret="s3cret")
    assert "hmac" in rc
    ok, _ = verify_receipt_chain(rc, _RECORDS, secret="s3cret")
    assert ok
    ok_bad, reason = verify_receipt_chain(rc, _RECORDS, secret="wrong")
    assert not ok_bad and "HMAC" in reason
    ok_nokey, reason2 = verify_receipt_chain(rc, _RECORDS)
    assert not ok_nokey and "密钥" in reason2


# ============================================================
# run_gateway 端到端（全离线：probe/llm 关）
# ============================================================
@pytest.mark.asyncio
async def test_run_gateway_end_to_end(tmp_path):
    inp = tmp_path / "scanner-output.sarif"
    inp.write_text(json.dumps(_SARIF), encoding="utf-8")
    summary = await gw.run_gateway(input_path=str(inp), probe=False, use_llm=False)
    assert summary["ok"] is True
    assert summary["total"] == 2
    out = tmp_path / "scanner-output.verified.sarif"
    rc = tmp_path / "scanner-output.verified.receipt.json"
    assert out.is_file() and rc.is_file()
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert {r["properties"]["status"] for r in results} <= {"verified", "likely", "unverified"}
    # 凭证链可用 SARIF 内容反查
    audit = gw.verify_gateway_output(output_path=str(out), receipt_path=str(rc))
    assert audit["ok"] is True, audit


@pytest.mark.asyncio
async def test_run_gateway_rejects_missing_input():
    summary = await gw.run_gateway(input_path="Z:/no/such/file.sarif")
    assert summary["ok"] is False and "不存在" in summary["error"]


# ============================================================
# E3.3: PR 评论 markdown 构建
# ============================================================
def test_pr_markdown_contains_marker_counts_and_chain_root():
    findings = [
        {"type": "sqli", "url": "http://t/a", "severity": "high",
         "status": "verified", "confidence": 95},
        {"type": "info_leak", "url": "http://t/b", "severity": "low",
         "status": "unverified", "confidence": 40},
    ]
    md = pr_comment.build_pr_markdown(findings, chain_root="abc123")
    assert pr_comment.MARKER in md            # upsert 标记
    assert "high | 1" in md                   # 严重级分布
    assert "1 / 2" in md                      # verified 占比
    assert "`abc123`" in md                   # 凭证链根（审计锚）


def test_pr_markdown_empty_verified():
    md = pr_comment.build_pr_markdown(
        [{"type": "x", "url": "u", "severity": "info", "status": "unverified", "confidence": 30}])
    assert "没有达到 verified 阈值" in md


# ============================================================
# 盲复现验证闸门
# ============================================================
import asyncio  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


def _guard():
    from vulnclaw.core.danger_guard import guard
    return guard


def _finding(**kw):
    base = {
        "type": "sqli", "url": "http://t/a?id=1", "parameter": "id",
        "payload": "' OR 1=1--", "evidence": "AI 推理：疑似注入，因为报错回显",
        "severity": "high",
    }
    base.update(kw)
    return base


class TestBlindView:
    def test_blind_view_strips_evidence_and_payload(self):
        f = _finding()
        v = gw.blind_view(f)
        assert set(v.keys()) == {"url", "parameter", "category"}
        assert "evidence" not in v and "payload" not in v
        blob = json.dumps(v, ensure_ascii=False)
        assert f["payload"] not in blob
        assert "AI 推理" not in blob

    def test_blind_view_preserves_target_and_param(self):
        v = gw.blind_view(_finding(url="http://x/y?p=1", parameter="p"))
        assert v["url"] == "http://x/y?p=1" and v["parameter"] == "p"


class TestBlindRouting:
    def test_category_mapping(self):
        assert gw.blind_category({"type": "sqli"}) == "sqli"
        assert gw.blind_category({"type": "XSS Reflected"}) == "xss"
        assert gw.blind_category({"type": "命令注入"}) == "cmdi"
        assert gw.blind_category({"type": "越权访问"}) == "idor"
        assert gw.blind_category({"type": "cors"}) == "cors"

    def test_chain_for_supported_categories(self):
        assert gw.blind_verifier_chain({"type": "sqli"}) == ("verify_sqli", "verify_sqli_time_based")
        assert gw.blind_verifier_chain({"type": "xss"}) == ("verify_xss",)
        assert gw.blind_verifier_chain({"type": "lfi"}) == ("verify_lfi",)
        assert gw.blind_verifier_chain({"type": "ssrf"}) == ("verify_ssrf",)

    def test_chain_empty_for_unsupported(self):
        assert gw.blind_verifier_chain({"type": "cors"}) == ()
        assert gw.blind_verifier_chain({"type": "info_leak"}) == ()


class TestBlindVerdict:
    @pytest.mark.asyncio
    async def test_confirmed(self, monkeypatch):
        async def _ok(method, view, session, sandbox):
            return {"exploitable": True, "method": "reflection_confirmed", "evidence": "标记回显"}

        monkeypatch.setattr(gw, "_run_verifier", _ok)
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": True)
        f = _finding()
        await gw._blind_repro_one(f, None, asyncio.Semaphore(2))
        assert f["blind_repro"] == "confirmed"
        assert f["blind_method"] == "reflection_confirmed"
        assert "blind_confirmed:reflection_confirmed" in f["signals"]

    @pytest.mark.asyncio
    async def test_refuted(self, monkeypatch):
        async def _no(method, view, session, sandbox):
            return {"exploitable": False, "method": "none"}

        monkeypatch.setattr(gw, "_run_verifier", _no)
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": True)
        f = _finding()
        await gw._blind_repro_one(f, None, asyncio.Semaphore(2))
        assert f["blind_repro"] == "refuted"
        assert "blind_refuted" in f["signals"]

    @pytest.mark.asyncio
    async def test_inconclusive_on_error(self, monkeypatch):
        async def _boom(method, view, session, sandbox):
            raise RuntimeError("network down")

        monkeypatch.setattr(gw, "_run_verifier", _boom)
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": True)
        f = _finding()
        await gw._blind_repro_one(f, None, asyncio.Semaphore(2))
        assert f["blind_repro"] == "inconclusive"
        assert f.get("blind_error")

    @pytest.mark.asyncio
    async def test_inconclusive_unsupported_category(self, monkeypatch):
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": True)
        f = _finding(type="cors")
        await gw._blind_repro_one(f, None, asyncio.Semaphore(2))
        assert f["blind_repro"] == "inconclusive"
        assert "blind_skip:unsupported:cors" in f["signals"]

    @pytest.mark.asyncio
    async def test_inconclusive_without_url_or_param(self, monkeypatch):
        f = _finding(url="", parameter="")
        await gw._blind_repro_one(f, None, asyncio.Semaphore(2))
        assert f["blind_repro"] == "inconclusive"
        assert "blind_skip:no_url" in f["signals"]


class TestBlindGatePolicy:
    @pytest.mark.asyncio
    async def test_danger_denied_is_inconclusive_without_penalty(self, monkeypatch):
        """门卫拒绝 = 闸门缺席：inconclusive 且不加分不扣分（与未跑闸门同分）。"""
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": False)
        f = _finding()
        await gw._blind_repro_one(f, None, asyncio.Semaphore(2))
        assert f["blind_repro"] == "inconclusive"
        assert "blind_skip:danger_denied" in f["signals"]
        assert gw.score_confidence(f) == gw.score_confidence({})

    def test_score_and_status_confirmed_vs_refuted(self):
        # base 取 75 分（evidence+多源佐证）：三态差值不被 100 封顶掩盖
        base = {"evidence_present": True, "corroboration": 2}
        conf = dict(base, blind_repro="confirmed")
        incon = dict(base, blind_repro="inconclusive")
        refu = dict(base, blind_repro="refuted")
        for d in (conf, incon, refu):
            d["confidence"] = gw.score_confidence(d)
        assert conf["confidence"] > incon["confidence"] > refu["confidence"]
        assert gw.status_of(conf) == "verified"
        assert gw.status_of(incon) == "likely"  # D3: 多源一致(corroboration)不再驱动 verified
        assert gw.status_of(refu) == "needs_review"  # 打不中不进 verified 台账

    @pytest.mark.asyncio
    async def test_cap_marks_remaining_skipped(self, monkeypatch):
        async def _no(method, view, session, sandbox):
            return {"exploitable": False}

        monkeypatch.setattr(gw, "_run_verifier", _no)
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": True)
        findings = [_finding(url=f"http://t/{i}?id=1") for i in range(5)]
        stats = await gw.run_blind_repro_gate(findings, None, max_targets=2)
        assert stats["skipped"] == 3
        assert all("blind_skip:cap" in f["signals"] for f in findings[2:])
        assert stats["refuted"] == 2


class TestBlindGateEndToEnd:
    @pytest.mark.asyncio
    async def test_gateway_with_blind_repro_keeps_receipt_intact(self, tmp_path, monkeypatch):
        """端到端：闸门跑通 -> SARIF 带盲字段 -> 凭证链仍可审计（关键回归）。"""
        async def _ok(method, view, session, sandbox):
            return {"exploitable": True, "method": "boolean_diff", "evidence": "长度变化"}

        monkeypatch.setattr(gw, "_run_verifier", _ok)
        monkeypatch.setattr(_guard(), "require_approval", lambda op, detail="": True)
        inp = tmp_path / "in.sarif"
        inp.write_text(json.dumps(_SARIF), encoding="utf-8")
        summary = await gw.run_gateway(input_path=str(inp), blind_repro=True, blind_max=10)
        assert summary["ok"] is True
        assert summary["blind_repro"]["confirmed"] >= 1

        out = tmp_path / "in.verified.sarif"
        props = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"][0]["properties"]
        assert props["blind_repro"] == "confirmed"
        assert props["blind_method"] == "boolean_diff"

        audit = gw.verify_gateway_output(
            output_path=str(out),
            receipt_path=str(tmp_path / "in.verified.receipt.json"),
        )
        assert audit["ok"] is True, audit


# ============================================================
# P0-3: finding 证据三分类
# ============================================================
class TestEvidenceClass:
    def test_no_evidence_is_unproven(self):
        from vulnclaw.core.verification_gateway import classify_evidence
        assert classify_evidence({"type": "xss", "url": "http://t"}) == "unproven_hypothesis"

    def test_empirical_signal_is_fact(self):
        from vulnclaw.core.verification_gateway import classify_evidence
        f = {"type": "sqli", "url": "http://t/id=1", "evidence": "HTTP 200 with error: syntax error near mysql"}
        assert classify_evidence(f) == "fact"

    def test_weak_desc_is_inference(self):
        from vulnclaw.core.verification_gateway import classify_evidence
        f = {"type": "xss", "url": "http://t", "evidence": "页面参数被整体回显但无执行标记"}
        assert classify_evidence(f) == "inference"

    def test_static_triage_adds_class(self):
        from vulnclaw.core.verification_gateway import static_triage
        f = static_triage({"type": "x", "url": "http://t", "evidence": "", "severity": "critical"})
        assert f["evidence_class"] == "unproven_hypothesis"
        assert f["evidence_missing"] is True
        assert f["severity"] != "critical"  # 无证据降档仍生效（互不干扰）

    def test_sarif_property_present(self):
        from vulnclaw.core.verification_gateway import build_verified_sarif, static_triage
        f = static_triage({"type": "sqli", "url": "http://t", "parameter": "id",
                           "evidence": "HTTP 500 syntax error", "severity": "high"})
        f["status"] = "verified"
        f["confidence"] = 80
        sarif = build_verified_sarif([f])
        props = sarif["runs"][0]["results"][0]["properties"]
        assert props["evidence_class"] == "fact"

    def test_verdict_confidence_dimension_unchanged(self):
        # evidence_class 是横轴，confidence 纵轴保持独立，互不覆盖
        from vulnclaw.core.verification_gateway import classify_evidence, static_triage
        f = {"type": "x", "url": "http://t", "evidence": "alert(1) onerror", "confidence": 90}
        assert classify_evidence(f) == "fact"
        f["confidence"] = 90
        assert static_triage(f)["evidence_class"] == "fact"
        assert f["confidence"] == 90


# ============================================================
# G 组: finding 证据五档规范（models.apply_evidence_schema）
# ============================================================
class TestEvidenceSchema:
    """规则命中 / 响应证据 / 验证成功 / 复现成功 / OOB 成功的规范归一。

    这是全部报告格式（HTML / Markdown / SARIF / 网关 SARIF）与统计
    （benchmark / dataset_metrics）的统一口径——此处语义变更等于全链路口径变更。
    """
    from vulnclaw.core.models import apply_evidence_schema as _apply_evidence_schema
    _schema = staticmethod(_apply_evidence_schema)

    def test_empty_finding_all_false(self):
        f = self._schema({"type": "x", "url": "http://t"})
        assert f["rule_hit"] is False
        assert f["response_evidence"] is False
        assert f["verified"] is False
        assert f["reproduced"] is False
        assert f["oob_success"] is False

    def test_response_evidence_from_raw_text(self):
        f = self._schema({"type": "sqli", "url": "http://t",
                          "evidence": "SQL syntax near ' AND"})
        assert f["response_evidence"] is True
        # 仅有响应证据文本 ≠ 验证成功（与网关 status_of 语义一致，不虚报落锤）
        assert f["verified"] is False
        f2 = self._schema({"type": "x", "url": "u", "response_preview": "uid=0(root)"})
        assert f2["response_evidence"] is True

    def test_rule_hit_via_local_rule_method(self):
        f = self._schema({"type": "sqli", "url": "http://t",
                          "verification_method": "local_rule:sql_error"})
        assert f["rule_hit"] is True and f["verified"] is True

    def test_reproduced_from_exploit_signals(self):
        f = self._schema({"type": "rce", "url": "http://t",
                          "exploited": True, "exploit_evidence": "uid=0(root)"})
        assert f["reproduced"] is True and f["verified"] is True
        f2 = self._schema({"type": "xss", "url": "u", "blind_repro": "confirmed"})
        assert f2["reproduced"] is True and f2["verified"] is True
        f3 = self._schema({"type": "lfi", "url": "u", "revalidated": True, "evidence": "root:x:0:0"})
        assert f3["reproduced"] is True

    def test_oob_success_distinct_from_repro(self):
        f = self._schema({"type": "xxe", "url": "http://t",
                          "oob_confirmed": True, "evidence": "dnslog 回调"})
        assert f["oob_success"] is True and f["reproduced"] is True
        f2 = self._schema({"type": "ssrf", "url": "u",
                           "oob_evidence": {"channel": "dns", "ts": "2026-01-01T00:00:00"}})
        assert f2["oob_success"] is True
        f3 = self._schema({"type": "x", "url": "u",
                           "verification_method": "oob_callback"})
        assert f3["oob_success"] is True and f3["verified"] is True

    def test_verdict_drives_verified(self):
        f = self._schema({"type": "sqli", "url": "http://t", "verdict": "confirm"})
        assert f["verified"] is True
        f2 = self._schema({"type": "sqli", "url": "http://t", "ai_verdict": "真实漏洞"})
        assert f2["verified"] is True

    def test_rule_hit_field_keeps_truthiness(self):
        # 引擎/网关已有的字符串型 rule_hit 在归一后仍为真（信息不丢、语义不降）
        f = self._schema({"type": "x", "url": "u", "rule_hit": "sql_error_pattern"})
        assert bool(f["rule_hit"]) and "sql_error_pattern" in str(f.get("rule_hit", ""))

    def test_gateway_sarif_properties_expose_canonical_fields(self):
        from vulnclaw.core.verification_gateway import build_verified_sarif, static_triage
        f = static_triage({"type": "sqli", "url": "http://t/a", "parameter": "id",
                           "evidence": "HTTP 500 syntax error near mysql", "severity": "high",
                           "verification_method": "local_rule:sql_error"})
        f["confidence"] = 90
        f["status"] = "verified"
        from vulnclaw.core.models import apply_evidence_schema
        apply_evidence_schema(f)
        props = build_verified_sarif([f])["runs"][0]["results"][0]["properties"]
        assert props["response_evidence"] is True
        assert props["rule_hit"] is True
        assert props["verified"] is True
        # 未触发 OOB / 复现的条目必须显式为 False，勿把 None/缺失渲染成真
        assert props["reproduced"] is False and props["oob_success"] is False


# ============================================================
# 跨口径守卫：第三套口径（status_of）补齐 OOB 待确认 / 疑似型两道硬约束
#   依据 docs/records/incidents/2026-09-20-oob-pending-not-verified.md。
#   前两套（G 组 models.apply_evidence_schema / schema v1 finding_schema）早已有这两道，
#   status_of 此前漏了 ⇒ 同一份 finding 三方结论打架。本组断言的是**三套口径一致**，
#   只测 status_of 自身没有意义（护栏缺失时它照样返回 verified，但无人发现）。
# ============================================================
_SCHEMA_VERIFIED_STATUSES = frozenset({"verified", "reproduced", "oob_confirmed"})


def _three_calibers(f: dict) -> tuple[bool, str, str]:
    """同一份 finding 分别过三套口径 → (G组verified, schema.status, status_of)。"""
    from vulnclaw.core.finding_schema import to_schema_v1
    from vulnclaw.core.models import apply_evidence_schema
    return (bool(apply_evidence_schema(dict(f))["verified"]),
            str(to_schema_v1(dict(f)).get("status") or ""),
            gw.status_of(dict(f)))


class TestCrossCaliberHardConstraints:
    def test_oob_pending_never_verified_in_any_caliber(self):
        """护栏①：OOB 待确认（已注入、未回调）三套口径一律不给 verified。"""
        f = {"type": "sqli", "url": "http://t/a?id=1", "severity": "high",
             "evidence": "SQL syntax error near ' AND 1=1",
             "rule_hit": "local_rule:sql_error", "oob_pending": True,
             "verdict": "confirm", "ai_verdict": "真实漏洞"}
        g_verified, s_status, gw_status = _three_calibers(f)
        assert g_verified is False
        assert s_status not in _SCHEMA_VERIFIED_STATUSES
        assert gw_status != "verified", "OOB 待确认被 status_of 顶成了 verified"

    def test_oob_waiting_never_verified(self):
        """oob_waiting 与 oob_pending 同义（对齐前两套）。"""
        g_verified, s_status, gw_status = _three_calibers(
            {"type": "ssrf", "url": "http://t/a?url=", "evidence": "injected",
             "oob_waiting": True, "probe_confirmed": True})
        assert g_verified is False
        assert s_status not in _SCHEMA_VERIFIED_STATUSES
        assert gw_status != "verified"

    def test_oob_pending_with_real_callback_still_verifiable(self):
        """护栏①只压"待确认"：**收到实锤回调**时不得连带压掉（不能误伤）。"""
        f = {"type": "ssrf", "url": "http://t/a?url=", "evidence": "callback received",
             "oob_pending": True, "oob_callback": True, "rule_hit": "local_rule:url_fetch",
             "confidence": 90}
        assert gw._verification_blocked(f) is False, "有 OOB 实锤时护栏①仍拦 ⇒ 误伤"
        assert gw.status_of(f) == "verified"

    def test_suspected_without_native_signal_never_verified(self):
        """护栏②：疑似型 + 无原生信号 + 只有措辞 ⇒ 三套一律不给 verified。"""
        f = {"type": "CRLF注入-疑似(基础CRLF)", "url": "http://t/a?q=x",
             "evidence": "diff_ratio=0.986", "ai_verdict": "真实漏洞",
             "verdict": "confirm", "confidence": 90}
        g_verified, s_status, gw_status = _three_calibers(f)
        assert g_verified is False
        assert s_status not in _SCHEMA_VERIFIED_STATUSES
        assert gw_status != "verified", "疑似型被 status_of 顶成了 verified"

    def test_suspected_en_wording_never_verified(self):
        """护栏②的英文写法（type 小写含 suspected）；confidence=90 确保无护栏时会判 verified。"""
        f = {"type": "open-redirect-suspected", "url": "http://t/a?u=",
             "evidence": "302 -> evil", "verdict": "confirm", "confidence": 90}
        assert gw.status_of(f) == "likely"  # 护栏封顶
        g_verified, s_status, gw_status = _three_calibers(f)
        assert g_verified is False
        assert s_status not in _SCHEMA_VERIFIED_STATUSES
        assert gw_status != "verified"

    def test_suspected_with_native_signal_not_blocked(self):
        """护栏②只压"无原生信号"：疑似型但有 rule_hit 时不得压（不能误伤）。"""
        f = {"type": "CRLF注入-疑似(基础CRLF)", "url": "http://t/a?q=x",
             "evidence": "Set-Cookie: a=1", "rule_hit": "local_rule:crlf_header"}
        assert gw._verification_blocked(f) is False, "有原生信号时护栏②仍拦 ⇒ 误伤"
        assert gw.status_of(f) == "verified"

    def test_normal_finding_not_regressed(self):
        """不能误伤：rule_hit 存在且无 oob_pending / 疑似 ⇒ status_of 仍给 verified。"""
        f = {"type": "sqli", "url": "http://t/a?id=1", "evidence": "SQL syntax error",
             "rule_hit": "local_rule:sql_error", "severity": "high"}
        assert gw._verification_blocked(f) is False
        assert gw.status_of(f) == "verified"
        # probe_confirmed 路径同样不受护栏影响
        f2 = dict(f, probe_confirmed=True, confidence=90)
        assert gw.status_of(f2) == "verified"

    def test_constraints_only_push_down_never_up(self):
        """护栏只影响判定结果：finding 本体与其措辞字段一字不改。"""
        f = {"type": "CRLF注入-疑似(基础CRLF)", "url": "http://t/a?q=x",
             "evidence": "diff_ratio=0.986", "verdict": "confirm", "ai_verdict": "真实漏洞"}
        before = dict(f)
        gw.status_of(f)
        assert f == before, "status_of 改写了 finding 本体（护栏必须只往下压）"

    def test_degenerate_inputs_do_not_raise(self):
        """空白 / 缺失 / None 字段不得抛异常。"""
        for f in [{}, {"type": None}, {"type": "", "oob_pending": None, "confidence": None},
                  {"type": "疑似"}, {"type": "suspected"}, {"type": "x", "rule_hit": ""},
                  {"type": "疑似", "oob_waiting": False}, {"type": "疑似", "oob_pending": 0},
                  {"type": "x", "oob_pending": True, "oob_success": False}]:
            assert isinstance(gw.status_of(f), str)
            assert isinstance(gw._verification_blocked(f), bool)

    def test_native_signal_reused_not_reinvented(self):
        """护栏②必须复用前两套的信号定义，不得另发明第三套。"""
        import vulnclaw.core.finding_schema as fs
        # 护栏引用的就是 schema v1 那一份（models._native_signal 与它同口径，
        # 该一致性已由 tests/test_evidence_schema_consistency.py 钉住）
        assert gw._has_native_verification_signal is fs._has_native_verification_signal
        assert gw.oob_signals is fs.oob_signals
        # 护栏一旦拦下，第三套口径不得与前两套打架（前两套此时必然也不给 verified）
        for f in self._GUARD2_CORPUS:
            if not gw._verification_blocked(f):
                continue
            g_verified, s_status, gw_status = _three_calibers(f)
            assert g_verified is False, f"护栏拦了但 G 组仍给 verified: {f}"
            assert s_status not in _SCHEMA_VERIFIED_STATUSES, f"护栏拦了但 schema 仍给验证类: {f}"
            assert gw_status != "verified", f"护栏拦了但第三套口径仍给 verified: {f}"

    _GUARD2_CORPUS = [
        {"type": "CRLF注入-疑似(基础CRLF)", "ai_verdict": "真实漏洞", "verdict": "confirm"},
        {"type": "open-redirect-suspected", "verdict": "confirm"},
        {"type": "疑似", "rule_hit": "local_rule:crlf"},
        {"type": "疑似", "oob_callback": True},
        {"type": "疑似", "blind_repro": "confirmed"},
        {"type": "疑似", "probe_confirmed": True},
        {"type": "suspected", "revalidated": True},
        {"type": "疑似", "evidence": "resp diff", "confidence": 90},
        {"type": "sqli", "ai_verdict": "真实漏洞", "verdict": "confirm"},
        {"type": "sqli", "rule_hit": "local_rule:sql_error"},
        {"type": "sqli", "oob_callback": True},
        {"type": "sqli", "evidence": "resp diff", "confidence": 90},
    ]
