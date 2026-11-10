# -*- coding: utf-8 -*-
"""tests/test_advisory_separation.py —— 「配置建议」不得当漏洞入账。

背景（真实扫描 testaspnet 70 条 finding 的拆解）
------------------------------------------------
安全头族 12 条（缺 HSTS / 缺 CSP / 安全头综合评分 High / 各种安全头 Medium /
建议添加安全头 Low×3 / ASP.NET 版本泄露 / X-Powered-By）、另有
`missing_security_headers` Low×2（对 HTTP 404 响应做安全头检查 —— 只有 2xx
才该做）、以及 5 条「目录存在性」Info，全都被当作**漏洞**写进了顶层
`vulnerabilities`，verdict 大面积 `pending_review`，把 SSRF / 反序列化 /
XSS 等真漏洞淹没。

本文件把修复后的口径钉死（六条断言）：
  ① 安全头类 finding 的 `finding_kind == "advisory"`；
  ② advisory 不进 `report["vulnerabilities"]`；
  ③ `report["advisories"]` 含它们且计数正确；
  ④ 真漏洞（SSRF / XSS）仍在 `vulnerabilities`；
  ⑤ 非 2xx 响应不产安全头 finding（404 误报修复）；
  ⑥ `scripts/holdout_from_report.py` 对含 advisory 的报告仍可解析，且
     advisory 不进评测判分。
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str):
    """按文件路径加载 scripts/ 下的适配器（它们不在包里）。"""
    p = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # type: ignore
    return m


#: 安全头族（缺头 / 建议加头 / 综合评分）——旧行为全部按漏洞入账。
SECURITY_HEADER_TYPES = [
    "缺少安全头: Strict-Transport-Security",
    "缺少安全头: Content-Security-Policy",
    "缺少安全头: X-Frame-Options",
    "建议添加安全头: Cache-Control",
    "Security Headers 综合评分",
]

#: 版本 / 指纹泄露族 —— 同样是配置建议，不是可利用漏洞。
INFO_LEAK_TYPES = [
    "ASP.NET 版本泄露",
    "X-Powered-By 头泄露技术栈",
]


def _f(url: str, ftype: str, severity: str = "Medium", **over):
    f = {"url": url, "type": ftype, "severity": severity, "evidence": "proof"}
    f.update(over)
    return f


# ============================================================
# ① 分类口径：安全头族 / 信息泄露族 ⇒ advisory
# ============================================================
class TestClassification:
    def test_security_header_findings_are_advisory(self):
        from vulnclaw.core.finding_schema import (
            ADVISORY_TYPES,
            KIND_ADVISORY,
            KIND_VULNERABILITY,
            classify_finding_kind,
        )

        for t in SECURITY_HEADER_TYPES:
            f = _f("http://t.example/a", t)
            assert classify_finding_kind(f) == KIND_ADVISORY, t
            # finding_kind 由 schema 链路**写进 finding**（to_schema_v1 /
            # apply_schema_inplace），classify_finding_kind 只**返回**判定值。
            from vulnclaw.core.finding_schema import to_schema_v1
            assert to_schema_v1(f)["finding_kind"] == KIND_ADVISORY, t

    def test_info_leak_findings_are_advisory(self):
        from vulnclaw.core.finding_schema import KIND_ADVISORY, classify_finding_kind

        for t in INFO_LEAK_TYPES:
            assert classify_finding_kind(_f("http://t.example/a", t)) == KIND_ADVISORY, t

    def test_dir_existence_findings_are_advisory(self):
        from vulnclaw.core.finding_schema import KIND_ADVISORY, classify_finding_kind

        for t in ("发现目录: /temp", "信息文件: /robots.txt", "missing_security_headers"):
            assert classify_finding_kind(_f("http://t.example/a", t)) == KIND_ADVISORY, t

    def test_real_vulns_stay_vulnerability(self):
        """**反向护栏**：真漏洞绝不能被降级成建议（fail-safe 方向）。"""
        from vulnclaw.core.finding_schema import KIND_VULNERABILITY, classify_finding_kind

        for t in ("SSRF", "XSS", "SQL注入", "反序列化漏洞", "Log4j2 JNDI 注入",
                  "敏感信息泄露: .env", "Git 仓库泄露", "文件上传端点发现"):
            assert classify_finding_kind(_f("http://t.example/a", t)) == KIND_VULNERABILITY, t

    def test_unknown_type_fails_safe_to_vulnerability(self):
        """未知类型 ⇒ vulnerability（**不是**「未知即 advisory」）。"""
        from vulnclaw.core.finding_schema import KIND_VULNERABILITY, classify_finding_kind

        assert classify_finding_kind(_f("http://t/a", "某没见过的类型")) == KIND_VULNERABILITY
        assert classify_finding_kind({}) == KIND_VULNERABILITY
        assert classify_finding_kind(None) == KIND_VULNERABILITY

    def test_advisory_types_table_is_explicit(self):
        from vulnclaw.core.finding_schema import ADVISORY_TYPES

        assert "缺少安全头: Strict-Transport-Security" not in ADVISORY_TYPES
        assert "Security Headers 综合评分" in ADVISORY_TYPES


# ============================================================
# ② ③ 报告层分离：advisory 单列 + 计数
# ============================================================
class TestReportSeparation:
    def _report(self):
        return {
            "target": "http://t.example.com",
            "scan_id": "scan-adv-1",
            "vulnerabilities": [
                _f("http://t.example.com/a", "缺少安全头: Strict-Transport-Security", "Medium"),
                _f("http://t.example.com/b", "建议添加安全头: Cache-Control", "Low"),
                _f("http://t.example.com/c", "Security Headers 综合评分", "High"),
                _f("http://t.example.com/d", "ASP.NET 版本泄露", "Low"),
                _f("http://t.example.com/e", "SSRF", "High", parameter="url"),
                _f("http://t.example.com/f", "XSS", "Medium", parameter="q"),
            ],
        }

    def test_advisory_not_in_vulnerabilities(self):
        from vulnclaw.core.report_generator import enrich_report

        report = self._report()
        enrich_report(report)
        types = [v.get("type") for v in report["vulnerabilities"] if isinstance(v, dict)]
        for t in SECURITY_HEADER_TYPES + INFO_LEAK_TYPES:
            assert t not in types, f"{t} 仍在 vulnerabilities 里"
        assert "SSRF" in types and "XSS" in types

    def test_advisories_list_and_counts(self):
        from vulnclaw.core.report_generator import enrich_report

        report = self._report()
        enrich_report(report)
        adv_types = [v.get("type") for v in report["advisories"]]
        assert "缺少安全头: Strict-Transport-Security" in adv_types
        assert "Security Headers 综合评分" in adv_types
        assert "ASP.NET 版本泄露" in adv_types
        assert "SSRF" not in adv_types and "XSS" not in adv_types
        assert report["advisory_count"] == len(report["advisories"]) == 4
        assert report["vulnerability_count"] == 2

    def test_real_vulns_still_in_vulnerabilities(self):
        """④ 真漏洞（SSRF / XSS）必须留在 vulnerabilities。"""
        from vulnclaw.core.report_generator import enrich_report

        report = self._report()
        enrich_report(report)
        types = [v.get("type") for v in report["vulnerabilities"] if isinstance(v, dict)]
        assert "SSRF" in types
        assert "XSS" in types
        assert len(report["vulnerabilities"]) == 2

    def test_existing_top_level_keys_are_kept(self):
        """不删任何已有顶层键（既有消费方不能因此崩）。"""
        from vulnclaw.core.report_generator import enrich_report

        report = self._report()
        report["configuration"] = {"scope": "demo"}
        report["pending_review"] = []
        enrich_report(report)
        assert report["target"] == "http://t.example.com"
        assert report["scan_id"] == "scan-adv-1"
        assert report["configuration"] == {"scope": "demo"}
        assert report["pending_review"] == []

    def test_separation_is_idempotent(self):
        from vulnclaw.core.report_generator import enrich_report

        report = self._report()
        enrich_report(report)
        first = (list(report["advisories"]), list(report["vulnerabilities"]),
                 report["advisory_count"], report["vulnerability_count"])
        enrich_report(report)
        second = (list(report["advisories"]), list(report["vulnerabilities"]),
                  report["advisory_count"], report["vulnerability_count"])
        assert first == second

    def test_dirty_entries_are_never_moved_to_advisories(self):
        """脏数据（非 dict）无法分类 ⇒ 留在 vulnerabilities，不得被吞。"""
        from vulnclaw.core.report_generator import enrich_report

        report = {"target": "t", "vulnerabilities": [None, "x", _f("http://t/x", "SSRF")] }
        enrich_report(report)
        vulns = report["vulnerabilities"]
        assert len(vulns) == 3
        assert any(v is None for v in vulns) and "x" in vulns
        assert report["advisory_count"] == 0

    def test_compact_report_counts_vulnerabilities_only(self):
        """紧凑视图（CLI/API 摘要）也只按真漏洞计数。"""
        from vulnclaw.core.report_generator import compact_report

        report = self._report()
        compact = compact_report(report, detail="full")
        assert compact["summary"]["total_vulnerabilities"] == 2
        assert compact["summary"]["by_severity"].get("high", 0) == 1
        assert compact["advisory_count"] == 4


# ============================================================
# ⑤ 非 2xx 响应不产安全头 finding（404 误报修复）
# ============================================================
class TestNon2xxNoSecurityHeaderFinding:
    @pytest.mark.asyncio
    async def test_404_response_yields_no_security_header_finding(self, monkeypatch):
        from vulnclaw.engines import http_engines

        async def _fake_get(url, session=None, timeout=None, **kwargs):
            return (404, "<html>not found</html>", {"Server": "nginx"})

        monkeypatch.setattr(http_engines, "async_get", _fake_get)

        eng = http_engines.SecurityHeadersEngine()
        findings = await eng.scan("http://t.example.com/missing", None)
        types = [str(f.get("type", "")) for f in findings if isinstance(f, dict)]
        assert not [t for t in types if t.startswith("缺少安全头")], types
        assert not [t for t in types if t.startswith("建议添加安全头")], types
        assert "Security Headers 综合评分" not in types, types

    @pytest.mark.asyncio
    async def test_200_response_still_yields_security_header_findings(self, monkeypatch):
        """**反向护栏**：2xx 仍必须查出安全头缺失（不能把检测整体关掉）。"""
        from vulnclaw.engines import http_engines

        async def _fake_get(url, session=None, timeout=None, **kwargs):
            return (200, "<html>ok</html>", {"Server": "nginx"})

        monkeypatch.setattr(http_engines, "async_get", _fake_get)

        eng = http_engines.SecurityHeadersEngine()
        findings = await eng.scan("http://t.example.com/", None)
        types = [str(f.get("type", "")) for f in findings if isinstance(f, dict)]
        assert [t for t in types if t.startswith("缺少安全头")], types
        assert "Security Headers 综合评分" in types, types

    @pytest.mark.asyncio
    async def test_missing_hsts_is_medium_not_high(self, monkeypatch):
        """缺 HSTS 不再是 High（真实水位 Medium）。"""
        from vulnclaw.engines import http_engines

        async def _fake_get(url, session=None, timeout=None, **kwargs):
            return (200, "<html>ok</html>", {})

        monkeypatch.setattr(http_engines, "async_get", _fake_get)

        eng = http_engines.SecurityHeadersEngine()
        findings = await eng.scan("http://t.example.com/", None)
        hsts = [f for f in findings
                if isinstance(f, dict) and f.get("type") == "缺少安全头: Strict-Transport-Security"]
        assert hsts, "缺 HSTS 必须仍被检出"
        assert hsts[0].get("severity") == "Medium", hsts[0]


# ============================================================
# ⑥ holdout 适配器：含 advisory 的报告仍可解析，且建议不进判分
# ============================================================
class TestHoldoutAdapter:
    def test_adapter_parses_report_with_advisories(self):
        m = _load_script("holdout_from_report")
        tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
        report = {
            "target": "http://t",
            "vulnerabilities": [
                {"url": "http://t/x", "type": "缺少安全头: Strict-Transport-Security",
                 "severity": "Medium", "evidence": "ev", "finding_kind": "advisory"},
                {"url": "http://t/x", "type": "SSRF", "severity": "High", "evidence": "ev2"},
            ],
            "advisories": [
                {"url": "http://t/x", "type": "缺少安全头: Strict-Transport-Security",
                 "severity": "Medium", "evidence": "ev", "finding_kind": "advisory"},
            ],
        }
        payload = m.build_from_report(report, tasks)
        assert isinstance(payload["tasks"], dict)
        assert isinstance(payload["budget"], dict)
        assert "_meta" in payload
        assert payload["_meta"]["advisories_in_report"] >= 1
        found = payload["tasks"]["t1"]["findings"]
        assert [f["type"] for f in found] == ["SSRF"], found

    def test_adapter_tolerates_report_without_vulnerabilities(self):
        m = _load_script("holdout_from_report")
        tasks = [{"task_id": "t1", "endpoint": "/x", "target": "http://t"}]
        payload = m.build_from_report({}, tasks)
        assert payload["tasks"]["t1"]["status"] == "not_run"


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q", "--tb=short"]))