# -*- coding: utf-8 -*-
"""Round40 守卫：客户级执行摘要 build_executive_summary + 双入口接线。"""
from pathlib import Path
import os
import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "core" / "report_generator.py"


def _sum(vulns, **kw):
    from vulnclaw.core.report_generator import build_executive_summary
    report = {"vulnerabilities": vulns, "ranked_targets": []}
    report.update(kw)
    return build_executive_summary(report)


def _v(type_, severity, **kw):
    d = {"type": type_, "severity": severity, "url": "http://x/a", "verdict": "confirm", "verified": True}
    d.update(kw)
    return d


class TestRating:
    def test_urgent_when_critical(self):
        s = _sum([_v("SQL注入", "critical")])
        assert s["rating"] == "紧急" and s["grade"] == "red"

    def test_high_when_no_critical(self):
        s = _sum([_v("SQL注入", "high")])
        assert s["rating"] == "高风险" and s["grade"] == "orange"

    def test_medium_low_grey_when_empty(self):
        assert _sum([])["rating"] == "待定"
        assert _sum([_v("信息泄露", "low")])["rating"] == "低风险"

    def test_headline_counts_verified(self):
        s = _sum([_v("SQL注入", "critical"), _v("XSS", "medium")])
        assert "2 个安全问题" in s["headline"] and "2 个经技术验证复现" in s["headline"]


class TestHonestCoverage:
    def test_no_ledger_note_present(self):
        # 进程级账本缺失 → 覆盖声明必须提示（不可断言干净）
        s = _sum([])
        assert s["coverage_note"], "无账本时 coverage_note 应非空"

    def test_clean_claim_note_empty(self, monkeypatch):
        import vulnclaw.core.report_generator as rg
        monkeypatch.setattr(rg, "_coverage_evidence", lambda rd=None: {"clean_claim_allowed": True, "available": True, "complete": True})
        s = _sum([])
        assert s["coverage_note"] == ""
        assert "未发现安全漏洞" in s["headline"]

    def test_unproven_note_reason(self, monkeypatch):
        import vulnclaw.core.report_generator as rg
        monkeypatch.setattr(rg, "_coverage_evidence", lambda rd=None: {"clean_claim_allowed": False, "available": True, "complete": False})
        s = _sum([])
        assert "扫描被标记为未完整结束" in s["coverage_note"]


class TestWiring:
    def test_md_and_html_wired(self):
        src = SRC.read_text(encoding="utf-8")
        assert "build_executive_summary" in src
        assert "## 执行摘要" in src, "Markdown 入口应渲染执行摘要"
        assert "{exec_summary_html}" in src, "HTML 入口应渲染执行摘要"
        assert "整体评级" in src

    def test_impact_hint_for_top_bullet(self):
        s = _sum([_v("SQL注入", "critical", url="http://x/a?id=1", parameter="id")])
        assert s["bullets"], "critical 项应进 bullets"


def test_pending_item_advice():
    s = _sum([_v("XSS", "medium", verdict="pending_review", needs_manual=True)])
    assert any("待人工复核" in a for a in s["advice"])
class TestAiEnhance:
    def test_fn_exists_and_async(self):
        import inspect
        from vulnclaw.core.report_generator import ai_enhance_executive_summary
        assert inspect.iscoroutinefunction(ai_enhance_executive_summary)

    def test_consumer_wired(self):
        src = SRC.read_text(encoding="utf-8")
        assert '_exec_summary_ai_advice' in src, "纯函数应消费 AI 增益字段"
        assert 'ai_enhance_executive_summary' in src

    @pytest.mark.asyncio
    async def test_disabled_returns_none(self, monkeypatch):
        import vulnclaw.ai.orchestration.decision_layers as dl
        monkeypatch.setattr(dl, "three_layer_enabled", lambda: False)
        from vulnclaw.core.report_generator import ai_enhance_executive_summary
        assert await ai_enhance_executive_summary({}) is None

    def test_scan_runner_wired(self):
        sr = (SRC.parent.parent / "runners" / "scan_runner.py").read_text(encoding="utf-8")
        assert "ai_enhance_executive_summary" in sr, "scan_runner 渲染前应插桩 AI 增强"
        # Round85：调用点必须是 await _ai_es(...)（函数内 wait_for 超时保护统一收口，禁止同步直调/绕过）
        assert "await _ai_es(report)" in sr, "scan_runner 应 await AI 增强（超时保护在函数内）"
        car = (SRC.parent.parent / "runners" / "code_audit_runner.py").read_text(encoding="utf-8")
        assert "await _ai_es(report_data)" in car, "code_audit_runner 应 await AI 增强（超时保护在函数内）"


def test_markdown_render_wired_in_runner():
    """Round47: markdown report must actually be produced by the scan runner
    (function existed for rounds with zero callers) and default-on in settings.
    """
    src = open(os.path.join(os.path.dirname(__file__), '..', 'src', 'vulnclaw', 'runners', 'scan_runner.py'), encoding='utf-8').read()
    assert 'generate_markdown_report' in src and 'report_markdown' in src
    from vulnclaw.core.settings import settings
    assert settings.report_markdown is True


def test_exec_summary_discloses_advisories():
    """Round47: advisories (config hardening findings split by separate_advisories)
    must surface in the executive summary instead of silently disappearing.
    """
    from vulnclaw.core.report_generator import build_executive_summary, enrich_report
    rd = {'target': 't', 'scan_time': '2026-12-07 08:00:00', 'elapsed_seconds': 60,
          'vulnerabilities': [
              {'type': 'sql注入', 'severity': 'high', 'url': 'u1', 'param': 'id',
               'payload': 'p', 'evidence': 'e', 'verdict': 'confirm', 'verified': True, 'rule_hit': True},
              {'type': '缺少安全头: X-Frame-Options', 'severity': 'info', 'url': 'u2',
               'payload': '', 'evidence': 'missing', 'verdict': 'confirm'},
          ]}
    enrich_report(rd)
    es = build_executive_summary(rd)
    assert es['advisories_count'] == 1
    assert any('加固建议' in a for a in es['advice'])


def test_exec_summary_no_advisories_zero_change():
    """Round47: without advisories the summary stays byte-identical in shape
    (advisories_count=0, no disclosure line).
    """
    from vulnclaw.core.report_generator import build_executive_summary, enrich_report
    rd = {'target': 't', 'scan_time': '2026-12-07 08:00:00', 'elapsed_seconds': 60, 'vulnerabilities': []}
    enrich_report(rd)
    es = build_executive_summary(rd)
    assert es['advisories_count'] == 0
    assert not any('加固建议' in a for a in es['advice'])

def test_html_renders_advisories_section(tmp_path):
    """Round51: advisory findings must render as a dedicated HTML section
    (id=advisories) so the executive-summary pointer is not a dead link;
    without advisories the HTML stays byte-identical (empty section string).
    """
    from vulnclaw.core.report_generator import generate_html_report, enrich_report
    rd = {'target': 't', 'scan_time': '2026-12-07 08:00:00', 'elapsed_seconds': 60,
          'vulnerabilities': [
              {'type': 'sql注入', 'severity': 'high', 'url': 'u1', 'param': 'id',
               'payload': 'p', 'evidence': 'e', 'verdict': 'confirm', 'verified': True, 'rule_hit': True},
              {'type': '缺少安全头: X-Frame-Options', 'severity': 'info', 'url': 'u2',
               'payload': '', 'evidence': 'missing', 'verdict': 'confirm'},
          ]}
    enrich_report(rd)
    out = tmp_path / 'r.html'
    generate_html_report(rd, str(out))
    h = out.read_text(encoding='utf-8')
    assert 'id="advisories"' in h and '加固建议（1）' in h
    rd2 = {'target': 't', 'scan_time': '2026-12-07 08:00:00', 'elapsed_seconds': 60, 'vulnerabilities': []}
    enrich_report(rd2)
    out2 = tmp_path / 'r2.html'
    generate_html_report(rd2, str(out2))
    assert 'id="advisories"' not in out2.read_text(encoding='utf-8')

class TestAiSummaryTimeout:
    """Round84：AI 摘要增强 LLM 调用必须带超时保护（挂起会拖死渲染段，被硬墙钟 cancel 后正式五件套缺失）。"""

    def test_static_wiring_wait_for_and_setting(self):
        src = SRC.read_text(encoding='utf-8')
        assert "asyncio.wait_for(" in src
        assert 'usage_site="report:exec-summary"' in src
        assert "report_ai_summary_timeout_s" in src

    def test_settings_field_exists(self):
        from vulnclaw.config.settings import settings
        assert float(settings.report_ai_summary_timeout_s) > 0

    def test_hung_client_returns_quickly(self):
        import asyncio
        import vulnclaw.core.report_generator as rg

        class HungClient:
            def __init__(self):
                self.calls = 0

            async def ask(self, *a, **k):
                self.calls += 1
                await asyncio.sleep(999)

        async def _run():
            from vulnclaw.config.settings import settings as _settings
            _old_ts = _settings.report_ai_summary_timeout_s
            _settings.report_ai_summary_timeout_s = 0.5
            import vulnclaw.ai.orchestration.decision_layers as dl
            import vulnclaw.ai.core as aicore
            _old_dl, _old_cli = dl.three_layer_enabled, aicore.get_llm_client
            dl.three_layer_enabled = lambda: True
            hung = HungClient()
            aicore.get_llm_client = lambda: hung
            report = {'target': 't', 'vulnerabilities': [{'title': 'x', 'severity': 'high', 'verdict': 'confirm'}], 'ranked_targets': []}
            t0 = asyncio.get_event_loop().time()
            try:
                r = await asyncio.wait_for(rg.ai_enhance_executive_summary(report), timeout=10)
            finally:
                dl.three_layer_enabled, aicore.get_llm_client = _old_dl, _old_cli
                _settings.report_ai_summary_timeout_s = _old_ts
            elapsed = asyncio.get_event_loop().time() - t0
            assert r is None
            assert hung.calls == 1
            assert elapsed < 9, f'took {elapsed:.1f}s, timeout protection failed'

        asyncio.run(_run())
