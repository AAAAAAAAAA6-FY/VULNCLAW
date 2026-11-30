"""报告 `review_manifest` 接线守卫（2026-10-03）。

缺陷（虚假安全感）：`core/report_generator.py:1136` 读
`report_data.get('review_manifest')` 渲染"人工审核线索"，而**全仓 0 处写入**
⇒ 报告永远输出"✅ 无可疑线索，无需人工审核"。
数据源一直存在（`orchestrator.py:128 self.context`），
`core/review_exporter.py::export_review_manifest` 早已修好但**全项目零调用**。
"""

CLUES = [
    {"type": "sqli", "url": "https://e.com/a", "priority": "high", "timestamp": 2},
    {"type": "xss", "url": "https://e.com/b", "priority": "medium", "timestamp": 1},
]


class _Orch:
    def __init__(self, clues):
        self.context = type("Ctx", (), {"review_clues": clues})()
        self.target = "https://example.com"


def _iso(monkeypatch, tmp_path):
    import vulnclaw.config as cfg
    monkeypatch.setattr(cfg, "PROJECT_CACHE_DIR", str(tmp_path))


class TestReviewManifestWiring:
    def test_built_from_context(self, tmp_path, monkeypatch):
        from vulnclaw.ai.orchestration.phases import phases_report as pr
        _iso(monkeypatch, tmp_path)
        m = pr._build_review_manifest_safe(_Orch(CLUES))
        assert m["total_clues"] == 2
        assert {c["type"] for c in m["clues"]} == {"sqli", "xss"}

    def test_empty_context(self, tmp_path, monkeypatch):
        from vulnclaw.ai.orchestration.phases import phases_report as pr
        _iso(monkeypatch, tmp_path)
        m = pr._build_review_manifest_safe(_Orch([]))
        assert m["total_clues"] == 0 and m["clues"] == []

    def test_fail_safe_no_context(self):
        """无 context 降级为空，**不得抛**（它在报告 dict 字面量里被调用）。"""
        from vulnclaw.ai.orchestration.phases import phases_report as pr

        class _NoCtx:
            target = "https://e.com"
        assert pr._build_review_manifest_safe(_NoCtx()) == {"total_clues": 0, "clues": []}

    def test_fail_safe_exporter_raises(self, tmp_path, monkeypatch):
        """导出器抛异常必须被吞掉（收尾路径绝不能中断出报告）。"""
        from vulnclaw.ai.orchestration.phases import phases_report as pr
        import vulnclaw.core.review_exporter as rex
        _iso(monkeypatch, tmp_path)

        def _boom(*a, **k):
            raise RuntimeError("boom")
        monkeypatch.setattr(rex, "export_review_manifest", _boom)
        assert pr._build_review_manifest_safe(_Orch(CLUES)) == {
            "total_clues": 0, "clues": []}

    def test_files_land_in_dedicated_subdir(self, tmp_path, monkeypatch):
        """落盘进专用子目录，不混进报告根目录（会被"按 mtime 取最新报告"扫到）。"""
        from vulnclaw.ai.orchestration.phases import phases_report as pr
        _iso(monkeypatch, tmp_path)
        pr._build_review_manifest_safe(_Orch(CLUES))
        reports = tmp_path / "reports"
        assert (reports / "review_clues").is_dir()
        assert not [p.name for p in reports.iterdir() if p.is_file()]


class TestReviewManifestRendering:
    def test_html_shows_clues_not_empty_claim(self):
        """有线索时**不得**再输出"无可疑线索"。"""
        from vulnclaw.core.report_generator import render_html
        html = render_html({
            "target": "https://e.com", "vulnerabilities": [],
            "review_manifest": {"total_clues": 2, "clues": CLUES},
        }, detail="full")
        assert "无可疑线索" not in html

    def test_html_absent_manifest_does_not_claim_clean(self):
        """⚠️ 2026-10-12 语义反转：manifest 缺席时**不得**输出"无可疑线索"。

        本条此前叫 `test_html_empty_claim_when_absent`，断言
        `"无可疑线索" in html` —— 那是在**把缺陷焊死**：manifest 缺席有两种来路
        ⓐ 真查过且无线索  ⓑ 导出失败/context 缺失被 `_build_review_manifest_safe`
        降级为空清单（`phases_report.py:425-451` 全段 fail-safe）。原断言让 ⓑ
        也输出"✅ 无可疑线索，无需人工审核" ⇒ 虚假安全感。

        新判据 = 无覆盖证据时不得断言安全。测试进程内账本通常未创建
        （`coverage_verdict()` 返回 None）⇒ 必须走"未获证据"分支。
        """
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "https://e.com", "vulnerabilities": []},
                           detail="full")
        assert "无可疑线索" not in html, (
            "manifest 缺席时不得断言「无可疑线索」——缺席≠查过且干净")
        assert "未经证实" in html or "未获" in html, (
            "必须显式说明覆盖面未经证实，而不是沉默")
