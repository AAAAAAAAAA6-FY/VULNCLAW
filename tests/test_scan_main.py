# -*- coding: utf-8 -*-
"""scan_main.run_code_audit 测试：覆盖本地仓库 / semgrep 缺失降级 / 空仓库 / Git URL 四条路径。

运行: pytest tests/test_scan_main.py -v
"""
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from vulnclaw import scan_main  # noqa: E402


def _fake_finding(rule_id="python.test.sqli", severity="WARNING"):
    """构造与 SemgrepAdapter._normalize 一致的标准化漏洞项。"""
    return {
        "id": f"semgrep:{rule_id}",
        "engine": "semgrep",
        "rule_id": rule_id,
        "severity": severity,
        "confidence": "HIGH",
        "file": "app.py",
        "line": 10,
        "column": 5,
        "end_line": 12,
        "message": "Possible injection",
        "code_snippet": "query(id)",
        "cwe": "CWE-89",
        "owasp": "A03:2021",
    }


def _setup_mocks(monkeypatch, tmp_path, repo_path, findings=None,
                 ai_filtered=None, ai_diffs=None, dep_findings=None,
                 semgrep_error=None):
    """替换 run_code_audit 的全部外部依赖，返回 (mgr, adapter, auditor, cache_dir)。"""
    cache_dir = tmp_path / "cache"
    monkeypatch.setattr("vulnclaw.config.PROJECT_CACHE_DIR", str(cache_dir))

    mgr = AsyncMock()
    mgr.clone_repo.return_value = repo_path
    mgr.cleanup = MagicMock()  # 同步方法，避免 coroutine never awaited
    monkeypatch.setattr("vulnclaw.code.repo_manager.get_repo_manager", lambda: mgr)

    adapter = AsyncMock()
    if semgrep_error is not None:
        adapter.scan.side_effect = semgrep_error
    else:
        adapter.scan.return_value = findings or []
    monkeypatch.setattr("vulnclaw.code.engines.semgrep_adapter.SemgrepAdapter", lambda **kw: adapter)

    # CodeQL：二进制缺失 -> 跳过（不 mock 则真实探测 codeql 路径）
    monkeypatch.setattr("vulnclaw.core.utils.get_tool_path", lambda name: None)

    ds = AsyncMock()
    ds.audit_dependencies.return_value = dep_findings or []
    monkeypatch.setattr("vulnclaw.code.dependency_scanner.DependencyScanner", lambda **kw: ds)

    auditor = AsyncMock()
    auditor.audit_findings.return_value = (ai_filtered or [], ai_diffs or [])
    monkeypatch.setattr("vulnclaw.code.ai_auditor.AIAuditor", lambda **kw: auditor)

    monkeypatch.setattr("vulnclaw.core.report_generator.generate_html_report", MagicMock())
    return mgr, adapter, auditor, cache_dir


def _read_report(cache_dir, target_name):
    jsons = sorted((Path(cache_dir) / "reports").glob(f"code_audit_{target_name}_*.json"))
    assert jsons, f"未找到报告: code_audit_{target_name}_*.json in {cache_dir}"
    return json.loads(jsons[-1].read_text(encoding="utf-8"))


class TestRunCodeAudit:
    """run_code_audit 四条路径。"""

    @pytest.mark.asyncio
    async def test_local_repo_path(self, tmp_path, monkeypatch):
        """本地仓库路径：clone_repo 收到本地目录，全链路正常，返回 0 且报告完整。"""
        repo_dir = tmp_path / "local_app"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")

        finding = _fake_finding()
        ai_filtered = [dict(finding, ai_confidence="HIGH")]
        ai_diffs = [{"rule_id": "python.test.sqli", "original": "query(id)",
                     "suggested_fix": "query(id, safe=True)", "file": "app.py"}]

        mgr, adapter, auditor, cache_dir = _setup_mocks(
            monkeypatch, tmp_path, str(repo_dir),
            findings=[finding], ai_filtered=ai_filtered, ai_diffs=ai_diffs,
        )

        args = SimpleNamespace(code=True, repo=str(repo_dir), lang="python")
        result = await scan_main.run_code_audit(args)

        assert result == 0
        mgr.clone_repo.assert_awaited_once_with(str(repo_dir))
        adapter.scan.assert_awaited()  # 4 个规则集各扫一次
        auditor.audit_findings.assert_awaited_once()

        report = _read_report(cache_dir, "local_app")
        assert report["target"] == str(repo_dir)
        # 4 个规则集各扫一次，每次返回 1 条 -> 共 4 条
        assert report["semgrep_findings_count"] == 4
        assert len(report["vulnerabilities"]) == 1  # AI 过滤后
        assert report["summary"]["high"] == 1
        assert not any("Semgrep 扫描失败" in e for e in report["errors"])

    @pytest.mark.asyncio
    async def test_semgrep_missing_degrade(self, tmp_path, monkeypatch):
        """semgrep 缺失：scan 抛异常 -> 记录 errors 降级，流程继续并生成报告。"""
        repo_dir = tmp_path / "repo_a"
        repo_dir.mkdir()
        (repo_dir / "x.py").write_text("x = 1\n", encoding="utf-8")

        mgr, adapter, auditor, cache_dir = _setup_mocks(
            monkeypatch, tmp_path, str(repo_dir),
            semgrep_error=RuntimeError("semgrep 未安装，请运行 pip install semgrep"),
        )

        args = SimpleNamespace(code=True, repo=str(repo_dir), lang="python")
        result = await scan_main.run_code_audit(args)

        assert result == 0
        report = _read_report(cache_dir, "repo_a")
        assert any("Semgrep 扫描失败" in e for e in report["errors"])
        assert report["semgrep_findings_count"] == 0
        # 无发现 -> AI 审计不应执行
        assert not auditor.audit_findings.called

    @pytest.mark.asyncio
    async def test_empty_repo(self, tmp_path, monkeypatch):
        """空仓库：无任何发现 -> 跳过 AI 审计，报告 vulnerabilities 为空。"""
        repo_dir = tmp_path / "empty_repo"
        repo_dir.mkdir()  # 空目录

        mgr, adapter, auditor, cache_dir = _setup_mocks(
            monkeypatch, tmp_path, str(repo_dir), findings=[],
        )

        args = SimpleNamespace(code=True, repo=str(repo_dir), lang="python")
        result = await scan_main.run_code_audit(args)

        assert result == 0
        assert not auditor.audit_findings.called
        report = _read_report(cache_dir, "empty_repo")
        assert report["vulnerabilities"] == []
        assert report["summary"]["high"] == 0

    @pytest.mark.asyncio
    async def test_git_url(self, tmp_path, monkeypatch):
        """Git URL：repo_url 透传给 clone_repo，target_name 从 URL 提取。"""
        repo_dir = tmp_path / "git_repo"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("print(1)\n", encoding="utf-8")

        git_url = "https://github.com/Anon-Artist/vulnpy.git"
        mgr, adapter, auditor, cache_dir = _setup_mocks(
            monkeypatch, tmp_path, str(repo_dir), findings=[_fake_finding()],
        )

        args = SimpleNamespace(code=True, repo=git_url, lang="python")
        result = await scan_main.run_code_audit(args)

        assert result == 0
        mgr.clone_repo.assert_awaited_once_with(git_url)
        report = _read_report(cache_dir, "vulnpy")
        assert report["target"] == git_url


class TestHardwallFunnelLedger:
    """Round83: 硬墙钟 partial 快照注入漏斗账面——0 条内存快照≠没产出（诚实披露升级）。"""

    def test_funnel_ledger_wiring_static(self):
        import re as _re
        src = (PROJECT_ROOT / "src" / "vulnclaw" / "scan_main.py").read_text(encoding="utf-8")
        assert "_funnel_line = None" in src
        assert "finding_funnel.jsonl" in src
        assert "funnel_ledger" in src and "_funnel_line" in src
        assert "漏斗账面 published" in src
        # 内存快照空时日志分态：不撒谎也不吞账面
        assert "内存快照 0 条" in src

    def test_funnel_ledger_real_dump(self, tmp_path, monkeypatch):
        """动态：monkeypatch 快照为空 + 真漏斗尾行 → partial JSON 带 funnel_ledger。"""
        import json as _json
        from vulnclaw import scan_main as _sm
        from vulnclaw.ai.orchestration import orchestrator as _oc
        monkeypatch.setattr(_oc, "snapshot_partial_findings", lambda: [], raising=False)
        metrics_dir = tmp_path / "metrics"
        metrics_dir.mkdir()
        row = {"ts": "2026-12-07 16:00:00", "engine_hits": 10, "published": 7,
               "report_findings": 7, "queued_for_verify": 8, "stream_verified": 8,
               "dropped": {}, "target": "http://127.0.0.1:19999"}
        (metrics_dir / "finding_funnel.jsonl").write_text(
            _json.dumps(row) + chr(10), encoding="utf-8")
        import vulnclaw.core.utils as _cu
        monkeypatch.setattr(
            _cu, "_runtime_cache_dir", lambda: str(tmp_path), raising=False)
        out = _sm._dump_hard_wall_snapshot("http://127.0.0.1:19999", 370.0)
        assert out, "partial path empty"
        data = _json.loads(Path(out).read_text(encoding="utf-8"))
        assert data["funnel_ledger"]["published"] == 7
        assert data["partial_findings"] == []



class TestHardwallPendingReviewLedger:
    """Round99: hardwall partial 必须携带 pending_review 台账条目（reason/hint/extra
    复核元数据不随进程死蒸发——第 15 轮 12 条静态降级条目无落盘实证后的收口）。"""

    def test_pending_review_wiring_static(self):
        src = (PROJECT_ROOT / "src" / "vulnclaw" / "scan_main.py").read_text(encoding="utf-8")
        assert "snapshot_pending_review" in src
        assert "\"pending_review\": _pr_rows" in src
        assert "pending_review_note" in src
        orch = (PROJECT_ROOT / "src" / "vulnclaw" / "ai" / "orchestration"
                / "orchestrator.py").read_text(encoding="utf-8")
        assert "def snapshot_pending_review():" in orch

    def test_pending_review_real_dump(self, tmp_path, monkeypatch):
        """动态：monkeypatch 台账非空 → partial JSON 带完整条目（reason 保真）。"""
        import json as _json
        from vulnclaw import scan_main as _sm
        _row = {"review_id": "RV-0001", "kind": "gap", "reason": "phase_error",
                "hint": "阶段异常", "extra": {"phase": "verify"}, "finding": None}
        from vulnclaw.ai.orchestration import orchestrator as _oc
        monkeypatch.setattr(_oc, "snapshot_pending_review", lambda: [_row], raising=False)
        monkeypatch.setattr(_oc, "snapshot_partial_findings", lambda: [], raising=False)
        import vulnclaw.core.utils as _cu
        monkeypatch.setattr(_cu, "_runtime_cache_dir", lambda: str(tmp_path), raising=False)
        out = _sm._dump_hard_wall_snapshot("http://127.0.0.1:19999", 370.0)
        data = _json.loads(Path(out).read_text(encoding="utf-8"))
        assert len(data["pending_review"]) == 1
        assert data["pending_review"][0]["reason"] == "phase_error"
        assert data["pending_review"][0]["hint"] == "阶段异常"

class TestHardwallCancelFallback:
    """Round111: wait_for cancel -> finally deregister -> scan_main dump 的时序缺口。
    _ACTIVE_ORCHESTRATOR 已置 None 时快照必须 fallback 到 _LAST_ORCHESTRATOR，
    否则 _pending_verify 队列(实测 249 条)随进程死蒸发、partial 落盘全空。"""

    def test_last_orchestrator_wiring_static(self):
        orch = (PROJECT_ROOT / "src" / "vulnclaw" / "ai" / "orchestration"
                / "orchestrator.py").read_text(encoding="utf-8")
        assert "_LAST_ORCHESTRATOR = None" in orch
        assert "global _ACTIVE_ORCHESTRATOR, _LAST_ORCHESTRATOR" in orch
        assert "_LAST_ORCHESTRATOR = system  # Round111" in orch
        assert orch.count("_ACTIVE_ORCHESTRATOR or _LAST_ORCHESTRATOR") == 3

    def test_cancel_fallback_snapshot(self, monkeypatch):
        from types import SimpleNamespace
        from vulnclaw.ai.orchestration import orchestrator as _oc
        _fake = SimpleNamespace(
            findings=[], _pending_verify=[{"url": "u", "type": "hpp", "parameter": "q"}],
            _pending_review=[{"finding": {"url": "w", "type": "xss"}, "reason": "low_confidence"}],
            _funnel={"published": 9}, target="127.0.0.1:19998")
        monkeypatch.setattr(_oc, "_ACTIVE_ORCHESTRATOR", None, raising=False)
        monkeypatch.setattr(_oc, "_LAST_ORCHESTRATOR", _fake, raising=False)
        assert len(_oc.snapshot_partial_findings()) == 2
        assert len(_oc.snapshot_pending_review()) == 1
        fl = _oc.snapshot_funnel_ledger()
        assert fl is not None and fl["published"] == 9
        monkeypatch.setattr(_oc, "_LAST_ORCHESTRATOR", None, raising=False)
        assert _oc.snapshot_partial_findings() == []



class TestScanAliveSentinel:
    """SIGKILL 缺口收口哨兵（2026-12-07）：被杀扫描的账本终止事件由下次启动补写。"""

    def test_reap_writes_abnormal_exit_and_clears(self, tmp_path, monkeypatch):
        import json as _json
        from vulnclaw import scan_main as _sm
        sentinel = tmp_path / "scan_alive.json"
        sentinel.write_text(_json.dumps({"pid": 999999, "started_ts": 1.0}), encoding="utf-8")
        monkeypatch.setattr(_sm, "_SCAN_ALIVE_SENTINEL", sentinel)
        _sm._reap_stale_scan_sentinel()
        assert not sentinel.exists(), "sentinel should be cleared after reap"

    def test_reap_silent_when_no_sentinel(self, tmp_path, monkeypatch):
        from vulnclaw import scan_main as _sm
        monkeypatch.setattr(_sm, "_SCAN_ALIVE_SENTINEL", tmp_path / "missing.json")
        _sm._reap_stale_scan_sentinel()  # 永不 raise

    def test_sentinel_path_is_project_root(self):
        from vulnclaw import scan_main as _sm
        # src-layout: 哨兵必须指向项目根 _runtime_cache（曾因少一层 parent 指到 src/ 下被 probe 抓）
        p = str(_sm._SCAN_ALIVE_SENTINEL).replace("/", "\\")
        assert p.endswith("_runtime_cache\\scan_alive.json") and "_runtime_cache" in p
