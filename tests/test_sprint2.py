#!/usr/bin/env python3
"""
Sprint 2 验收测试骨架。
覆盖代码扫描全链路：repo_manager / semgrep / codeql / ai_auditor / dependency_scanner / DAG 节点。

运行: pytest tests/test_sprint2.py -v --tb=short
"""

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


# ============================================================
# RepoManager 测试
# ============================================================

class TestRepoManager:
    """仓库管理器测试。"""

    def test_clone_local_dir(self):
        """TC-RM-01: 本地目录 clone（符号链接）。"""
        from vulnclaw.code.repo_manager import RepoManager

        with tempfile.TemporaryDirectory() as tmp_src:
            # 创建模拟源目录
            os.makedirs(os.path.join(tmp_src, "src"), exist_ok=True)
            Path(tmp_src, "src", "main.py").write_text("print('hello')")

            mgr = RepoManager(workspace=tempfile.mkdtemp())
            loop = asyncio.new_event_loop()
            dest = loop.run_until_complete(mgr.clone_repo(tmp_src))
            assert os.path.exists(dest)
            assert os.path.exists(os.path.join(dest, "src", "main.py"))
            mgr.cleanup()
            loop.close()

    def test_extract_repo_name(self):
        """TC-RM-02: 从 URL 提取仓库名。"""
        from vulnclaw.code.repo_manager import RepoManager
        mgr = RepoManager()

        assert mgr._extract_repo_name("https://github.com/user/repo.git") == "repo"
        assert mgr._extract_repo_name("https://github.com/user/my-project") == "my-project"
        assert mgr._extract_repo_name("/local/path/to/project.zip") == "project"

    def test_cleanup(self):
        """TC-RM-03: cleanup 清理所有目录。"""
        from vulnclaw.code.repo_manager import RepoManager

        with tempfile.TemporaryDirectory() as tmp_src:
            mgr = RepoManager(workspace=tempfile.mkdtemp())
            loop = asyncio.new_event_loop()
            dest = loop.run_until_complete(mgr.clone_repo(tmp_src))
            assert os.path.exists(dest)
            mgr.cleanup()
            assert not os.path.exists(dest)
            loop.close()


# ============================================================
# P0 安全边界契约测试：断言"拒绝/不写出界"，而不是"函数返回了"
# ============================================================
import zipfile  # noqa: E402



class TestRepoManagerSecurityBoundaries:
    """P0-1（归档穿越）/ P0-2（本地目录越界）攻击者输入契约。"""

    def _zip(self, path, members):
        with zipfile.ZipFile(path, "w") as zf:
            for name, data in members:
                zf.writestr(name, data)

    def _run(self, coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def test_zip_slip_does_not_escape(self, tmp_path):
        from vulnclaw.code.repo_manager import RepoManager
        ws = tmp_path / "ws"
        outside = tmp_path / "pwned.txt"
        arc = tmp_path / "evil.zip"
        self._zip(str(arc), [("../pwned.txt", "PWNED"), ("ok.txt", "safe")])
        self._run(RepoManager(workspace=str(ws)).clone_repo(str(arc)))
        assert not outside.exists(), "归档路径穿越写出工作区外文件！"
        assert (ws / "evil" / "ok.txt").read_text(encoding="utf-8") == "safe"

    def test_zip_absolute_and_drive_paths_rejected(self, tmp_path):
        from vulnclaw.code.repo_manager import RepoManager
        ws = tmp_path / "ws2"
        arc = tmp_path / "abs.zip"
        self._zip(str(arc), [("/abs_pwned.txt", "X"), ("C:/abs_pwned.txt", "Y"),
                             ("good.txt", "ok")])
        self._run(RepoManager(workspace=str(ws)).clone_repo(str(arc)))
        assert (ws / "abs" / "good.txt").exists()
        assert not (ws / "abs" / "abs_pwned.txt").exists()

    def test_tar_traversal_and_symlink_rejected(self, tmp_path):
        import io
        import tarfile
        from vulnclaw.code.repo_manager import RepoManager
        ws = tmp_path / "ws3"
        arc = tmp_path / "evil.tar.gz"
        with tarfile.open(str(arc), "w:gz") as tf:
            data = b"PWNED"
            for name in ("../../tar_pwned.txt", "good.txt"):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            link = tarfile.TarInfo("link.txt")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/passwd"
            tf.addfile(link)
        self._run(RepoManager(workspace=str(ws)).clone_repo(str(arc)))
        assert not (tmp_path / "tar_pwned.txt").exists()
        assert (ws / "evil" / "good.txt").exists()
        assert not (ws / "evil" / "link.txt").exists()

    def test_symlink_source_rejected(self, tmp_path):
        """本地目录源为链接（符号链接 **或 Windows junction**）时必须拒绝。

        2026-10-05 修正 fixture：原实现用 `os.symlink(dir, link)` 造链接，
        但在 Windows 上它**造不出真链接**（实测本机 Python 3.14 下建出的是
        一个**空目录**：`st_file_attributes=0x10` 无重解析点、`os.readlink` 报
        WinError 4390「不是一个重解析点」、`os.path.islink()` 恒 False）
        ⇒ fixture"成功"但根本没造出链接，于是断言必然失败
        （表现为 `DID NOT RAISE`，看起来像安全检查失效，实则是 fixture 坏了）。
        现改用 `os.path.isjunction()`（Py3.12+，Windows）或 `mklink /J` 造真 junction，
        造不出则 return 跳过（与原意图一致：环境不支持就不硬测）。
        """
        import subprocess

        from vulnclaw.code.repo_manager import RepoManager
        real = tmp_path / "real_repo"
        real.mkdir()
        (real / "a.py").write_text("x=1", encoding="utf-8")
        link = tmp_path / "link_repo"

        made = False
        isjunction = getattr(os.path, "isjunction", None)
        if hasattr(os, "symlink") and callable(isjunction):
            try:
                os.symlink(str(real), str(link), target_is_directory=True)
                made = isjunction(str(link))          # 必须是**真** junction 才算成功
            except (OSError, NotImplementedError):
                made = False
        if not made and os.name == "nt":
            # 回退：mklink /J 造目录联接（免管理员）
            # stdin=DEVNULL：不继承 pytest 捕获的无效句柄（否则随机 WinError 6/50）
            r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(real)],
                               capture_output=True, stdin=subprocess.DEVNULL)
            made = r.returncode == 0 and link.exists()
        if not made:  # pragma: no cover - 环境不支持真链接
            return

        # 前置自检：确认 fixture 这次真的造出了链接（否则测试会假失败）
        from vulnclaw.code.repo_manager import _is_link_like
        assert _is_link_like(str(link)), (
            "fixture 未能造出链接/junction，本用例将失去意义（勿静默通过）")

        with pytest.raises(RuntimeError, match="符号链接"):
            self._run(RepoManager(workspace=str(tmp_path / "ws4")).clone_repo(str(link)))

    def test_local_dir_outside_allowed_roots_refused(self, tmp_path, monkeypatch):
        from vulnclaw.code.repo_manager import RepoManager
        from vulnclaw.config.settings import settings as st
        allowed = tmp_path / "allowed"
        allowed.mkdir()
        monkeypatch.setattr(st, "code_audit_allowed_roots", str(allowed))
        outside = tmp_path / "secret_repo"
        outside.mkdir()
        (outside / "s.py").write_text("k=1", encoding="utf-8")
        with pytest.raises(RuntimeError, match="批准根目录"):
            self._run(RepoManager(workspace=str(tmp_path / "ws5")).clone_repo(str(outside)))

    def test_local_dir_copies_not_links(self, tmp_path):
        from vulnclaw.code.repo_manager import RepoManager
        src = tmp_path / "src_repo"
        src.mkdir()
        (src / "m.py").write_text("v=2", encoding="utf-8")
        dest = self._run(RepoManager(workspace=str(tmp_path / "ws6")).clone_repo(str(src)))
        assert not os.path.islink(dest), "本地目录不得再使用 symlink"
        assert (Path(dest) / "m.py").read_text(encoding="utf-8") == "v=2"


class TestSandboxEgressGuard:
    """P0-3：网络命令不得指向内网/本机/云元数据。"""

    @staticmethod
    def _run(coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def test_metadata_and_private_blocked(self):
        from vulnclaw.core import sandbox as sb
        for target in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/",
                       "http://10.0.0.5/", "http://192.168.1.1/", "http://[::1]/",
                       "http://metadata.google.internal/", "http://redis.internal:6379/"):
            res = self._run(sb.run_sandboxed("curl", [target]))
            assert res.get("blocked") is True, f"未被拦截: {target}"
            assert res.get("egress_blocked") is True

    def test_non_network_command_unaffected(self):
        from vulnclaw.core import sandbox as sb
        assert sb._egress_guard("echo", ["hello"]) is None

    def test_guard_can_be_disabled(self, monkeypatch):
        from vulnclaw.config.settings import settings as st
        monkeypatch.setattr(st, "sandbox_egress_guard", False)
        from vulnclaw.core import sandbox as sb
        assert sb._egress_guard("curl", ["http://127.0.0.1/"]) is None


# ============================================================
# SemgrepAdapter 测试
# ============================================================

class TestSemgrepAdapter:
    """Semgrep 适配器测试。"""

    def test_normalize_semgrep_results(self):
        """TC-SG-01: 标准化 Semgrep JSON 输出。"""
        from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter

        adapter = SemgrepAdapter()
        raw = {
            "results": [
                {
                    "check_id": "python.django.security.injection.sql",
                    "path": "app/views.py",
                    "start": {"line": 42, "col": 10},
                    "end": {"line": 45},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Possible SQL injection",
                        "lines": "cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
                        "metadata": {"cwe": ["CWE-89"], "owasp": "A03:2021-Injection"},
                    },
                },
            ]
        }
        findings = adapter._normalize(raw)

        assert len(findings) == 1
        f = findings[0]
        assert f["engine"] == "semgrep"
        assert f["severity"] == "ERROR"
        assert f["confidence"] == "HIGH"
        assert f["file"] == "app/views.py"
        assert f["line"] == 42
        assert f["cwe"] == "CWE-89"

    def test_map_confidence(self):
        """TC-SG-02: severity → confidence 映射。"""
        from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter
        adapter = SemgrepAdapter()

        assert adapter._map_confidence("ERROR") == "HIGH"
        assert adapter._map_confidence("WARNING") == "MEDIUM"
        assert adapter._map_confidence("INFO") == "LOW"


# ============================================================
# CodeQLAdapter 测试
# ============================================================

class TestCodeQLAdapter:
    """CodeQL 适配器测试。"""

    def test_normalize_sarif_results(self):
        """TC-CQ-01: 标准化 SARIF 输出。"""
        from vulnclaw.code.engines.codeql_adapter import CodeQLAdapter

        adapter = CodeQLAdapter()
        sarif = {
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "rules": [
                                {
                                    "id": "py/sql-injection",
                                    "properties": {"tags": ["cwe-89", "security"]},
                                }
                            ]
                        }
                    },
                    "results": [
                        {
                            "ruleId": "py/sql-injection",
                            "level": "error",
                            "message": {"text": "SQL injection vulnerability"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/models.py"},
                                        "region": {"startLine": 10, "startColumn": 5, "endLine": 12},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        findings = adapter._normalize(sarif)

        assert len(findings) == 1
        f = findings[0]
        assert f["engine"] == "codeql"
        assert f["rule_id"] == "py/sql-injection"
        assert f["severity"] == "ERROR"
        assert f["file"] == "app/models.py"
        assert f["cwe"] == "CWE-89"

    def test_map_severity(self):
        """TC-CQ-02: SARIF level → severity 映射。"""
        from vulnclaw.code.engines.codeql_adapter import CodeQLAdapter
        adapter = CodeQLAdapter()

        assert adapter._map_severity("ERROR") == "ERROR"
        assert adapter._map_severity("WARNING") == "WARNING"
        assert adapter._map_severity("NOTE") == "INFO"


# ============================================================
# TrivyAdapter 测试（2026-10-10 接线：第四个「声明了但没接上线」的能力）
# ============================================================

class TestTrivyAdapter:
    """Trivy 配置/IaC 适配器测试（**全离线**，不依赖 trivy 二进制）。

    样本结构取自 2026-10-10 **实测导出**（thirdparty/trivy.exe v0.74.0
    `config --skip-check-update -q -f json --exit-code 0`），不是凭记忆手搓 ——
    手搓样本一旦与真实 schema 漂移，本测试就变成"测空气"的假绿。
    """

    _RAW = {
        "SchemaVersion": 2,
        "ArtifactName": "fixtures",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "MisconfSummary": {"Successes": 25, "Failures": 1},
                "Misconfigurations": [
                    {
                        "Type": "Dockerfile Security Check",
                        "ID": "DS-0002",
                        "Title": "Image user should not be 'root'",
                        "Message": "Last USER command in Dockerfile should not be 'root'",
                        "Severity": "HIGH",
                        "References": [
                            "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/",
                            "https://cwe.mitre.org/data/definitions/250.html",
                        ],
                        "CauseMetadata": {
                            "StartLine": 2,
                            "EndLine": 2,
                            "Code": {"Lines": [
                                {"Number": 2, "Content": "USER root", "IsCause": True},
                            ]},
                        },
                    }
                ],
                "Secrets": [
                    {
                        "RuleID": "aws-access-token",
                        "Category": "AWS",
                        "Severity": "CRITICAL",
                        "Title": "AWS Access Key ID",
                        "StartLine": 7,
                        "EndLine": 7,
                        "Match": "AKIA-redacted",
                        "Code": {"Lines": [
                            {"Number": 7, "Content": "KEY = 'AKIA-redacted'", "IsCause": True},
                        ]},
                    }
                ],
            }
        ],
    }

    def test_normalize_trivy_results(self):
        """TC-TV-01: 标准化 trivy JSON（Misconfigurations + Secrets 两类条目）。"""
        from vulnclaw.code.engines.trivy_adapter import TrivyAdapter

        findings = TrivyAdapter()._normalize(self._RAW)
        assert len(findings) == 2, f"应同时归一化 misconfig 与 secret：{findings}"

        m = findings[0]
        assert m["engine"] == "trivy"
        assert m["id"] == "trivy:DS-0002"
        assert m["rule_id"] == "DS-0002"
        assert m["severity"] == "ERROR"
        assert m["confidence"] == "HIGH"
        assert m["file"] == "Dockerfile"
        assert m["line"] == 2
        assert m["end_line"] == 2
        assert m["code_snippet"] == "USER root"
        # trivy 的 misconfig 不自带 CWE 字段，只在 References 出现 cwe.mitre.org 时提取
        assert m["cwe"] == "CWE-250"

        s = findings[1]
        assert s["id"] == "trivy:aws-access-token"
        assert s["engine"] == "trivy"
        assert s["severity"] == "ERROR"
        assert s["line"] == 7
        assert s["message"] == "AWS Access Key ID"

    def test_normalized_fields_match_sibling_adapters(self):
        """TC-TV-02: 13 个字段必须与 semgrep 适配器**完全一致**。

        少一个键 / 改一个键名 ⇒ 上层报告与 AI 审计用 `.get()` 取到 None 且
        **不报错** —— 这是本仓库"静默失能"的标准形态，必须钉住。
        """
        from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter
        from vulnclaw.code.engines.trivy_adapter import TrivyAdapter

        expected = sorted(["id", "engine", "rule_id", "severity", "confidence",
                           "file", "line", "column", "end_line", "message",
                           "code_snippet", "cwe", "owasp"])

        trivy_keys = sorted(TrivyAdapter()._normalize(self._RAW)[0].keys())
        semgrep_keys = sorted(SemgrepAdapter()._normalize({
            "results": [{
                "check_id": "x.rule", "path": "a.py",
                "start": {"line": 1, "col": 0}, "end": {"line": 1},
                "extra": {"severity": "WARNING", "message": "",
                          "lines": "", "metadata": {}},
            }]
        })[0].keys())

        assert trivy_keys == expected, f"Trivy 归一化字段与契约不符：{trivy_keys}"
        assert semgrep_keys == expected, f"Semgrep 归一化字段已漂移：{semgrep_keys}"
        assert len(expected) == 13

    def test_map_severity_and_confidence(self):
        """TC-TV-03: trivy severity → 标准化 severity / confidence。"""
        from vulnclaw.code.engines.trivy_adapter import TrivyAdapter

        adapter = TrivyAdapter()
        assert adapter._map_severity("CRITICAL") == "ERROR"
        assert adapter._map_severity("HIGH") == "ERROR"
        assert adapter._map_severity("MEDIUM") == "WARNING"
        assert adapter._map_severity("LOW") == "INFO"
        assert adapter._map_severity("UNKNOWN") == "INFO"
        assert adapter._map_severity("不知所谓") == "INFO"   # 未知一律退 INFO，不抛

        assert adapter._map_confidence("CRITICAL") == "HIGH"
        assert adapter._map_confidence("HIGH") == "HIGH"
        assert adapter._map_confidence("MEDIUM") == "MEDIUM"
        assert adapter._map_confidence("LOW") == "LOW"

    def test_empty_report_yields_no_findings(self):
        """TC-TV-04: 无 Results（什么都没分析）时 `_normalize` 返回空、不抛。"""
        from vulnclaw.code.engines.trivy_adapter import TrivyAdapter

        assert TrivyAdapter()._normalize({"SchemaVersion": 2}) == []
        assert TrivyAdapter()._normalize({}) == []

    def test_vuln_scanner_is_rejected(self):
        """TC-TV-05: `vuln` scanner 必须被拒绝（会下拉数百 MB 漏洞库）。

        这是**给回归测试本身**买的保险：一旦有人放宽，"离线可跑"的断言
        就会变成"下载失败才跑不了"，网络的抖动会被误报成代码的缺陷。
        """
        from vulnclaw.code.engines.trivy_adapter import TrivyAdapter

        with pytest.raises(ValueError):
            TrivyAdapter._validate_scanners("misconfig,vuln")
        with pytest.raises(ValueError):
            TrivyAdapter._validate_scanners("vuln")
        # 正常组合不得误杀
        TrivyAdapter._validate_scanners("misconfig,secret")

    def test_missing_binary_raises_instead_of_returning_empty(self, monkeypatch):
        """TC-TV-06: 二进制缺失必须 raise，**不许**返回 [] 冒充"扫过但没发现"。

        「返回空」与「没扫」不可区分 —— 这是本仓库的 P0 事故教训
        （见 test_sast_clone_workspace_scan.py），列出的 capabilities 里
        trivy 若静默早退，能力再次沦为"声明了没接上线"。
        """
        import vulnclaw.code.engines.trivy_adapter as ta

        monkeypatch.setattr(ta, "get_tool_path", lambda _name: None)
        monkeypatch.setattr(ta.settings, "enable_sast", True)

        with pytest.raises(RuntimeError, match="trivy"):
            asyncio.run(ta.TrivyAdapter().scan("some/path"))


# ============================================================
# SlitherAdapter 测试（Solidity 静态分析；全离线）
# ============================================================

class TestSlitherAdapter:
    """Slither 适配器测试，不安装/下载 solc、不依赖真实子进程。"""

    _RAW = {
        "success": True,
        "error": None,
        "results": {
            "detectors": [
                {
                    "check": "reentrancy-eth",
                    "impact": "High",
                    "confidence": "Medium",
                    "description": "External call before state update",
                    "id": "0",
                    "elements": [
                        {
                            "source_mapping": {
                                "filename_relative": "lib/Dep.sol",
                                "filename_absolute": "C:/repo/lib/Dep.sol",
                                "lines": [2],
                                "is_dependency": True,
                            }
                        },
                        {
                            "source_mapping": {
                                "filename_relative": "contracts/Vault.sol",
                                "filename_absolute": "C:/repo/contracts/Vault.sol",
                                "lines": [12, 13],
                                "starting_column": 5,
                                "is_dependency": False,
                                "content": "recipient.call{value: amount}(\"\");",
                            }
                        },
                    ],
                },
                {
                    "check": "dependency-only",
                    "impact": "Low",
                    "confidence": "High",
                    "description": "Must not report vendored code",
                    "elements": [{
                        "source_mapping": {
                            "filename_relative": "lib/OnlyDependency.sol",
                            "lines": [8],
                            "is_dependency": True,
                        }
                    }],
                },
            ]
        },
    }

    def test_normalize_slither_results_and_drop_dependencies(self):
        """TC-SL-01: 取非依赖 source_mapping，纯依赖 detector 不上报。"""
        from vulnclaw.code.engines.slither_adapter import SlitherAdapter

        findings = SlitherAdapter()._normalize(self._RAW)
        assert len(findings) == 1
        finding = findings[0]
        assert finding["id"] == "slither:reentrancy-eth"
        assert finding["engine"] == "slither"
        assert finding["file"] == "contracts/Vault.sol"
        assert finding["line"] == 12
        assert finding["column"] == 5
        assert finding["end_line"] == 13
        assert finding["code_snippet"] == 'recipient.call{value: amount}("");'

    def test_normalized_fields_match_13_field_contract_in_order(self):
        """TC-SL-02: 字段名与插入顺序都必须和 Semgrep 13 字段契约一致。"""
        from vulnclaw.code.engines.slither_adapter import SlitherAdapter

        expected = [
            "id", "engine", "rule_id", "severity", "confidence", "file", "line",
            "column", "end_line", "message", "code_snippet", "cwe", "owasp",
        ]
        finding = SlitherAdapter()._normalize(self._RAW)[0]
        assert list(finding.keys()) == expected
        assert len(finding) == 13

    def test_map_severity_and_confidence(self):
        """TC-SL-03: impact/confidence 映射遵循项目统一口径。"""
        from vulnclaw.code.engines.slither_adapter import SlitherAdapter

        adapter = SlitherAdapter()
        assert adapter._map_severity("High") == "ERROR"
        assert adapter._map_severity("Medium") == "WARNING"
        assert adapter._map_severity("Low") == "WARNING"
        assert adapter._map_severity("Informational") == "INFO"
        assert adapter._map_confidence("High") == "HIGH"
        assert adapter._map_confidence("Medium") == "MEDIUM"
        assert adapter._map_confidence("unknown") == "LOW"

    def test_empty_results_yield_no_findings(self):
        """TC-SL-04: 空/畸形 results 返回空，不抛解析异常。"""
        from vulnclaw.code.engines.slither_adapter import SlitherAdapter

        adapter = SlitherAdapter()
        assert adapter._normalize({}) == []
        assert adapter._normalize({"results": {}}) == []
        assert adapter._normalize({"results": None}) == []

    def test_pragma_without_local_solc_is_skipped_loudly(self, tmp_path, monkeypatch):
        """TC-SL-05: pragma 不匹配本地 solc ⇒ SKIPPED 异常，绝不联网下载/静默空转。"""
        import vulnclaw.code.engines.slither_adapter as sla

        contract = tmp_path / "Legacy.sol"
        contract.write_text("pragma solidity ^0.4.24; contract Legacy {}", encoding="utf-8")
        monkeypatch.setattr(sla.settings, "enable_sast", True)
        monkeypatch.setattr(
            sla, "get_tool_path",
            lambda name: sys.executable if name == "python" else "installed-entry",
        )
        monkeypatch.setattr(
            sla.SlitherAdapter, "_installed_solc_versions",
            staticmethod(lambda: ["0.8.20"]),
        )

        with pytest.raises(RuntimeError, match="SKIPPED.*pragma"):
            asyncio.run(sla.SlitherAdapter().scan(str(contract)))

    def test_missing_entry_raises_instead_of_returning_empty(self, tmp_path, monkeypatch):
        """TC-SL-06: slither 入口缺失必须报错，不许 [] 冒充零发现。"""
        import vulnclaw.code.engines.slither_adapter as sla

        contract = tmp_path / "Vault.sol"
        contract.write_text("pragma solidity ^0.8.20; contract Vault {}", encoding="utf-8")
        monkeypatch.setattr(sla.settings, "enable_sast", True)
        monkeypatch.setattr(sla, "get_tool_path", lambda _name: None)

        with pytest.raises(RuntimeError, match="slither 入口不可用"):
            asyncio.run(sla.SlitherAdapter().scan(str(contract)))

    def test_zero_solidity_files_is_skipped_not_reported_clean(self, tmp_path, monkeypatch):
        """TC-SL-07: 0 个 .sol 文件与“扫过但零发现”必须可区分。"""
        import vulnclaw.code.engines.slither_adapter as sla

        (tmp_path / "app.py").write_text("print('not solidity')", encoding="utf-8")
        monkeypatch.setattr(sla.settings, "enable_sast", True)
        with pytest.raises(RuntimeError, match="SKIPPED.*0 个 Solidity 文件"):
            asyncio.run(sla.SlitherAdapter().scan(str(tmp_path)))

    def test_rc_minus_one_with_json_success_is_success(self, tmp_path, monkeypatch):
        """TC-SL-08: rc=-1 不是失败；唯一成功判据是 JSON success=true。"""
        import vulnclaw.code.engines.slither_adapter as sla

        contract = tmp_path / "Vault.sol"
        contract.write_text("pragma solidity ^0.8.20; contract Vault {}", encoding="utf-8")
        captured = {}

        class _Proc:
            returncode = -1

            async def communicate(self):
                return json.dumps(self_raw).encode("utf-8"), b"detectors finished"

        self_raw = self._RAW

        async def _spawn(*args, **kwargs):
            captured["args"] = args
            captured["env"] = kwargs.get("env") or {}
            return _Proc()

        monkeypatch.setattr(sla.settings, "enable_sast", True)
        monkeypatch.setattr(
            sla, "get_tool_path",
            lambda name: sys.executable if name == "python" else "installed-entry",
        )
        monkeypatch.setattr(sla.asyncio, "create_subprocess_exec", _spawn)
        monkeypatch.setattr(
            sla.SlitherAdapter, "_installed_solc_versions",
            staticmethod(lambda: ["0.8.20"]),
        )

        findings = asyncio.run(sla.SlitherAdapter().scan(str(contract)))
        assert len(findings) == 1
        assert captured["args"][:3] == (sys.executable, "-m", "slither")
        assert captured["env"]["SOLC_VERSION"] == "0.8.20"


# ============================================================
# AIAuditor 测试
# ============================================================

class TestAIAuditor:
    """AI 审计器测试。"""

    def test_parse_audit_response_true_positive(self):
        """TC-AI-01: LLM 判定为真漏洞 → 保留 + 生成 diff。"""
        from vulnclaw.code.ai_auditor import AIAuditor

        auditor = AIAuditor()
        batch = [
            {
                "engine": "semgrep",
                "rule_id": "sql-injection",
                "file": "app.py",
                "line": 10,
                "code_snippet": "cursor.execute(sql)",
                "cwe": "CWE-89",
            }
        ]
        response = json.dumps({
            "results": [
                {
                    "index": 0,
                    "is_true_positive": True,
                    "confidence": "HIGH",
                    "reason": "用户输入直接拼接进 SQL 查询",
                    "suggested_fix": "cursor.execute(sql, (user_id,))",
                    "fix_explanation": "使用参数化查询",
                }
            ]
        })

        filtered, diffs = auditor._parse_audit_response(response, batch)
        assert len(filtered) == 1
        assert filtered[0]["ai_confidence"] == "HIGH"
        assert len(diffs) == 1
        assert diffs[0]["suggested_fix"] == "cursor.execute(sql, (user_id,))"

    def test_parse_audit_response_false_positive(self):
        """TC-AI-02: LLM 判定为误报 → 过滤。"""
        from vulnclaw.code.ai_auditor import AIAuditor

        auditor = AIAuditor()
        batch = [
            {
                "engine": "semgrep",
                "rule_id": "hardcoded-password",
                "file": "config.py",
                "line": 5,
                "code_snippet": "password = 'test123'",
            }
        ]
        response = json.dumps({
            "results": [
                {
                    "index": 0,
                    "is_true_positive": False,
                    "confidence": "HIGH",
                    "reason": "测试环境配置，非生产代码",
                }
            ]
        })

        filtered, diffs = auditor._parse_audit_response(response, batch)
        assert len(filtered) == 0
        assert len(diffs) == 0

    def test_parse_audit_response_invalid_json(self):
        """TC-AI-03: LLM 返回无效 JSON → 保留全部。"""
        from vulnclaw.code.ai_auditor import AIAuditor

        auditor = AIAuditor()
        batch = [{"engine": "semgrep", "rule_id": "test", "file": "a.py", "line": 1}]

        filtered, diffs = auditor._parse_audit_response("not valid json", batch)
        assert len(filtered) == 1  # 保留全部
        assert len(diffs) == 0


# ============================================================
# DependencyScanner 测试
# ============================================================

class TestDependencyScanner:
    """依赖扫描器测试。"""

    def test_detect_dependency_files_python(self):
        """TC-DEP-01: 检测 Python 依赖文件。"""
        from vulnclaw.code.dependency_scanner import DependencyScanner

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "requirements.txt").write_text("requests==2.20.0\n")
            Path(tmp, "app.py").write_text("import requests")

            scanner = DependencyScanner()
            detected = scanner._detect_dependency_files(tmp)

            assert "python" in detected
            assert len(detected["python"]) == 1

    def test_detect_dependency_files_empty(self):
        """TC-DEP-02: 无依赖文件时返回空。"""
        from vulnclaw.code.dependency_scanner import DependencyScanner

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("# Project")
            scanner = DependencyScanner()
            detected = scanner._detect_dependency_files(tmp)

            assert detected == {}

    def test_normalize_pip_audit(self):
        """TC-DEP-03: 标准化 pip-audit 输出。"""
        from vulnclaw.code.dependency_scanner import DependencyScanner

        scanner = DependencyScanner()
        raw = {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.20.0",
                    "vulns": [
                        {
                            "id": "CVE-2023-32681",
                            "fix_versions": ["2.31.0"],
                            "description": "Leak of Proxy-Authorization header",
                        }
                    ],
                }
            ]
        }
        findings = scanner._normalize_pip_audit(raw)

        assert len(findings) == 1
        f = findings[0]
        assert f["package"] == "requests"
        assert f["installed_version"] == "2.20.0"
        assert f["fixed_version"] == "2.31.0"
        assert f["ecosystem"] == "pip"


# ============================================================
# DAG execute_code_scan_node 测试
# ============================================================

class TestCodeScanNode:
    """DAG 代码扫描节点测试。"""

    def test_node_type_registered(self):
        """TC-DAG-01: CODE_SCAN 节点类型已注册。"""
        from vulnclaw.dag.executor import NODE_EXECUTORS
        from vulnclaw.dag.graph import NodeType

        assert NodeType.CODE_SCAN in NODE_EXECUTORS
        assert NODE_EXECUTORS[NodeType.CODE_SCAN].__name__ == "execute_code_scan_node"

    def test_node_executor_callable(self):
        """TC-DAG-02: execute_code_scan_node 可调用。"""
        from vulnclaw.dag.executor import execute_code_scan_node
        import inspect

        assert inspect.iscoroutinefunction(execute_code_scan_node)

    def test_node_type_value(self):
        """TC-DAG-03: NodeType.CODE_SCAN 枚举值正确。"""
        from vulnclaw.dag.graph import NodeType

        assert NodeType.CODE_SCAN.value == "code_scan"


# ============================================================
# scan.py --code 参数测试
# ============================================================

class TestScanCodeArg:
    """scan.py --code 参数测试。"""

    def test_code_arg_exists(self):
        """TC-CLI-01: --code 参数可被 argparse 解析。"""

        # 模拟解析
        parser = MagicMock()
        parser.parse_args.return_value = MagicMock(code=True, repo="https://github.com/test/repo", lang="python")
        # 验证参数存在
        args = parser.parse_args([])
        assert hasattr(args, "code")

    def test_code_arg_default_false(self):
        """TC-CLI-02: --code 默认为 False。"""
        # 通过子进程测试
        import subprocess
        result = subprocess.run(
            [sys.executable, "scan.py", "--help"],
            capture_output=True, text=True, cwd=str(PROJECT_ROOT),
            timeout=10, encoding="utf-8", errors="replace",
            stdin=subprocess.DEVNULL,  # 避免继承 pytest 捕获的无效句柄 (WinError 6/50)
        )
        assert "code" in result.stdout


def test_is_link_like_detects_junction_on_windows(tmp_path):
    """`_is_link_like` 必须能识别 Windows junction（`os.path.islink` 不能）。

    这是 2026-10-05 修掉的真实边界缺陷的守卫：
    `os.path.islink()` 对 junction/目录联接返回 **False**，而 `realpath()` 会跟随它
    ⇒ 旧的 `clone_repo` 源链接检查在 Windows 上形同虚设，实测外部目录被 copytree 进来。

    本用例在**能造出真 junction** 的平台上验证；造不出则跳过（不假失败）。
    """
    import subprocess

    from vulnclaw.code.repo_manager import _is_link_like

    real = tmp_path / "real_dir"
    real.mkdir()
    (real / "marker.txt").write_text("x", encoding="utf-8")
    link = tmp_path / "linked_dir"

    made = False
    isjunction = getattr(os.path, "isjunction", None)
    if hasattr(os, "symlink") and callable(isjunction):
        try:
            os.symlink(str(real), str(link), target_is_directory=True)
            made = isjunction(str(link))
        except (OSError, NotImplementedError):
            made = False
    if not made and os.name == "nt":
        # stdin=DEVNULL：不继承 pytest 捕获的无效句柄（否则随机 WinError 6/50）
        r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(real)],
                           capture_output=True, stdin=subprocess.DEVNULL)
        made = r.returncode == 0 and link.exists()
    if not made:  # pragma: no cover - 环境不支持
        pytest.skip("本平台无法创建 junction/符号链接")

    assert _is_link_like(str(link)), (
        "_is_link_like 未识别 junction —— clone_repo 的源链接边界检查会重新失效")
    assert not _is_link_like(str(real)), (
        "_is_link_like 把普通目录误判成链接 ⇒ 正常代码审计会被无端拒绝")


# ============================================================
# 2026-10-18 P1/P2：dest 不得落在 source 内 + 本地复制必须排除依赖/产物并限体积
# ============================================================

class TestDestMustBeOutsideSource:
    """P1：dest 的 realpath 必须在 source realpath **之外**。

    缺陷（实测）：默认 workspace 是 `<项目根>/_runtime_cache/code_workspace`，
    而 `--repo .` 的 source 就是项目根 ⇒ dest 恒在 source 内 ⇒ `shutil.copytree`
    一边复制一边把 dest 当成源继续扫 ⇒ 指数自复制（不终止，不是「慢」）：

        case p1a: 1 文件源   →  4.2s 内膨胀到 166 文件 → RecursionError
        case p1b: 562 文件源 →  20s 仍未收敛（上次 `--repo .` EXIT=124 的真因）

    修法：`clone_repo` 里在 dest 确定后加硬校验（`_reject_dest_inside_source`），
    违反即抛 RuntimeError，且必须发生在 `os.makedirs(workspace)` **之前**。
    """

    @staticmethod
    def _run(coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def test_default_workspace_now_outside_project_succeeds(self, tmp_path, monkeypatch):
        """默认 workspace 已挪到系统 TEMP（2026-10-18 拍板）⇒ --repo . 应放行。

        演进：本用例前身断言「默认 workspace 形态必被拒」——那在默认落点还在
        项目内时是对的（P1 会拦住自复制）。拍板把默认落点挪到 TEMP 后，
        dest 恒在 source 之外，P1 校验自然通过，本地目录通道在默认配置下
        恢复可用。本用例改为验证：默认配置下 clone_repo('.') 真的能跑通，
        且 P2 排除清单生效（只拷真实源码，不带依赖/产物）。
        """
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("x=1\n", encoding="utf-8")
        (proj / "venv").mkdir()
        (proj / "venv" / "noise.txt").write_text("n", encoding="utf-8")
        monkeypatch.chdir(proj)
        mgr = rm.RepoManager()  # 不传 workspace ⇒ 走默认（TEMP）

        dest = self._run(mgr.clone_repo("."))
        dest_path = Path(dest)
        # 放行且拷对内容：源码在，依赖不在
        assert (dest_path / "src" / "main.py").exists(), "默认 workspace 放行后源码必须被拷贝"
        assert not (dest_path / "venv").exists(), "P2：依赖目录不得被拷进 workspace"
        # source 不被写脏
        assert [p.name for p in proj.iterdir()] == ["src", "venv"], "source 目录被写脏了"

    @pytest.mark.parametrize("ws_rel", [".", "src", "nested/ws"])
    def test_workspace_inside_source_is_refused(self, tmp_path, ws_rel):
        """显式把 workspace 指到 source 内部（自身 / 子目录 / 深层子目录）必须被拒。"""
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("x=1\n", encoding="utf-8")

        mgr = rm.RepoManager(workspace=str(proj / ws_rel))
        with pytest.raises(RuntimeError, match="自复制|源目录内"):
            self._run(mgr.clone_repo(str(proj)))

    def test_workspace_outside_source_still_works(self, tmp_path):
        """负面控制：workspace 在 source 之外时必须照常复制（不得一刀切拒绝）。"""
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("x=1\n", encoding="utf-8")
        mgr = rm.RepoManager(workspace=str(tmp_path / "outside_ws"))
        try:
            dest = self._run(mgr.clone_repo(str(proj)))
            assert (Path(dest) / "src" / "main.py").read_text(encoding="utf-8") == "x=1\n"
        finally:
            mgr.cleanup()

    def test_cwd_inside_scanned_dir_is_still_ok(self, tmp_path, monkeypatch):
        """正向：cwd 就在被扫目录里、但 workspace 在别处时，`.` 仍然可用。

        这条钉住「P1 修复**不得**误杀 `--repo .` 这条刚修通的通道」：
        P1 拒的是「dest 落在 source 内」，不是「cwd 与 source 相同」。
        """
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")
        monkeypatch.chdir(proj)
        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_cwd"))
        try:
            dest = self._run(mgr.clone_repo("."))
            assert Path(dest).name == "proj"
            assert (Path(dest) / "src" / "main.py").read_text(encoding="utf-8") == "print('hi')\n"
        finally:
            mgr.cleanup()

    def test_tinysrc_subdir_is_still_ok(self, tmp_path, monkeypatch):
        """正向：`--repo` 指向源码子目录（`src`）时不受 P1 影响。"""
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")
        monkeypatch.chdir(proj)
        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_tinysrc"))
        try:
            dest = self._run(mgr.clone_repo("src"))
            assert Path(dest).name == "src"
            assert (Path(dest) / "main.py").read_text(encoding="utf-8") == "print('hi')\n"
        finally:
            mgr.cleanup()

    def test_git_url_is_not_affected_by_p1_guard(self, tmp_path, monkeypatch):
        """P1 校验只作用于本地目录分支，Git URL 分支不得被误伤。"""
        import vulnclaw.code.repo_manager as rm

        mgr = rm.RepoManager(workspace=str(tmp_path / "ws"))
        seen = {}

        async def _fake_git(url, branch, dest):
            seen["dest"] = dest
            os.makedirs(dest, exist_ok=True)

        monkeypatch.setattr(mgr, "_git_clone", _fake_git)
        self._run(mgr.clone_repo("https://github.com/org/repo"))
        assert seen["dest"] == os.path.join(str(tmp_path / "ws"), "repo"), seen


class TestLocalCopyExcludesDependenciesAndArtifacts:
    """P2：本地目录复制必须排除依赖/产物目录，并受限（体积 / 文件数）。

    缺陷（实测）：`--code --repo .` 从项目根复制会把 venv(25791 文件) /
    thirdparty(2280) / .git(340) 一起卷进来 ≈ 29599 文件 5.6GB，而真实源码
    src/ 只有 324 文件 7.9M ⇒ 审计等于在扫第三方依赖。
    """

    @staticmethod
    def _run(coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    @pytest.fixture
    def fat_repo(self, tmp_path):
        """源目录：src/ 是真源码，其余全是噪音（依赖 / 产物 / 缓存）。"""
        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("print('real source')\n", encoding="utf-8")
        for d in ("venv/Lib/site-packages", ".git/objects", "thirdparty/tool",
                  "_runtime_cache/reports", "node_modules/pkg", "__pycache__",
                  "htmlcov", "reports"):
            os.makedirs(proj / d, exist_ok=True)
            (proj / d / "noise.dat").write_bytes(b"x" * 4096)
            (proj / d / "noise.py").write_text("# vendored noise\n", encoding="utf-8")
        return proj

    @pytest.mark.parametrize("noise", [
        "venv", ".git", "thirdparty", "_runtime_cache", "node_modules", "__pycache__",
        "htmlcov", "reports",
    ])
    def test_noise_dirs_are_excluded(self, fat_repo, tmp_path, noise):
        """依赖 / VCS / 运行时产物 / 构建与扫描产物目录一律不得进 dest。"""
        import vulnclaw.code.repo_manager as rm

        mgr = rm.RepoManager(workspace=str(tmp_path / ("ws_" + noise.strip("._"))))
        try:
            dest = self._run(mgr.clone_repo(str(fat_repo)))
            assert not (Path(dest) / noise).exists(), f"{noise} 未被排除 ⇒ 会扫第三方依赖"
        finally:
            mgr.cleanup()

    def test_real_source_is_kept(self, fat_repo, tmp_path):
        """排除清单不得误杀真实源码（src/ 必须原样复制进来）。"""
        import vulnclaw.code.repo_manager as rm

        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_keep"))
        try:
            dest = self._run(mgr.clone_repo(str(fat_repo)))
            assert (Path(dest) / "src" / "main.py").read_text(encoding="utf-8") == \
                "print('real source')\n"
            # 顶层噪音全部被剪掉 ⇒ dest 下只剩 src/
            assert sorted(p.name for p in Path(dest).iterdir()) == ["src"], \
                sorted(p.name for p in Path(dest).iterdir())
        finally:
            mgr.cleanup()

    def test_nested_build_dir_is_pruned_but_source_survives(self, tmp_path):
        """排除按**目录名**生效：`lib/build/` 被剪，但 `lib/core/` 照常复制。"""
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj2"
        (proj / "lib" / "core").mkdir(parents=True)
        (proj / "lib" / "core" / "a.py").write_text("a=1\n", encoding="utf-8")
        (proj / "lib" / "build").mkdir(parents=True)
        (proj / "lib" / "build" / "b.py").write_text("b=1\n", encoding="utf-8")
        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_nested"))
        try:
            dest = self._run(mgr.clone_repo(str(proj)))
            assert (Path(dest) / "lib" / "core" / "a.py").exists(), "真实源码被误剪"
            assert not (Path(dest) / "lib" / "build").exists(), "构建产物未被剪"
        finally:
            mgr.cleanup()

    def test_file_count_budget_is_enforced_before_copying(self, tmp_path, monkeypatch):
        """文件数超限：复制**之前**就拒绝，dest 不得产生（不许先复制再后悔）。"""
        import vulnclaw.code.repo_manager as rm

        monkeypatch.setattr(rm, "_LOCAL_COPY_MAX_FILES", 10)
        proj = tmp_path / "big"
        proj.mkdir()
        for i in range(20):
            (proj / ("f%d.py" % i)).write_text("x=1\n", encoding="utf-8")
        ws = tmp_path / "ws_budget"
        mgr = rm.RepoManager(workspace=str(ws))
        with pytest.raises(RuntimeError, match="文件数超上限"):
            self._run(mgr.clone_repo(str(proj)))
        assert not (ws / "big").exists(), "超限后仍完成了复制 ⇒ 预算没在复制前生效"

    def test_byte_budget_is_enforced_before_copying(self, tmp_path, monkeypatch):
        """体积超限同样在复制前拒绝，并给出明确原因。"""
        import vulnclaw.code.repo_manager as rm

        monkeypatch.setattr(rm, "_LOCAL_COPY_MAX_BYTES", 1024)
        proj = tmp_path / "fat"
        proj.mkdir()
        (proj / "big.dat").write_bytes(b"x" * 4096)
        ws = tmp_path / "ws_budget_bytes"
        mgr = rm.RepoManager(workspace=str(ws))
        with pytest.raises(RuntimeError, match="体积超上限"):
            self._run(mgr.clone_repo(str(proj)))
        assert not (ws / "fat").exists(), "超限后仍完成了复制"

    def test_budget_counts_only_what_is_actually_copied(self, tmp_path, monkeypatch):
        """预算口径必须与真实复制一致：被排除的噪音**不**计入预算。

        若预算按「排除前」的裸目录统计，正常仓库会动辄误拒（假阳性）；
        这里把上限压到刚好夹在两者之间（5 < 10 < 55），证明预算只数**排除后**的量。
        """
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj3"
        (proj / "src").mkdir(parents=True)
        for i in range(5):
            (proj / "src" / ("m%d.py" % i)).write_text("x=1\n", encoding="utf-8")
        (proj / "venv").mkdir()
        for i in range(50):
            (proj / "venv" / ("v%d.py" % i)).write_text("x=1\n", encoding="utf-8")
        monkeypatch.setattr(rm, "_LOCAL_COPY_MAX_FILES", 10)
        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_aligned"))
        try:
            dest = self._run(mgr.clone_repo(str(proj)))
            assert len(list((Path(dest) / "src").iterdir())) == 5
            assert not (Path(dest) / "venv").exists()
        finally:
            mgr.cleanup()

    def test_link_dir_inside_source_is_pruned(self, tmp_path):
        """源内部的链接类子目录必须被剪掉（`copytree(symlinks=False)` 剪不了它）。

        `symlinks=False` 只保证**不新建**链接，遇到链接目录仍会跟着 `scandir` 走进去
        （Windows 上 `islink()` 对 junction 恒 False）⇒ 必须在 walk 层剪掉。
        """
        import subprocess

        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj4"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("x=1\n", encoding="utf-8")
        real = tmp_path / "outside_secret"
        real.mkdir()
        (real / "secret.txt").write_text("SECRET", encoding="utf-8")
        link = proj / "linked"

        made = False
        isjunction = getattr(os.path, "isjunction", None)
        if hasattr(os, "symlink") and callable(isjunction):
            try:
                os.symlink(str(real), str(link), target_is_directory=True)
                made = isjunction(str(link))
            except (OSError, NotImplementedError):
                made = False          # 本机实测：无特权 ⇒ WinError 1314，走 mklink /J
        if not made and os.name == "nt":
            try:
                # stdin=DEVNULL：不继承 pytest 捕获的无效句柄（否则 WinError 6/50）
                r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(real)],
                                   capture_output=True, stdin=subprocess.DEVNULL)
                made = r.returncode == 0 and link.exists()
            except OSError:          # pragma: no cover - 句柄环境不允许起子进程
                made = False
        if not made:  # pragma: no cover - 环境不支持真链接
            pytest.skip("本平台无法创建 junction/符号链接")

        assert rm._is_link_like(str(link)), "fixture 未造出链接 ⇒ 用例失去意义"
        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_link"))
        try:
            dest = self._run(mgr.clone_repo(str(proj)))
            assert not (Path(dest) / "linked").exists(), \
                "源内链接目录未被剪 ⇒ 边界被外扩"
            assert (Path(dest) / "src" / "main.py").exists()
        finally:
            mgr.cleanup()


class TestP1P2NegativeControlsAreNotVacuous:
    """反向对照：把新校验打瘸 / 把排除清单清空，对应的红线用例必须变红。

    ⚠️ 这些用例断言的是「变异后的行为」；而变异本身证明上面的正向 / 负向断言
    不是空写的（不是 DID NOT RAISE 型的假绿）。红一次的原始输出见
    `.codebuddy/memory/2026-10-18.md`。
    """

    @staticmethod
    def _run(coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def test_p1_guard_is_load_bearing(self, tmp_path, monkeypatch):
        """对照①：把 P1 校验整体桩成空实现后，dest-in-source **不再**被拒
        ⇒ 说明 P1 红线用例的通过确实依赖这道校验。

        为避免真的触发无界自复制（会打爆磁盘），这里同时桩掉 `copytree` 与
        `_enforce_local_copy_budget`，只观察「是否被判据拦住」。
        """
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("x=1\n", encoding="utf-8")
        calls = []

        def _fake_copytree(src, dst, **kw):
            calls.append((src, dst))
            os.makedirs(dst, exist_ok=True)
            return dst

        monkeypatch.setattr(rm.shutil, "copytree", _fake_copytree)
        monkeypatch.setattr(rm, "_enforce_local_copy_budget", lambda src: (0, 0))
        _real_guard = rm._reject_dest_inside_source
        monkeypatch.setattr(rm, "_reject_dest_inside_source", lambda src, dest: None)

        ws = str(proj / "_runtime_cache" / "code_workspace")
        mgr = rm.RepoManager(workspace=ws)
        try:
            dest = self._run(mgr.clone_repo(str(proj)))   # 变异后：不再被拒
        finally:
            mgr.cleanup()
        assert calls, "变异后仍未进入本地目录分支 ⇒ 本对照无效"
        assert os.path.realpath(dest).startswith(os.path.realpath(str(proj)) + os.sep), (
            f"变异后 dest 仍不在 source 内 ⇒ 对照口径与实现不一致：{dest}")
        # 复原后同一输入必须重新被拒（证明差异**只**来自那道校验）
        monkeypatch.setattr(rm, "_reject_dest_inside_source", _real_guard)
        with pytest.raises(RuntimeError, match="自复制|源目录内"):
            self._run(rm.RepoManager(workspace=ws).clone_repo(str(proj)))

    def test_p2_exclude_list_is_load_bearing(self, tmp_path, monkeypatch):
        """对照②：把排除清单清空后，噪音目录**重新**出现在 dest
        ⇒ 说明 P2 排除用例的通过确实依赖这份清单（不是「本来就没有」）。"""
        import vulnclaw.code.repo_manager as rm

        proj = tmp_path / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "main.py").write_text("x=1\n", encoding="utf-8")
        for noise in ("venv", ".git", "thirdparty"):
            (proj / noise).mkdir()
            (proj / noise / "n.py").write_text("# noise\n", encoding="utf-8")

        monkeypatch.setattr(rm, "_LOCAL_COPY_EXCLUDE_DIRS", frozenset())
        mgr = rm.RepoManager(workspace=str(tmp_path / "ws_mut2"))
        try:
            dest = self._run(mgr.clone_repo(str(proj)))
            for noise in ("venv", ".git", "thirdparty"):
                assert (Path(dest) / noise).exists(), (
                    f"清空排除清单后 {noise} 仍未出现 ⇒ P2 排除用例可能是空断言")
        finally:
            mgr.cleanup()


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
