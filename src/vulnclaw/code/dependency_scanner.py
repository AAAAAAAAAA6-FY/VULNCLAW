# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 2 模块 5：依赖扫描器。

扫描项目的依赖文件（requirements.txt / package.json / pom.xml 等），
检查已知漏洞（CVE）。
"""
import asyncio
import json
import os
from typing import List, Dict

from vulnclaw.core.logger import logger
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout
from vulnclaw.core.vulnspec.loader import canonical_severity


# --- Supported dependency file patterns ---
DEPENDENCY_FILES = {
    # Previously, there was no pyproject.toml in the whitelist ⇒ Any project declaring dependencies only with pyproject
    # ⇒ Dependency CVE scanning structurally fails, and logs only print debug (default not visible).
    "python": [
        "requirements.txt", "pyproject.toml", "uv.lock", "Pipfile",
        "Pipfile.lock", "poetry.lock", "setup.py",
    ],
    "nodejs": ["package.json", "package-lock.json", "yarn.lock"],
    "java": ["pom.xml", "build.gradle", "build.gradle.kts"],
    "go": ["go.mod", "go.sum"],
    "ruby": ["Gemfile", "Gemfile.lock"],
}


class DependencyScanner:
    """依赖漏洞扫描器。"""

    def __init__(self, timeout: int = 0):
        """初始化依赖扫描器。

        Args:
            timeout: 扫描超时时间（秒）。**0 = 读配置**
                （`DEPENDENCY_SCAN_TIMEOUT_S`，默认 300）。

        2026-10-06：原先硬编码 120s。实测pip-audit 对 43 个已知漏洞
        的查询**超过 120s** ⇒ 触发 `asyncio.TimeoutError`
        ⇒ 被 `_run_tool` 吞成 `return []`
        ⇒ 报告上显示「依赖 CVE: 0」，与"扫过没发现"**完全无法区分**
        （又一处✅ 型静默失能）。
        """
        if not timeout:
            # ⚠️ Must access with **explicit properties**, do not use getattr as a fallback ——
            # The project guard test_no_new_getattr_settings_fallback explicitly states:
            # This guard caught the violation here in the first run of this round (2026-10-06).
            from vulnclaw.core.settings import settings

            timeout = int(settings.dependency_scan_timeout_s or 300)
        self.timeout = timeout

    async def audit_dependencies(self, path: str) -> List[Dict]:
        """扫描项目依赖中的已知漏洞。

        流程：
        1. 检测项目语言和依赖文件
        2. 调用对应工具（pip-audit / npm audit / dependency-check）
        3. 标准化结果

        Args:
            path: 项目根目录路径。

        Returns:
            标准化漏洞列表：
            [{
                "id": "CVE-2024-12345",
                "engine": "dependency",
                "package": "requests",
                "installed_version": "2.20.0",
                "fixed_version": "2.31.0",
                "severity": "High",
                "confidence": "HIGH",
                "cwe": "CWE-89",
                "description": "SQL injection in requests...",
                "ecosystem": "pip"
            }]
        """
        logger.info(f"📦 [DependencyScanner] 扫描依赖: {path}")

        # 1. Detect dependency files
        dep_files = self._detect_dependency_files(path)
        if not dep_files:
            logger.info("ℹ️ [DependencyScanner] 未找到依赖文件，跳过")
            return []

        all_findings: List[Dict] = []
        for language, files in dep_files.items():
            if language == "python":
                findings = await self._scan_python(path, files)
            elif language == "nodejs":
                findings = await self._scan_nodejs(path, files)
            elif language == "java":
                findings = await self._scan_java(path, files)
            elif language == "go":
                findings = await self._scan_go(path, files)
            else:
                logger.debug(f"   [DependencyScanner] {language} 暂不支持自动扫描")
                continue
            all_findings.extend(findings)

        logger.info(f"✅ [DependencyScanner] 扫描完成: {len(all_findings)} 个漏洞")
        return all_findings

    def _detect_dependency_files(self, path: str) -> Dict[str, List[str]]:
        """检测项目中的依赖文件。"""
        detected: Dict[str, List[str]] = {}
        for language, patterns in DEPENDENCY_FILES.items():
            found = []
            for pattern in patterns:
                full = os.path.join(path, pattern)
                if os.path.exists(full):
                    found.append(full)
            if found:
                detected[language] = found
                logger.debug(f"   [DependencyScanner] 检测到 {language}: {found}")
        return detected

    async def _scan_python(self, path: str, files: List[str]) -> List[Dict]:
        """使用 pip-audit 扫描 Python 依赖。"""
        pip_audit = get_tool_path("pip-audit")
        if not pip_audit:
            # ⇒ Only 'Dependency CVE: 0' is displayed in the report, indistinguishable from 'scanned but not found'.
            logger.warning(
                "⚠️ [DependencyScanner] pip-audit 不可用 ⇒ "
                "**Python 依赖 CVE 扫描未执行**（不是「无漏洞」）。"
                "修复：pip install pip-audit（进项目 venv）或 "
                "python scan.py setup --download-thirdparty"
            )
            return []

        req = next((f for f in files if f.endswith("requirements.txt")), None)
        locked = next(
            (f for f in files
             if f.endswith(("pyproject.toml", "uv.lock", "poetry.lock",
                            "Pipfile.lock"))),
            None,
        )
        if req:
            # ⚠️ 2026-10-06: Must use **absolute paths**.
            #   `invalid requirements input: requirements.txt`
            # ⇒ returncode=1 and empty stdout ⇒ Considered as 'failed' and swallowed as [].
            req_abs = req if os.path.isabs(req) else os.path.join(path, req)
            cmd = [pip_audit, "-r", req_abs, "-f", "json"]
        elif locked:
            # Export direct dependencies to requirements and scan them —— otherwise 'only pyproject'
            cmd = [pip_audit, "--locked", path, "-f", "json"]
            fallback = self._export_pyproject_requirements(path)
            if fallback:
                logger.info(
                    f"   [DependencyScanner] 无 lock 文件，回退到导出 "
                    f"pyproject 直接依赖（{len(fallback)} 条）"
                )
                cmd = [pip_audit, "-r", fallback, "-f", "json"]
        else:
            logger.debug(
                "   [DependencyScanner] Python: 无 requirements.txt / "
                "pyproject.toml / lock 文件，跳过"
            )
            return []
        return await self._run_tool(cmd, "pip-audit", self._normalize_pip_audit)

    def _export_pyproject_requirements(self, path: str) -> str:
        """把 pyproject.toml 的**直接依赖**导出成 requirements.txt，返回临时文件路径。

        用途：`pip-audit --locked` 要求目录里有 lock 文件，而
        「只有 pyproject、无 lock」是现代 Python 项目的主流形态
        （本项目自己就是这样）⇒ 不做这一步则恒为 0 条且无解释。

        局限（诚实标注）：只导出 `[project].dependencies` 的**直接依赖**，
        不解析传递依赖、不含 extras、不做版本解析 ——
        目的是「至少扫直接依赖」，不是完整的依赖树审计。
        """
        import tempfile
        import tomllib

        src = os.path.join(path, "pyproject.toml")
        if not os.path.isfile(src):
            return ""
        try:
            data = tomllib.loads(open(src, "r", encoding="utf-8").read())
        except Exception as exc:  # noqa: BLE001 - Configuration exceptions should not interrupt the main process
            logger.warning(
                f"⚠️ [DependencyScanner] 解析 pyproject.toml 失败: {exc}"
            )
            return ""
        deps = ((data.get("project") or {}).get("dependencies")) or []
        if not deps:
            return ""
        fd, out = tempfile.mkstemp(suffix=".txt", prefix="pyproject_deps_")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for d in deps:
                line = str(d).split(";")[0].strip()
                if line:
                    fh.write(line + "\n")
        return out

    async def _scan_nodejs(self, path: str, files: List[str]) -> List[Dict]:
        """使用 npm audit 扫描 Node.js 依赖。"""
        npm = get_tool_path("npm") or "npm"
        cmd = [npm, "audit", "--json"]
        return await self._run_tool(cmd, "npm-audit", self._normalize_npm_audit, cwd=path)

    async def _scan_java(self, path: str, files: List[str]) -> List[Dict]:
        """使用 dependency-check 扫描 Java 依赖。"""
        dep_check = get_tool_path("dependency-check") or "dependency-check"
        cmd = [dep_check, "--project", "scan", "--scan", path, "--format", "JSON", "--out", "-"]
        return await self._run_tool(cmd, "dependency-check", self._normalize_dep_check)

    async def _scan_go(self, path: str, files: List[str]) -> List[Dict]:
        """使用 govulncheck 扫描 Go 依赖。"""
        govuln = get_tool_path("govulncheck") or "govulncheck"
        cmd = [govuln, "-json", "./..."]
        return await self._run_tool(cmd, "govulncheck", self._normalize_govulncheck, cwd=path)

    async def _run_tool(
        self,
        cmd: List[str],
        tool_name: str,
        normalizer: callable,
        cwd: str = None,
    ) -> List[Dict]:
        """执行扫描工具并标准化结果。"""
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd,
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )

            if process.returncode != 0 and not stdout:
                logger.warning(
                    f"⚠️ [DependencyScanner] {tool_name} 失败 (exit={process.returncode}): "
                    f"{stderr.decode().strip()[:200]}"
                )
                return []

            raw_output = stdout.decode().strip()
            if not raw_output:
                return []

            try:
                raw_json = json.loads(raw_output)
            except json.JSONDecodeError:
                logger.warning(f"⚠️ [DependencyScanner] {tool_name} 输出非 JSON")
                return []

            return normalizer(raw_json)

        except asyncio.TimeoutError:
            # 2026-10-04: Do not kill child processes on wait_for timeout ⇒ pip-audit / npm audit continues in the background
            # Parse the entire dependency tree (orphaned processes); cancel path (timebox / Ctrl+C) similarly,
            await kill_subprocess_on_timeout(process)
            logger.warning(f"⚠️ [DependencyScanner] {tool_name} 超时 ({self.timeout}s)")
            return []
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except FileNotFoundError:
            logger.warning(f"⚠️ [DependencyScanner] {tool_name} 未安装，跳过")
            return []

    def _normalize_pip_audit(self, raw: Dict) -> List[Dict]:
        """标准化 pip-audit 输出。"""
        findings: List[Dict] = []
        for dep in raw.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                findings.append({
                    "id": vuln.get("id", "unknown"),
                    "engine": "dependency",
                    "package": dep.get("name", ""),
                    "installed_version": dep.get("version", ""),
                    "fixed_version": ", ".join(vuln.get("fix_versions", [])),
                    "severity": self._map_severity(vuln.get("severity", "")),
                    "confidence": "HIGH",
                    "cwe": ", ".join(vuln.get("cwe_ids", [])),
                    "description": vuln.get("description", "")[:300],
                    "ecosystem": "pip",
                })
        return findings

    def _normalize_npm_audit(self, raw: Dict) -> List[Dict]:
        """标准化 npm audit 输出。"""
        findings: List[Dict] = []
        for vuln_id, vuln in raw.get("vulnerabilities", {}).items():
            findings.append({
                "id": vuln_id,
                "engine": "dependency",
                "package": vuln.get("name", ""),
                "installed_version": vuln.get("range", ""),
                "fixed_version": vuln.get("fixAvailable", {}).get("version", "") if isinstance(vuln.get("fixAvailable"), dict) else "",
                "severity": canonical_severity(vuln.get("severity", "info")),
                "confidence": "HIGH",
                "cwe": "",
                "description": f"npm vulnerability: {vuln_id}",
                "ecosystem": "npm",
            })
        return findings

    def _normalize_dep_check(self, raw: Dict) -> List[Dict]:
        """标准化 dependency-check 输出。"""
        findings: List[Dict] = []
        for dep in raw.get("dependencies", []):
            for vuln in dep.get("vulnerabilities", []):
                findings.append({
                    "id": vuln.get("cve", "unknown"),
                    "engine": "dependency",
                    "package": dep.get("fileName", ""),
                    "installed_version": dep.get("version", ""),
                    "fixed_version": vuln.get("fixedVersion", ""),
                    "severity": canonical_severity(vuln.get("severity", "INFO")),
                    "confidence": "HIGH",
                    "cwe": vuln.get("cwe", ""),
                    "description": vuln.get("description", "")[:300],
                    "ecosystem": "maven",
                })
        return findings

    def _normalize_govulncheck(self, raw: Dict) -> List[Dict]:
        """标准化 govulncheck 输出。"""
        findings: List[Dict] = []
        for vuln in raw.get("vulns", []):
            findings.append({
                "id": vuln.get("id", "unknown"),
                "engine": "dependency",
                "package": vuln.get("module", ""),
                "installed_version": vuln.get("version", ""),
                "fixed_version": vuln.get("fixed", ""),
                "severity": "High" if vuln.get("fixed") else "Medium",
                "confidence": "HIGH",
                "cwe": "",
                "description": vuln.get("details", "")[:300],
                "ecosystem": "go",
            })
        return findings

    def _map_severity(self, severity: str) -> str:
        """映射严重度（粗化三档，输出 Title 存储约定）。

        2026-11-02 severity 收口：识别口径委托 vulnspec.loader.canonical_severity
        （任务指定唯一入口，先于 interop 别名域命中）；粗化语义有意保留
        （critical/high 同档），未知值兜底 Low（原行为不变）。
        """
        from vulnclaw.core.vulnspec.loader import canonical_severity

        n = canonical_severity(severity)
        if n in ("Critical", "High"):
            return "High"
        if n == "Medium":
            return "Medium"
        return "Low"
