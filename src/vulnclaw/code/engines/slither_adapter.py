# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Slither Solidity 静态分析适配器。

只使用本地已有的 solc-select 编译器，不在扫描路径安装或下载 solc。Slither 的
returncode 语义不同于常规 CLI：有发现和零发现都可能返回 -1，因此扫描成功与否只看
JSON 顶层的 ``success``；returncode 仅用于补充诊断工具崩溃。
"""
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


class SlitherAdapter:
    """Slither Solidity 静态分析适配器。"""

    _SEVERITY_MAP = {
        "HIGH": "ERROR",
        "MEDIUM": "WARNING",
        "LOW": "WARNING",
        "INFORMATIONAL": "INFO",
        "INFO": "INFO",
    }
    _CONFIDENCE_MAP = {
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
    }
    _PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+([^;]+);", re.IGNORECASE)
    _VERSION_RE = re.compile(
        r"(\^|~|>=|<=|>|<|=)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?"
    )

    def __init__(self, config: str = "auto", timeout: int = 300):
        self.config = config
        self.timeout = timeout

    async def scan(self, path: str, solc_version: str = None) -> List[Dict]:
        """执行 Slither 扫描并返回 13 字段标准化结果。

        ``solc_version`` 可显式指定版本，但仍只允许使用 solc-select 已安装版本；缺失时
        抛出带 ``SKIPPED`` 原因的 ``RuntimeError``，绝不自动下载。
        """
        if not settings.enable_sast:
            logger.info("  [~] SAST 已关闭（ENABLE_SAST=0），跳过 Slither 扫描")
            return []

        target = os.path.abspath(os.fspath(path))
        solidity_files = self._discover_solidity_files(target)
        if not solidity_files:
            message = (
                f"Slither SKIPPED：目标下扫描了 0 个 Solidity 文件，结果不可信，"
                f"不是『无漏洞』（目标：{target}）"
            )
            logger.warning(f"⚠️ [Slither] {message}")
            raise RuntimeError(message)

        python = self._get_python_entry()
        solc = get_tool_path("solc")
        if not solc:
            raise RuntimeError(
                "Slither SKIPPED：solc-select 入口不可用；不会在扫描中自动下载 solc"
            )

        requested = solc_version or (self.config if self.config != "auto" else None)
        selected, pragmas = self._select_solc_version(solidity_files, requested)
        if not selected:
            installed = self._installed_solc_versions()
            pragma_text = ", ".join(sorted(set(pragmas))) if pragmas else "未声明 pragma"
            message = (
                f"Slither SKIPPED：本地没有匹配 Solidity pragma 的 solc 版本；"
                f"pragma={pragma_text}，已安装={installed or '无'}。"
                "为保持离线回归，本适配器绝不自动下载 solc"
            )
            logger.warning(f"⚠️ [Slither] {message}")
            raise RuntimeError(message)

        cmd = [
            python,
            "-m",
            "slither",
            target,
            "--solc",
            solc,
            "--compile-force-framework",
            "solc",
            "--json",
            "-",
        ]
        env = os.environ.copy()
        env["SOLC_VERSION"] = selected
        logger.info(
            f"🔍 [Slither] 开始 Solidity 扫描: {target} "
            f"(solc={selected}, files={len(solidity_files)})"
        )

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )
            text = (stdout or b"").decode("utf-8", "replace").strip()
            err = (stderr or b"").decode("utf-8", "replace").strip()

            if not text:
                crash = "（工具崩溃，rc=1）" if process.returncode == 1 else ""
                message = (
                    f"Slither 执行失败{crash}：stdout 没有 JSON；"
                    f"rc={process.returncode}，stderr={err[:300]}"
                )
                logger.warning(f"⚠️ [Slither] {message}")
                raise RuntimeError(message)

            try:
                raw = json.loads(text)
            except (TypeError, ValueError) as exc:
                message = (
                    f"Slither 执行失败：stdout 不是合法 JSON（rc={process.returncode}）：{exc}；"
                    f"stderr={err[:200]}"
                )
                logger.warning(f"⚠️ [Slither] {message}")
                raise RuntimeError(message) from exc
            if not isinstance(raw, dict):
                raise RuntimeError("Slither 执行失败：JSON 顶层不是对象")

            success = raw.get("success") is True
            raw_error = str(raw.get("error") or "").strip()
            if not success or raw_error:
                detail = raw_error or err or "JSON success=false（无进一步错误信息）"
                if self._looks_like_version_mismatch(detail):
                    message = (
                        f"Slither SKIPPED：solc {selected} 与合约 pragma 不匹配："
                        f"{detail[:400]}"
                    )
                else:
                    message = f"Slither 编译/分析失败：{detail[:400]}"
                logger.warning(
                    f"⚠️ [Slither] {message}（rc={process.returncode}；"
                    "成功判据取 JSON success，不以 rc==0 判定）"
                )
                raise RuntimeError(message)

            findings = self._normalize(raw)
            logger.info(
                f"✅ [Slither] 扫描完成: {len(findings)} 个发现"
                f"（已分析 {len(solidity_files)} 个 Solidity 文件，rc={process.returncode}，"
                "JSON success=true）"
            )
            return findings

        except asyncio.TimeoutError:
            logger.error(f"❌ [Slither] 扫描超时 ({self.timeout}s)")
            await kill_subprocess_on_timeout(process)
            raise
        except asyncio.CancelledError:
            await kill_subprocess_on_timeout(process)
            raise
        except FileNotFoundError as exc:
            raise RuntimeError(
                "slither/venv Python 入口不可用，请在项目 venv 安装 slither-analyzer"
            ) from exc

    def _get_python_entry(self) -> str:
        """返回当前项目 venv 的 Python；Slither 必须通过 ``python -m slither`` 启动。"""
        if not get_tool_path("slither"):
            raise RuntimeError(
                "slither 入口不可用，请在项目 venv 安装 slither-analyzer"
            )
        python = get_tool_path("python") or sys.executable
        if not python or not os.path.isfile(python):
            raise RuntimeError("项目 venv Python 入口不可用，无法执行 python -m slither")
        return python

    @staticmethod
    def _discover_solidity_files(path: str) -> List[str]:
        target = Path(path)
        if target.is_file():
            return [str(target)] if target.suffix.lower() == ".sol" else []
        if not target.is_dir():
            return []
        try:
            return [str(p) for p in target.rglob("*.sol") if p.is_file()]
        except OSError:
            return []

    @staticmethod
    def _installed_solc_versions() -> List[str]:
        """读取 solc-select 本地清单；此函数不访问网络。"""
        try:
            from solc_select.solc_select import installed_versions
            versions = list(installed_versions())
        except (ImportError, OSError):
            return []
        return sorted(
            (v for v in versions if SlitherAdapter._version_tuple(v) is not None),
            key=lambda v: SlitherAdapter._version_tuple(v),
        )

    def _select_solc_version(
        self, files: List[str], requested: Optional[str] = None
    ) -> Tuple[Optional[str], List[str]]:
        pragmas: List[str] = []
        for filename in files:
            try:
                text = Path(filename).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            pragmas.extend(m.group(1).strip() for m in self._PRAGMA_RE.finditer(text))

        installed = self._installed_solc_versions()
        if requested:
            requested = str(requested).strip().lstrip("v")
            candidates = [requested] if requested in installed else []
        else:
            candidates = list(reversed(installed))

        for candidate in candidates:
            version = self._version_tuple(candidate)
            if version is not None and all(
                self._constraint_matches(version, constraint) for constraint in pragmas
            ):
                return candidate, pragmas
        return None, pragmas

    @classmethod
    def _constraint_matches(cls, version: Tuple[int, int, int], constraint: str) -> bool:
        """判断一个 solc 版本是否满足常见 Solidity pragma（含 ``||``）。"""
        alternatives = [part.strip() for part in str(constraint).split("||") if part.strip()]
        if not alternatives:
            return True
        return any(cls._constraint_branch_matches(version, part) for part in alternatives)

    @classmethod
    def _constraint_branch_matches(cls, version: Tuple[int, int, int], branch: str) -> bool:
        matches = list(cls._VERSION_RE.finditer(branch.replace(",", " ")))
        if not matches:
            return False
        for match in matches:
            op = match.group(1) or "="
            parts = [int(match.group(2)), int(match.group(3) or 0), int(match.group(4) or 0)]
            wanted = tuple(parts)
            if op == "^":
                if wanted[0] > 0:
                    upper = (wanted[0] + 1, 0, 0)
                elif wanted[1] > 0:
                    upper = (0, wanted[1] + 1, 0)
                else:
                    upper = (0, 0, wanted[2] + 1)
                ok = wanted <= version < upper
            elif op == "~":
                upper = (wanted[0], wanted[1] + 1, 0)
                ok = wanted <= version < upper
            elif op == ">=":
                ok = version >= wanted
            elif op == "<=":
                ok = version <= wanted
            elif op == ">":
                ok = version > wanted
            elif op == "<":
                ok = version < wanted
            else:
                ok = version == wanted
            if not ok:
                return False
        return True

    @staticmethod
    def _version_tuple(value: str) -> Optional[Tuple[int, int, int]]:
        match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(value).strip())
        if not match:
            return None
        return tuple(int(match.group(i)) for i in range(1, 4))

    @staticmethod
    def _looks_like_version_mismatch(message: str) -> bool:
        text = str(message).lower()
        markers = (
            "requires different compiler version",
            "pragma solidity",
            "compiler version",
            "version mismatch",
            "solc version",
        )
        return any(marker in text for marker in markers)

    def _normalize(self, raw: Dict) -> List[Dict]:
        """将 Slither JSON 转为与 Semgrep/CodeQL/Trivy 相同的 13 字段格式。"""
        findings: List[Dict] = []
        results = raw.get("results") or {}
        if not isinstance(results, dict):
            return findings
        for detector in (results.get("detectors") or []):
            if not isinstance(detector, dict):
                continue
            location = self._first_project_location(detector.get("elements") or [])
            if location is None:
                continue

            check = str(detector.get("check") or "unknown")
            lines = location.get("lines") or []
            line_numbers = []
            for line in lines if isinstance(lines, list) else []:
                try:
                    line_numbers.append(int(line))
                except (TypeError, ValueError):
                    continue
            start_line = min(line_numbers) if line_numbers else 0
            end_line = max(line_numbers) if line_numbers else start_line
            filename = (
                location.get("filename_relative")
                or location.get("filename_absolute")
                or ""
            )
            impact = str(detector.get("impact") or "INFORMATIONAL").upper()
            confidence = str(detector.get("confidence") or "LOW").upper()
            snippet = str(location.get("content") or "").strip()[:500]
            findings.append({
                "id": f"slither:{check}",
                "engine": "slither",
                "rule_id": check,
                "severity": self._map_severity(impact),
                "confidence": self._map_confidence(confidence),
                "file": str(filename),
                "line": start_line,
                "column": self._safe_int(location.get("starting_column")),
                "end_line": end_line,
                "message": str(detector.get("description") or "").strip(),
                "code_snippet": snippet,
                "cwe": "",
                "owasp": "",
            })
        return findings

    @staticmethod
    def _first_project_location(elements: List[Dict]) -> Optional[Dict]:
        for element in elements:
            if not isinstance(element, dict):
                continue
            mapping = element.get("source_mapping") or {}
            if not isinstance(mapping, dict) or mapping.get("is_dependency") is True:
                continue
            return mapping
        return None

    def _map_severity(self, impact: str) -> str:
        return self._SEVERITY_MAP.get(str(impact).upper(), "INFO")

    def _map_confidence(self, confidence: str) -> str:
        return self._CONFIDENCE_MAP.get(str(confidence).upper(), "LOW")

    @staticmethod
    def _safe_int(value) -> int:
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0
