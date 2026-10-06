# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 2 模块 2：Semgrep 适配器。

调用 semgrep CLI 对指定路径进行代码扫描，返回标准化 JSON。
标准化格式与 codeql_adapter 保持一致。
"""
import asyncio
import json
import os
from typing import List, Dict

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


# --- 标准化漏洞数据模型 ---
# {
#     "id": "semgrep:python:sql-injection",
#     "engine": "semgrep",
#     "rule_id": "python.django.security.injection.sql.sql-injection",
#     "severity": "ERROR",          # ERROR / WARNING / INFO
#     "confidence": "HIGH",          # HIGH / MEDIUM / LOW
#     "file": "app/views.py",
#     "line": 42,
#     "column": 10,
#     "end_line": 45,
#     "message": "Possible SQL injection via string concatenation",
#     "code_snippet": "cursor.execute('SELECT * FROM users WHERE id=' + user_id)",
#     "cwe": "CWE-89",
#     "owasp": "A03:2021-Injection"
# }


class SemgrepAdapter:
    """Semgrep 代码扫描适配器。"""

    def __init__(self, config: str = "auto", timeout: int = 300):
        """初始化 Semgrep 适配器。

        Args:
            config: Semgrep 规则集，auto 表示自动选择。可指定 "p/python" / "p/java" 等。
            timeout: 扫描超时时间（秒）。
        """
        self.config = config
        self.timeout = timeout
        self._semgrep_path = None

    def _get_semgrep_path(self) -> str:
        """获取 semgrep 可执行文件路径。"""
        if self._semgrep_path:
            return self._semgrep_path
        path = get_tool_path("semgrep") or "semgrep"
        self._semgrep_path = path
        return path

    async def scan(self, path: str, rules: str = None) -> List[Dict]:
        """执行 Semgrep 扫描。

        Args:
            path: 要扫描的代码目录路径。
            rules: 自定义规则集（覆盖 config），如 "p/python" / "p/owasp-top-ten"。

        Returns:
            标准化漏洞列表。

        Raises:
            RuntimeError: semgrep 未安装或扫描失败。
            asyncio.TimeoutError: 扫描超时。
        """
        if not settings.enable_sast:
            logger.info("  [~] SAST 已关闭（ENABLE_SAST=0），跳过 Semgrep 扫描")
            return []
        semgrep = self._get_semgrep_path()
        rule_set = rules or self.config
        output_file = os.path.join(path, ".semgrep_results.json")

        # 2026-10-06 P0 修复：**必须**加 --no-git-ignore。
        #
        # 缺陷：原命令缺此flag ⇒ semgrep 默认只扫「git 跟踪的文件」。
        # 而本项目 `RepoManager.clone_repo` 的默认落点是
        #   `_runtime_cache/code_workspace/`（repo_manager.py:137）
        # 正好被 `.gitignore` 第2 行 `_runtime_cache/` **整目录覆盖**。
        # 两条主链路都受影响，且是**恒为 0**，不是"有时漏"：
        #   dag/executor.py:713-724  clone_repo → SemgrepAdapter().scan(repo_path)
        #   runners/code_audit_runner.py:190/238  同上
        # semgrep 自己的stderr 会说：
        #   "Scan was limited to files tracked by git" / "Targets scanned: 0"
        # 而本适配器随后打的是「✅ 扫描完成: 0 个发现」
        # ⇒ **看起来扫过了、实则全漏**，比打 ⚠️ 的静默失能危险一个量级。
        #
        # 另：不给 --no-git-ignore 时，目标若恰在 git 仓库内，
        # 被 .gitignore 忽略的 vendored 依赖（vendor/ node_modules/）
        # 也会一并漏掉。
        cmd = [semgrep, "scan", "--json", "--output", output_file,
               "--no-git-ignore"]
        if rule_set and rule_set != "auto":
            cmd.extend(["--config", rule_set])
        cmd.append(path)

        logger.info(f"🔍 [Semgrep] 开始扫描: {path} (rules={rule_set})")

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )

            if process.returncode != 0:
                err = stderr.decode().strip()
                logger.warning(f"⚠️ [Semgrep] 扫描退出码={process.returncode}: {err[:200]}")
                # semgrep 非零退出码也可能有结果

            # 读取 JSON 结果
            if os.path.exists(output_file):
                raw = json.loads(open(output_file, "r", encoding="utf-8").read())
                findings = self._normalize(raw)

                # 2026-10-06 P0 修复配套：**禁止「扫了 0 个文件」也打 ✅**。
                # 「✅ 完成: 0 个发现」是自相矛盾的组合—— 读者无法区分
                #   (a) 真的扫了 N 个文件、确实没发现问题（正常）
                #   (b) 一个文件都没扫（目标被 gitignore / 路径写错 / 规则不适用）
                # 而 (b) 是 P0 缺陷的表征。semgrep 的 `paths.scanned` 给了判据。
                scanned = len(raw.get("paths", {}).get("scanned", []) or [])
                skipped = len(raw.get("paths", {}).get("skipped", []) or [])
                errs = raw.get("errors") or []
                if scanned == 0 and not findings:
                    logger.warning(
                        f"⚠️ [Semgrep] **扫描了 0 个文件**（skipped={skipped}, "
                        f"errors={len(errs)}）⇒ 结果不可信，不是「无漏洞」。\n"
                        f"   目标：{path}\n"
                        f"   常见原因：① 目标在 .gitignore 内且未加 --no-git-ignore"
                        f"（本适配器已加，若仍为 0 请确认 semgrep 版本支持）"
                        f" ② 路径不存在/为空 ③ 规则集不匹配该语言"
                        f" ④ 目录内全是二进制/生成代码"
                    )
                elif errs:
                    # 有文件被扫但同时有错误：结果**部分可信**，必须让人知道
                    logger.warning(
                        f"⚠️ [Semgrep] 扫描完成但有 {len(errs)} 个文件报错"
                        f"（scanned={scanned}, skipped={skipped}）⇒ 结果可能不完整"
                    )
                else:
                    logger.info(
                        f"✅ [Semgrep] 扫描完成: {len(findings)} 个发现"
                        f"（已扫 {scanned} 个文件）"
                    )
                return findings
            else:
                logger.warning("⚠️ [Semgrep] 结果文件不存在")
                return []

        except asyncio.TimeoutError:
            logger.error(f"❌ [Semgrep] 扫描超时 ({self.timeout}s)")
            # 2026-10-03：wait_for 超时**不会**杀子进程 ⇒ 进程继续跑并持有
            # output_file 句柄 ⇒ 下面 finally 的 os.unlink 在 Windows 上必然
            # WinError 32，且该 PermissionError 会在 finally 中**替换掉**本该
            # 抛给调用方的 TimeoutError，把真实原因掩盖成"权限错误"。
            await kill_subprocess_on_timeout(process)
            raise
        except asyncio.CancelledError:
            # 2026-10-04：取消路径（阶段 timebox / Ctrl+C）——TimeoutError 之外，
            # CancelledError 也要杀：否则 semgrep 继续跑并占住 output_file 句柄，
            # 下面 finally 的 os.unlink 在 Windows 上必然 WinError 32。裸 raise 保语义。
            await kill_subprocess_on_timeout(process)
            raise
        except FileNotFoundError:
            raise RuntimeError("semgrep 未安装，请运行 pip install semgrep")
        finally:
            # 清理临时文件。**清理失败只告警、不上抛**：否则会覆盖掉真正的异常类型。
            if os.path.exists(output_file):
                try:
                    os.unlink(output_file)
                except OSError as exc:
                    logger.warning(
                        f"⚠️ [Semgrep] 临时结果文件删除失败（可能有残留进程占用）: "
                        f"{output_file}（{exc}）"
                    )

    def _normalize(self, raw: Dict) -> List[Dict]:
        """将 Semgrep 原始 JSON 转为标准化漏洞格式。"""
        findings: List[Dict] = []
        for result in raw.get("results", []):
            check_id = result.get("check_id", "unknown")
            severity = result.get("extra", {}).get("severity", "INFO").upper()
            message = result.get("extra", {}).get("message", "")
            lines = result.get("extra", {}).get("lines", "")
            metadata = result.get("extra", {}).get("metadata", {})

            findings.append({
                "id": f"semgrep:{check_id}",
                "engine": "semgrep",
                "rule_id": check_id,
                "severity": severity,
                "confidence": self._map_confidence(severity),
                "file": result.get("path", ""),
                "line": result.get("start", {}).get("line", 0),
                "column": result.get("start", {}).get("col", 0),
                "end_line": result.get("end", {}).get("line", 0),
                "message": message,
                "code_snippet": lines.strip()[:500] if lines else "",
                "cwe": self._extract_cwe(metadata),
                "owasp": metadata.get("owasp", ""),
            })
        return findings

    def _map_confidence(self, severity: str) -> str:
        """Semgrep severity → 标准化 confidence。"""
        return {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(severity, "LOW")

    def _extract_cwe(self, metadata: Dict) -> str:
        """从 metadata 中提取 CWE。"""
        cwe = metadata.get("cwe", metadata.get("CWE", ""))
        if isinstance(cwe, list) and cwe:
            return cwe[0]
        return str(cwe) if cwe else ""
