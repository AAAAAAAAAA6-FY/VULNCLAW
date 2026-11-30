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
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


# ============================================================
# ============================================================
#
#   Fatal error: exception Failure: ca_certs_iter_on_anchors:
#   CertOpenSystemStore returned NULL
#
#   `CertOpenSystemStore`（= `CertOpenStore(CERT_STORE_PROV_SYSTEM, ROOT)`）。
#
# This type of failure is **completely different** in semantics from 'scanned 0 files, actually didn't find any':
# Adapters must distinguish between the two, never let degradation pretend to be '0 findings = success' ——
DEGRADATION_CERT_STORE = "cert_store_unavailable"
DEGRADATION_TOOL_CRASHED = "tool_crashed"
DEGRADATION_NO_OUTPUT = "no_output_file"
DEGRADATION_TOOL_MISSING = "tool_missing"

CERT_STORE_SIGNATURES = (
    "CertOpenSystemStore returned NULL",
    "ca_certs_iter_on_anchors",
)

#: Readable reasons for each degradation type (for logs/callers/tests direct reference, avoid repetition distortion).
_DEGRADATION_REASONS: Dict[str, str] = {
    DEGRADATION_CERT_STORE: (
        "semgrep 运行时的 OCaml/conduit 栈在启动期以读写意图打开系统证书库被拒"
        "（Windows 遗留 API CertOpenSystemStore → ACCESS_DENIED），"
        "进程在参数解析前即崩溃 ⇒ 扫描**从未执行**，结果不可信"
    ),
    DEGRADATION_TOOL_CRASHED: "semgrep 非零退出 ⇒ 扫描未正常完成，结果不可信",
    DEGRADATION_NO_OUTPUT: (
        "semgrep 未生成 --output 结果文件 ⇒ 无从判断扫描是否覆盖目标，结果不可信"
    ),
    DEGRADATION_TOOL_MISSING: "semgrep 可执行文件不存在",
}


def classify_semgrep_failure(returncode: int, err: str) -> str:
    """把 semgrep 非零退出的 stderr 归类成**可区分**的降级类型。

    只有命中证书库特征串才归为 `cert_store_unavailable`，其余一律
    `tool_crashed`。**分类只看原始 stderr**，不做"看起来像"的推断。
    """
    if any(sig in (err or "") for sig in CERT_STORE_SIGNATURES):
        return DEGRADATION_CERT_STORE
    return DEGRADATION_TOOL_CRASHED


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
        #: Callers **must not** consider it 'no vulnerabilities'. See `_mark_degradation` for the structure.
        self.last_degradation: Optional[Dict] = None

    def _mark_degradation(
        self, kind: str, error: str = "", returncode: Optional[int] = None
    ) -> Dict:
        """记录一次**带类型**的降级，返回该记录（日志/调用方/测试复用）。"""
        self.last_degradation = {
            "kind": kind,
            "engine": "semgrep",
            "returncode": returncode,
            "error": (error or "").strip()[:500],
            "raw_error": (error or "").strip(),
            "reason": _DEGRADATION_REASONS.get(kind, ""),
        }
        return self.last_degradation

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
        # Reset degradation status on each scan: do not inherit the previous judgment (otherwise readers will confuse historical degradation
        self.last_degradation = None
        semgrep = self._get_semgrep_path()
        rule_set = rules or self.config
        output_file = os.path.join(path, ".semgrep_results.json")

        # 2026-10-06 P0 fix: **must** add --no-git-ignore.
        #
        #   `_runtime_cache/code_workspace/`（repo_manager.py:137）
        #   dag/executor.py:713-724  clone_repo → SemgrepAdapter().scan(repo_path)
        #   "Scan was limited to files tracked by git" / "Targets scanned: 0"
        #
        # Dependencies ignored by .gitignore (vendor/, node_modules/)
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
                # 2026-10-18: Non-zero exit **must** leave a typed degradation status.
                deg = self._mark_degradation(
                    classify_semgrep_failure(process.returncode, err),
                    err,
                    process.returncode,
                )
                logger.warning(
                    f"⚠️ [Semgrep] 降级({deg['kind']}) 扫描退出码="
                    f"{process.returncode}: {err[:200]}"
                )

            if os.path.exists(output_file):
                raw = json.loads(open(output_file, "r", encoding="utf-8").read())
                findings = self._normalize(raw)

                # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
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
                    # If files are scanned but there are also errors: the result is **partially credible**, must inform the user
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
                # 2026-10-18: **Degradation semantics must be honest and typed**.
                if self.last_degradation is None:
                    self._mark_degradation(
                        DEGRADATION_NO_OUTPUT, stderr.decode().strip()
                    )
                deg = self.last_degradation
                logger.warning(
                    f"⚠️ [Semgrep] 结果文件不存在 ⇒ 降级({deg['kind']})，"
                    f"结果不可信（**不是**「无漏洞」）：{deg['reason']}"
                )
                return []

        except asyncio.TimeoutError:
            logger.error(f"❌ [Semgrep] 扫描超时 ({self.timeout}s)")
            # 2026-10-03: wait_for timeout **does not** kill child processes ⇒ process continues to run and hold
            # The TimeoutError thrown to the caller masks the real reason as 'permission error'.
            await kill_subprocess_on_timeout(process)
            raise
        except asyncio.CancelledError:
            # CancelledError must also be killed: otherwise semgrep continues to run and occupies the output_file handle,
            await kill_subprocess_on_timeout(process)
            raise
        except FileNotFoundError:
            self._mark_degradation(
                DEGRADATION_TOOL_MISSING, f"semgrep={semgrep}", None
            )
            raise RuntimeError("semgrep 未安装，请运行 pip install semgrep")
        finally:
            # Clean up temporary files. **Failure to clean up only alerts, do not rethrow**: otherwise it will overwrite the real exception type.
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
