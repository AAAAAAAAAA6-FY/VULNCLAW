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
# 2026-10-18 —— **带类型的降级状态**
# ============================================================
# 为什么需要：本机实测（2026-10-18）semgrep **装得上、可被调用**，但每次调用都在
# **启动期**崩溃（参数解析之前，见 OSS/src/osemgrep/cli/CLI.ml:312 的
# `Proxy.configure_proxy`），退出码 2 且**根本不产出 --output 指定的结果文件**：
#
#   Fatal error: exception Failure: ca_certs_iter_on_anchors:
#   CertOpenSystemStore returned NULL
#
# 根因（实测分离变量，2026-10-18）：
#   semgrep-core 的 OCaml/conduit 栈用**读写意图**调用 Windows 遗留 API
#   `CertOpenSystemStore`（= `CertOpenStore(CERT_STORE_PROV_SYSTEM, ROOT)`）。
#   当进程处于**低完整性级别（Low IL / S-1-16-4096）**时该调用返回
#   ACCESS_DENIED（err=5）⇒ conduit 的 `default_ctx` 惰性初始化 failwith。
#   对照证据（同一台机、同一时刻、同一父 shell）：
#     · venv python（在 workspace 内）→ `whoami /groups` 显示 **Low** Mandatory
#       Level（S-1-16-4096）；同 API 调用 → handle=NULL, err=5；
#     · 系统 python（在 workspace 外）→ **Medium** Level（S-1-16-8192）；
#       同一份 ctypes 调用 → 成功返回句柄。
#   把 venv 的 semgrep-core.exe **原样复制到 workspace 之外**再跑 → 不再崩，
#   一路走到 `Core_scan.scan`；而在 workspace 内跑同一个二进制 → 必崩。
#   ⇒ 差别是**可执行文件所在位置带来的完整性级别**，不是机器证书库坏了
#     （只读的 `CertOpenStore(..., CERT_STORE_READONLY_FLAG)` 与 .NET
#     `X509Store` 都能正常打开，78 张证书可读）。
#
# 这类失败与「扫了 0 个文件、确实没发现」在语义上**完全不同**：
# 前者是**降级/不可用（结果不可信）**，后者是**可信的空结果**。
# 适配器必须把二者区分开，绝不能让降级伪装成「0 个发现 = 成功」——
# 原实现正是如此（`⚠️ 结果文件不存在` 之后直接 `return []`，与正常空结果不可分）。
DEGRADATION_CERT_STORE = "cert_store_unavailable"
DEGRADATION_TOOL_CRASHED = "tool_crashed"
DEGRADATION_NO_OUTPUT = "no_output_file"
DEGRADATION_TOOL_MISSING = "tool_missing"

#: semgrep-core 拿不到证书库时的**原始错误特征串**（OCaml + conduit 栈）。
#: 只用于**分类**，判据取自带 ::OCaml:: 的原始 stderr，不靠猜测。
CERT_STORE_SIGNATURES = (
    "CertOpenSystemStore returned NULL",
    "ca_certs_iter_on_anchors",
)

#: 各降级类型的可读原因（供日志/调用方/测试直接引用，避免各处复述走样）。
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
        #: 最近一次 `scan()` 的**降级状态**（None = 无降级）。
        #: 与「成功但 0 findings」严格区分：非 None ⇒ 结果不可信，
        #: 调用方**不得**当成「无漏洞」。结构见 `_mark_degradation`。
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
        # 每次扫描重置降级状态：不继承上一次的判定（否则读者会把历史降级
        # 误当成本次结果不可信，或反之把本次降级漏掉）。
        self.last_degradation = None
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
                # 2026-10-18：非零退出**必须**留下带类型的降级状态。
                # 「退出码 2 + 没有结果文件」= 扫描从未执行（典型：证书库被拒），
                # 与「扫了 N 个文件、确实没发现问题」是两回事，不能都表现为
                # 「0 个发现」。kind 由**原始 stderr** 分类，见 classify_semgrep_failure。
                deg = self._mark_degradation(
                    classify_semgrep_failure(process.returncode, err),
                    err,
                    process.returncode,
                )
                logger.warning(
                    f"⚠️ [Semgrep] 降级({deg['kind']}) 扫描退出码="
                    f"{process.returncode}: {err[:200]}"
                )
                # semgrep 非零退出码也可能有结果 —— 有结果就照常归一化返回，
                # 但 `last_degradation` 保持非 None：调用方仍能知道本次有降级。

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
                # 2026-10-18：**降级语义必须诚实且带类型**。
                # 原实现只打一句「结果文件不存在」然后 `return []`，
                # 与「正常扫完、确实没发现问题」在返回值上**完全不可分** ——
                # 这正是"0 findings 看起来像成功"的漏洞来源。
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
            self._mark_degradation(
                DEGRADATION_TOOL_MISSING, f"semgrep={semgrep}", None
            )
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
