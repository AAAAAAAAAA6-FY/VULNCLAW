# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Trivy 配置 / IaC 扫描适配器（第四个「声明了但没接上线」的能力）。

调用 trivy CLI 的 `config` 子命令对指定路径做配置审计与 IaC 检查，返回标准化 JSON。
标准化格式与 semgrep_adapter / codeql_adapter 保持一致。

为什么只走 `trivy config`（2026-10-10 实测）
-------------------------------------------
⛔ `trivy fs --scanners vuln` 会去远端拉**数百 MB 的 Trivy DB 漏洞库**，
给回归测试引入网络依赖（离线/弱网时整条链路挂死）⇒ **明确禁用**。
本适配器的 `scan()` 对任何含 `vuln` 的 scanners 串直接抛 `ValueError`
（`_validate_scanners`），把这个事故压实成代码而不是注释。
Misconfiguration / Secret 检查包随二进制自带，加 `--skip-check-update` 后纯离线。

实测命令（2026-10-10，零网络，rc=0）：
    `trivy config --skip-check-update -q -f json --exit-code 0 <dir>`
  · `--skip-check-update`：否则默认去 mirror.gcr.io 拉 Rego 检查包，网络不稳会挂；
  · `-q`：关进度条（进度条写 stderr，混进来会污染诊断）；
  · `-f json`：结果走 **stdout**（不用 `--output`，直接吃 stdout，省一次落盘 + unlink）；
  · `--exit-code 0`：否则「有发现即非零退出」会污染 returncode 判定。

⚠️ 2026-10-14 实测订正（三条，均真机复现，不是推测）
------------------------------------------------------
① `--scanners` 是 **`fs` 子命令**的旗标，`config` **不认识**：
     `trivy config --scanners misconfig <dir>` ⇒ `FATAL unknown flag: --scanners`
     （rc=1，stderr 打整篇 usage，stdout 为空）⇒ 判「非 JSON」⇒ 返回 `[]`。
   ⇒ 旧代码只要**显式**传了 scanners 就 100% 返回空，与「扫了但没发现」不可区分。
   现按 scanner 组合选子命令：只 misconfig 走 `config`（保持钦定命令形状），
   含 secret 走 `fs --scanners <set>`；`fs` **必须**显式带 `--scanners`
   （不带会去拉数百 MB 漏洞库 ⇒ `FATAL DB error`，正是本文件要禁的网络依赖）。
② `config` **不跑 secret**：含真 secret 的目录实测 `Secrets` 恒 0 条
   （同目录 `fs --scanners misconfig,secret` 能扫出 3 条）。
   旧 docstring 写的「`trivy config` 默认也会跑 secret scanner」**不成立**，已订正；
   `auto` 的真实语义 = **只做 misconfig**。
③ 子进程必须拿到**可写**的 TEMP/TMP/TMPDIR：本机 `%TEMP%` 不可写时 trivy 建临时目录
   失败 ⇒ `FATAL ... unable to create temporary directory: ... Access is denied`
   ⇒ rc=1 ⇒ 返回 `[]`（同样伪装成「0 个发现」）。
   现用 `settings.TMP_DIR`（项目自建、退出自动清理）覆盖这三个变量。

⚠️ 「扫了 0 个文件」判据：**一个文件都没被分析 ⇒ 结果不可信**。
 trivy 目录扫描时，每个被真正分析的文件对应 `Results[]` 里的一条
 （`Target` 为相对路径，子目录也会各自成条）。⇒ `len(Results) == 0` 即等价于
 semgrep 的 `paths.scanned == 0`。这不是洁癖：本仓库发生过
 「扫到 0 个文件却打 ✅ 扫描完成: 0 个发现」的 P0（见
 tests/test_sast_clone_workspace_scan.py，"返回空"必须与"扫过但没发现"可区分）。
"""
import asyncio
import json
import os
import re
from typing import List, Dict

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings, TMP_DIR
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


# --- 标准化漏洞数据模型（与 semgrep_adapter / codeql_adapter 同一口径）---
# {
#     "id": "trivy:DS-0002",
#     "engine": "trivy",
#     "rule_id": "DS-0002",
#     "severity": "ERROR",          # ERROR / WARNING / INFO
#     "confidence": "HIGH",          # HIGH / MEDIUM / LOW
#     "file": "Dockerfile",
#     "line": 2,
#     "column": 0,                   # trivy 不提供列号
#     "end_line": 2,
#     "message": "Last USER command in Dockerfile should not be 'root'",
#     "code_snippet": "USER root",
#     "cwe": "",
#     "owasp": ""
# }


class TrivyAdapter:
    """Trivy 配置 / IaC 扫描适配器。"""

    #: trivy severity → 标准化 severity
    _SEVERITY_MAP = {
        "CRITICAL": "ERROR",
        "HIGH": "ERROR",
        "MEDIUM": "WARNING",
        "LOW": "INFO",
        "UNKNOWN": "INFO",
        "": "INFO",
    }

    #: trivy severity → 标准化 confidence
    _CONFIDENCE_MAP = {
        "CRITICAL": "HIGH",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "UNKNOWN": "LOW",
        "": "LOW",
    }

    def __init__(self, config: str = "auto", timeout: int = 300):
        """初始化 Trivy 适配器。

        Args:
            config: scanners 串。可指定 "misconfig" / "secret" / "misconfig,secret"。
                    "auto"（默认）实测语义 = **只做 misconfig**（走 `trivy config`
                    子命令；`config` 不跑 secret scanner，见模块 docstring 订正②）。
                    含 "vuln" 一律拒绝（会下拉数百 MB 漏洞库，见模块 docstring）。
            timeout: 扫描超时时间（秒）。
        """
        self.config = config
        self.timeout = timeout
        self._trivy_path = None

    def _get_trivy_path(self) -> str:
        """获取 trivy 可执行文件路径。

        Raises:
            RuntimeError: `get_tool_path('trivy')` 为空（未声明或未安装）。
                2026-10-10：这里**必须硬失败**。返回 "trivy" 兜底字符串会让
                二进制缺失被降级为 FileNotFoundError / rc!=0 等「看不懂的来源」，
                调用方无从区分「没扫」与「扫了没发现」。
        """
        if self._trivy_path:
            return self._trivy_path
        path = get_tool_path("trivy")
        if not path:
            raise RuntimeError(
                "trivy 未安装（get_tool_path('trivy') 为空）——"
                "请放置 thirdparty/trivy.exe 并在 core/data/tool_directory.yaml 声明"
            )
        self._trivy_path = path
        return path

    @staticmethod
    def _validate_scanners(scanners: str) -> None:
        """拒绝会拉远端漏洞库的 scanner 组合。"""
        if "vuln" in str(scanners).lower():
            raise ValueError(
                "trivy 的 vuln scanner 需下拉数百 MB 漏洞库，会给回归引入网络依赖 —— 禁止使用；"
                f"当前 scanners={scanners!r}。本适配器只做离线配置/IaC 检查"
                "（misconfig / secret）"
            )

    async def scan(self, path: str, scanners: str = None) -> List[Dict]:
        """执行 Trivy 配置 / IaC 扫描。

        Args:
            path: 要扫描的目录（或文件）路径。
            scanners: 需要限制的 scanner 集合（覆盖 config），如 "misconfig"。

        Returns:
            标准化漏洞列表。

        Raises:
            RuntimeError: trivy 未安装 / 二进制缺失。
            ValueError: scanners 含 vuln（拒绝引入网络依赖）。
            asyncio.TimeoutError: 扫描超时。
        """
        if not settings.enable_sast:
            logger.info("  [~] SAST 已关闭（ENABLE_SAST=0），跳过 Trivy 配置扫描")
            return []

        scanner_set = scanners or self.config
        if scanner_set and scanner_set != "auto":
            self._validate_scanners(scanner_set)

        trivy = self._get_trivy_path()

        # 2026-10-14 实测订正①：`--scanners` 只属 `fs`，`config` 不认识它。
        #   `trivy config --scanners X` ⇒ `FATAL unknown flag: --scanners`（rc=1）
        #   ⇒ stdout 空 ⇒ 判「非 JSON」⇒ 返回 []，与「扫了但没发现」不可区分。
        # 订正②：`config` 不跑 secret scanner ⇒ 含 secret 的组合必须换到
        #   `fs --scanners <set>`；`fs` 不带 `--scanners` 会去拉漏洞库
        #   （`FATAL DB error: failed to download`），故该分支**必带** --scanners。
        _parts = [s.strip().lower() for s in str(scanner_set or "").split(",") if s.strip()]
        if "secret" in _parts:
            cmd = [trivy, "fs", "--skip-check-update", "-q", "-f", "json",
                   "--exit-code", "0", "--scanners", ",".join(_parts)]
            subcommand = "fs"
        else:
            # 钦定命令形状（与 dag/executor.py、runners/code_audit_runner.py、
            # engines/iac_misconfig_engine.py 三处调用点一致）：config 本身就是
            # misconfig 扫描器，不需要也不接受 --scanners。
            cmd = [trivy, "config", "--skip-check-update", "-q", "-f", "json",
                   "--exit-code", "0"]
            subcommand = "config"
        cmd.append(path)

        logger.info(
            f"🔍 [Trivy] 开始配置/IaC 扫描: {path} "
            f"(subcommand={subcommand}, scanners={scanner_set})"
        )

        process = None
        try:
            # 2026-10-14 实测订正③：trivy 在做 post-analysis 时要建自己的临时目录，
            # 走 **系统 TEMP/TMP**。本机 `%TEMP%`（`C:\Users\...\AppData\Local\Temp`）
            # 不可写时直接 FATAL：
            #   `unable to create temporary directory: failed to create temp dir:
            #    mkdir C:\Users\...\trivy-123456: Access is denied` ⇒ rc=1 ⇒ 返回 []
            # （又一次把「没跑成」伪装成「0 个发现」）。
            # 改用 `settings.TMP_DIR`（`config/settings.py:1695` 自建、atexit 清理）：
            # 它是项目自己保证可写的目录，实测同一命令 rc=0 且有 Results。
            _env = os.environ.copy()
            _tmp = str(TMP_DIR)
            _env["TEMP"] = _env["TMP"] = _env["TMPDIR"] = _tmp
            # 避免 trivy 每次启动去查新版本（离线/弱网会挂住，与 --skip-check-update 同族）
            _env["TRIVY_SKIP_VERSION_CHECK"] = "true"

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_env,
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )

            if process.returncode != 0:
                err = (stderr or b"").decode("utf-8", "replace").strip()
                logger.warning(
                    f"⚠️ [Trivy] 扫描退出码={process.returncode}（已加 --exit-code 0，"
                    f"非零说明是**执行失败**而非『有发现』）: {err[:200]}"
                )

            text = (stdout or b"").decode("utf-8", "replace").strip()
            if not text:
                err = (stderr or b"").decode("utf-8", "replace").strip()
                logger.warning(
                    f"⚠️ [Trivy] stdout 为空 ⇒ **没有任何文件被分析**，结果不可信"
                    f"（不是「无漏洞」）。\n"
                    f"   目标：{path}\n   stderr: {err[:200]}"
                )
                return []

            try:
                raw = json.loads(text)
            except ValueError as exc:
                logger.warning(f"⚠️ [Trivy] stdout 不是合法 JSON ⇒ 结果不可信: {exc}")
                return []
            if not isinstance(raw, dict):
                logger.warning("⚠️ [Trivy] JSON 顶层不是对象 ⇒ 结果不可信")
                return []

            findings = self._normalize(raw)

            # 2026-10-10：**禁止「0 个文件被分析」也打 ✅**。
            # trivy 目录扫描对每个真正分析过的文件产出一条 `Results[]`
            # （Target=相对路径），故 `len(Results)==0` 与 semgrep 的
            # `paths.scanned==0` 完全同义。「扫了但没发现」与「一个文件都没扫」
            # 必须可区分 —— 后者是 json:NO_RESULTS / 路径写错 / 目标不是受支持
            # 的 IaC 类型（.yaml 里全是普通配置时 trivy 也不会出 Result）。
            analyzed = len(raw.get("Results") or [])
            if analyzed == 0 and not findings:
                files_on_disk = self._count_files(path)
                logger.warning(
                    f"⚠️ [Trivy] **扫描了 0 个文件**（目标下共 {files_on_disk} 个候选文件，"
                    f"均未被识别为可检查目标）⇒ 结果不可信，不是「无漏洞」。\n"
                    f"   目标：{path}\n"
                    f"   常见原因：① 目录为空或路径写错 ② 目录内没有 trivy 支持的"
                    f" IaC/配置类型（Dockerfile / K8s manifest / Terraform / CloudFormation）"
                    f" ③ trivy 版本与检查包不匹配"
                )
            elif analyzed == 0 and findings:
                # 有发现却无 Results 条目：只可能来自非 Results 结构的版本差异，
                # 属于解析口径异常，必须显式告警而不是当作成功。
                logger.warning(
                    f"⚠️ [Trivy] 有 {len(findings)} 个发现但 Results 为空 ⇒ "
                    f"输出结构与预期不符，结果需人工复核"
                )
            else:
                logger.info(
                    f"✅ [Trivy] 扫描完成: {len(findings)} 个发现"
                    f"（已分析 {analyzed} 个文件）"
                )
            return findings

        except asyncio.TimeoutError:
            logger.error(f"❌ [Trivy] 扫描超时 ({self.timeout}s)")
            # 2026-10-03：wait_for 超时**不会**杀子进程 ⇒ 进程继续跑并持有管道，
            # 且在 Windows 上会让后续清理必然失败（WinError 32）。
            await kill_subprocess_on_timeout(process)
            raise
        except asyncio.CancelledError:
            # 2026-10-04：取消路径（阶段 timebox / Ctrl+C）同样必须杀，
            # CancelledError 不是 Exception 子类，必须单独接。裸 raise 保语义。
            await kill_subprocess_on_timeout(process)
            raise
        except FileNotFoundError:
            raise RuntimeError(
                "trivy 未安装，请将 trivy 二进制放入 thirdparty/ "
                "并在 core/data/tool_directory.yaml 声明"
            )

    @staticmethod
    def _count_files(path: str, limit: int = 2000) -> int:
        """统计目标下的候选文件数（仅用于告警文案，命中上限即停，不追求精确）。"""
        n = 0
        try:
            for _root, _dirs, files in os.walk(path):
                n += len(files)
                if n >= limit:
                    return n
        except OSError:
            return n
        return n

    def _normalize(self, raw: Dict) -> List[Dict]:
        """将 Trivy 原始 JSON 转为标准化漏洞格式。

        兼容两类结果条目：`Misconfigurations`（配置/IaC 检查）与
        `Secrets`（仅当走 `fs --scanners ...,secret` 分支时才会出现；
        2026-10-14 实测：`trivy config` 子命令**不跑** secret scanner，
        原注释「config 默认也会跑 secret」已被证伪并订正）。
        """
        findings: List[Dict] = []
        for result in (raw.get("Results") or []):
            if not isinstance(result, dict):
                continue
            target = result.get("Target", "") or ""
            for entry in (result.get("Misconfigurations") or []):
                if isinstance(entry, dict):
                    findings.append(self._normalize_entry(entry, target, "misconfig"))
            for entry in (result.get("Secrets") or []):
                if isinstance(entry, dict):
                    findings.append(self._normalize_entry(entry, target, "secret"))
        return findings

    def _normalize_entry(self, entry: Dict, target: str, kind: str) -> Dict:
        """把单条 trivy 发现（misconfig / secret）归一化为 13 字段模型。"""
        meta = entry.get("CauseMetadata") or {}
        if not isinstance(meta, dict):
            meta = {}

        if kind == "secret":
            rule_id = entry.get("RuleID") or entry.get("ID") or "secret"
            # 秘密的行号记在条目**顶层**（不一定有 CauseMetadata）
            start_line = entry.get("StartLine") or meta.get("StartLine") or 0
            end_line = entry.get("EndLine") or meta.get("EndLine") or 0
            # secret 条目没有 Message，用 Title + matched rule 名兜底
            message = entry.get("Title") or ""
            code = meta.get("Code") or entry.get("Code") or {}
        else:
            rule_id = entry.get("ID") or "unknown"
            start_line = meta.get("StartLine") or 0
            end_line = meta.get("EndLine") or 0
            message = entry.get("Message") or entry.get("Title") or ""
            code = meta.get("Code") or {}

        try:
            start_line = int(start_line)
        except (TypeError, ValueError):
            start_line = 0
        try:
            end_line = int(end_line)
        except (TypeError, ValueError):
            end_line = 0

        severity_raw = str(entry.get("Severity") or "UNKNOWN").upper()
        return {
            "id": f"trivy:{rule_id}",
            "engine": "trivy",
            "rule_id": rule_id,
            "severity": self._map_severity(severity_raw),
            "confidence": self._map_confidence(severity_raw),
            "file": target,
            "line": start_line,
            "column": 0,
            "end_line": end_line,
            "message": str(message),
            "code_snippet": self._join_code(code)[:500],
            "cwe": self._extract_cwe(entry),
            "owasp": entry.get("owasp") or entry.get("OWASP") or "",
        }

    def _map_severity(self, severity: str) -> str:
        """trivy severity（CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN）→ 标准化 severity。"""
        return self._SEVERITY_MAP.get(str(severity).upper(), "INFO")

    def _map_confidence(self, severity: str) -> str:
        """trivy severity → 标准化 confidence。"""
        return self._CONFIDENCE_MAP.get(str(severity).upper(), "LOW")

    @staticmethod
    def _join_code(code: Dict) -> str:
        """把 trivy 的 Code.Lines 拼成代码片段（截断在调用方做）。"""
        lines = (code or {}).get("Lines") or []
        parts = [str(item.get("Content", "")) for item in lines if isinstance(item, dict)]
        return "\n".join(parts).strip()

    @staticmethod
    def _extract_cwe(entry: Dict) -> str:
        """从 trivy 条目中提取 CWE。

        trivy 的 Misconfiguration / Secret 结构**通常不带 CWE 字段**（不像 SARIF 的
        tags），因此只在 ① 显式给出 Cwe/CWE 字段 ② References 里出现 cwe.mitre.org
        链接时才提取，其余一律返回空串 —— **不猜**（猜出来的 CWE 会污染报告口径）。
        """
        for key in ("Cwe", "CWE", "cwe"):
            val = entry.get(key)
            if isinstance(val, list) and val:
                return str(val[0])
            if val:
                return str(val)
        for ref in entry.get("References") or []:
            hit = re.search(r"cwe\.mitre\.org/data/definitions/(\d+)\.html", str(ref))
            if hit:
                return f"CWE-{hit.group(1)}"
        return ""
