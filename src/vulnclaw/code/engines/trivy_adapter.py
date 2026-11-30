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
from dataclasses import dataclass, field
from typing import List, Dict

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings, TMP_DIR
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


# {
#     "id": "trivy:DS-0002",
#     "engine": "trivy",
#     "rule_id": "DS-0002",
#     "severity": "ERROR",          # ERROR / WARNING / INFO
#     "confidence": "HIGH",          # HIGH / MEDIUM / LOW
#     "file": "Dockerfile",
#     "line": 2,
#     "end_line": 2,
#     "message": "Last USER command in Dockerfile should not be 'root'",
#     "code_snippet": "USER root",
#     "cwe": "",
#     "owasp": ""
# }
#
# ⚠️ 2026-11-19 增补：**覆盖结论**与**修复建议**走两条并行通道，不改 13 字段契约
# ---------------------------------------------------------------------------
# 13 字段（含键名与集合）被 `tests/test_sprint2.py::TestTrivyAdapter::
# test_normalized_fields_match_sibling_adapters` 钉死为「与 semgrep 适配器完全一致」，
# 往这个字典里加键 = 悄悄打破兄弟适配器契约 ⇒ 本条目的 13 键**保持原样不动**，
# 需要的新信息改由返回值携带：
#   · `scan_report()` → `TrivyScanResult`：`findings` 仍是 13 字段列表，另带
#     `resolutions`（与 findings **同序等长**，取 trivy `Misconfigurations[].Resolution`
#     原文，缺失即空串）、`scanned_files` / `hit_count`（口径见 `_coverage_of`）、
#     `executed`（stdout 是否真的解析成了 JSON 对象）；
#   · `scan()` 保留原签名与「只返回列表」语义，等价于 `scan_report().findings`，
#     供 `runners/code_audit_runner.py:452` 这类既有调用点继续 `extend()`。
# 两个入口共享**同一份执行体**：命令行参数与退出码判定只有一处，不存在行为漂移。


@dataclass
class TrivyScanResult:
    """一次 trivy 扫描的**完整**回传（`scan()` 只取其中的 `findings`）。

    `resolutions` 与 `findings` **同序等长**：用索引配对，而不是把修复建议塞进
    13 字段契约（理由见模块顶部 2026-11-19 增补）。
    `executed=False` ⇒ trivy 没有产出可解析结果（stdout 空 / 非 JSON / 顶层非对象），
    此时 `scanned_files` 恒为 0，调用方必须按「没执行」处理，不能按「扫了 0 个文件」。
    """

    findings: List[Dict] = field(default_factory=list)
    resolutions: List[str] = field(default_factory=list)
    scanned_files: int = 0
    hit_count: int = 0
    executed: bool = False
    note: str = ""


class TrivyAdapter:
    """Trivy 配置 / IaC 扫描适配器。"""

    _SEVERITY_MAP = {
        "CRITICAL": "ERROR",
        "HIGH": "ERROR",
        "MEDIUM": "WARNING",
        "LOW": "INFO",
        "UNKNOWN": "INFO",
        "": "INFO",
    }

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
        """执行 Trivy 配置 / IaC 扫描（**既有列表 API**，签名与语义不变）。

        2026-11-19：执行体下沉到 `scan_report`，本方法 = 取其中的 findings。
        这样 `runners/code_audit_runner.py:452` 等既有调用点一行都不用改；
        需要「扫了几个文件 / 修复建议」的调用方请用 `scan_report`。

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
        return (await self.scan_report(path, scanners=scanners)).findings

    async def scan_report(self, path: str, scanners: str = None) -> TrivyScanResult:
        """执行 Trivy 扫描，并返回**可分辨的覆盖信息**（`scan()` 的超集）。

        `executed=False` 的三种情况（stdout 空 / 非 JSON / 顶层非对象）都意味着 trivy
        **没有产出可解析结果**，此时 `scanned_files` 为 0；调用方必须把它们当作
        「没执行」，而**不是**「扫了 0 个文件」也不是「扫过且干净」。

        Args:
            path: 要扫描的目录（或文件）路径。
            scanners: 需要限制的 scanner 集合（覆盖 config），如 "misconfig"。

        Returns:
            `TrivyScanResult`：findings / resolutions / scanned_files / hit_count /
            executed / note。

        Raises:
            RuntimeError: trivy 未安装 / 二进制缺失。
            ValueError: scanners 含 vuln（拒绝引入网络依赖）。
            asyncio.TimeoutError: 扫描超时。
        """
        if not settings.enable_sast:
            logger.info("  [~] SAST 已关闭（ENABLE_SAST=0），跳过 Trivy 配置扫描")
            return TrivyScanResult(executed=False, note="SAST 已关闭（ENABLE_SAST=0）")

        scanner_set = scanners or self.config
        if scanner_set and scanner_set != "auto":
            self._validate_scanners(scanner_set)

        trivy = self._get_trivy_path()

        #   `trivy config --scanners X` ⇒ `FATAL unknown flag: --scanners`（rc=1）
        # Corrected②: `config` does not run secret scanner ⇒ Combinations with secrets must be changed
        _parts = [s.strip().lower() for s in str(scanner_set or "").split(",") if s.strip()]
        if "secret" in _parts:
            cmd = [trivy, "fs", "--skip-check-update", "-q", "-f", "json",
                   "--exit-code", "0", "--scanners", ",".join(_parts)]
            subcommand = "fs"
        else:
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
            #   `unable to create temporary directory: failed to create temp dir:
            _env = os.environ.copy()
            _tmp = str(TMP_DIR)
            _env["TEMP"] = _env["TMP"] = _env["TMPDIR"] = _tmp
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
                return TrivyScanResult(
                    executed=False, note="stdout 为空：没有任何文件被分析"
                )

            try:
                raw = json.loads(text)
            except ValueError as exc:
                logger.warning(f"⚠️ [Trivy] stdout 不是合法 JSON ⇒ 结果不可信: {exc}")
                return TrivyScanResult(executed=False, note="stdout 不是合法 JSON")
            if not isinstance(raw, dict):
                logger.warning("⚠️ [Trivy] JSON 顶层不是对象 ⇒ 结果不可信")
                return TrivyScanResult(executed=False, note="JSON 顶层不是对象")

            findings, resolutions, meta = self._normalize_with_meta(raw)

            # 2026-10-10: **Do not mark ✅ when '0 files analyzed'**.
            # Must be distinguishable —— the latter is json:NO_RESULTS / wrong path / unsupported target
            # 2026-11-19：`analyzed` 与 `scanned_files` 同源（`_coverage_of` 口径），
            # 并且**随返回值交给调用方**，不再只是一句日志。
            analyzed = meta["scanned_files"]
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
                # It's an abnormal parsing scope, must trigger an explicit alert instead of treating it as successful
                logger.warning(
                    f"⚠️ [Trivy] 有 {len(findings)} 个发现但 Results 为空 ⇒ "
                    f"输出结构与预期不符，结果需人工复核"
                )
            else:
                logger.info(
                    f"✅ [Trivy] 扫描完成: {len(findings)} 个发现"
                    f"（已分析 {analyzed} 个文件）"
                )
            return TrivyScanResult(
                findings=findings,
                resolutions=resolutions,
                scanned_files=meta["scanned_files"],
                hit_count=meta["hit_count"],
                executed=True,
            )

        except asyncio.TimeoutError:
            logger.error(f"❌ [Trivy] 扫描超时 ({self.timeout}s)")
            # 2026-10-03: wait_for timeout **does not** kill child processes ⇒ Process continues running and holds the pipe
            # And will cause subsequent cleanup to fail on Windows (WinError 32).
            await kill_subprocess_on_timeout(process)
            raise
        except asyncio.CancelledError:
            # 2026-10-04: Cancelled paths (timebox / Ctrl+C) must also be killed
            # CancelledError is not a subclass of Exception, must be caught separately. Raise bare to preserve semantics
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
        """将 Trivy 原始 JSON 转为标准化漏洞格式（**13 字段列表，契约不变**）。

        `tests/test_sprint2.py::TestTrivyAdapter::test_normalized_fields_match_sibling_adapters`
        钉住「与 semgrep_adapter 字段完全一致（13 个）」⇒ 修复建议
        (`Resolution`) 与覆盖统计**不走这条返回通道**，而由 `_normalize_with_meta`
        的「同序并行列表 + meta」给出；本方法就是它的列表投影，历史调用点
        （含那条契约测试）行为完全不变。

        兼容两类结果条目：`Misconfigurations`（配置/IaC 检查）与
        `Secrets`（仅当走 `fs --scanners ...,secret` 分支时才会出现；
        2026-10-14 实测：`trivy config` 子命令**不跑** secret scanner，
        原注释「config 默认也会跑 secret」已被证伪并订正）。
        """
        return self._normalize_with_meta(raw)[0]

    @staticmethod
    def _iter_entries(raw: Dict):
        """按 trivy 原始顺序产出 `(entry, target, kind)`；findings 与 resolutions 共用一遍。"""
        for result in (raw.get("Results") or []):
            if not isinstance(result, dict):
                continue
            target = result.get("Target", "") or ""
            for entry in (result.get("Misconfigurations") or []):
                if isinstance(entry, dict):
                    yield entry, target, "misconfig"
            for entry in (result.get("Secrets") or []):
                if isinstance(entry, dict):
                    yield entry, target, "secret"

    @staticmethod
    def _resolution_of(entry: Dict, kind: str) -> str:
        """取 trivy 的修复建议原文（**原样透传，不编造**）。

        只有 misconfig 条目带 `Resolution`（2026-10-10 实测 trivy v0.74.0
        `config -f json` 的字段形状）；secret 条目没有该字段 ⇒ 空串。
        `None` / 缺失一律归一为 `""`，让调用方拿到「没有建议」而不是 `"None"`
        这种伪文本。文本不做翻译、改写、截断（截断由报告层决定）。
        """
        if kind != "misconfig":
            return ""
        val = entry.get("Resolution")
        return "" if val is None else str(val)

    @staticmethod
    def _coverage_of(raw: Dict) -> Dict[str, int]:
        """统计「扫了几个文件 / 命中几条」——**口径只写在这一处**。

        口径（与既有 `analyzed = len(raw.get("Results") or [])` 告警完全一致）：
          · `result_entries` / `scanned_files` = `Results[]` 的条目数。trivy 目录扫描
            时**每个被真正分析的目标文件对应一条 Results**（`Target` 为相对路径，
            子目录各自成条）⇒ 它就是「扫了几个文件」，与 semgrep 的
            `paths.scanned` 同口径。空 `Target` 的条目**仍然计入**：条目存在本身
            就证明该目标被分析过，`Target` 只是路径字段，不能因为路径缺失就否认
            分析发生过（非 dict 的脏条目不计入，因为它无法证明任何目标被分析）。
          · `hit_count` = 所有 Results 下 `Misconfigurations` + `Secrets` 的条目数。
            按**原始条目**计数（含非 dict 脏条目）⇒ 可能与归一后的 findings 数量
            不等（归一化会跳过非 dict）；两者都保留，**不互相校正**。
        """
        results = [r for r in (raw.get("Results") or []) if isinstance(r, dict)]
        hit_count = 0
        for result in results:
            hit_count += len(result.get("Misconfigurations") or [])
            hit_count += len(result.get("Secrets") or [])
        return {
            "result_entries": len(raw.get("Results") or []),
            "scanned_files": len(results),
            "hit_count": hit_count,
        }

    def _normalize_with_meta(self, raw: Dict):
        """归一化 + 覆盖统计：返回 `(findings, resolutions, meta)`。

        `resolutions[i]` 恒对应 `findings[i]`（同一次遍历、同序），调用方按索引取
        修复建议即可；长度不等只可能是调用方自己截断过。
        """
        findings: List[Dict] = []
        resolutions: List[str] = []
        for entry, target, kind in self._iter_entries(raw):
            findings.append(self._normalize_entry(entry, target, kind))
            resolutions.append(self._resolution_of(entry, kind))
        return findings, resolutions, self._coverage_of(raw)

    def _normalize_entry(self, entry: Dict, target: str, kind: str) -> Dict:
        """把单条 trivy 发现（misconfig / secret）归一化为 13 字段模型。"""
        meta = entry.get("CauseMetadata") or {}
        if not isinstance(meta, dict):
            meta = {}

        if kind == "secret":
            rule_id = entry.get("RuleID") or entry.get("ID") or "secret"
            start_line = entry.get("StartLine") or meta.get("StartLine") or 0
            end_line = entry.get("EndLine") or meta.get("EndLine") or 0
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
