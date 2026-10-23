# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""IaC / 配置审计引擎（`trivy config` 的引擎外壳，GAP_CLOSURE_PLAN P1-5）。

本文件**不含**任何扫描实现：底层适配器 `TrivyAdapter` 已经把
`trivy config --skip-check-update -q -f json --exit-code 0 <dir>` 这条命令、
严重性映射、CWE 抽取、异常转换全部做完了（见
`src/vulnclaw/code/engines/trivy_adapter.py`）。这里只做三件事：

  ① 把「本地目录样本」这一**引擎契约**声明清楚（`requires_artifact = True`），
     使 `phases_taskgen` 的 URL 兜底池不会拿扫描 URL 喂进来；
  ② 把适配器的标准化条目转成 `BaseEngine`/报告层认识的 finding 形状；
  ③ **让每一条「没扫成」都变成可见的**——这是本文件存在的首要理由。

为什么第 ③ 点值得单独写一个文件
--------------------------------
本项目的核心工程命题是「任何降级/跳过/缺失都必须可见，不能静默」。
IaC 审计最容易被静默掉，因为它有**五种**互不相同的「零产出」原因，而它们在
返回值上**长得一模一样**（都是 `[]`）：

  ① 没给目录          → 生产者漏填 `task["artifact"]`；
  ② 路径不是目录      → 操作者把 `--artifact` 指向了一个单文件或 URL；
  ③ trivy 二进制缺失  → `get_tool_path("trivy")` 为空（适配器 :99-117 硬失败）；
  ④ `ENABLE_SAST=0`   → 能力被关掉（适配器 :144-146 **只打 INFO**）；
  ⑤ 扫了 0 个文件     → 目录里没有 trivy 认识的 IaC 类型（适配器 :207-229
                        会 WARNING，但**返回值同样是 `[]`**）。

只有「扫过且真的干净」才允许走兜底 metadata 那一条 finding。
本文件因此对 ①②③④④⑤ 逐条 `logger.warning`，并把 ④⑤ 的不可区分性
**显式写进代码注释**，提醒后续维护者：这不是我能从返回值分辨的，适配器
必须自己加信号（见文件末尾「已知缺口」）。

⚠️ 已知缺口 A：`Resolution` 字段拿不到（诚实披露，不编造）
---------------------------------------------------------
任务书要求 finding 里带 trivy 的 `RuleID` / `Target` / `Message` / `Severity` /
`Resolution`。前四个都能从适配器的 13 字段模型里如实取到：

  `RuleID` → `rule_id`、`Target` → `file`、`Message` → `message`、
  `Severity` → `severity`（注意是**归一后**的 ERROR/WARNING/INFO，不是
  trivy 原始的 CRITICAL/HIGH/…，见 `_SEVERITY_MAP`）。

但 **`Resolution`（修复建议）在适配器里根本没有被保留**：
`_normalize_entry`（trivy_adapter.py:312-326）返回的字典里没有这个键，
`_normalize` 也没有别的路径能补上。trivy 原始 JSON 的
`Misconfigurations[].Resolution` 在归一化时被丢掉了。

本文件的处理方式：**不编造**。绝不把 `rule_id` 拼一句「请按官方文档修复」之类的
话塞进 `evidence`——那会让报告里出现一条「看起来像建议、实际是我编的」的内容，
正是本仓库反复出现的「证据必须真实」底线问题。改为在文件末尾常量里留一个
`RESOLUTION_UNAVAILABLE` 标记位，由调用方/报告层决定要不要展示。
⇒ 若 Lead 认为该字段必须有正解，正确改法是**给 `TrivyAdapter` 加一个
`Resolution` 字段**（它手里有 raw entry，`entry.get("Resolution")` 即可），
而不是在本文件里造。

⚠️ 已知缺口 B：适配器丢失了「扫了几个文件」
-----------------------------------------
适配器在 trivy_adapter.py:207-229 判定过 `len(Results) == 0` 并打了 WARNING，
但**没有把 `analyzed` 传给调用方**。所以本引擎拿到 `[]` 时**无法区分**
「扫过 N 个文件且干净」和「一个文件都没扫」——适配器这两种情况都返回 `[]`。
本文件的应对：不假装能分辨，改为在 `[]` 时额外打一条**独立的** WARNING，
说明「返回空可能是以下三种之一」。这比伪造一个 `scanned_files=N` 诚实。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = ["IacMisconfigEngine"]

#: 本引擎用 trivy 归一后的 `rule_id` 标识规则（misconfig 条目取 trivy 的
#: `ID`；本机 thirdparty/trivy.exe v0.74.0 实测取值形如 `AWS-0086`，
#: **不用自己编的名字**，也不假设前缀恒为 `AVD-`）。
_TRIVY_SEVERITY_TO_REPORT = {
    # 适配器 `_SEVERITY_MAP` 的输出 → 报告层 `SEVERITY_CANON`
    # （core/report_generator.py:550-556）认识的口径。
    "ERROR": "High",
    "WARNING": "Medium",
    "INFO": "Low",
}

#: 适配器不保留 `Resolution`（见文件 docstring「已知缺口 A」）⇒ 显式空串，
#: 绝不用编造文本填充。这是有意为之的空值，不是漏填。
RESOLUTION_UNAVAILABLE = ""


class IacMisconfigEngine(BaseEngine):
    """对**本地目录**做 IaC / 配置审计（Terraform / K8s manifest / Dockerfile 等）。"""

    name = "iac_misconfig"
    description = (
        "IaC configuration audit via trivy config "
        "(Terraform / Kubernetes manifests / Dockerfile / CloudFormation)"
    )
    # 吃的是**本地目录路径**，不是扫描 target（URL）。
    # 不声明的话 `_coverage_fallback_pool` 会把扫描 URL 当目录喂进来：
    # 逐条告警 + 零产出，还会在覆盖率统计里**伪装成「IaC 能力已覆盖」**。
    # 本引擎由 `phases_taskgen._artifact_scan_tasks` 通过 `artifact_scan`
    # 任务生产样本路径（`requires_artifact=True` 的引擎走这条链）。
    requires_artifact = True
    priority_params: List[str] = []
    max_payloads = 0

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs,
    ) -> Optional[Dict]:
        """scan 型引擎：判定面是**文件**不是参数 ⇒ 单参数面无意义，恒返回 None。"""
        return None

    # ==========================================
    # finding 构造
    # ==========================================
    @staticmethod
    def _finding(
        url: str,
        kind: str,
        parameter: str,
        evidence: str,
        severity: str = "Info",
        **extra: Any,
    ) -> Dict[str, Any]:
        """统一 finding 形状。

        `method="STATIC"` 与 `re_static` / `mobile_static` 同口径：它们不是
        HTTP 交互，不存在 request method；`finding_dedup_key`
        （orchestrator.py:64-82）会把 method 纳入去重键四元组，值填
        `"unknown"` 会让本引擎的每条 finding 在去重阶段各自独立成键。
        """
        finding: Dict[str, Any] = {
            "url": url,
            "method": "STATIC",
            "type": kind,
            "parameter": parameter,
            "severity": severity,
            "confidence": "High",
            "evidence": evidence,
        }
        finding.update(extra)
        return finding

    @staticmethod
    def _report_severity(trivy_severity: str) -> str:
        """适配器归一后的 severity（ERROR/WARNING/INFO）→ 报告层口径。

        **不做静默兜底**：未知取值一律降为 `"Info"` 并**原样保留原值**在
        evidence 里（见 `_to_finding`），这样「适配器出了个新取值」在报告里
        是可见的，而不是被悄悄并进 Low 桶。
        """
        return _TRIVY_SEVERITY_TO_REPORT.get(str(trivy_severity or "").upper(), "Info")

    def _to_finding(self, raw: Dict[str, Any], artifact_url: str) -> Dict[str, Any]:
        """适配器的 13 字段标准化条目 → 本引擎的 finding。"""
        rule_id = str(raw.get("rule_id") or "").strip()
        file_path = str(raw.get("file") or "").strip()
        message = str(raw.get("message") or "").strip()
        # ⚠️ trivy 对 misconfig 条目用 `ID`、对 secret 条目用 `RuleID`；适配器
        #   已统一到 `rule_id`（本机 trivy v0.74.0 实测 misconfig 取值形如
        #   `AWS-0086`）。这里**不猜**缺失值：一个连规则名都没有的条目，退化成
        #   一条 metadata 类 finding 并说明原因，而不是编一个 "unknown-rule"
        #   冒充真实规则。
        if not rule_id:
            logger.warning(
                "iac_misconfig: trivy 条目缺少规则标识（rule_id 为空）⇒ 以 metadata "
                "形式记录，不冒充某条具体规则: file=%s", file_path or "?",
            )
            return self._finding(
                artifact_url,
                "iac_misconfig_metadata",
                file_path or "(unknown)",
                f"trivy 返回了一条没有规则标识的条目（不是有效规则命中）; "
                f"message={message or '无'}; file={file_path or '未知'}",
                "Info",
            )

        line = raw.get("line") or 0
        severity_raw = str(raw.get("severity") or "")
        severity = self._report_severity(severity_raw)
        location = f"{file_path}:{line}" if file_path else "(no file)"

        # evidence 只放**真实字段**：trivy 原始 severity（不是我们归一后的）、
        # 规则 ID、文件、行号、代码片段、CWE/OWASP，以及 Resolution 缺失的明示。
        evidence_parts = [
            f"rule_id={rule_id}",
            f"trivy_severity={severity_raw or 'UNKNOWN'}",
            f"file={file_path or '未知'}",
            f"line={line}",
        ]
        if raw.get("end_line") and raw.get("end_line") != line:
            evidence_parts.append(f"end_line={raw['end_line']}")
        if raw.get("cwe"):
            evidence_parts.append(f"cwe={raw['cwe']}")
        if raw.get("owasp"):
            evidence_parts.append(f"owasp={raw['owasp']}")
        if raw.get("code_snippet"):
            snippet = " ".join(str(raw["code_snippet"]).split())[:200]
            evidence_parts.append(f"code={snippet}")
        # Resolution 缺失必须**在证据里可见**，否则报告读起来像「已给出修复建议」。
        evidence_parts.append("resolution=不可得（TrivyAdapter 归一化时未保留该字段）")

        return self._finding(
            artifact_url,
            f"iac_misconfig_{rule_id}",
            location,
            f"message={message or '（trivy 未提供 message）'}; " + "; ".join(evidence_parts),
            severity,
            # trivy 的规则 ID 单列一份，方便报告层/去重按规则聚合。
            rule_id=rule_id,
            misconfig_file=file_path,
            misconfig_line=line,
            resolution=RESOLUTION_UNAVAILABLE,
        )

    # ==========================================
    # 主入口
    # ==========================================
    async def scan(self, target: str, session, **kwargs) -> List[Dict[str, Any]]:
        """对 `target` 指向的**本地目录**做 IaC 配置审计。

        Args:
            target: 本地目录路径（调度器保证 `task["target"] == task["artifact"]`）。
            session: 契约要求的形参 —— **本引擎全程不发任何网络请求**，故不使用。

        Returns:
            finding 列表。零发现时返回**一条 metadata finding**（让「扫过且干净」
            在报告里留下痕迹），失败时返回 `[]` 并已打 WARNING。
        """
        raw_target = str(target or "").strip()
        if not raw_target:
            logger.warning(
                "iac_misconfig: 未提供样本目录 ⇒ 未执行 IaC 配置审计（不是「无风险」）"
            )
            return []

        path = Path(os.fspath(raw_target)).expanduser()
        # ⚠️ 路径判定的顺序刻意与 `re_static` / `mobile_static` 一致：
        #   「不存在」先于「不是目录」—— 一个不存在的路径必然也不是目录，
        #   但报「不是目录」会把「路径写错」说成「类型不对」，误导排查方向。
        if not path.exists():
            logger.warning(
                "iac_misconfig: 样本路径不存在 ⇒ 未执行 IaC 配置审计（不是「无风险」）: %s",
                path,
            )
            return []
        if not path.is_dir():
            logger.warning(
                "iac_misconfig: 样本路径不是目录（trivy config 需要一个目录，"
                "单文件请直接指向其所在目录）⇒ 未执行 IaC 配置审计（不是「无风险」）: %s",
                path,
            )
            return []

        try:
            from vulnclaw.core.utils import get_tool_path
        except Exception as exc:  # noqa: BLE001 - 依赖不可用必须是可见的失败
            logger.warning(
                "iac_misconfig: 无法读取工具路径（vulnclaw.core.utils 导入失败）"
                "⇒ 未执行 IaC 配置审计（不是「无风险」）: %s",
                exc,
            )
            return []

        trivy_bin = get_tool_path("trivy")
        if not trivy_bin:
            logger.warning(
                "⚠️ [IAC] Trivy 未安装（未找到 trivy 二进制），"
                "已跳过 IaC 配置审计（不是「无风险」）: %s",
                path,
            )
            return []

        if not _sast_enabled():
            logger.warning(
                "iac_misconfig: 未执行（ENABLE_SAST=0，配置审计能力已关闭）"
                "⇒ 本次没有任何 IaC 文件被检查（不是「无风险」）: %s",
                path,
            )
            return []

        try:
            from vulnclaw.code.engines.trivy_adapter import TrivyAdapter
        except Exception as exc:  # noqa: BLE001 - 适配器缺失 = 能力缺失，必须可见
            logger.warning(
                "iac_misconfig: TrivyAdapter 导入失败 ⇒ 未执行 IaC 配置审计"
                "（不是「无风险」）: %s",
                exc,
            )
            return []

        artifact_url = f"artifact://iac/{path.name or path.as_posix()}"
        try:
            # ⚠️ 刻意用默认 `config="auto"`（即**不传** `--scanners`），而不是
            #   `config="misconfig"`：实测 `thirdparty/trivy.exe` v0.74.0 **不认识
            #   `--scanners` 这个 flag**（`FATAL unknown flag: --scanners` ⇒ rc=1
            #   ⇒ 适配器 `:173-178` 判「执行失败」⇒ 返回 `[]`）。`trivy config`
            #   子命令**本身就只做配置审计**，语义上等价于要 `misconfig` 扫描器，
            #   但走默认参数才与既有两处调用点（`dag/executor.py:742`、
            #   `runners/code_audit_runner.py:459`）命令完全一致，也不触发适配器
            #   `:119-127` 的 `_validate_scanners` 校验分支。
            #   ⇒ 本文件**没有**新增任何命令行参数，命令仍是任务书钦定的那一条：
            #     trivy config --skip-check-update -q -f json --exit-code 0 <dir>
            adapter = TrivyAdapter(timeout=_trivy_timeout())
            findings_raw = await adapter.scan(str(path))
        except Exception as exc:  # noqa: BLE001 - 适配器可能抛 RuntimeError/TimeoutError/ValueError
            logger.warning(
                "iac_misconfig: IaC 配置审计执行失败 ⇒ 未执行（不是「无风险」）: "
                "path=%s; error=%s",
                path,
                exc,
            )
            return []

        findings: List[Dict[str, Any]] = [
            self._to_finding(item, artifact_url)
            for item in (findings_raw or [])
            if isinstance(item, dict)
        ]

        if not findings:
            # 「扫过但没发现」必须留下可见痕迹 —— 但**必须同时**说明
            # 「返回空」的另外两种可能，因为适配器没把 analyzed 传出来（缺口 B）。
            logger.warning(
                "iac_misconfig: trivy config 返回空 ⇒ 需人工确认属于以下哪种情况"
                "（本次不是「无风险」的证明）：① 扫过且干净 ② 目录内没有 trivy "
                "支持的 IaC/配置类型 ③ 一个文件都没被分析。目标: %s",
                path,
            )
            findings.append(
                self._finding(
                    artifact_url,
                    "iac_scan_metadata",
                    path.name or path.as_posix(),
                    f"trivy config 返回 0 条发现（scanned_confirmed=未确认）; "
                    f"path={path}",
                    "Info",
                )
            )
        return findings


def _sast_enabled() -> bool:
    """读 `ENABLE_SAST`。

    刻意**不用** `getattr(settings, "enable_sast", True)` 兜底：该字段已在
    `config/settings.py` 显式声明（alias `ENABLE_SAST`），走显式属性才能让
    「字段被误删/改名」当场炸出来；getattr 兜底会把真实缺陷变成静默无效
    （`tests/test_core_imports.py::TestNoNewGetattrSettingsFallback` 钉这条）。
    """
    from vulnclaw.core.settings import settings

    return bool(settings.enable_sast)


def _trivy_timeout() -> int:
    """trivy 扫描超时（秒）。

    用 300s：与既有两处调用点同口径（`runners/code_audit_runner.py:459`
    `TrivyAdapter(timeout=300)`、适配器自身 `__init__` 默认值 300）。
    """
    return 300
