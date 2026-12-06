# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Solidity 源码级 lint 引擎（零外部依赖）。

定位：不依赖 slither/solc 编译（Arc 实战教训：完整依赖可编译的 flatten 成本高），
纯 regex 扫描 .sol 源文件抓四类高频模式：

1. unchecked-transfer —— ERC20 transfer/transferFrom 调用且返回值被丢弃
   （CWE-252；fee-on-transfer/黑名单/暂停代币可打破账实一致）
2. ecrecover-zero —— ecrecover 返回值在邻近窗口内未显式排除 address(0)
   （v/r/s 全零时返回 0 地址，可被无签名校验绕过）
3. tx-origin-auth —— tx.origin 用于授权判断（CWE-287）
4. timestamp-dependence —— block.timestamp 参与关键比较（矿工操纵窗口）
5. unused-return —— 已知返回资金语义值的外部调用（oracle requestPrice/setBond
   等）返回值被丢弃（CWE-252；实际扣押 bond/费用可能与传入额不符）

输出与 slither_adapter 相同的 13 字段契约。fail-closed：无 .sol 文件抛 RuntimeError
（SKIPPED 语义），与 SlitherAdapter._discover_solidity_files 行为对齐。
ENABLE_SAST=0 时返回 []（与 slither/onchain 门语义一致）。
"""
import os
import re
from pathlib import Path
from typing import List

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings


class SolcSourceLintEngine:
    """Solidity 源码级模式 lint 引擎。"""

    _TRANSFER_RE = re.compile(
        r'\b[A-Za-z_][A-Za-z0-9_.]*\.(transfer|transferFrom|send)\s*\(')
    _TRANSFER_TARGET_HINTS = (
        'token', 'usdc', 'usdt', 'dai', 'erc20', 'fiat', 'weth',
        'collateral', 'payment', 'ierc20')
    _ECRECOVER_RE = re.compile(r"\becrecover\s*\(")
    _ZERO_CHECK_RE = re.compile(
        r'(==\s*address\(0\)|!=\s*address\(0\)|RecoveredZero|InvalidSignature|ZeroAddress)')
    _TXORIGIN_AUTH_RE = re.compile(
        r'(?:tx\.origin\s*(?:==|!=)\s*[A-Za-z_]|[A-Za-z_]\s*(?:==|!=)\s*tx\.origin|require\s*\(\s*tx\.origin|if\s*\(\s*tx\.origin)')
    _TIMESTAMP_RE = re.compile(
        r'(?:block\.timestamp\s*(?:<|<=|>|>=|==)|(?:<|<=|>|>=)\s*block\.timestamp)')
    _ORACLE_TARGET_HINTS = (
        'oracle', 'optimistic', 'finder', 'adapter', 'pricefeed',
        'aggregator')
    _ORACLE_CALL_RE = re.compile(
        r'\b[A-Za-z_][A-Za-z0-9_.]*\.(requestPrice|setBond|setFulfillAncillaryData|'
        r'fulfill|settle|settleOld|getPrice|quote|getReturn)\s*\(')

    def __init__(self, max_file_size: int = 1_000_000):
        self._max_file_size = max_file_size

    async def scan(self, path: str) -> List[dict]:
        """扫描目标下全部 .sol 文件，返回 13 字段发现列表。"""
        if not settings.enable_sast:
            logger.info("  [~] SAST 已关闭（ENABLE_SAST=0），跳过源码 lint")
            return []
        target = os.path.abspath(os.fspath(path))
        sol_files = self._discover_solidity_files(target)
        if not sol_files:
            message = (
                "Solidity lint SKIPPED：目标下扫描了 0 个 .sol 文件，结果不可信，"
                f"不是『无漏洞』（目标：{target}）"
            )
            logger.warning(f"⚠️ [SolLint] {message}")
            raise RuntimeError(message)
        findings: List[dict] = []
        for filepath in sol_files:
            try:
                text = Path(filepath).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if len(text) > self._max_file_size:
                logger.warning(
                    f"⚠️ [SolLint] 跳过超大文件 {filepath}（>{self._max_file_size}B）")
                continue
            findings.extend(self._scan_text(filepath, text))
        logger.info(
            f"✅ [SolLint] 扫描完成: {len(sol_files)} 个 .sol 文件，{len(findings)} 个发现")
        return findings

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

    def _scan_text(self, filepath: str, text: str) -> List[dict]:
        src_lines = text.splitlines()
        findings: List[dict] = []
        for idx, line in enumerate(src_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            # 1. unchecked-transfer：调用返回值被丢弃（无赋值/无 require/assert/if）
            m = self._TRANSFER_RE.search(stripped)
            if m and self._is_token_call(stripped) and not self._return_value_used(stripped):
                findings.append(self._finding(
                    "unchecked-transfer", "ERROR", "MEDIUM", filepath, idx, stripped,
                    "CWE-252",
                    "ERC20 转账返回值未检查：黑名单/暂停/费率代币可致账实不一致，"
                    "建议改用 SafeERC20.safeTransfer*"))
            # 2. ecrecover 返回值未排除 address(0)（含邻近 ±2 行窗口）
            if self._ECRECOVER_RE.search(stripped):
                window = self._window_join(src_lines, idx)
                if not self._ZERO_CHECK_RE.search(window):
                    findings.append(self._finding(
                        "ecrecover-zero", "WARNING", "MEDIUM", filepath, idx, stripped,
                        "CWE-347",
                        "ecrecover 返回值未显式校验 address(0)：v/r/s 全零时返回 0 地址，"
                        "建议 require(recovered != address(0))"))
            # 3. tx.origin 授权
            if self._TXORIGIN_AUTH_RE.search(stripped):
                findings.append(self._finding(
                    "tx-origin-auth", "ERROR", "HIGH", filepath, idx, stripped,
                    "CWE-287",
                    "tx.origin 用于授权判断：钓鱼合约可在同交易内代持有人调用，"
                    "建议改用 msg.sender"))
            # 4. timestamp 依赖
            if self._TIMESTAMP_RE.search(stripped):
                findings.append(self._finding(
                    "timestamp-dependence", "INFO", "LOW", filepath, idx, stripped,
                    "CWE-829",
                    "block.timestamp 参与关键比较：矿工可操纵约 12-15s 窗口，"
                    "时间锁/过期判断建议放宽余量"))
            # 5. unused-return：oracle 资金语义调用返回值被丢弃
            if (self._ORACLE_CALL_RE.search(stripped)
                    and self._is_oracle_call(stripped)
                    and not self._return_value_used_oracle(stripped)):
                findings.append(self._finding(
                    "unused-return", "WARNING", "MEDIUM", filepath, idx, stripped,
                    "CWE-252",
                    "oracle/价格接口调用返回值未检查：requestPrice/setBond 返回实际"
                    "扣押金额（含 final fee），与传入额可能不符，建议接收返回值或显式注释"))
        return findings

    def _is_token_call(self, line: str) -> bool:
        low = line.lower()
        return any(hint in low for hint in self._TRANSFER_TARGET_HINTS)

    def _is_oracle_call(self, line: str) -> bool:
        low = line.lower()
        return any(h in low for h in self._ORACLE_TARGET_HINTS)

    @staticmethod
    def _return_value_used_oracle(line: str) -> bool:
        # 赋值上下文（uint 接收/require/assert/if 包裹）视为「已使用」
        return bool(re.search(
            r'^\s*(?:uint\d*\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=|require\s*\(|assert\s*\(|if\s*\(',
            line))

    @staticmethod
    def _return_value_used(line: str) -> bool:
        # 赋值 / require / assert / if 上下文视为「已使用」
        return bool(re.search(
            r'(?:bool\s+[A-Za-z_]|require\s*\(|assert\s*\(|if\s*\(|=\s*[A-Za-z_.]+\.(?:transfer|transferFrom|send)\s*\()',
            line))

    @staticmethod
    def _window_join(src_lines: List[str], idx: int, radius: int = 2) -> str:
        lo = max(0, idx - 1 - radius)
        hi = min(len(src_lines), idx + radius)
        return " ".join(src_lines[lo:hi])

    @staticmethod
    def _finding(rule_id, severity, confidence, filepath, line, snippet, cwe, message):
        return {
            "id": f"sollint:{rule_id}",
            "engine": "sollint",
            "rule_id": rule_id,
            "severity": severity,
            "confidence": confidence,
            "file": str(filepath),
            "line": line,
            "column": 0,
            "end_line": line,
            "message": message,
            "code_snippet": str(snippet).strip()[:500],
            "cwe": cwe,
            "owasp": "",
        }