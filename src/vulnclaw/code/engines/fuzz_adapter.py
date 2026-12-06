# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Foundry (forge test) 动态 fuzz 适配器。

复用 slither_adapter 的适配器契约：
- 13 字段 findings（id/engine/rule_id/severity/confidence/file/line/column/
  end_line/message/code_snippet/cwe/owasp）；
- fail-closed：目标缺 .sol、缺 foundry.toml、forge 入口缺失都显式 raise，
  绝不用空列表冒充“零发现”；
- returncode 不是成功判据，forge test --json 的每个 test status 才是。
"""

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


class ForgeFuzzAdapter:
    """基于 Foundry forge test 的最小动态 fuzz 适配器（P1 原型）。

    只运行目标仓库内已有的测试合约（test/*.t.sol），不为用户生成或修改测试；
    invariant 违例 ⇒ ERROR，fuzz counterexample ⇒ WARNING。
    """

    _FUZZ_KINDS = {"Fuzz", "Invariant"}

    def __init__(self, config: str = "auto", timeout: int = 600):
        self.config = config
        self.timeout = timeout

    # ------------------------------------------------------------ public API

    async def scan(self, path: str, solc_version: Optional[str] = None) -> List[Dict]:
        if not settings.enable_sast:
            logger.info("ForgeFuzzAdapter: ENABLE_SAST=0，跳过 fuzz")
            return []

        target = Path(path)
        sol_files = self._discover_solidity_files(target)
        if not sol_files:
            raise RuntimeError(
                "Forge Fuzz SKIPPED：目标下扫描了 0 个 Solidity 文件"
                f"（路径 {str(target)!r} 不是有效的合约审计目标）"
            )

        forge = self._get_forge_entry()
        project_root = self._find_project_root(target)
        if project_root is None:
            raise RuntimeError(
                "Forge Fuzz SKIPPED：目标下未找到 foundry.toml"
                "（动态 fuzz 需要现成的 Foundry 测试工程，本适配器只运行已有 forge test）"
            )

        raw = await self._run_forge_test(forge, project_root)
        findings = self._normalize(raw, project_root)
        logger.info(f"ForgeFuzzAdapter: {len(findings)} 个 fuzz/invariant 违例发现")
        return findings

    # ------------------------------------------------------------ discovery

    @staticmethod
    def _discover_solidity_files(target: Path) -> List[Path]:
        if target.is_file() and target.suffix.lower() == ".sol":
            return [target]
        if not target.exists():
            return []
        return sorted(p for p in target.rglob("*.sol") if p.is_file())

    @staticmethod
    def _find_project_root(target: Path) -> Optional[Path]:
        """从 target 向上找含 foundry.toml 的目录；target 本身优先。"""
        start = target if target.is_dir() else target.parent
        for candidate in [start, *start.parents]:
            if (candidate / "foundry.toml").is_file():
                return candidate
        return None

    # ------------------------------------------------------------ entrypoint

    @staticmethod
    def _get_forge_entry() -> str:
        entry = get_tool_path("forge")
        if entry is None:
            raise RuntimeError(
                "forge 入口不可用，请安装 Foundry 工具链（foundryup），"
                "或确认 ~/.foundry/bin 在 PATH 中"
            )
        return entry

    # ------------------------------------------------------------ execution

    async def _run_forge_test(self, forge: str, project_root: Path) -> Dict:
        cmd = [forge, "test", "--json"]
        process = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(project_root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )
        except (asyncio.TimeoutError, asyncio.CancelledError):
            kill_subprocess_on_timeout(process)
            raise RuntimeError(
                f"Forge Fuzz 超时/取消：forge test 超过 {self.timeout}s 被终止"
            )

        text = stdout.decode("utf-8", errors="replace")
        # forge test --json 会在正式 JSON 前打印 warning 行；取最后一行合法 JSON
        json_line = None
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    json_line = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        if json_line is None:
            raise RuntimeError(
                "Forge Fuzz 执行失败：forge test --json stdout 没有 JSON 输出"
                f"（returncode={process.returncode}）: {stderr.decode('utf-8', errors='replace')[:300]}"
            )
        return json_line

    # ------------------------------------------------------------ normalize

    _SEVERITY_MAP = {
        "invariant": "ERROR",   # invariant 违例 = 全局性质被打破，最高置信
        "fuzz": "WARNING",      # 单次 fuzz counterexample = 建议级
    }

    _CONFIDENCE_MAP = {
        "invariant": "HIGH",
        "fuzz": "MEDIUM",
    }

    def _normalize(self, raw: Dict, project_root: Path) -> List[Dict]:
        findings: List[Dict] = []
        if not isinstance(raw, dict):
            return findings

        for suite_key, suite in raw.items():
            if not isinstance(suite, dict):
                continue
            test_results = suite.get("test_results") or {}
            if not isinstance(test_results, dict):
                continue
            for test_name, result in test_results.items():
                if not isinstance(result, dict) or result.get("status") != "Failure":
                    continue
                findings.append(
                    self._finding_from_failure(suite_key, test_name, result, project_root)
                )
        return findings

    def _finding_from_failure(
        self, suite_key: str, test_name: str, result: Dict, project_root: Path
    ) -> Dict:
        kind = "invariant" if test_name.startswith("invariant") else "fuzz"
        reason = result.get("reason") or ""
        counterexample = result.get("counterexample")
        message = self._build_message(test_name, reason, counterexample)

        # suite_key 形如 "test/BrokenInvariant.t.sol:SuiteName"
        rel_file = suite_key.split(":", 1)[0] if ":" in suite_key else suite_key
        abs_file = project_root / rel_file
        line = 1
        snippet = ""
        if abs_file.is_file():
            try:
                content = abs_file.read_text(encoding="utf-8", errors="replace")
                fn_name = test_name.split("(")[0]
                m = re.search(r"function\s+" + re.escape(fn_name) + r"\b", content)
                if m:
                    line = content[: m.start()].count("\n") + 1
                    snippet = content[m.start():].split("\n")[0][:500]
            except OSError:
                pass

        return {
            "id": f"forge-fuzz:{test_name}",
            "engine": "forge-fuzz",
            "rule_id": test_name,
            "severity": self._SEVERITY_MAP[kind],
            "confidence": self._CONFIDENCE_MAP[kind],
            "file": rel_file,
            "line": line,
            "column": 0,
            "end_line": line,
            "message": message,
            "code_snippet": snippet,
            "cwe": "",
            "owasp": "",
        }

    @staticmethod
    def _build_message(test_name: str, reason: str, counterexample) -> str:
        parts = [f"forge test 失败: {test_name}"]
        if reason:
            parts.append(f"reason={reason}")
        if counterexample:
            ce = json.dumps(counterexample, ensure_ascii=False)
            parts.append(f"counterexample={ce[:500]}")
        return " | ".join(parts)
