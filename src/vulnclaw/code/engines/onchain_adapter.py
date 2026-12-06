# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Onchain read-only verification adapter (A-layer P2, 2026-12-06).

Uses Foundry cast (eth_call via --fork-url) to read live contract state
(owner()/admin()/implementation()) and attach it as evidence findings.
Fail-closed gates:
- ENABLE_SAST=0 -> skip;
- settings.onchain_rpc_url empty -> skip (no RPC endpoint configured);
- cast entry missing -> raise (tool governance declares cast).
Read-only only: no transactions are ever signed or sent.
"""

import asyncio
import re
from pathlib import Path
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import get_tool_path, kill_subprocess_on_timeout


class OnchainVerifyAdapter:
    """cast call 只读链上验证适配器（P2 原型）。

    对源码中出现的合约地址做只读 eth_call（owner/admin/implementation），
    把链上实际状态回填为 evidence finding；只读，永不签名或发送交易。
    """

    _READ_FUNCS = ("owner()", "admin()", "implementation()")
    _ADDR_RE = re.compile(r"0[xX][a-fA-F0-9]{40}")
    _MAX_CALLS = 20

    def __init__(self, timeout: int = 120):
        self.timeout = timeout

    # ------------------------------------------------------------ public API

    async def scan(self, path: str) -> List[Dict]:
        if not settings.enable_sast:
            logger.info("OnchainVerifyAdapter: ENABLE_SAST=0, skip")
            return []
        rpc_url = (settings.onchain_rpc_url or "").strip()
        if not rpc_url:
            logger.info("OnchainVerifyAdapter: ONCHAIN_RPC_URL empty, skip (fail-closed)")
            return []
        target = Path(path)
        addrs = self._collect_addresses(target)
        if not addrs:
            raise RuntimeError(
                "Onchain Verify SKIPPED: no 0x-address literal found under"
                f" {str(target)!r} (not an onchain-verifiable target)"
            )
        cast = get_tool_path("cast")
        if cast is None:
            raise RuntimeError("Onchain Verify SKIPPED: cast entry not found (install Foundry)")
        findings: List[Dict] = []
        for addr in addrs[: self._MAX_CALLS]:
            for func in self._READ_FUNCS:
                res = await self._cast_call(cast, rpc_url, addr, func)
                if res is None:
                    continue
                findings.append(self._finding(addr, func, res))
        logger.info(f"OnchainVerifyAdapter: {len(findings)} read-only state observations")
        return findings

    # ------------------------------------------------------------ discovery

    @staticmethod
    def _collect_addresses(target: Path) -> List[str]:
        """Collect unique 0x-address literals from source tree (dedup, order-stable)."""
        seen: Dict[str, None] = {}
        exts = {".sol", ".py", ".js", ".ts", ".json", ".toml", ".yaml", ".md"}
        files = [target] if target.is_file() else sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in exts
        )
        for f in files:
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for m in OnchainVerifyAdapter._ADDR_RE.finditer(text):
                seen.setdefault(m.group(0).lower(), None)
        return list(seen.keys())

    # ------------------------------------------------------------ execution

    async def _cast_call(self, cast: str, rpc_url: str, addr: str, func: str) -> Optional[str]:
        cmd = [cast, "call", addr, func, "--rpc-url", rpc_url]
        fork_block = (settings.onchain_fork_block or "").strip()
        if fork_block:
            cmd += ["--block", fork_block]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as e:
            logger.warning(f"cast spawn failed: {e}")
            return None
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            kill_subprocess_on_timeout(proc)
            return None  # per-call timeout must not abort the batch
        except Exception:  # noqa: BLE001 - per-call failure must not abort the batch
            return None
        if proc.returncode != 0:
            return None
        return (out or b"").decode("utf-8", "replace").strip() or None

    # ------------------------------------------------------------ normalize

    def _finding(self, addr: str, func: str, value: str) -> Dict:
        sev = "info"
        lowered = value.lower()
        if lowered in {"0x0000000000000000000000000000000000000000", "0x", ""}:
            sev = "medium"  # zero owner/admin/implementation is a real hazard signal
        short_func = func.split("(")[0]
        return {
            "id": f"ONCHAIN-{addr[:10]}-{short_func}",
            "engine": "onchain_verify",
            "rule_id": "onchain-read-state",
            "severity": sev,
            "confidence": "high",
            "file": addr,
            "line": 0,
            "column": 0,
            "end_line": 0,
            "message": f"onchain read " + func + " -> " + value,
            "code_snippet": f"cast call " + addr + " " + func,
            "cwe": "CWE-284",
            "owasp": "A01:2021-Broken Access Control",
        }