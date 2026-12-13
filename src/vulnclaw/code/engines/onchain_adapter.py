# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Onchain read-only verification adapter (A-layer P2, 2026-12-06).

Reads live contract state over a plain JSON-RPC endpoint and reports the
observed values as evidence findings.

Transport
---------
* eth_call for owner() / admin() / implementation();
* eth_getStorageAt for the EIP-1967 implementation slot
  (0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc)
  so proxy contracts are resolved to their logic contract.

Both requests go through vulnclaw.core.utils.async_post with
use_shared=False (the shared aiohttp session does not survive the Arc RPC
endpoint) and no_dedup=True (every read is a distinct observation that must
not be deduplicated).

ABI selectors are computed by a self-contained keccak-256 implementation
(Ethereum variant), so no extra dependency is required.

Fail-closed gates:
* ENABLE_SAST=0 -> skip;
* settings.onchain_rpc_url empty -> skip (no RPC endpoint configured);
* no 0x-address literal under the target -> raise (not an onchain-verifiable
  target).

Read-only only: no transaction is ever signed or sent.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_post

# --------------------------------------------------------------------------
# keccak-256 (Ethereum variant) - self-contained, no extra dependency.
# --------------------------------------------------------------------------
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rol64(value: int, shift: int) -> int:
    shift %= 64
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(lanes):
    """One keccak-f[1600] permutation, in place."""
    for rnd in range(24):
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                lanes[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(lanes[x][y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                lanes[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        lanes[0][0] ^= _KECCAK_RC[rnd]
    return lanes


def keccak256(data: bytes) -> bytes:
    """Ethereum keccak-256 digest (NOT NIST SHA3-256)."""
    rate = 136
    lanes = [[0] * 5 for _ in range(5)]
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            lanes[i % 5][i // 5] ^= lane
        lanes = _keccak_f1600(lanes)
    out = bytearray()
    for i in range(4):
        out += lanes[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out)


def abi_selector(signature: str) -> str:
    """4-byte ABI selector as hex string (no 0x prefix)."""
    return keccak256(signature.encode("utf-8")).hex()[:8]


class OnchainVerifyAdapter:
    """只读链上验证适配器（A 层 P2）。

    对源码中出现的合约地址做只读 eth_call（owner/admin/implementation）与
    EIP-1967 实现槽读取，把链上实际状态回填为 evidence finding；只读，
    永不签名或发送交易。
    """

    _READ_FUNCS = ("owner()", "admin()", "implementation()")
    _ADDR_RE = re.compile(r"0[xX][a-fA-F0-9]{40}")
    _MAX_CALLS = 20
    _EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    _ZERO_ADDR = "0x0000000000000000000000000000000000000000"

    def __init__(self, timeout: int = 120):
        self.timeout = timeout
        self._rpc_id = 0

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
        findings: List[Dict] = []
        for addr in addrs[: self._MAX_CALLS]:
            for func in self._READ_FUNCS:
                res = await self._eth_call(rpc_url, addr, func)
                if res is None:
                    continue
                findings.append(self._finding(addr, func, res))
            impl = await self._eth_get_storage(rpc_url, addr, self._EIP1967_IMPL_SLOT)
            if impl is not None:
                findings.append(self._finding(addr, "eip1967_implementation()", impl))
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

    def _block_tag(self) -> str:
        """Block tag / hex block number for eth_call and eth_getStorageAt."""
        raw = (settings.onchain_fork_block or "").strip()
        if not raw:
            return "latest"
        if raw.lower().startswith("0x"):
            return raw
        try:
            return hex(int(raw))
        except (TypeError, ValueError):
            return "latest"

    def _next_id(self) -> int:
        self._rpc_id += 1
        return self._rpc_id

    async def _eth_call(self, rpc_url: str, addr: str, func: str) -> Optional[str]:
        selector = abi_selector(func)
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "eth_call",
            "params": [{"to": addr, "data": "0x" + selector}, self._block_tag()],
        }
        raw = await self._rpc(rpc_url, payload)
        if raw is None:
            return None
        return self._decode_word(raw)

    async def _eth_get_storage(self, rpc_url: str, addr: str, slot: str) -> Optional[str]:
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "eth_getStorageAt",
            "params": [addr, slot, self._block_tag()],
        }
        raw = await self._rpc(rpc_url, payload)
        if raw is None:
            return None
        word = self._decode_word(raw)
        if word is None or word == self._ZERO_ADDR:
            return None  # slot empty => not an EIP-1967 proxy
        return word

    async def _rpc(self, rpc_url: str, payload: Dict) -> Optional[Any]:
        """One JSON-RPC round trip. Returns the "result" member, or None."""
        body = json.dumps(payload)
        try:
            status, text, _headers = await async_post(
                rpc_url,
                data=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout,
                no_retry=True,
                no_dedup=True,
                use_shared=False,
            )
        except Exception as e:  # noqa: BLE001 - per-call failure must not abort the batch
            logger.warning(f"onchain rpc request failed: {e}")
            return None
        if int(status or 0) != 200:
            logger.warning(f"onchain rpc returned status={status}")
            return None
        try:
            parsed = json.loads(text or "{}")
        except Exception:  # noqa: BLE001 - non-JSON body is not a usable result
            return None
        if not isinstance(parsed, dict):
            return None
        if parsed.get("error"):
            return None
        return parsed.get("result")

    @staticmethod
    def _decode_word(raw: Any) -> Optional[str]:
        """Normalize a 32-byte ABI word into a 20-byte address string."""
        if not isinstance(raw, str):
            return None
        value = raw.strip().lower()
        if value.startswith("0x"):
            value = value[2:]
        if not value:
            return None
        if len(value) >= 40:
            value = value[-40:]
        return "0x" + value

    # ------------------------------------------------------------ normalize

    def _finding(self, addr: str, func: str, value: str) -> Dict:
        sev = "info"
        lowered = value.lower()
        if lowered in {self._ZERO_ADDR, "0x", ""}:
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
            "message": "onchain read " + func + " -> " + value,
            "code_snippet": f"eth_call {addr} {func} (json-rpc)",
            "cwe": "CWE-284",
            "owasp": "A01:2021-Broken Access Control",
        }
