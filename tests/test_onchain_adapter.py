# -*- coding: utf-8 -*-
"""tests/test_onchain_adapter.py —— OnchainVerifyAdapter 契约守卫（A 层 P2）。"""
import asyncio
import json as json_lib
import os
import tempfile
from pathlib import Path

import pytest

from vulnclaw.code.engines import onchain_adapter as oc_mod
from vulnclaw.code.engines.onchain_adapter import OnchainVerifyAdapter
from vulnclaw.core.settings import settings


def _with(monkeypatch, **kv):
    for k, v in kv.items():
        monkeypatch.setattr(oc_mod.settings, k, v)


def _stub_post(monkeypatch, handler):
    """Replace the module-level async_post; record calls, return handler(payload)."""
    calls = []

    async def _fake_post(url, data=None, session=None, headers=None, timeout=None,
                         no_retry=False, **kwargs):
        payload = json_lib.loads(data) if data else {}
        calls.append({"url": url, "payload": payload, "kwargs": kwargs})
        status, body = handler(payload)
        return status, body, {}

    monkeypatch.setattr(oc_mod, "async_post", _fake_post)
    return calls


def test_no_rpc_url_fail_closed(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="", onchain_fork_block="")
    oc = OnchainVerifyAdapter(timeout=5)
    assert asyncio.run(oc.scan(str(tmp_path))) == []


def test_sast_disabled_skip(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=False, onchain_rpc_url="http://rpc", onchain_fork_block="")
    oc = OnchainVerifyAdapter(timeout=5)
    assert asyncio.run(oc.scan(str(tmp_path))) == []


def test_no_address_raises(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="http://rpc", onchain_fork_block="")
    (tmp_path / "note.txt").write_text("no address here", encoding="utf-8")
    oc = OnchainVerifyAdapter(timeout=5)
    with pytest.raises(RuntimeError, match="no 0x-address"):
        asyncio.run(oc.scan(str(tmp_path)))


def test_collect_addresses_dedup_order():
    oc = OnchainVerifyAdapter(timeout=5)
    with tempfile.TemporaryDirectory() as td:
        a1 = "0x" + "ab" * 20
        a2 = "0x" + "cd" * 20
        with open(os.path.join(td, "a.sol"), "w", encoding="utf-8") as fh:
            fh.write(a1 + " " + a2.upper() + " " + a1)
        got = oc._collect_addresses(Path(td))
    assert got == [a1, a2.lower()]  # dedup case-insensitive, order-stable


def test_finding_zero_owner_is_medium():
    oc = OnchainVerifyAdapter(timeout=5)
    z = "0x" + "00" * 20
    f = oc._finding(z, "owner()", z)
    assert f["severity"] == "medium" and f["cwe"] == "CWE-284"
    f2 = oc._finding("0x" + "11" * 20, "owner()", "0x" + "22" * 20)
    assert f2["severity"] == "info"


def test_settings_keys_declared():
    # 防死配置：新键必须真实存在（canonical settings）
    assert hasattr(settings, "onchain_rpc_url")
    assert hasattr(settings, "onchain_fork_block")


# ---------------------------------------------------------------- crypto

def test_keccak256_empty_vector():
    assert oc_mod.keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


def test_abi_selector_known_vectors():
    assert oc_mod.abi_selector("owner()") == "8da5cb5b"
    assert oc_mod.abi_selector("admin()") == "f851a440"
    assert oc_mod.abi_selector("implementation()") == "5c60da1b"


# ---------------------------------------------------------------- transport

_OWNER_WORD = "0x" + "11" * 32
_ZERO_WORD = "0x" + "00" * 32
_SLOT_WORD = "0x" + "22" * 32


def _handler(payload):
    method = payload["method"]
    if method == "eth_getStorageAt":
        return 200, json_lib.dumps({"result": _ZERO_WORD})
    data = payload["params"][0]["data"]
    if data.endswith("8da5cb5b"):
        return 200, json_lib.dumps({"result": _OWNER_WORD})
    if data.endswith("f851a440"):
        return 200, json_lib.dumps({"result": _ZERO_WORD})
    return 200, json_lib.dumps({"error": {"code": 3, "message": "execution reverted"}})


def test_scan_reads_state_via_json_rpc(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="https://rpc.example",
          onchain_fork_block="")
    addr = "0x" + "ab" * 20
    (tmp_path / "a.sol").write_text(addr, encoding="utf-8")
    calls = _stub_post(monkeypatch, _handler)
    oc = OnchainVerifyAdapter(timeout=5)
    findings = asyncio.run(oc.scan(str(tmp_path)))
    ids = sorted(f["id"] for f in findings)
    assert ids == ["ONCHAIN-0xabababab-admin", "ONCHAIN-0xabababab-owner"]
    owner = [f for f in findings if f["id"].endswith("-owner")][0]
    admin = [f for f in findings if f["id"].endswith("-admin")][0]
    assert owner["severity"] == "info"
    assert "0x" + "11" * 20 in owner["message"]
    assert admin["severity"] == "medium"  # zero admin address is a hazard signal
    # transport contract: dedicated session + no dedup (every read is distinct)
    assert calls, "expected JSON-RPC calls"
    for call in calls:
        assert call["kwargs"].get("use_shared") is False
        assert call["kwargs"].get("no_dedup") is True
        assert call["url"] == "https://rpc.example"
    eth_calls = [c for c in calls if c["payload"]["method"] == "eth_call"]
    assert eth_calls, "expected eth_call requests"
    assert eth_calls[0]["payload"]["params"][0]["to"] == addr
    assert eth_calls[0]["payload"]["params"][1] == "latest"


def test_scan_reports_eip1967_implementation(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="https://rpc.example",
          onchain_fork_block="")
    addr = "0x" + "cd" * 20
    (tmp_path / "a.sol").write_text(addr, encoding="utf-8")

    def handler(payload):
        if payload["method"] == "eth_getStorageAt":
            return 200, json_lib.dumps({"result": _SLOT_WORD})
        return 200, json_lib.dumps({"error": {"code": 3, "message": "execution reverted"}})

    _stub_post(monkeypatch, handler)
    oc = OnchainVerifyAdapter(timeout=5)
    findings = asyncio.run(oc.scan(str(tmp_path)))
    ids = [f["id"] for f in findings]
    assert ids == ["ONCHAIN-0xcdcdcdcd-eip1967_implementation"]
    assert "0x" + "22" * 20 in findings[0]["message"]


def test_rpc_error_response_yields_no_finding(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="https://rpc.example",
          onchain_fork_block="")
    (tmp_path / "a.sol").write_text("0x" + "ab" * 20, encoding="utf-8")

    def handler(payload):
        return 200, json_lib.dumps({"error": {"code": -32000, "message": "boom"}})

    _stub_post(monkeypatch, handler)
    oc = OnchainVerifyAdapter(timeout=5)
    assert asyncio.run(oc.scan(str(tmp_path))) == []


def test_rpc_transport_failure_yields_no_finding(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="https://rpc.example",
          onchain_fork_block="")
    (tmp_path / "a.sol").write_text("0x" + "ab" * 20, encoding="utf-8")

    def handler(payload):
        return 0, "[REQUEST-FAILED] Timeout after 5s", {}

    _stub_post(monkeypatch, handler)
    oc = OnchainVerifyAdapter(timeout=5)
    assert asyncio.run(oc.scan(str(tmp_path))) == []


def test_block_tag_from_fork_block_setting(monkeypatch, tmp_path):
    _with(monkeypatch, enable_sast=True, onchain_rpc_url="https://rpc.example",
          onchain_fork_block="1234")
    (tmp_path / "a.sol").write_text("0x" + "ab" * 20, encoding="utf-8")
    calls = _stub_post(monkeypatch, _handler)
    oc = OnchainVerifyAdapter(timeout=5)
    asyncio.run(oc.scan(str(tmp_path)))
    tags = {c["payload"]["params"][-1] for c in calls}
    assert tags == {"0x4d2"}
