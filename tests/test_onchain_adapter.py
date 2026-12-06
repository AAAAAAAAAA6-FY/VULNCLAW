# -*- coding: utf-8 -*-
"""tests/test_onchain_adapter.py —— OnchainVerifyAdapter 契约守卫（2026-12-06 A 层 P2）。"""
import asyncio
import pytest

from vulnclaw.code.engines import onchain_adapter as oc_mod
from vulnclaw.code.engines.onchain_adapter import OnchainVerifyAdapter
from vulnclaw.core.settings import settings


def _with(monkeypatch, **kv):
    for k, v in kv.items():
        monkeypatch.setattr(oc_mod.settings, k, v)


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
    import tempfile, os
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "a.sol")
        a1 = "0x" + "ab" * 20
        a2 = "0x" + "cd" * 20
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(a1 + " " + a2.upper() + " " + a1)
        got = oc._collect_addresses(__import__("pathlib").Path(td))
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