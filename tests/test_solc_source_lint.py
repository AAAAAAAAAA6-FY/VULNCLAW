# -*- coding: utf-8 -*-
"""SolcSourceLintEngine 守卫：fail-closed 门 / 四模式正负例 / 13 字段契约。"""
import asyncio

import pytest

from vulnclaw.code.engines.solc_source_lint import SolcSourceLintEngine


def _run(coro):
    return asyncio.run(coro)


GOOD_ERC20 = """
pragma solidity ^0.8.0;
contract OK {
    IERC20 public paymentToken;
    function pay(uint256 amount) external {
        require(paymentToken.transferFrom(msg.sender, address(this), amount), "TF");
    }
}"""

BAD_ERC20 = """
pragma solidity ^0.8.0;
contract Bad {
    IERC20 public fiatToken;
    function pay(uint256 amount) external {
        fiatToken.transferFrom(msg.sender, address(this), amount);
    }
}"""

ECRECOVER_GOOD = """
pragma solidity ^0.8.0;
contract G {
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s, address who) external pure {
        address rec = ecrecover(h, v, r, s);
        require(rec != address(0), "bad sig");
        require(rec == who, "no");
    }
}"""

ECRECOVER_BAD = """
pragma solidity ^0.8.0;
contract B {
    function check(bytes32 h, uint8 v, bytes32 r, bytes32 s, address who) external pure {
        require(ecrecover(h, v, r, s) == who, "no");
    }
}"""

TXORIGIN_BAD = """
pragma solidity ^0.8.0;
contract T {
    address owner;
    function auth() external view {
        require(tx.origin == owner, "no");
    }
}"""

TXORIGIN_OK = """
pragma solidity ^0.8.0;
contract T2 {
    function log() external view {
        emit E(tx.origin);
    }
    event E(address);
}"""

TIMESTAMP_BAD = """
pragma solidity ^0.8.0;
contract TS {
    function locked(uint256 deadline) external view {
        require(deadline >= block.timestamp, "late");
    }
}"""

ORACLE_UNUSED_BAD = """
pragma solidity ^0.8.0;
contract OB {
    OptimisticOracleV2Interface optimisticOracle;
    function req() internal {
        optimisticOracle.requestPrice(id, ts, data, token, reward);
        optimisticOracle.setBond(id, ts, data, bond);
        optimisticOracle.setCustomLiveness(id, ts, data, live);
    }
}"""

ORACLE_UNUSED_GOOD = """
pragma solidity ^0.8.0;
contract OG {
    OptimisticOracleV2Interface optimisticOracle;
    function req() internal {
        uint256 totalBond = optimisticOracle.requestPrice(id, ts, data, token, reward);
        optimisticOracle.setCustomLiveness(id, ts, data, live);
    }
}"""

def _mk(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


def test_no_sol_files_fails_closed(tmp_path):
    engine = SolcSourceLintEngine()
    with pytest.raises(RuntimeError) as exc:
        _run(engine.scan(str(tmp_path)))
    assert "SKIPPED" in str(exc.value)


def test_unchecked_transfer_positive_and_negative(tmp_path):
    bad = _mk(tmp_path, "Bad.sol", BAD_ERC20)
    good = _mk(tmp_path, "OK.sol", GOOD_ERC20)
    rows = _run(SolcSourceLintEngine().scan(str(tmp_path)))
    hits = [r for r in rows if r["file"] == str(bad) and r["rule_id"] == "unchecked-transfer"]
    assert len(hits) == 1
    assert hits[0]["cwe"] == "CWE-252"
    assert not any(r["file"] == str(good) and r["rule_id"] == "unchecked-transfer" for r in rows)


def test_ecrecover_zero_check_suppresses(tmp_path):
    _mk(tmp_path, "B.sol", ECRECOVER_BAD)
    _mk(tmp_path, "G.sol", ECRECOVER_GOOD)
    rows = _run(SolcSourceLintEngine().scan(str(tmp_path)))
    by_file = {r["file"]: r["rule_id"] for r in rows if r["rule_id"] == "ecrecover-zero"}
    assert any(f.endswith("B.sol") for f in by_file)
    assert not any(f.endswith("G.sol") for f in by_file)


def test_tx_origin_auth_and_benign_read(tmp_path):
    _mk(tmp_path, "T.sol", TXORIGIN_BAD)
    _mk(tmp_path, "T2.sol", TXORIGIN_OK)
    rows = _run(SolcSourceLintEngine().scan(str(tmp_path)))
    hits = [r for r in rows if r["rule_id"] == "tx-origin-auth"]
    assert len(hits) == 1
    assert hits[0]["file"].endswith("T.sol")
    assert hits[0]["severity"] == "ERROR"


def test_timestamp_dependence(tmp_path):
    _mk(tmp_path, "TS.sol", TIMESTAMP_BAD)
    rows = _run(SolcSourceLintEngine().scan(str(tmp_path)))
    hits = [r for r in rows if r["rule_id"] == "timestamp-dependence"]
    assert len(hits) == 1


def test_finding_contract_13_fields(tmp_path):
    _mk(tmp_path, "Bad.sol", BAD_ERC20)
    rows = _run(SolcSourceLintEngine().scan(str(tmp_path)))
    assert rows
    expected = {
        "id", "engine", "rule_id", "severity", "confidence", "file",
        "line", "column", "end_line", "message", "code_snippet", "cwe", "owasp",
    }
    for row in rows:
        assert expected.issubset(row.keys())
        assert row["engine"] == "sollint"
        assert row["id"].startswith("sollint:")
        assert row["line"] >= 1


def test_single_file_target(tmp_path):
    p = _mk(tmp_path, "Bad.sol", BAD_ERC20)
    rows = _run(SolcSourceLintEngine().scan(str(p)))
    assert len(rows) == 1 and rows[0]["rule_id"] == "unchecked-transfer"


def test_unused_return_positive_negative(tmp_path):
    """unused-return：oracle 调用丢返回值报 / uint 接收不报 / void 方法不报。"""
    bad = _mk(tmp_path, "OB.sol", ORACLE_UNUSED_BAD)
    good = _mk(tmp_path, "OG.sol", ORACLE_UNUSED_GOOD)
    rows = _run(SolcSourceLintEngine().scan(str(tmp_path)))
    hits = [r for r in rows if r["rule_id"] == "unused-return"]
    bad_hits = [r for r in hits if r["file"] == str(bad)]
    assert len(bad_hits) == 2  # requestPrice + setBond（setCustomLiveness 是 void 不报）
    assert all(r["cwe"] == "CWE-252" and r["confidence"] == "MEDIUM" for r in bad_hits)
    assert not any(r["file"] == str(good) and r["rule_id"] == "unused-return" for r in rows)