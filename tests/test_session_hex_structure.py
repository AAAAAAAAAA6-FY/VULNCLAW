# -*- coding: utf-8 -*-
"""tests/test_session_hex_structure.py —— 引擎改进族1 守卫（natas19 hex 结构 session id）

实证背景：natas19 PHPSESSID=hex("NNN-admin")（样本 3130382d61646d696e），
原熵分析三条件（时间戳/长度<16/纯数字）全漏；新增 hex-decode 结构分支补齐。
"""
import secrets

import pytest

from vulnclaw.engines.auth_token_engines import SessionEngine


def _eng() -> SessionEngine:
    return SessionEngine.__new__(SessionEngine)


def test_natas19_hex_encoded_structure_flagged():
    f = _eng()._analyze_session_id_entropy("PHPSESSID", "3130382d61646d696e", "http://t/")
    assert f is not None
    assert "可解码结构" in f["type"]
    assert "'108-admin'" in f["evidence"]
    assert f["severity"] == "High"


def test_hex_decodable_literal_flagged():
    f = _eng()._analyze_session_id_entropy("SID", "3939392d736563726574", "http://t/")
    assert f is not None and "可解码结构" in f["type"]


def test_random_hex_not_flagged_by_structure_branch():
    value = secrets.token_hex(16)
    f = _eng()._analyze_session_id_entropy("SID", value, "http://t/")
    # 真（伪）随机 32 hex 解不出可读结构——不得命中新分支
    assert f is None or "可解码结构" not in f["type"]


@pytest.mark.parametrize("value,expect", [
    ("1234567890", "时间戳"),
    ("12345", "长度过短"),
    ("1234567890123456", "字符集过于简单"),
])
def test_legacy_branches_still_work(value, expect):
    f = _eng()._analyze_session_id_entropy("SID", value, "http://t/")
    assert f is not None and expect in f["type"]
