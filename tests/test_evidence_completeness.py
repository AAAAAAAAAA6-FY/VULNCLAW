"""证据完整性守卫（2026-10-17）。

钉住两类此前缺失、却决定"能否独立复核"的证据字段：
  1. reflection_location —— 反射型必须能区分可执行上下文与无害回显
  2. cross_identity_evidence —— 越权型必须是对比证据（单请求无法证明）
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

TOK = "UNIQTOKEN123"


@pytest.mark.parametrize("label,text,expect", [
    ("plain", "<div>" + TOK + "</div>", "html_body"),
    ("attr", '<img src="' + TOK + '">', "html_attribute"),
    ("script_raw", "<script>var x=" + TOK + ";</script>", "script_raw"),
    ("script_string", '<script>var x="' + TOK + '";</script>', "script_string"),
    ("comment", "<!-- " + TOK + " -->", "comment"),
    ("json", '{"k": "' + TOK + '"}', "json_value"),
])
def test_reflection_context_classification(label, text, expect):
    """六种上下文必须被正确区分（可执行 vs 无害）。"""
    from vulnclaw.core.reflective_validator import ReflectiveValidator

    got = ReflectiveValidator.classify_reflection_context(text, TOK)
    assert got == expect, f"{label}: 期望 {expect}，实际 {got}"


def test_reflection_context_missing_token_is_unknown():
    """token 不在文本里 => unknown（不猜）。"""
    from vulnclaw.core.reflective_validator import ReflectiveValidator

    assert ReflectiveValidator.classify_reflection_context("no token here", TOK) == "unknown"


def test_cross_identity_evidence_has_both_sides():
    """越权证据必须同时包含两侧（缺一侧即不可复核）。"""
    from vulnclaw.core.exploit_verify import SafeExploit

    ev = SafeExploit.build_cross_identity_evidence(
        "http://t.local/api/user/1", "http://t.local/api/user/2",
        role_a="owner", role_b="other",
        resp_a=(200, '{"id":1}', {}),
        resp_b=(200, '{"id":1}', {}),
        resource_id="user:1",
    )
    for k in ("url_a", "url_b", "role_a", "role_b", "resource_identifier",
              "response_a", "response_b"):
        assert k in ev, f"缺少字段 {k}"
    assert ev["response_a"]["status"] == 200
    assert ev["response_b"]["status"] == 200
    assert ev["role_a"] == "owner" and ev["role_b"] == "other"


def test_cross_identity_evidence_tolerates_missing_response():
    """响应缺失时不得抛异常（返回空 dict 即可）。"""
    from vulnclaw.core.exploit_verify import SafeExploit

    ev = SafeExploit.build_cross_identity_evidence("u1", "u2", resp_a=None, resp_b=None)
    assert ev["response_a"] == {} and ev["response_b"] == {}


def test_reconstructability_fields_include_new_evidence():
    """两项新证据字段必须在可重建性检查表里。"""
    from vulnclaw.core.adjudication import RECONSTRUCTABILITY_FIELDS

    assert "reflection_location" in RECONSTRUCTABILITY_FIELDS
    assert "cross_identity_evidence" in RECONSTRUCTABILITY_FIELDS
