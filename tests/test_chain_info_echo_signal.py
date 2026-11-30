# -*- coding: utf-8 -*-
"""chain_info.echo_feature 判据守卫（R16「回显证据被丢弃」）。

## 缺陷（R16 实证）

`engines/base.py::annotate_chain_info` 旧实现只用 evidence 文本正则
（`反射|回显|reflect|echo|状态码|差异`）推导 `chain_info["echo_feature"]`，
而真实引擎写出的 evidence 形态**不含这些词**：

  * XSS 引擎：`[context=body] <pre>1 row: id=<script>alert(1)</script></pre>`
  * 报错注入：`SQL错误特征(新出现): : SELECT * FROM users WHERE id='1'1'`

payload 明明白白回显在响应片段里，`echo_feature` 却是 False ⇒ 下游
`ai/orchestration/phases/phases_verify.py::_downgrade_unconfirmed_verdict` 的
`no_evidence = (http_status in (None, "", 0)) or (echo is False)` 命中，
把引擎已证明的漏洞降级成「待人工复核（无回显/无响应证据）」。

## 本守卫钉什么

1. 正向判定：结构化技术凭据（响应片段形态 / diff_ratio / ab_verified /
   reflection_verified / time_based / sql_error_phrases / digit_skeleton_verified）
   必须被判成 True；
2. 反向：**没有任何**技术凭据、evidence 是普通文本时必须是 False
   （防「恒 true」把降级闸门整体废掉）；
3. 向后兼容：原有中英文关键词分支（如「反射」）仍为 True；
4. 状态取值：finding 里的 `status` / `http_status` / `status_code` / `http_code`
   都要认，且 `status` 优先级不变。

测试全部离线纯函数，不触网。
"""
from __future__ import annotations
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）

import pytest

from vulnclaw.engines import base as base_mod
from vulnclaw.engines.base import annotate_chain_info


# ---------------------------------------------------------------------------
# R16 报告里被误判成「无回显」的两条真实 evidence —— 逐字取自报告，勿改
# ---------------------------------------------------------------------------
R16_XSS_EVIDENCE = "[context=body] <pre>1 row: id=<script>alert(1)</script></pre>"
R16_SQLI_EVIDENCE = "SQL错误特征(新出现): : SELECT * FROM users WHERE id='1'1'"
#: 两条都不含旧关键词（反射/回显/reflect/echo/状态码/差异）—— 这才是缺陷成因
_LEGACY_KEYWORDS = ("反射", "回显", "reflect", "echo", "状态码", "差异")

_URL = LAB_BASE + "/x?q=1"


def _ci(finding):
    """跑一遍 annotate_chain_info，只取 chain_info 便于断言。"""
    return annotate_chain_info(dict(finding), _URL, "q")["chain_info"]


def _echo(finding):
    return _ci(finding)["echo_feature"]


# ---------------------------------------------------------------------------
# 0. 前置：两条真实 evidence 确实不含旧关键词（否则下面两条会「假通过」）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("evidence", [R16_XSS_EVIDENCE, R16_SQLI_EVIDENCE])
def test_r16_evidence_has_no_legacy_keyword(evidence):
    """若这条红了，说明样本本身带旧关键词 ⇒ 后面两条用例证明不了缺陷。"""
    low = evidence.lower()
    assert not [k for k in _LEGACY_KEYWORDS if k in low], evidence


# ---------------------------------------------------------------------------
# 1. helper 必须是模块级纯函数（只读 finding 字典，便于单测）
# ---------------------------------------------------------------------------
def test_echo_signal_helper_is_module_level_pure():
    """`_evidence_echo_signal(finding) -> bool` 必须存在且不改动入参。"""
    helper = getattr(base_mod, "_evidence_echo_signal", None)
    assert callable(helper), "base.py 缺少模块级纯函数 _evidence_echo_signal"
    finding = {"type": "XSS", "evidence": R16_XSS_EVIDENCE}
    snapshot = dict(finding)
    assert helper(finding) is True
    assert finding == snapshot, f"helper 动了入参：{finding}"
    # 脏输入不得抛
    assert helper({}) is False
    assert helper(None) is False


# ---------------------------------------------------------------------------
# 2. R16 两条真实 evidence：真回显必须判 True（红态会失败）
# ---------------------------------------------------------------------------
def test_r16_xss_response_fragment_is_echo():
    """R16 #29：响应片段被贴进证据（context=body + <pre>）⇒ echo_feature=True。"""
    ci = _ci({"type": "反射型XSS", "evidence": R16_XSS_EVIDENCE})
    assert ci["echo_feature"] is True, f"R16 XSS 真回显被判无回显：{ci}"


def test_r16_sqli_error_evidence_is_echo():
    """R16 #28：报错注入的 SQL 错误证据 + diff_ratio/sql_error_phrases ⇒ True。"""
    ci = _ci({
        "type": "报错型SQL注入",
        "evidence": R16_SQLI_EVIDENCE,
        "diff_ratio": 0.5,
        "sql_error_phrases": ["sqlite error", "near"],
    })
    assert ci["echo_feature"] is True, f"R16 SQLi 报错证据被判无回显：{ci}"


# ---------------------------------------------------------------------------
# 3. 结构化技术凭据（逐个来源）
# ---------------------------------------------------------------------------
def test_diff_ratio_alone_is_echo_signal():
    """只有 diff_ratio=0.42、evidence 无任何关键词 ⇒ 差分本身就是回显凭据。"""
    ci = _ci({"type": "XSS", "evidence": "两次请求的响应长度不等", "diff_ratio": 0.42})
    assert ci["echo_feature"] is True, ci


def test_sql_error_phrases_alone_is_echo_signal():
    """只有 sql_error_phrases=["SQLITE"] ⇒ 报错回显凭据成立。"""
    ci = _ci({"type": "SQL注入", "evidence": "命中错误串", "sql_error_phrases": ["SQLITE"]})
    assert ci["echo_feature"] is True, ci


@pytest.mark.parametrize("flag", [
    "ab_verified",
    "reflection_verified",
    "time_based",
    "digit_skeleton_verified",
    "lfi_verified",
])
def test_verified_flags_are_echo_signals(flag):
    """引擎自证类布尔字段为真 ⇒ 有技术证据（键名均真实存在于引擎产出）。"""
    ci = _ci({"type": "XSS", "evidence": "引擎侧已自证", flag: True})
    assert ci["echo_feature"] is True, f"{flag}=True 未被认作回显凭据：{ci}"


@pytest.mark.parametrize("flag", [
    "ab_verified",
    "reflection_verified",
    "time_based",
    "digit_skeleton_verified",
])
def test_false_flags_are_not_echo_signals(flag):
    """显式 False 不算凭据（不许把 False 读成 True）。"""
    ci = _ci({"type": "XSS", "evidence": "引擎侧未自证", flag: False})
    assert ci["echo_feature"] is False, f"{flag}=False 被误判成回显：{ci}"


# ---------------------------------------------------------------------------
# 4. 防「恒 true」：无技术凭据的普通文本必须 False
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("finding", [
    {"type": "XSS", "evidence": "目标返回了默认页面，未观察到异常行为"},
    {"type": "XSS", "evidence": "", "diff_ratio": 0},
    {"type": "XSS"},
    {"type": "信息泄露", "evidence": "目录可列", "diff_ratio": 0.0,
     "sql_error_phrases": []},
    {"type": "XSS", "evidence": "疑似跨站脚本风险", "ab_verified": False},
])
def test_plain_evidence_without_credentials_is_false(finding):
    """没有任何结构化凭据 + 普通 evidence ⇒ False（否则降级闸门被整体废掉）。"""
    ci = _ci(finding)
    assert ci["echo_feature"] is False, f"无凭据被判成回显（恒 true 回归）：{finding} -> {ci}"


# ---------------------------------------------------------------------------
# 5. 向后兼容：原有关键词分支必须保留
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("evidence", [
    "参数存在反射",
    "响应差异明显",
    "payload echo 在页面中",
    "状态码发生变化",
])
def test_legacy_keyword_branch_still_true(evidence):
    """旧关键词分支（反射/差异/echo/状态码）不得被新实现删掉。"""
    ci = _ci({"type": "XSS", "evidence": evidence})
    assert ci["echo_feature"] is True, f"向后兼容被破坏：{evidence} -> {ci}"


# ---------------------------------------------------------------------------
# 6. 状态取值健壮性：status / http_status / status_code / http_code
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("finding,expected", [
    ({"status": 200}, 200),
    ({"http_status": 403}, 403),
    ({"status_code": 200}, 200),
    ({"status_code": 500}, 500),
    ({"http_code": 302}, 302),
    ({"status": 201, "http_status": 500, "status_code": 404}, 201),
    ({"status": None, "status_code": 200}, 200),
    ({"status": "", "http_status": 0}, 0),
    ({}, None),
])
def test_chain_info_status_keys(finding, expected):
    """finding 里带的状态字段都要认（status 优先级保持不变）。"""
    ci = _ci(dict(finding, type="XSS", evidence="反射"))
    assert ci["http_status"] == expected, f"{finding} -> {ci['http_status']!r}"


def test_status_alone_does_not_imply_echo():
    """有状态码 ≠ 有回显：两者是独立判据，不得互相顶替。"""
    ci = _ci({"type": "XSS", "status_code": 200, "evidence": "返回了默认页面"})
    assert ci["http_status"] == 200
    assert ci["echo_feature"] is False, ci


# ---------------------------------------------------------------------------
# 7. 端到端：R16 两条不再被 _downgrade_unconfirmed_verdict 降级
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("finding", [
    {"type": "反射型XSS", "evidence": R16_XSS_EVIDENCE, "ai_verdict": "真实漏洞"},
    {"type": "报错型SQL注入", "evidence": R16_SQLI_EVIDENCE,
     "diff_ratio": 0.5, "sql_error_phrases": ["sqlite error"], "ai_verdict": "真实漏洞"},
])
def test_r16_findings_survive_downgrade_gate(finding):
    """验输入侧修好后，phases_verify 的降级判据不再命中（不改它的逻辑）。"""
    try:
        from vulnclaw.ai.orchestration.phases import phases_verify as pv
    except (ImportError, AttributeError) as exc:  # pragma: no cover - 缺依赖时跳过
        pytest.skip(f"phases_verify 无法导入: {exc}")
    vuln = annotate_chain_info(dict(finding, status_code=200), _URL, "q")
    out = pv._downgrade_unconfirmed_verdict(dict(vuln))
    assert out["ai_verdict"] == "真实漏洞", f"真回显仍被降级：{out.get('ai_verdict')!r}"
    assert "chain_info" in out and out["chain_info"]["echo_feature"] is True
