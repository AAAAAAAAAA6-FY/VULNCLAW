"""R21 /idor FN 修复守卫：_technical_signal_present 与 _local_rule_verify 的 IDOR 分支。

病灶（R21 收官，检出率 95.8% / FN 3）：
  GT /idor?id=1&q= 在 R21 引擎层成功产出 finding
  （src/vulnclaw/engines/auth_idor_engines.py:126-138，
    type='IDOR候选参数' / evidence='发现 ID 参数 id=1，建议进行越权测试'），
  但 phases_verify 侧两张判据表（_technical_signal_present / _local_rule_verify）
  全表无 IDOR 分支 ⇒ type 不含 sql/注入/xss ⇒ 恒 False
  ⇒ 走不到「引擎证据充分」保留分支 ⇒ 被丢 + ai_nonvuln 台账 ⇒ FN。
"""
from __future__ import annotations

import pytest

from vulnclaw.ai.orchestration.phases.phases_verify import (
    _local_rule_verify,
    _technical_signal_present,
)


class TestIdorSignalBranch:
    def test_idor_candidate_has_technical_signal(self):
        vuln = {
            "type": "IDOR候选参数",
            "evidence": "发现 ID 参数 id=1，建议进行越权测试",
            "is_candidate": True,
            "method": "idor_candidate",
            "severity": "Info",
        }
        assert _technical_signal_present(vuln) is True

    def test_idor_candidate_matches_local_rule(self):
        vuln = {"type": "IDOR候选参数", "evidence": "发现 ID 参数 id=1，建议进行越权测试"}
        assert _local_rule_verify(None, vuln) == "idor_candidate_marker"

    def test_idor_horizontal_access_signal(self):
        vuln = {"type": "越权访问-水平", "evidence": "可访问他人订单 order_id=1001"}
        assert _technical_signal_present(vuln) is True
        assert _local_rule_verify(None, vuln) == "idor_candidate_marker"

    def test_idor_without_evidence_is_not_signal(self):
        vuln = {"type": "IDOR候选参数", "evidence": ""}
        assert _technical_signal_present(vuln) is False
        assert _local_rule_verify(None, vuln) == ""

    @pytest.mark.parametrize(
        "vuln",
        [
            {"type": "missing_security_headers", "evidence": "缺少 X-Frame-Options"},
            {"type": "敏感信息泄露: aws_key", "evidence": "AKIAIOSFODNN7EXAMPLE"},
            {"type": "SQL注入-报错注入", "evidence": "You have an error in your SQL syntax"},
            {"type": "XSS-反射型", "evidence": "<script>alert(1)</script>"},
            {"type": "Struts2 OGNL注入", "evidence": "%{123+456} = 579"},
        ],
    )
    def test_non_idor_behaviour_unchanged(self, vuln):
        # 回归锁：IDOR 分支不得吞掉其它族的既有判据
        expected_signal = vuln["type"] not in ("missing_security_headers", "敏感信息泄露: aws_key")
        assert _technical_signal_present(vuln) is expected_signal
