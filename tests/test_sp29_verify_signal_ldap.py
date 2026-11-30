# -*- coding: utf-8 -*-
"""SP29: 验证兜底信号补全——LDAP/反序列化/命令注入时间盲注的引擎证据
不再被 LLM 一票否决后静默丢弃（根因修复回归测试）。

另含 P0-④（2026-10-15）：验证档位判据不得只看自评严重度，
带客观技术证据的 finding 必须拿到完整验证深度。
"""
from vulnclaw.ai.orchestration.phases.phases_verify import (
    _local_rule_verify,
    _severity_verify_plan,
    _technical_signal_present,
)


class TestTechnicalSignal:
    def test_ldap_error_echo_high(self):
        """LDAP 报错回显（LDAPException）必须视为强证据，即使 type 含'注入'也不走 SQL 分支。"""
        v = {"type": "LDAP注入(通配符-全部匹配)", "evidence": "javax.naming.NamingException: LDAPException; invalid search filter"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "ldap_error_marker"

    def test_ldap_result_code(self):
        v = {"type": "LDAP注入(OR注入-admin)", "evidence": "result code 32, LDAP search failed"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "ldap_error_marker"

    def test_ldap_suspicious_diff_only_fp(self):
        """仅响应差分无 LDAP 错误特征：严格误报策略下不保留。"""
        v = {"type": "LDAP注入-疑似(*)(uid=*)", "evidence": "响应长度异常变化 23.5%，可能返回额外数据"}
        assert _technical_signal_present(v) is False
        assert _local_rule_verify(None, v) == ""

    def test_cmdi_cmd_exec_flag(self):
        v = {"type": "命令注入-CMD执行(id)", "evidence": "检测到命令输出: uid=0(root)", "cmd_exec": True}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "engine_hard_flag"

    def test_cmdi_time_verified_flag(self):
        v = {"type": "命令注入-时间盲注(ping -c 10 127.0.0.1)", "time_verified": True,
             "evidence": "延时 payload 两次平均 5.2s，sleep 0 对照 0.3s，差异显著（A/B 复核通过）"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "engine_hard_flag"

    def test_cmdi_time_evidence_no_flag(self):
        """即使标志缺失，时间盲注 A/B 复核证据文本本身也应命中。"""
        v = {"type": "命令注入-时间盲注(ping)", "evidence": "sleep 0 对照 0.2s，A/B 复核通过"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "cmdi_output_marker"

    def test_cmdi_suspicious_diff_only_fp(self):
        v = {"type": "命令注入-疑似(ping)", "evidence": "响应长度异常变化 30.0%"}
        assert _technical_signal_present(v) is False
        assert _local_rule_verify(None, v) == ""

    def test_deser_confirmed_flag(self):
        v = {"type": "反序列化注入-Java Jackson @type 反序列化", "deser_confirmed": True,
             "evidence": "注入 Java Jackson @type 反序列化 后出现 java 反序列化错误回显；经无害 gadget 盲验证（DNS 回调命中(DNSlog/URLDNS)）实锤反序列化可执行"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "engine_hard_flag"

    def test_deser_error_echo_no_flag(self):
        v = {"type": "反序列化注入-Python pickle 反序列化", "evidence": "参数 x 注入 Python pickle 反序列化 后出现 python 反序列化错误回显"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "deser_error_marker"

    def test_deser_sql_branch_not_triggered(self):
        """deser 证据不含 SQL 关键词时不得被通用'注入'分支误放行之外丢弃。"""
        v = {"type": "反序列化注入-Phi", "evidence": "参数 x 注入 后出现 反序列化错误回显（无 SQL 痕迹）"}
        assert "注入" in v["type"]
        assert _technical_signal_present(v) is True

    def test_nosql_error_echo(self):
        """NoSQL(MongoDB) 报错回显应命中 nosql 分支（'NoSQL' 含 'sql' 子串，不得落回 SQL 分支失配）。"""
        v = {"type": "NoSQL注入", "evidence": "Invalid BSON field name 'x' in collection 'users' — MongoDB server error"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "nosql_error_marker"

    def test_nosql_types_without_sql_evidence(self):
        """NoSQL 类型 + 通用异常回显（非 SQL 关键词）也应保留。"""
        v = {"type": "NoSQL注入-疑似", "evidence": "Operation failed: exception parsing query"}
        assert _technical_signal_present(v) is True

    def test_sql_type_still_sql_keywords(self):
        """SQL 类型仍走 SQL 关键词判定（回归）。"""
        v = {"type": "SQL注入-报错注入", "evidence": "You have an error in your SQL syntax near '1'"}
        assert _technical_signal_present(v) is True
        assert _local_rule_verify(None, v) == "sql_error_marker"

    def test_negatives(self):
        assert _technical_signal_present({"type": "LDAP注入-疑似(*)",
                                          "evidence": "响应长度异常变化 10.0%"}) is False
        assert _technical_signal_present({"type": "命令注入-疑似(*)",
                                          "evidence": "响应长度异常变化 5.0%"}) is False
        assert _technical_signal_present({"type": "信息泄露", "evidence": "xxx"}) is False
        assert _local_rule_verify(None, {"type": "信息泄露", "evidence": "xxx"}) == ""

    def test_d2a_sql_negation_context_excluded(self):
        """D2① 回归：否定语境（'未发现 sql 报错'）不得命中 sql_error_marker。"""
        v = {"type": "SQL注入-报错注入", "evidence": "未发现 sql 报错，疑似无注入点"}
        assert _local_rule_verify(None, v) == ""

    def test_d2a_sql_positive_context_still_matched(self):
        """D2① 正向护栏：肯定语境的 sql 报错仍应命中 sql_error_marker。"""
        v = {"type": "SQL注入-报错注入",
             "evidence": "You have an error in your SQL syntax near '1'"}
        assert _local_rule_verify(None, v) == "sql_error_marker"

    def test_d2a_no_injection_negation_excluded(self):
        """D2①：'没有/未发现' 类否定语境不得命中任何关键词标记。"""
        v = {"type": "SQL注入", "evidence": "没有发现 sql 注入，响应正常"}
        assert _local_rule_verify(None, v) == ""


class TestVerifyDepthFromTechnicalSignal:
    """P0-④（2026-10-15）：验证档位不得只看自评严重度。

    病灶：`_severity_verify_plan` 原来只按 severity 给档位，Medium 的
    `do_exploit`/`do_oob_poll` 恒为 False。而 severity 是引擎自评，保守评级会把
    已经拿到实锤证据的 finding 压到 Medium，于是它们被排除在 OOB 长轮询与
    利用对比之外 ⇒「已确认比例偏低」。修法是把判据放宽为
    「严重度 ∈ (Critical, High) 或 客观技术信号」。

    本守卫钉住四条不变量：
      1. 不传 vuln 时逐档行为与历史完全一致（无回归）；
      2. 传了 vuln 但无技术信号时同样不变（不做无根据的加码）；
      3. 有技术信号时三档**同时**为真——尤其 `do_http_verify`，
         因为 `do_oob_poll` 的消费点在 `if plan["do_http_verify"] or ...` 内部，
         只放开 oob 而 http 为假会让该分支永不执行（假接线）；
      4. 判据放宽不等于放行利用：`SafeExploit.auto_exploit` 的 danger_guard
         门卫仍在（默认 deny），本函数只决定「是否多花请求做对比验证」。
    """

    LEGACY = {
        "Critical": {"n_models": 3, "do_http_verify": True, "do_exploit": True, "do_oob_poll": True},
        "High": {"n_models": 3, "do_http_verify": True, "do_exploit": True, "do_oob_poll": True},
        "Medium": {"n_models": 2, "do_http_verify": True, "do_exploit": False, "do_oob_poll": False},
        "Low": {"n_models": 1, "model": "glm-4-flash", "do_http_verify": False,
                "do_exploit": False, "do_oob_poll": False},
        "Info": {"n_models": 1, "do_http_verify": False, "do_exploit": False, "do_oob_poll": False},
    }

    def test_legacy_call_shape_unchanged(self):
        """不传 vuln ⇒ 逐档与历史字面量完全一致（老调用方零影响）。"""
        for sev, want in self.LEGACY.items():
            assert _severity_verify_plan(sev) == want, sev
        assert _severity_verify_plan("NotASeverity") == self.LEGACY["Low"]

    def test_vuln_without_signal_is_noop(self):
        """传了 vuln 但没有客观证据 ⇒ 档位不变（不得凭空加码）。"""
        bare = {"type": "some_engine_hit", "severity": "Medium", "evidence": ""}
        assert _technical_signal_present(bare) is False
        assert _severity_verify_plan("Medium", bare) == self.LEGACY["Medium"]

    def test_vuln_none_takes_legacy_path(self):
        assert _severity_verify_plan("Medium", None) == self.LEGACY["Medium"]

    def test_medium_with_signal_gets_full_depth(self):
        """任一独立证据形态都应补足三档（含 do_http_verify）。"""
        signals = (
            {"file_read": True}, {"dir_listing": True}, {"base64_encoded": True},
            {"has_response_diff": True}, {"echo_feature": True},
            {"technical_confirmed": True}, {"oob_confirmed": True},
            {"cmd_exec": True}, {"time_verified": True}, {"deser_confirmed": True},
        )
        for flags in signals:
            v = {"type": "x", "severity": "Medium"}
            v.update(flags)
            assert _technical_signal_present(v) is True, flags
            plan = _severity_verify_plan("Medium", v)
            assert plan["do_http_verify"] is True, flags
            assert plan["do_exploit"] is True, flags
            assert plan["do_oob_poll"] is True, flags
            assert plan["n_models"] == 2, flags  # 模型票数不跟着放大

    def test_medium_with_text_evidence_gets_full_depth(self):
        """纯文本实锤（无布尔标志）同样补足——引擎常只写 evidence。"""
        v = {"type": "命令注入-时间盲注(ping)", "severity": "Medium",
             "evidence": "延时 payload 两次平均 5.2s，sleep 0 对照 0.3s，A/B 复核通过"}
        assert _technical_signal_present(v) is True
        plan = _severity_verify_plan("Medium", v)
        assert (plan["do_http_verify"], plan["do_exploit"], plan["do_oob_poll"]) == (True,) * 3

    def test_low_with_signal_also_upgraded(self):
        """Low 档同理：有实锤证据时不得被自评严重度锁死。"""
        v = {"type": "x", "severity": "Low", "cmd_exec": True}
        plan = _severity_verify_plan("Low", v)
        assert (plan["do_http_verify"], plan["do_exploit"], plan["do_oob_poll"]) == (True,) * 3

    def test_critical_high_unaffected(self):
        """Critical/High 本就全真，传入 vuln 不得改变其档位。"""
        bare = {"type": "x", "severity": "Medium", "evidence": ""}
        for sev in ("Critical", "High"):
            assert _severity_verify_plan(sev, bare) == self.LEGACY[sev], sev

    def test_tolerates_hostile_vuln_object(self):
        """容错：vuln 的 get() 抛异常不得冒泡（T15 单点异常不中断主流程）。"""
        class Boom(dict):
            def get(self, *a, **k):
                raise RuntimeError("boom")

        plan = _severity_verify_plan("Medium", Boom())
        assert isinstance(plan, dict) and "do_exploit" in plan

    def test_call_sites_pass_the_finding(self):
        """机械守卫：两处调用点都必须把 finding 传进去。

        只改判据不传参 = 假接线（本项目历史上多个「测试全绿但功能从未生效」）。
        用 AST 而不是文本 grep，避免把注释/字符串里的提及当成调用。
        """
        import ast
        import pathlib

        src = pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "ai" / \
            "orchestration" / "phases" / "phases_verify.py"
        tree = ast.parse(src.read_text(encoding="utf-8"))
        calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_severity_verify_plan"
        ]
        assert len(calls) == 2, f"期望 2 处调用点，实得 {len(calls)}"
        for call in calls:
            assert len(call.args) >= 2, (
                f"第 {call.lineno} 行的 _severity_verify_plan 漏传 finding "
                f"⇒ 判据放宽不会生效"
            )

    def test_danger_guard_still_gates_exploit(self):
        """放宽判据**不是**放宽权限：利用门卫必须仍在。"""
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[1]
        ev = root / "src" / "vulnclaw" / "core" / "exploit_verify.py"
        text = ev.read_text(encoding="utf-8")
        assert "from vulnclaw.core.danger_guard import guard" in text, \
            "exploit_verify 的危险操作门卫被移除了"