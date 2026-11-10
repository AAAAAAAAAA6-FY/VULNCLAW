"""族级 WAF bail 不变量守卫（2026-11-09）。

事故背景：参数级 bail 让只拦 " or " 族的 WAF 顺手丢掉 AND/quote/time 族的真洞，
导致 tests/test_detection_line1.py::test_sqli_waf_bypass_boolean_detected 长期红。
本守卫钉住：族分类口径、tracker 三态语义、全局封顶、四个调用点接线、不稳定轴拆分。
"""
import importlib
import inspect

import pytest

from vulnclaw.engines.base import (
    _WAF_GLOBAL_BAIL,
    WafBlockTracker,
    classify_payload_family,
)


class TestClassifyPayloadFamily:
    @pytest.mark.parametrize("payload,expected", [
        ("1 OR 1=1", "or"),
        ("1 OR 1=2", "or"),
        ("2 AND 1=1", "and"),
        ("2 AND 1=2", "and"),
        ("1;WAITFOR DELAY '0:0:5'--", "time"),
        ("1 AND SLEEP(5)", "time"),
        ("1 AND BENCHMARK(1000000,MD5(1))", "time"),
        ("1 UNION SELECT 1", "union"),
        ("1'1", "quote"),
        ('admin"--', "quote"),
        ("../../etc/passwd", "other"),
        ("", "other"),
    ])
    def test_classify(self, payload, expected):
        assert classify_payload_family(payload) == expected

    def test_time_beats_or_and_quote(self):
        # 时间族优先：WAITFOR 语句里也可能带引号，不能被 quote 抢走
        assert classify_payload_family("1;WAITFOR DELAY '0:0:5'--") == "time"
        assert classify_payload_family("1' AND SLEEP(5)--") == "time"


class TestWafBlockTracker:
    def test_same_family_two_blocks_exhausts_only_that_family(self):
        t = WafBlockTracker(family_bail=2)
        assert t.note_block("or") == "continue"
        assert t.note_block("or") == "skip_family"
        assert t.exhausted("or") is True
        assert t.exhausted("and") is False
        assert t.exhausted_families == ["or"]

    def test_two_distinct_families_abandon_param(self):
        t = WafBlockTracker(family_bail=2)
        assert t.note_block("or") == "continue"
        assert t.note_block("or") == "skip_family"
        assert t.note_block("and") == "continue"
        assert t.note_block("and") == "abandon_param"
        assert t.exhausted_families == ["and", "or"]

    def test_global_bail_hard_cap(self):
        t = WafBlockTracker(family_bail=2)
        actions = [t.note_block("or") for _ in range(_WAF_GLOBAL_BAIL)]
        assert actions[-1] == "abandon_param"
        assert t.total == _WAF_GLOBAL_BAIL

    def test_protected_pending_time_family_keeps_param_alive(self):
        t = WafBlockTracker(family_bail=2)
        t.note_block("or")
        t.note_block("or")
        assert t.protected_pending(["time"]) is True

    def test_protected_pending_alive_after_global_cap_when_untried(self):
        # 2026-11-09 语义修正：封顶不等于"可以丢未尝试的检测面"。
        # 时间族一次都没发过请求 ⇒ 受保护族续命，参数不得在此刻放弃。
        t = WafBlockTracker(family_bail=2)
        for _ in range(_WAF_GLOBAL_BAIL):
            t.note_block("or")
        assert t.protected_pending(["time"]) is True
        assert t.total >= _WAF_GLOBAL_BAIL

    def test_protected_pending_disabled_after_global_cap_and_tried(self):
        t = WafBlockTracker(family_bail=2)
        t.note_block("time")
        for _ in range(_WAF_GLOBAL_BAIL):
            t.note_block("or")
        assert t.protected_pending(["time"]) is False

    def test_protected_pending_false_when_already_attempted(self):
        t = WafBlockTracker(family_bail=2)
        t.note_block("time")
        assert t.protected_pending(["time"]) is False

    def test_each_check_uses_fresh_local_tracker(self):
        # 同一引擎实例跨参数/跨轮不得复用计数（tracker 必须是 check 局部对象）
        a = WafBlockTracker(family_bail=2)
        b = WafBlockTracker(family_bail=2)
        a.note_block("or")
        a.note_block("or")
        assert b.total == 0 and b.exhausted_families == []



class TestGlobalCapRespectsUntriedFamilies:
    """全局封顶不得在"还有族一次都没试过"时放弃参数（2026-11-09 随机漏报根因）。

    真实事故：obfuscate_payload() 产出的混淆变体（空格→注释符/大小写混合/OR→||）
    会命中 WAF 的注释符规则被 403，且因不再含 " or " 被归入 other 族 ⇒ 只探测 OR 族
    就可能累计 3~4 次拦截 ⇒ 旧实现按 total 触顶 abandon_param ⇒ AND/quote/time 族
    一次都没发出 ⇒ test_sqli_waf_bypass_boolean_detected 时红时绿。
    """

    def test_cap_does_not_abandon_while_untried_family_remains(self):
        t = WafBlockTracker(family_bail=2)
        remaining = ["and", "and", "time", "time", "quote", "quote"]
        actions = []
        for fam in ("or", "or", "other", "or"):
            actions.append(t.note_block(fam, remaining))
        assert "abandon_param" not in actions
        assert t.protected_pending(remaining) is True

    def test_cap_still_abandons_when_every_family_was_tried(self):
        t = WafBlockTracker(family_bail=2)
        # 每个族都已经拦过 ⇒ remaining 里没有未尝试族 ⇒ 封顶照常生效
        seq = [("or", ["and", "time", "quote"]), ("and", ["time", "quote"]),
               ("time", ["quote"]), ("quote", [])]
        for fam, remaining in seq:
            t.note_block(fam, remaining)
        assert t.note_block("quote", []) == "abandon_param"
        assert t.untried_families([]) == []

    def test_untried_families_is_pure_and_order_stable(self):
        t = WafBlockTracker(family_bail=2)
        t.note_block("or", ["and", "time"])
        assert t.untried_families(["time", "and", "time"]) == ["and", "time"]
        assert t.untried_families([]) == []
        assert t.untried_families(None) == []

    def test_family_bail_also_respects_untried(self):
        # 两族被拦本该放弃参数，但 time 族一次都没试过 ⇒ 只弃这两族，参数继续
        t = WafBlockTracker(family_bail=2)
        assert t.note_block("or", ["or", "and", "time"]) == "continue"
        assert t.note_block("or", ["and", "time"]) == "skip_family"
        assert t.note_block("and", ["time"]) == "continue"
        assert t.note_block("and", ["time"]) == "skip_family"
        assert t.exhausted("time") is False

class TestCallSiteWiring:
    """四个 check 必须每个循环局部 tracker + 族级分类，且不得回退参数级 bail。"""

    @pytest.mark.parametrize("engine_path,cls_name", [
        ("vulnclaw.engines.web_injection_engines", "SQLiEngine"),
        ("vulnclaw.engines.web_injection_engines", "CMDIEngine"),
        ("vulnclaw.engines.web_injection_engines", "NoSQLEngine"),
        ("vulnclaw.engines.web_file_engines", "LFIEngine"),
    ])
    def test_family_bail_wired(self, engine_path, cls_name):
        mod = importlib.import_module(engine_path)
        src = inspect.getsource(getattr(getattr(mod, cls_name), "check"))
        assert "WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)" in src
        assert "_payload_families" in src
        assert "classify_payload_family" in src
        assert "_waf_tracker.note_block(_fam, _payload_families[_idx + 1:])" in src
        assert "_waf_tracker.exhausted(_fam)" in src
        assert "protected_pending(_payload_families[_idx + 1:])" in src
        # 参数级 bail 不得复活
        assert "_note_waf_block(url, param) >= _WAF_BLOCK_BAIL" not in src

    def test_sqli_unstable_axis_is_separate(self):
        from vulnclaw.engines.web_injection_engines import SQLiEngine
        src = inspect.getsource(SQLiEngine.check)
        assert "self._note_unstable_block(url, param) >= _UNSTABLE_BAIL" in src
        assert "_note_waf_block(url, param) >= _UNSTABLE_BAIL" not in src

    def test_bail_block_never_breaks_before_protected_check(self):
        # abandon_param 分支必须带 protected_pending 条件，否则 time 族真洞被误丢
        from vulnclaw.engines.web_injection_engines import SQLiEngine
        src = inspect.getsource(SQLiEngine.check)
        assert "if _action == 'abandon_param' and not _waf_tracker.protected_pending(" in src

    def test_constant_ownership_unchanged(self):
        # _WAF_BLOCK_BAIL 仍来自 web_engines_shared，_UNSTABLE_BAIL 仍本地定义
        import vulnclaw.engines.web_injection_engines as wi
        import vulnclaw.engines.web_file_engines as wf
        import vulnclaw.engines.web_engines_shared as ws
        assert wi._WAF_BLOCK_BAIL == ws._WAF_BLOCK_BAIL
        assert wf._WAF_BLOCK_BAIL == ws._WAF_BLOCK_BAIL
        assert wi._UNSTABLE_BAIL == 2
