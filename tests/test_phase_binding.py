# -*- coding: utf-8 -*-
"""阶段方法绑定完整性测试。

为什么存在：
  bind_phase_methods 按各 phases 模块的 __all__ 把函数绑到 V100Orchestrator。
  实测事故（rest.vulnweb.com 首扫）：__all__ 漏了 _run_invariant_diff_line →
  extras 阶段 AttributeError → vulnspec/metamorphic/sequence 全部静默不跑。
  本测试把"__all__ 名单完整性"和"extras 依赖的方法必须存在"钉死为回归红线。
"""
from types import SimpleNamespace

from vulnclaw.ai.v100.phases import bind_phase_methods
from vulnclaw.ai.v100.phases import (phases_recon, phases_report,
                                     phases_taskgen, phases_verify,
                                     phases_executor)


def _bound():
    """对哑对象执行真实绑定，返回该对象（MethodType 对任意实例都可用）。"""
    dummy = SimpleNamespace()
    bind_phase_methods(dummy)
    return dummy


class TestAllListsAreHonest:
    """每个模块的 __all__ 里的名字必须真实存在——防'__all__ 写了但函数没了'或反向。"""

    def test_taskgen_all_names_exist(self):
        for name in phases_taskgen.__all__:
            assert callable(getattr(phases_taskgen, name, None)), \
                f"phases_taskgen.__all__ 里的 {name} 不可调用（拼写错误或函数被删）"

    def test_recon_verify_executor_report_all_exist(self):
        for mod in (phases_recon, phases_verify, phases_executor, phases_report):
            for name in mod.__all__:
                assert callable(getattr(mod, name, None)), \
                    f"{mod.__name__}.__all__ 里的 {name} 不可调用"


class TestGlobalScanFindingArity:
    """2026-09-19 回归红线：`_execute_global_scan` 用 `_add_finding(r, engine_name)` 两参调用。

    为什么存在：原签名 `_add_finding(self, finding)` 只有一参 → 每次调用抛 TypeError，
    被 `_execute_global_scan` 外层 `except Exception` 吞成"全局扫描 xxx 失败"，该引擎
    **本批全部结果静默丢弃**（生产日志实证 cors / open_redirect / dns_security）。
    本测试把"两参调用必须可用"与"source 回填语义"钉死。
    """

    @staticmethod
    def _stub():
        from vulnclaw.ai.v100.orchestrator import V100Orchestrator

        stub = SimpleNamespace(
            _finding_keys=set(), findings=[], _seen_ut=set(),
            _confirmed_params=set(), _confirmed_categories={},
        )
        stub._classify_finding_verdict = lambda f: "likely"
        stub._enrich_finding = lambda f: None
        # 2026-09-22：同步前轮改动 —— `_add_finding` 入库前统一调 `_restore_finding_url`
        # （URL 还原收口点）与 `_funnel_bump("published")`（漏斗计数）。测试桩补 no-op，
        # 否则 AttributeError 吞掉整批断言。
        stub._restore_finding_url = lambda f: None
        stub._funnel_bump = lambda stage: None
        return V100Orchestrator, stub

    def test_two_arg_call_records_finding_and_source(self):
        cls, stub = self._stub()
        cls._add_finding(
            stub,
            {"url": "https://t/cors", "type": "CORS 配置不当", "severity": "Medium"},
            "cors",
        )
        assert len(stub.findings) == 1, "两参调用必须能入库（旧签名 TypeError → 整批结果被吞）"
        assert stub.findings[0]["source"] == "cors"

    def test_single_arg_call_still_works(self):
        cls, stub = self._stub()
        cls._add_finding(stub, {"url": "https://t/x", "type": "X", "severity": "Low"})
        assert len(stub.findings) == 1
        assert "source" not in stub.findings[0], "单参调用不应凭空产生 source"

    def test_existing_source_not_overwritten(self):
        cls, stub = self._stub()
        cls._add_finding(
            stub, {"url": "https://t/z", "type": "Y", "source": "engine_x"}, "cors"
        )
        assert stub.findings[0]["source"] == "engine_x"

    def test_global_scan_call_site_matches_signature(self):
        """调用点守卫：phases_executor 的 `_add_finding(r, engine_name)` 必须与签名兼容。"""
        import inspect

        from vulnclaw.ai.v100.orchestrator import V100Orchestrator

        params = list(inspect.signature(V100Orchestrator._add_finding).parameters.values())
        # self + 至少两个可传位置参数（finding、source）
        assert len(params) >= 3, f"_add_finding 必须接受 source 形参，当前签名={params}"
        assert params[2].default != inspect.Parameter.empty, "source 必须是可选参数（兼容单参调用方）"


class TestExtrasBlockDependencies:
    """_run_extras_block / _scan_idor 引用的 self 方法必须在绑定后存在。

    这份清单来自 phases/orchestrator 源码中的调用点（extras 链路），
    漏一个就是一次"扫描尾巴整段静默丢失"的事故。
    """

    REQUIRED = [
        # _run_extras_block（orchestrator.py）
        "_scan_idor",
        "_run_nuclei_community_line",
        "_check_default_creds",
        "_run_vulnspec_line",
        "_run_metamorphic_line",
        "_run_sequence_chain_line",
        # _scan_idor（phases_taskgen.py:95-101）
        "_run_idor_dual_session_line",
        "_run_invariant_diff_line",   # 本次事故的主角
        "_run_playbook_line",
        "_run_symbolic_line",
        "_run_chain_planner_line",
    ]

    def test_all_required_methods_bound(self):
        dummy = _bound()
        missing = [m for m in self.REQUIRED if not callable(getattr(dummy, m, None))]
        assert not missing, f"绑定后仍缺失的方法（extras 会静默丢段）: {missing}"

    def test_invariant_diff_line_is_bound(self):
        """事故回归红线：_run_invariant_diff_line 曾漏出 __all__ 导致 extras 崩块。"""
        dummy = _bound()
        assert callable(getattr(dummy, "_run_invariant_diff_line", None))
