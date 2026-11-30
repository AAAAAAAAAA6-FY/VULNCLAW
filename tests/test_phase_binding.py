# -*- coding: utf-8 -*-
"""阶段方法绑定完整性测试。

为什么存在：
  bind_phase_methods 按各 phases 模块的 __all__ 把函数绑到 V100Orchestrator。
  实测事故（rest.vulnweb.com 首扫）：__all__ 漏了 _run_invariant_diff_line →
  extras 阶段 AttributeError → vulnspec/metamorphic/sequence 全部静默不跑。
  本测试把"__all__ 名单完整性"和"extras 依赖的方法必须存在"钉死为回归红线。
"""
from types import SimpleNamespace

from vulnclaw.ai.orchestration.phases import bind_phase_methods
from vulnclaw.ai.orchestration.phases import (phases_recon, phases_report,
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
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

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
        # 2026-10-18（第 3 阶段）：`_add_finding` 新增分支还会触发事件驱动能力图
        # （`_trigger_capabilities_for_finding`）。本组只关心两参调用与 source 回填，
        # 补 no-op 占位（同上面两个钩子），否则 AttributeError 会吞掉整批断言。
        stub._trigger_capabilities_for_finding = lambda f: None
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

        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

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


# ---------------------------------------------------------------------------
# 机制级守卫：从源码**自动枚举**每一个 `self.X(...)`，逐个验证绑定后能否解析。
#
# 为什么要有这一组：上面 `TestExtrasBlockDependencies` 用的是**手工维护的 11 个
# 名字**，只覆盖 extras 那一条链路 —— 那正是本项目反复吃亏的"守卫只钉住一半"：
# 新写一个 `self._new_thing()`，只要没人记得手工加进 REQUIRED 就完全无人管。
# 本组改为不依赖任何手工清单。
#
# 缺陷形态（机制级，本文件 docstring 记的那起事故就是这个）：
#   `bind_phase_methods` **只遍历各 phase 模块的 `__all__`**。模块级 `def _xxx`
#   漏登记 `__all__` ⇒ 不会被绑 ⇒ `self._xxx(...)` 抛 AttributeError；而 phase 模块
#   的调用点几乎都在 `_generate_tasks` / `_run_one_task` 这类巨型函数里，外层普遍
#   有 `except Exception` ⇒ **整段能力静默不跑**，日志只留一句含糊的失败。
#
# 判据（**窄口径**）：`self.X(...)` 的 X 必须属于
#   ① 五个 phase 模块 `__all__` 的并集  —— 即 `bind_phase_methods` 会绑的
#   ② `V100Orchestrator` 及其 MRO 上的属性 —— 即类自己提供的
#   ③ dunder（`__init__` / `__aenter__` 之类由 Python 自己解析）
# ⚠️ **刻意不用**"src/vulnclaw 下所有类的方法名"这种宽减集：只要包内任意一个无关类
#    恰好有同名方法，真实缺口就会被吃掉（`_probe_all_binding.py` 的 v1 就是那么写的，
#    它报了 D1=0，但那个 0 是不可信的）。
#
# 已知边界（如实记录）：`__init__` 里赋的**可调用实例属性**（如 `self._hook = fn`）
# 静态看不到，会被误报。当前 0 命中。真出现时**不许**靠放宽减集掩盖 ——
# 要么把它登记进 `__all__`（若它本就该被绑），要么加进下面的
# `_KNOWN_CALLABLE_INSTANCE_ATTRS` 并写明赋值行。
# ---------------------------------------------------------------------------

_PHASE_MODULES = (
    "phases_recon",
    "phases_taskgen",
    "phases_executor",
    "phases_verify",
    "phases_report",
)

# ⚠️ 逃生口：仅用于"由 `V100Orchestrator.__init__` 赋值的**可调用实例属性**"。
# 每条都必须写明赋值位置，且会被 test_allowlist_entries_are_real 反查真实性。
# 当前为空 —— 空是正确状态，不是"忘了填"。
_KNOWN_CALLABLE_INSTANCE_ATTRS: frozenset = frozenset()


def _phases_dir():
    import pathlib

    from vulnclaw.ai.orchestration import phases as _phases_pkg

    return pathlib.Path(_phases_pkg.__file__).resolve().parent


def _self_call_sites(source: str) -> dict:
    """{属性名: {所在函数名, ...}} —— 只收 `self.X(...)` 这种**一层**调用。

    刻意不收 `self.a.b(...)`：那取的是实例属性上的方法（如 `self.task_queue.add_task`），
    是否可解析取决于运行期对象，不是本守卫的判据范围。
    """
    import ast

    out: dict = {}

    class _V(ast.NodeVisitor):
        def __init__(self):
            self.stack: list = []

        def visit_FunctionDef(self, node):  # noqa: N802
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):  # noqa: N802
            f = node.func
            if (isinstance(f, ast.Attribute)
                    and isinstance(f.value, ast.Name)
                    and f.value.id == "self"):
                out.setdefault(f.attr, set()).add(
                    self.stack[-1] if self.stack else "<module>"
                )
            self.generic_visit(node)

    _V().visit(ast.parse(source))
    return out


def _all_self_call_sites() -> dict:
    base = _phases_dir()
    merged: dict = {}
    for mod in _PHASE_MODULES:
        src = (base / f"{mod}.py").read_text(encoding="utf-8")
        for attr, owners in _self_call_sites(src).items():
            merged.setdefault(attr, set()).update(f"{mod}.{o}" for o in owners)
    return merged


def _bound_universe() -> set:
    names: set = set()
    for mod in (phases_recon, phases_taskgen, phases_executor, phases_verify, phases_report):
        names |= set(mod.__all__)
    return names


def _class_surface() -> set:
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    out: set = set()
    for klass in V100Orchestrator.__mro__:
        out |= set(dir(klass))
    return out


class TestEverySelfCallResolvesAfterBinding:
    """源码里每个 `self.X(...)` 都必须在 `bind_phase_methods` 之后真的能解析。"""

    def test_detector_has_teeth(self):
        """**守卫自身的反向对照**：喂一个已知坏样本，检测器必须命中。

        没有这条，检测器哪天改成恒返回 `{}`，"未解析 = 0" 就会永远为真。
        """
        bad = (
            "__all__ = []\n"
            "async def _run(self):\n"
            "    await self._never_bound_anywhere(1)\n"
            "    self._also_missing()\n"
        )
        hits = _self_call_sites(bad)
        assert set(hits) == {"_never_bound_anywhere", "_also_missing"}, (
            f"检测器对已知坏样本失明，实收 {sorted(hits)}"
        )
        assert hits["_never_bound_anywhere"] == {"_run"}, (
            f"归属函数名没被记下来，实收 {hits['_never_bound_anywhere']}"
        )
        # 反向：`self.a.b()` 不该被当成一层调用（否则会大量误报）
        assert _self_call_sites("def f(self):\n    self.q.add(1)\n") == {}

    def test_anchor_still_finds_enough_call_sites(self):
        """**锚点自检**：必须真枚举到足够多的调用点。

        本项目反复踩过"锚点命中 0 却当成守卫有洞/守卫很绿"的坑 ⇒ 单独立一条，
        防止下面那条"未解析 = 0"只是因为根本没扫到东西而恒真。
        """
        sites = _all_self_call_sites()
        assert len(sites) >= 50, (
            f"只枚举到 {len(sites)} 个 self.X() 调用点，锚点很可能已失效 —— "
            f"此时'未解析 = 0'是假绿"
        )
        universe = _bound_universe()
        assert len(universe) >= 50, f"__all__ 并集只有 {len(universe)} 个名字，锚点可疑"
        assert len(_class_surface()) >= 50, "orchestrator 类表面疑似取不到"

    def test_every_self_call_resolves_after_binding(self):
        resolved = _bound_universe() | _class_surface() | set(_KNOWN_CALLABLE_INSTANCE_ATTRS)
        unresolved = {
            attr: sorted(owners)
            for attr, owners in _all_self_call_sites().items()
            if not attr.startswith("__") and attr not in resolved
        }
        assert unresolved == {}, (
            "以下 `self.X(...)` 在 bind_phase_methods 之后解析不了 —— "
            "要么 X 漏登记进了所在 phase 模块的 `__all__`（⇒ AttributeError 被外层 "
            "except 吞掉 ⇒ 整段能力静默不跑），要么它是实例属性上的可调用对象"
            "（那种情况请加进 _KNOWN_CALLABLE_INSTANCE_ATTRS 并写明赋值行）：\n"
            + "\n".join(f"  {k}  调用点: {v}" for k, v in sorted(unresolved.items()))
        )

    def test_allowlist_entries_are_real(self):
        """逃生口自我核验：登记进 `_KNOWN_CALLABLE_INSTANCE_ATTRS` 的必须真是调用点。

        仿 `test_known_unscheduled_is_declared_and_real` 的 `assert known <= reg`：
        防止名单靠"过期条目"留在那里掩盖新缺口。
        """
        stale = set(_KNOWN_CALLABLE_INSTANCE_ATTRS) - set(_all_self_call_sites())
        assert stale == set(), (
            f"_KNOWN_CALLABLE_INSTANCE_ATTRS 里有已经不是调用点的过期条目: {sorted(stale)}"
            " —— 过期条目会让守卫对同名新缺口失明"
        )
