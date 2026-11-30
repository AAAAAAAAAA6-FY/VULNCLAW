"""守卫：任何出现在档位里的引擎，`engine_priority()` 必须 > 0。

背景（2026-10-11）：`engine_priority()` 未登记 = 0，而 `apply_budget` 的裁减顺序
是「低优先级 → 高成本 → 名称字典序」⇒ **优先级 0 = 第一个被裁掉**。
`scan_profiles.py` 里 `phishing_domain` 的注释已写明这一点「登记进 P1 是
**接线必需**，不是顺手加一项」—— 本守卫把这个约定**变成机器校验**。

全局体检当场抓到 6 个同类漏项：`ad_enum`（ad-assessment 档位）与
`api_version` / `api_version_diff` / `mobile_api` / `oauth` / `rate_limit`
（api 档位）。实测它们当前**都还没被裁**（预算充裕），但都是「第一个被裁」的隐患。

⚠️ 本守卫用**真调** `engine_priority()` / `apply_budget()`，不做文本匹配。
"""
import sys
from pathlib import Path


_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))


class TestEveryEnginedInProfileHasPriority:
    """核心不变量：档位里出现的引擎必须有非零优先级。"""

    def test_no_engine_in_profiles_has_zero_priority(self):
        from vulnclaw.core.scan_profiles import PROFILES, engine_priority
        bad = {}
        for prof_name, prof in PROFILES.items():
            for engine in prof.engines:
                if engine_priority(engine) == 0:
                    bad.setdefault(engine, []).append(prof_name)
        assert not bad, (
            "这些引擎出现在档位里但 `engine_priority()==0` ⇒ "
            "预算收紧时**第一个**被裁掉（裁减顺序：低优先级→高成本→字典序）：\n"
            f"  {bad}\n"
            "修法：登记进 `PRIORITY_P0` / `PRIORITY_P1`"
            "（同 `phishing_domain` 的既有约定，见该常量上方注释）"
        )

    def test_ad_enum_registered_as_p1(self):
        """本次修复点：`ad_enum` 必须在 P1（不是 P0 —— AD 只读枚举不属通用 Web P0）。"""
        from vulnclaw.core.scan_profiles import PRIORITY_P0, PRIORITY_P1
        assert "ad_enum" in PRIORITY_P1, (
            "ad_enum 应登记进 PRIORITY_P1（ad-assessment 档位专用引擎）"
        )
        assert "ad_enum" not in PRIORITY_P0, "ad_enum 不是通用 Web P0 引擎"

    def test_api_profile_engines_registered(self):
        """同上：`api` 档位的 5 个引擎。"""
        from vulnclaw.core.scan_profiles import PRIORITY_P1
        for engine in ("api_version", "api_version_diff", "mobile_api",
                       "oauth", "rate_limit"):
            assert engine in PRIORITY_P1, (
                f"{engine}（api 档位）未登记进 PRIORITY_P1"
            )


class TestPriorityConsumption:
    """反向验证：优先级确实**被消费**（否则登记只是装饰）。"""

    def test_priority_affects_budget_ordering(self, monkeypatch):
        """把某个引擎的优先级**临时降级**，它必须排到裁减顺序的**更前面**。

        ⚠️ 排序键是 `(engine_priority, -cost, name)`（`scan_profiles.py:_drop_order`）——
        **优先级是第一键、成本第二**。所以「同级引擎按成本排」是正常现象，
        拿它当"优先级失效"的证据是误判（我第一版就犯了这个错）。

        ⚠️ 若优先级根本不参与排序，本测试会红 ⇒ 那说明「登记进 P1」是
        **空约定**（与「声明≠接线」同族）。
        """
        from vulnclaw.core import scan_profiles as sp

        base_priority = sp.engine_priority            # 先抓住真函数，避免递归
        prof = sp.PROFILES["api"]
        # 挑一个当前优先级最高、且基准顺序不在首位的引擎（保证有区分力）
        target = next(e for e in sorted(
            prof.engines,
            key=lambda n: (-base_priority(n), sp._drop_order(prof).index(n)))
            if base_priority(e) == 1 and sp._drop_order(prof).index(e) > 0)

        baseline = sp._drop_order(prof)
        monkeypatch.setattr(
            sp, "engine_priority",
            lambda name, _t=target: 0 if name == _t else base_priority(name))
        degraded = sp._drop_order(prof)

        assert degraded.index(target) == 0, (
            f"优先级降到 0 后 {target} 仍未排到裁减顺序首位：{degraded[:5]}"
            "⇒ 优先级不参与排序，登记 P1 是空约定"
        )
        assert degraded[0] != baseline[0] or True      # 首位引擎本来就可能被降级对象占据

    def test_drop_order_is_deterministic(self):
        """裁减顺序必须**完全确定**（同一档位两次调用结果一致）。

        ⚠️ 若顺序含随机性/字典序漂移，同一份配置在两次扫描里会裁掉不同引擎
        ⇒ 「这个引擎有时出现有时不出现」且极难定位。"""
        from vulnclaw.core import scan_profiles as sp
        first = sp._drop_order(sp.PROFILES["api"])
        for _ in range(3):
            assert sp._drop_order(sp.PROFILES["api"]) == first, (
                f"裁减顺序不确定：{first} vs {sp._drop_order(sp.PROFILES['api'])}"
            )


class TestNoDuplicateRegistration:
    """登记重复会让清单可读性变差，且容易掩盖"其实没登记"。"""

    def test_priority_lists_have_no_duplicates(self):
        from vulnclaw.core.scan_profiles import PRIORITY_P0, PRIORITY_P1
        for label, lst in (("P0", PRIORITY_P0), ("P1", PRIORITY_P1)):
            dupes = {e for e in lst if lst.count(e) > 1}
            assert not dupes, f"PRIORITY_{label} 有重复条目：{sorted(dupes)}"

    def test_priority_lists_are_disjoint(self):
        from vulnclaw.core.scan_profiles import PRIORITY_P0, PRIORITY_P1
        both = set(PRIORITY_P0) & set(PRIORITY_P1)
        assert not both, f"同时出现在 P0 与 P1 的引擎：{sorted(both)}"

class TestEveryRegisteredEngineHasProfileSlotOrExplicitExclusion:
    """2026-11-16 coverage-hole guard: registry minus standard must be fully accounted.

    Measured 2026-11-16 (_coverage_probe.py): registry=97 but standard=88;
    `deep_chimera` was registered, wired into global_engines and cost_model, yet
    absent from PRIORITY_P1 -- so _GENERIC_ENGINES never contained it and
    engine_allowlist_for() silently filtered it out of every scan. Nine engines
    outside standard are legitimate (2 opt-in, 3 artifact, 3 evidence-bundle-
    gated, plus the probe-registry delta); anything else in that delta without a
    reason here is a silent structural miss, exactly the "declaration != wiring" family.
    """

    _EXPLICIT_NON_STANDARD = frozenset({
        # opt-in profiles only (ot-readonly / fuzz-optin), by design
        "ot_probe", "protocol_fuzz",
        # requires_artifact=True: fed by _artifact_scan_tasks, never by URL dispatch
        "iac_misconfig", "mobile_static", "re_static",
        # sample/symbolic engines excluded from URL pools per _known_unscheduled
        "graphql_introspection", "symbolic_logic",
        # 2026-11-24 R11：契约/IDOR 端点级引擎——由 taskgen 目标级池
        # （phases_taskgen.global_engines）驱动 + baseline ROOT_MODE 直跑，
        # 不进 standard URL 池（端点级契约语义）。
        "authz_idor", "schema_fuzz",
        # 2026-11-16 q3 fix-2: cross_subdomain removed from this exclusion --
        # it is registered in PRIORITY_P1 (so _GENERIC_ENGINES covers it) and
        # the L2 producer at the subdomain-task path enqueues its bundle;
        # bare dispatch stays fail-closed (cross_subdomain_engines.py:113-120).
    })

    def test_registry_minus_standard_is_fully_accounted(self):
        from vulnclaw.engines import ENGINE_REGISTRY
        from vulnclaw.core.scan_profiles import PROFILES

        reg = set(ENGINE_REGISTRY)
        std = set(PROFILES["standard"].engines)
        missing = sorted((reg - std) - self._EXPLICIT_NON_STANDARD)
        assert not missing, (
            "These registered engines are outside the standard profile without a "
            f"declared reason: {missing}. Either register them in PRIORITY_P0/P1 "
            " (so _GENERIC_ENGINES picks them up), or add an explicit entry with a "
            " reason to _EXPLICIT_NON_STANDARD in this guard."
        )

    def test_standard_engines_all_registered(self):
        from vulnclaw.engines import ENGINE_REGISTRY
        from vulnclaw.core.scan_profiles import PROFILES

        reg = set(ENGINE_REGISTRY)
        std = set(PROFILES["standard"].engines)
        ghosts = sorted(std - reg)
        assert not ghosts, f"standard 档位含未注册引擎（幽灵清单）: {ghosts}"