# -*- coding: utf-8 -*-
"""守卫：fast 档必须覆盖「GT 真值表里可检出的引擎族」（2026-10-20）。

定因（实测）：把 scripts/local_lab.py 的 72 个 GT 端点按「期望类型 → 应有引擎」
映射后，对照 fast 档引擎集（改前 = PRIORITY_P0 的 13 个）⇒ **44/72（61%）个端点
没有任何对应引擎，结构性不可能检出**。fast 档理论天花板 ≈ 38.9%，而 R4/R5/R6
实测只有 4.2% / 6.9% / 6.9%。

本守卫钉住两件事：
  1) FAST_COVERAGE_ENGINES 里的每个引擎都已登记进 PRIORITY_P1（否则
     engine_priority()==0 ⇒ 预算裁减第一目标 + 与
     tests/test_engine_priority_registration.py 的红线同族）；
  2) fast 档引擎集 = PRIORITY_P0 + FAST_COVERAGE_ENGINES（两处必须同步，
     禁止「常量登记了但档位没接」这种声明≠接线）。

⚠️ 本守卫故意**不**断言「P0 里必须有 xxe/ldap/...」：优先级语义由
tests/test_cost_model.py::test_priority_mapping 钉着（xxe 必须仍是 P1），
两条契约不能互相打架。
"""
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))

#: 与 scripts/local_lab.py 的 GT 对齐的「必须能在 fast 档被调度到」的引擎族
REQUIRED_FOR_GT_COVERAGE = (
    "xxe",                  # /xxe?xml=
    "ldap",                 # /ldap?user=admin
    "cors",                 # /cors
    "js_library_cve",       # 19 个 /static/* 前端组件 CVE
    "dependency_manifest",  # 20 个依赖清单文件
    "business_logic",       # /api/order、/api/coupon
    "business_probe",       # 同上（业务不变量探针）
)


class TestFastCoverageEngines:
    def test_constant_covers_all_gt_families(self):
        from vulnclaw.core.scan_profiles import FAST_COVERAGE_ENGINES

        missing = [e for e in REQUIRED_FOR_GT_COVERAGE if e not in FAST_COVERAGE_ENGINES]
        assert not missing, (
            f"FAST_COVERAGE_ENGINES 缺这些 GT 必需引擎：{missing}；"
            "缺一个就有一整族端点在 fast 档结构性不可能检出"
        )

    def test_every_coverage_engine_is_registered_as_p1(self):
        from vulnclaw.core.scan_profiles import (
            FAST_COVERAGE_ENGINES, PRIORITY_P0, PRIORITY_P1,
        )

        bad = [e for e in FAST_COVERAGE_ENGINES
               if e not in PRIORITY_P1 and e not in PRIORITY_P0]
        assert not bad, (
            f"这些引擎不在 PRIORITY_P0/P1 ⇒ engine_priority()==0 ⇒ "
            f"既是预算裁减第一目标，也会被 test_engine_priority_registration 判红：{bad}"
        )

    def test_fast_profile_is_p0_plus_coverage(self):
        from vulnclaw.core.scan_profiles import (
            FAST_COVERAGE_ENGINES, PRIORITY_P0, PROFILES,
        )

        assert PROFILES["fast"].engines == tuple(PRIORITY_P0) + tuple(FAST_COVERAGE_ENGINES), (
            "fast 档引擎集必须严格等于 PRIORITY_P0 + FAST_COVERAGE_ENGINES；"
            f"实际={PROFILES['fast'].engines!r}"
        )


class TestFastProfileStillBounded:
    """扩容不得把 fast 变成 standard（否则档位语义失效）。"""

    def test_fast_is_strict_subset_of_generic(self):
        from vulnclaw.core.scan_profiles import _GENERIC_ENGINES, PROFILES

        fast = set(PROFILES["fast"].engines)
        generic = set(_GENERIC_ENGINES)
        assert fast < generic, "fast 必须是通用集（P0+P1）的真子集，不能等于或超出"
        # 扩容后仍应显著小于 standard
        assert len(fast) < len(generic), "fast 引擎数必须仍少于 standard"

    def test_fast_budget_and_timeout_unchanged(self):
        from vulnclaw.core.scan_profiles import PROFILES

        p = PROFILES["fast"]
        assert p.budget_requests == 2_000, "fast 的请求预算不得因扩容而改（那是另一条契约）"
        assert p.scan_timeout_s == 300, "fast 的墙钟不得因扩容而改"
        assert p.concurrency == 10
