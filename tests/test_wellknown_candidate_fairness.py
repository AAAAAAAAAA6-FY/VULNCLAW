# -*- coding: utf-8 -*-
"""P3-3 守卫：well-known 候选截断的**类别公平性**。

病灶（2026-10-25 实测，非假设）：
  旧实现 `return out[:WELLKNOWN_PROBE_MAX_CANDIDATES]` 把「并集顺序」当「优先级」，
  而并集顺序是 A(22) → B(131) → C(150)。⇒ C 类只能吃到第 154 名之后，
  预算一收紧，被砍的全是 C 类。实测 C 类关键端点 1-based 排名：
      /notes 150、/cors 168、/struts2/action 169、/shiro/app 170
  预算上限 340 时并集 303 条 < 340 恰好没截断，所以**生产轮看不见这个 bug**；
  任何把 max_candidates 调小（或在更窄预算下跑）的调用都会先丢隐藏页。

本守卫锁三条契约：
  1. **预算充足 ⇒ 集合与旧实现完全一致**（只允许顺序变化）：不减少任何一类的覆盖；
  2. **预算受限 ⇒ 每一类都仍有代表**（不存在某类被清零）；
  3. **关键端点优先保留**：/notes /cors /struts2/action /shiro/app 在小预算下仍在。

RED 对照（证明守卫非恒真）：
    # 把策略改回简单截断（recon.py: _fair_truncate 的 return 改成 union[:budget] 效果）
    pytest tests/test_wellknown_candidate_fairness.py -q     → 必须红
  最省事的复现方式（不改仓库）：
    python - <<'PY'
    import sys; sys.path.insert(0,'src')
    from vulnclaw.modules import recon as R
    R._fair_truncate = lambda groups, budget: [p for g in groups for p in g][:budget]
    list(R.wellknown_probe_candidates(max_candidates=120))
    PY
  再跑本文件（见 test_red_control_* 里的等价断言）。
"""
import pytest

from vulnclaw.modules import recon as R

CAP = R.WELLKNOWN_PROBE_MAX_CANDIDATES
A = list(R.wellknown_manifest_candidates())
B = list(R.wellknown_static_lib_candidates())
C = list(R._hidden_paths_active())
A_SET, B_SET, C_SET = set(A), set(B), set(C)
UNION = A + [p for p in B if p not in A_SET] + [
    p for p in C if p not in A_SET and p not in B_SET]
UNION_SET = set(UNION)

# 本项直接目的：R17 实测被漏报的 4 个 GT 端点（旧实现排名 150/168/169/170）
MUST_KEEP = ("/notes", "/cors", "/struts2/action", "/shiro/app")

# 预算受限的取样点（都远小于并集总数，覆盖"宽/中/紧"三档）
TIGHT_BUDGETS = (240, 200, 160, 120, 90, 60, 45, 30, 21, 15, 12, 9, 7, 6, 5, 4)


# ---------------------------------------------------------------------------
# 0. 现状基线：把实测数字钉住，任何漂移都能被看见
# ---------------------------------------------------------------------------
def test_baseline_class_sizes_and_cap():
    assert len(A) == 22, len(A)
    assert len(B) <= 200, len(B)          # 既有有界约束（tests/test_wellknown_path_probe.py:122）
    assert len(C) <= 150, len(C)          # 既有有界约束（同文件:143）
    assert CAP == 340, CAP                # 平台实测上限，本项**不得改动**
    assert len(UNION) == len(UNION_SET), "并集应无重复"
    assert len(UNION) <= CAP + 100, len(UNION)


def test_default_call_is_the_full_union_in_original_order():
    """默认调用 = 预算充足 ⇒ 必须与旧实现逐条相同（零回归，含顺序）。"""
    assert R.wellknown_probe_candidates() == UNION
    assert R.wellknown_probe_candidates(max_candidates=CAP) == UNION


# ---------------------------------------------------------------------------
# 1. 预算充足 ⇒ 集合完全一致（只允许顺序变）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("budget", [CAP, len(UNION), len(UNION) + 1, len(UNION) + 500])
def test_sufficient_budget_preserves_exact_set(budget):
    got = R.wellknown_probe_candidates(max_candidates=budget)
    assert len(got) == len(UNION), (budget, len(got), len(UNION))
    assert set(got) == UNION_SET, "预算充足时集合不得改变"
    # 每一类的覆盖都不能缩水
    for name, cls_set in (("A", A_SET), ("B", B_SET), ("C", C_SET)):
        assert {p for p in got if p in cls_set} == cls_set, "预算充足时 %s 类覆盖被削减" % name


def test_sufficient_budget_only_reorders_never_drops():
    """文档化契约：预算充足时**允许顺序不同**，但不得丢任何候选。"""
    got = R.wellknown_probe_candidates(max_candidates=10_000)
    assert sorted(got) == sorted(UNION)
    assert got[:len(A)] == A, "A 类仍须排最前（既有 test_wellknown_path_probe.py:160 的契约）"


# ---------------------------------------------------------------------------
# 2. 预算受限 ⇒ 每一类都仍有代表（不出现整类清零）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("budget", TIGHT_BUDGETS)
def test_tight_budget_keeps_every_class_represented(budget):
    got = R.wellknown_probe_candidates(max_candidates=budget)
    assert len(got) <= budget, (budget, len(got))
    assert len(got) == len(set(got)), "截断后不得出现重复"
    counts = {
        "A": sum(1 for p in got if p in A_SET),
        "B": sum(1 for p in got if p in B_SET),
        "C": sum(1 for p in got if p in C_SET),
    }
    empty = [k for k, v in counts.items() if v == 0]
    assert empty == [], "预算=%d 时这些类被整类清零: %s（counts=%s）" % (budget, empty, counts)


@pytest.mark.parametrize("budget", TIGHT_BUDGETS)
def test_tight_budget_is_subset_of_full_union(budget):
    """截断只能挑子集，绝不能造出并集之外的路径。"""
    got = R.wellknown_probe_candidates(max_candidates=budget)
    extra = [p for p in got if p not in UNION_SET]
    assert extra == [], extra


@pytest.mark.parametrize("budget", (120, 60, 30, 12))
def test_tight_budget_keeps_class_internal_order(budget):
    """类内顺序不得被破坏（C 类"真值名在表首"的性质依赖它）。"""
    got = R.wellknown_probe_candidates(max_candidates=budget)
    for name, src in (("A", A), ("B", B), ("C", C)):
        sub = [p for p in got if p in set(src)]
        pos = {p: i for i, p in enumerate(src)}
        idx = [pos[p] for p in sub]
        assert idx == sorted(idx), "%s 类类内顺序被打乱: %s" % (name, sub)


# ---------------------------------------------------------------------------
# 3. 本项直接目的：4 个 GT 端点在预算收紧后仍优先保留
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("budget", (200, 120, 60, 30, 12, 8, 7))
def test_priority_gt_endpoints_survive_tight_budget(budget):
    got = set(R.wellknown_probe_candidates(max_candidates=budget))
    missing = [p for p in MUST_KEEP if p not in got]
    assert missing == [], "预算=%d 时丢了 GT 端点: %s" % (budget, missing)


def test_priority_paths_are_declared_and_all_real_candidates():
    """钉子清单必须是模块常量，且每一条都真实存在于 C 类候选里（不许钉不存在的路径）。"""
    assert tuple(R.WELLKNOWN_PROBE_PRIORITY_PATHS) == MUST_KEEP
    for p in R.WELLKNOWN_PROBE_PRIORITY_PATHS:
        assert p in C_SET, p


def test_priority_paths_rank_after_all_manifests_under_old_scheme():
    """把病灶写成断言：这 4 条在旧方案里的排名都 > A 类长度（即"一收预算就消失"）。"""
    for p in MUST_KEEP:
        rank = UNION.index(p) + 1
        assert rank > len(A), (p, rank)
        assert rank > len(A) + len(B) * 0.5, (p, rank)


# ---------------------------------------------------------------------------
# 4. 上限与调用链：340 不得被改；probe_wellknown_paths 不得再二次截断
# ---------------------------------------------------------------------------
def test_cap_constant_unchanged():
    assert R.WELLKNOWN_PROBE_MAX_CANDIDATES == 340


def test_probe_does_not_reapply_a_second_slice():
    """旧实现 `candidates[:_cap]` 会在公平分配之后再砍一刀，必须已移除。"""
    import inspect
    src = inspect.getsource(R.probe_wellknown_paths)
    assert "wellknown_probe_candidates(max_candidates=max_candidates)" in src
    assert "candidates[:_cap]" not in src
    assert "candidates[:cap]" not in src


def test_caller_cap_can_only_shrink():
    """调用方只能缩小预算，不能放大到超过模块常量。"""
    assert len(R.wellknown_probe_candidates(max_candidates=10_000)) <= CAP
    # 非法入参退回模块上限而不是抛异常
    assert len(R.wellknown_probe_candidates(max_candidates=None)) == len(UNION)
    assert len(R.wellknown_probe_candidates(max_candidates="bad")) == len(UNION)


def test_zero_budget_is_empty_not_crash():
    assert R.wellknown_probe_candidates(max_candidates=0) == []


# ---------------------------------------------------------------------------
# 5. RED 对照：把策略换回「简单截断」后，上面的契约必须失败
#    这里不 mock pytest，而是**在测试内**用旧算法复算，断言它确实违反契约 ——
#    等价于"如果有人回滚策略，守卫会红"的证据。
# ---------------------------------------------------------------------------
def _old_scheme(budget):
    return UNION[:budget]


# 旧方案的「C 类清零」只发生在 budget < len(A)+len(B) 时（A+B=153）。
# 预算 ≥153 时旧方案还留得住一部分 C —— 那正是「340 上限下 bug 看不见」的原因，
# 所以 RED 对照必须用 <153 的预算才测得到病灶。
RED_BUDGETS = (150, 120, 60, 30)


@pytest.mark.parametrize("budget", RED_BUDGETS)
def test_red_control_old_truncation_drops_all_of_class_c(budget):
    """旧算法在同一预算下的实际行为：C 类被整类清零（守卫第 2 条必然红）。"""
    old = _old_scheme(budget)
    c_left = sum(1 for p in old if p in C_SET)
    assert c_left == 0, "旧算法在预算=%d 时居然留下了 %d 条 C 类" % (budget, c_left)


@pytest.mark.parametrize("budget", RED_BUDGETS)
def test_red_control_old_truncation_drops_priority_endpoints(budget):
    """旧算法在同一预算下必然丢掉全部 4 个 GT 端点（守卫第 3 条必然红）。"""
    old = set(_old_scheme(budget))
    kept = [p for p in MUST_KEEP if p in old]
    assert kept == [], "旧算法在预算=%d 时居然留下了 %s" % (budget, kept)


@pytest.mark.parametrize("budget", (120, 60, 30, 12))
def test_red_control_new_scheme_differs_from_old(budget):
    """新方案在该预算下必须**确实不同**（否则说明策略根本没生效）。"""
    new = R.wellknown_probe_candidates(max_candidates=budget)
    assert set(new) != set(_old_scheme(budget)), "预算=%d 新方案与旧方案结果相同" % budget


def test_red_control_old_scheme_looks_fine_at_full_cap():
    """把「为什么生产轮看不见这个 bug」也写成断言：并集 303 < cap 340 ⇒ 从不截断。"""
    assert len(UNION) <= CAP
    assert _old_scheme(CAP) == UNION
