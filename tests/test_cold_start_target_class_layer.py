# -*- coding: utf-8 -*-
"""P3-1 target_class 层守卫 —— 「不足」必须是可复算的证据，不是一句断言。

2026-10-26 全量复核后仍然不足（独立 target 10~22 / 档，阈值 30），
所以本文件的职责不是「检查实现了分层」，而是**防止有人把不足糊成完成**：

(a) insufficient 档必须给出 n 与 threshold（不是一个布尔就完事）；
(b) 必须给出「缺哪个数据源的哪个字段」的清单，且非空；
(c) **RED 对照**：把某档伪造成 `status="ok"` 且 n 超阈值 ⇒ 测试必须红。

(c) 是本文件的核心：它证明守卫真的能拦住"编数据"。做法是在 subTest 式的
monkeypatch 里改表，然后断言 `describe_insufficient_layers()` 把那档判成
`invalid` —— 如果守卫只写死 `assert row["insufficient"] is True`，
伪造后再打上 insufficient=False 就会被判成"表没坏"，红不了。

数据来源与重跑命令见 `src/vulnclaw/core/data/cold_start_priors.py` docstring。
"""

from __future__ import annotations

import os
import sys


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

_TC_KEYS = ("static_root", "has_param", "has_login")


def _mod():
    from vulnclaw.core.data import cold_start_priors as m
    return m


# =====================================================================
# (a) insufficient 档必须给出 n 与 threshold —— 不是布尔
# =====================================================================
class TestInsufficientIsQuantified:
    def test_every_row_carries_n_and_threshold(self):
        """报表每行必须有数字型的 n / threshold；缺了就等于退回「一句断言」。"""
        m = _mod()
        rows = m.describe_insufficient_layers()
        assert rows, "报表不得为空"
        for r in rows:
            for f in ("layer", "key", "n_independent_targets", "n_snapshots",
                      "threshold", "status"):
                assert f in r, f"{r.get('layer')}:{r.get('key')} 缺字段 {f}"
            assert isinstance(r["n_independent_targets"], int), (
                f"{r['layer']}:{r['key']} 的 n 必须是 int，不能是 {type(r['n_independent_targets'])}")
            assert r["n_independent_targets"] >= 0, (
                f"{r['layer']}:{r['key']} 的 n 非法: {r['n_independent_targets']}")
            assert isinstance(r["threshold"], int) and r["threshold"] > 0, (
                f"{r['layer']}:{r['key']} 的 threshold 非法: {r['threshold']}")

    def test_target_class_rows_exist_with_numbers(self):
        """target_class 三档都要在报表里，且每档带自己的 n（不是共用一个）。"""
        m = _mod()
        rows = [r for r in m.describe_insufficient_layers() if r["layer"] == "target_class"]
        keys = {r["key"] for r in rows}
        assert set(_TC_KEYS) <= keys, f"缺档: {set(_TC_KEYS) - keys}"
        ns = [r["n_independent_targets"] for r in rows if r["key"] in _TC_KEYS]
        assert len(set(ns)) > 1, (
            "三档的 n 完全相同 = 可疑（要么统计错了，要么是同一个数字复制粘贴）")

    def test_insufficient_status_matches_threshold_math(self):
        """status 必须由 n 与 threshold 算出来，不得与数字矛盾。"""
        m = _mod()
        for r in m.describe_insufficient_layers():
            n, th, st = r["n_independent_targets"], r["threshold"], r["status"]
            if n >= th:
                assert st == "ok", f"{r['layer']}:{r['key']} n={n}>={th} 但 status={st}"
            else:
                assert st in ("insufficient", "invalid"), (
                    f"{r['layer']}:{r['key']} n={n}<{th} 却是 status={st} —— 数字与状态矛盾")
                assert r.get("reason"), f"{r['layer']}:{r['key']} 标了不足却没写 reason"

    def test_target_class_n_matches_source_recount(self):
        """2026-10-26 补采后三档已达标：n 必须**等于**源侧复算基线。

        这条原为 `test_target_class_still_below_threshold_today`（断言"三档都 < 30"），
        在补采 90 个实测独立目标后假设过期 ⇒ 改为断言更强的一条：
        达标不是终点，**n 必须与源侧复算一致**（否则就是改了数字没改数据源）。
        这正是 RED 对照能拦编数的同一机理。
        """
        m = _mod()
        for key in _TC_KEYS:
            row = m.TARGET_CLASS_LAYER[key]
            n = int(row["n"])
            baseline = m.RECOMPUTED_TARGET_CLASS.get(key)
            assert n >= m.MIN_SAMPLES, (
                f"{key} 的 n={n} 又跌回阈值 {m.MIN_SAMPLES} 以下了 —— "
                "补采的实测目标被删了？")
            assert n == baseline, (
                f"{key} 表里 n={n} 但源侧复算={baseline} ⇒ 数字与数据源不符（编数）")
            # 达标了也**不得**凭空给耗时数值（假精度比没有更坏）
            assert "soft_s" not in row and "hard_s" not in row, (
                f"{key} 已达标但没在真实多目标上测过耗时却给了数值 —— 会用上假精度")

    def test_no_snapshot_count_is_mistaken_for_target_count(self):
        """快照数必须 >= 独立 target 数；反过来就说明把伪重复当成了独立样本。"""
        m = _mod()
        for key in _TC_KEYS:
            row = m.TARGET_CLASS_LAYER[key]
            assert int(row["snapshots"]) >= int(row["n"]), (
                f"{key}: snapshots={row['snapshots']} < n={row['n']} 不合理")
        # has_login 的快照/目标比若高得离谱，就是伪重复没去干净
        meta = m.TARGET_CLASS_LAYER["_meta"]
        assert "pseudo_replication" in meta and meta["pseudo_replication"], (
            "必须写明伪重复来源，否则后人会怀疑计数口径")

    def test_tiers_disclose_fixture_domains(self):
        """身份分级必须可见 —— 夹具有名不算真实扫描过的站点。"""
        m = _mod()
        for key in _TC_KEYS:
            tiers = m.TARGET_CLASS_LAYER[key].get("tiers")
            assert isinstance(tiers, dict) and tiers, f"{key} 缺 tiers 分级"
            assert sum(int(v) for v in tiers.values()) == int(
                m.TARGET_CLASS_LAYER[key]["n"]), (
                f"{key} 的 tiers 求和不等于 n —— 分级与总数对不上")
        assert m.TARGET_IDENTITY_TIERS.get("fixture_domain"), (
            "必须定义 fixture_domain 这一档，否则夹具域名会被算成真实目标")


# =====================================================================
# (b) 字段缺口清单必须存在且可执行
# =====================================================================
class TestFieldGapChecklist:
    def test_gaps_non_empty_while_layer_is_insufficient(self):
        """target_class 仍不足 ⇒ 缺口清单不得为空。"""
        m = _mod()
        if m.TARGET_CLASS_LAYER["_meta"]["status"] == "insufficient":
            gaps = m.target_class_field_gaps()
            assert gaps, ("层被标为 insufficient，却给不出「缺哪个源的哪个字段」⇒ "
                          "下一个人无法行动，等于把不足糊成了完成")

    def test_every_gap_names_source_field_and_evidence(self):
        """每条缺口必须能落到「源 + 字段 + 为什么挡路 + 证据」。"""
        m = _mod()
        for g in m.target_class_field_gaps():
            for f in ("source", "missing_fields", "present_fields", "why_it_blocks",
                      "evidence"):
                assert g.get(f), f"缺口条目缺 {f}: {g}"
            assert isinstance(g["missing_fields"], list) and g["missing_fields"], (
                f"{g['source']} 的 missing_fields 必须是非空列表")
            assert isinstance(g["present_fields"], list) and g["present_fields"], (
                f"{g['source']} 的 present_fields 必须非空（要能证明字段确实不存在）")

    def test_tool_usage_gap_is_target_side(self):
        """tool_usage.jsonl 的缺口必须是 target 侧字段（且当前字段里真的没有）。"""
        m = _mod()
        gaps = {g["source"]: g for g in m.target_class_field_gaps()}
        tu = [g for s, g in gaps.items() if s.endswith("tool_usage.jsonl")]
        assert tu, "必须列出 tool_usage.jsonl 的缺口"
        miss = tu[0]["missing_fields"]
        assert any("target" in f for f in miss), (
            f"tool_usage 的缺口应是 target 侧字段，实际: {miss}")
        present = set(tu[0]["present_fields"])
        for f in miss:
            assert f not in present, f"{f} 居然已在 present_fields 里 —— 数据源已变，请复核"
        # 实测字段集与表里写的一致（防止有人改了写出逻辑却不更新这张表）
        assert present == {"ts", "tool", "capability", "success", "duration_ms", "error"}, (
            "tool_usage 的实测字段集变了；请重跑复核并更新 TARGET_CLASS_FIELD_GAPS")

    def test_gaps_are_copied_not_aliased(self):
        """返回副本：调用方改了不会污染模块常量。"""
        m = _mod()
        g = m.target_class_field_gaps()
        g[0]["missing_fields"].append("__polluted__")
        g2 = m.target_class_field_gaps()
        assert "__polluted__" not in g2[0]["missing_fields"], (
            "target_class_field_gaps() 返回了内部引用，调用方会污染模块状态")


# =====================================================================
# (c) RED 对照 —— 守卫必须能拦住「编数据」
# =====================================================================
class TestRedControlForgeryIsCaught:
    """把某档伪造成 `status="ok"` + n 超阈值 ⇒ `describe_insufficient_layers()`
    必须把它判成 `invalid`（而不是默默接受）。

    做法：monkeypatch 直接改模块里的 dict，然后看报表。
    如果守卫只写 `assert row["insufficient"] is True`（读表自报），
    伪造者只要同时把 insufficient 改成 False 就能骗过 —— 这条就是证明它骗不过。
    """

    def test_forged_ok_with_big_n_is_flagged_invalid(self, monkeypatch):
        m = _mod()
        forged = dict(m.TARGET_CLASS_LAYER["has_param"])
        forged.update({"n": 999, "status": "ok", "insufficient": False,
                       "snapshots": 999, "soft_s": 12.3, "hard_s": 20.0})
        table = dict(m.TARGET_CLASS_LAYER)
        table["has_param"] = forged
        monkeypatch.setattr(m, "TARGET_CLASS_LAYER", table, raising=True)

        rows = [r for r in m.describe_insufficient_layers()
                if r["layer"] == "target_class" and r["key"] == "has_param"]
        assert rows, "被伪造的档居然从报表里消失了"
        r = rows[0]
        assert r["status"] == "invalid", (
            "RED 对照失败：把 n 伪造成 999 并自报 status=ok，报表却接受了它 ⇒ "
            "守卫拦不住编数据。实际 status=%r" % (r["status"],))
        assert r["n_independent_targets"] == 999, "报表没读出被伪造的 n"

    def test_forged_ok_but_n_exceeds_source_is_flagged_invalid(self, monkeypatch):
        """狡猾的伪造：自报 status="ok" 且 n **超过**源侧复算基线。

        2026-10-26 补采后三档已达标（40/52/40），原「n 仍 < 阈值」的伪造前提过期。
        当前能触发 invalid 的情形改为：**声称的独立目标比数据源里实际存在的还多**
        （n > RECOMPUTED_*）⇒ 只可能是编数。防护内核不变：
        守卫必须读**数字与源侧基线**，而不是表里自报的 status/insufficient 标志。
        """
        m = _mod()
        key = "has_login"
        forged = dict(m.TARGET_CLASS_LAYER[key])
        forged.update({"n": int(m.RECOMPUTED_TARGET_CLASS[key]) + 500,
                       "status": "ok", "insufficient": False})
        table = dict(m.TARGET_CLASS_LAYER)
        table[key] = forged
        monkeypatch.setattr(m, "TARGET_CLASS_LAYER", table, raising=True)

        rows = [r for r in m.describe_insufficient_layers()
                if r["layer"] == "target_class" and r["key"] == key]
        assert rows[0]["status"] == "invalid", (
            "RED 对照失败：自报 ok 但 n=%s 超过源侧复算基线 %s，报表仍接受 ⇒ "
            "守卫读的是自报标志而不是数字"
            % (rows[0]["n_independent_targets"], m.RECOMPUTED_TARGET_CLASS[key]))

    def test_capability_forgery_also_caught(self, monkeypatch):
        """同一套判据在 capability 层也要生效（防止只在 target_class 上打补丁）。"""
        m = _mod()
        key = next(iter(m.CAPABILITY_LAYER))
        forged = dict(m.CAPABILITY_LAYER[key])
        forged.update({"n": 5000, "insufficient": False})
        table = dict(m.CAPABILITY_LAYER)
        table[key] = forged
        monkeypatch.setattr(m, "CAPABILITY_LAYER", table, raising=True)
        rows = [r for r in m.describe_insufficient_layers()
                if r["layer"] == "capability" and r["key"] == key]
        assert rows[0]["status"] == "invalid", (
            f"RED 对照失败：capability:{key} 被伪造成 n=5000/ok，报表仍接受")

    def test_missing_n_is_not_treated_as_ok(self, monkeypatch):
        """n 被删掉（None）时不得被当成「够用」。"""
        m = _mod()
        forged = dict(m.TARGET_CLASS_LAYER["static_root"])
        forged.update({"n": None, "status": "ok", "insufficient": False})
        table = dict(m.TARGET_CLASS_LAYER)
        table["static_root"] = forged
        monkeypatch.setattr(m, "TARGET_CLASS_LAYER", table, raising=True)
        rows = [r for r in m.describe_insufficient_layers()
                if r["layer"] == "target_class" and r["key"] == "static_root"]
        assert rows[0]["status"] != "ok", "n=None 被当成了 ok —— 缺数字必须判不足/无效"

    def test_guard_survives_clean_table(self):
        """清空伪造后回到真实表：必须恢复为**与源侧基线一致**的状态（证明上几条不是常红）。

        2026-10-26 补采后真实表三档已达标 ⇒ 期望从 insufficient 改为 ok，
        但断言的内核没变：真实表**不得**被判 invalid（否则说明基线或判据写坏了）。
        """
        m = _mod()
        for key in _TC_KEYS:
            rows = [r for r in m.describe_insufficient_layers() if r["key"] == key]
            assert rows[0]["status"] != "invalid", (
                f"真实表里 {key} 被判 invalid —— 那说明源侧基线或判据本身写坏了，"
                f"实际 {rows[0]['status']} / reason={rows[0].get('reason')}")
            # 达标后应恰好是 ok（既不是 insufficient 也不是 invalid）
            assert rows[0]["status"] == "ok", (
                f"真实表里 {key} 达标的期望是 ok，实际 {rows[0]['status']}")


# =====================================================================
# 接线不回归：target_class 层不足时，cold_start_prior 不得返回该档数值
# =====================================================================
class TestNoNumbersLeakThrough:
    def test_target_class_never_returns_layered_values(self, monkeypatch):
        m = _mod()
        monkeypatch.setenv(m.LAYERED_ENV, "1")
        for tc in _TC_KEYS:
            got = m.cold_start_prior("dir_brute", target_class=tc)
            assert got["layered"] is False, f"{tc} 不足却返回了分层数值"
            assert "target_class" in got["insufficient_reason"]
            assert "describe_insufficient_layers" in got["insufficient_reason"], (
                "回退时要指路到可复算报表，否则调用方只有一句「不足」没法追")

    def test_switch_off_is_bytewise_legacy(self, monkeypatch):
        """开关关闭 ⇒ 恒 LEGACY_PRIOR（含 target_class 传参）。"""
        m = _mod()
        monkeypatch.delenv(m.LAYERED_ENV, raising=False)
        for tc in (None, "") + _TC_KEYS:
            got = m.cold_start_prior("dir_brute", target_class=tc or None)
            assert got == m.LEGACY_PRIOR, f"target_class={tc} 在关闭态改变了基线: {got}"
