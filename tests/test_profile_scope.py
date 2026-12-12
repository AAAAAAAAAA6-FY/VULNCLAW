# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""profile 覆盖守卫（`report_generator.build_profile_scope_ledger`）。

**靶场实测发现的问题**（2026-10-28）：
`engine_inventory.enabled` 的语义是「已加载可用的引擎总数」（96），
而 profile 会把引擎集**收窄**：`low-noise`→8、`oob`→4、`api`→12、`fast`→32。

实测后果：同一个目标（本地靶场 71 个 GT 端点）
  · `--profile fast`   → 检出 45/71 = **63.4%**
  · `--profile oob`    → 检出 23/71 = **32.4%**
  · `--profile low-noise` → 检出 5/9 = **55.6%**（hard_lab）
漏掉的正是 `/cors` `/redirect` `/cmdi` `/ldap` `/dom-xss` 与全套依赖审计。

而报告里**没有任何一处**说明"这些是因为没扫，而不是没漏洞" ⇒
读者必然把「没扫」误读成「没发现」。这比误报更危险：误报会被复核，
**静默漏检不会**。

守卫要点：
  R1 报告必须记录用了哪个 profile
  R2 profile 收窄时必须给出"未选中引擎"清单
  R3 `enabled` 字段必须带语义说明（防"96=全覆盖"的误读）
  R4 无 profile / 未收窄 ⇒ 明确说明"全部可用"，不假装"全覆盖已验证"
  R5 真的接线进 `enrich_report`（防"声明≠接线"）
"""
import pytest

from vulnclaw.core.report_generator import (
    build_profile_scope_ledger,
    enrich_report,
)

INV = {"enabled": 96,
       "names": ["cmdi", "cors", "xss", "ssrf", "xxe", "log4shell",
                 "fastjson_deserialization", "open_redirect", "idor",
                 "ldap", "dom_xss", "admin_console_exposure"]}


def _led(profile):
    return build_profile_scope_ledger(
        {"scan_profile": profile, "engine_inventory": dict(INV)})


class TestNarrowedProfileIsDisclosed:
    """R1+R2：收窄必须被明说。"""

    @pytest.mark.parametrize("profile,expected_sel", [
        # 2026-11-19：fast 从 32 → 34。新增的两个是 `form_post_probe` 与
        # `form_stored_xss`（POST 表单线；testfire 的 /doLogin、/search.jsp 全靠它们），
        # 属于**有意扩集**，不是收窄声明失效 ⇒ 同步快照值（台账本身仍逐条披露）。
        # 2026-12-06：fast 从 34 → 50（业务逻辑/会话/API 面高价值引擎 +16，
        # 见 FAST_EXPANSION_2026_12）；同为有意扩集 ⇒ 同步快照值。
        # 2026-12-06 第二批：34 → 50 → 74（API 面/基础设施/暴露面 +24）。
        # 2026-12-06 第三批：74 → 78（轻量 info/复合注入补全 +4，见
        # FAST_EXPANSION_2026_12 第三批条目）；同为有意扩集 ⇒ 同步快照值。
        # 2026-12-06 第四批：78 → 80（用户放行 opt-in 引擎 ad_enum/phishing_domain +2）。
        # 2026-12-11 R10.10：80 → 84（redis_unauth + Session-A 三引擎
        # schema_fuzz/stored_param_chain/second_order_injection 进 FAST_COVERAGE，
        # 有意扩集 ⇒ 同步快照值）。
        ("oob", 4), ("low-noise", 8), ("api", 12), ("fast", 84),
    ])
    def test_selected_count_matches_profile(self, profile, expected_sel):
        led = _led(profile)
        assert led["gated"] is True
        assert led["engines_selected"] == expected_sel

    def test_not_selected_listed(self):
        led = _led("oob")
        assert led["not_selected_count"] > 0
        assert led["not_selected_sample"], "必须列出未选中的引擎名"

    def test_note_warns_unscanned_is_not_absent(self):
        led = _led("oob")
        note = led["note"]
        assert "未检测" in note or "没扫" in note or "未执行" in note
        assert "不是" in note, "必须明说『不是无该类漏洞』"

    def test_oob_excludes_basic_engines(self):
        """`oob` 是带外专项 —— 必须明确排除 cmdi/cors 这类基础引擎。"""
        led = _led("oob")
        excluded = set(led["not_selected_sample"])
        for basic in ("cmdi", "cors", "open_redirect"):
            assert basic in excluded, (
                "%s 应被 oob profile 排除且列入未选中清单" % basic)


class TestNoProfileIsHonest:
    """R4：无 profile 不得假装"已验证全覆盖"。"""

    def test_empty_profile_not_gated(self):
        led = _led("")
        assert led["gated"] is False
        assert led["engines_selected"] == 0

    def test_empty_profile_note_is_cautious(self):
        led = _led("")
        assert led["note"]
        assert "不能" in led["note"] or "不可" in led["note"], (
            "无 profile 时必须提醒『不能据此外推无该类漏洞』")

    def test_unknown_profile_is_unknown_not_all(self):
        led = _led("bogus-profile-xyz")
        assert led["note"]
        assert "未登记" in led["note"] or "未知" in led["note"]


class TestEnabledFieldSemantics:
    """R3：`enabled` 必须带语义说明（防"96=全覆盖"误读）。"""

    def test_scanner_inventory_explains_enabled(self):
        from vulnclaw.core import scanner

        inv = getattr(scanner, "_ENGINE_INVENTORY", None)
        if not inv:
            pytest.skip("引擎尚未加载")
        assert "enabled_semantics" in inv, (
            "engine_inventory 必须说明 enabled 是『已加载』而非『本次执行』")
        assert "≠" in inv["enabled_semantics"] or "不是" in inv["enabled_semantics"]

    def test_ledger_total_comes_from_inventory(self):
        led = _led("oob")
        assert led["engines_total"] == 96


class TestLedgerIsWired:
    """R5：真的接线（防本仓头号缺陷族「声明≠接线」）。"""

    def test_enrich_report_writes_profile_scope(self):
        import inspect

        src = inspect.getsource(enrich_report)
        assert "profile_scope" in src
        assert "build_profile_scope_ledger" in src

    def test_enrich_report_actually_writes(self):
        r = {"scan_profile": "oob", "engine_inventory": dict(INV),
             "vulnerabilities": []}
        enrich_report(r)
        assert "profile_scope" in r
        assert r["profile_scope"]["gated"] is True

    def test_ledger_never_raises(self):
        for bad in ({}, {"scan_profile": None}, {"engine_inventory": None},
                    {"scan_profile": "oob", "engine_inventory": "bad"}):
            led = build_profile_scope_ledger(bad)
            assert "note" in led

    def test_ledger_shape(self):
        led = _led("oob")
        for k in ("profile", "engines_selected", "engines_total", "gated",
                  "selected_names", "not_selected_count",
                  "not_selected_sample", "note"):
            assert k in led
