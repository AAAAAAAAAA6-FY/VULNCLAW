# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""RED 竞争解释守卫（astra 五步闭环第 4 步）。

astra 原话：
> "**RED 提交竞争解释与反证实验** —— 优先检验'登录页伪装成功'
>  '缓存返回公共内容''对象原本共享'等替代解释。
>  **文字反对本身不算反证。**"

本模块用**族级预置表**而非 LLM 生成，理由：
  ① 确定性（可重放）② 每条都带"如何证伪"的具体实验 ③ 防幻觉稀释真漏洞

守卫要点：
  R1 每条竞争解释都必须声明 `falsified_by`（不能只有一句"可能是别的"）
  R2 它引用的 obligation 必须是该族**已登记**的义务（不许凭空引用）
  R3 未知族必须返回空（fail-closed，不编造替代解释）
  R4 `undeclared_alternatives` 要能暴露"没想到的替代解释"
"""
import pytest

from vulnclaw.core.hypothesis import (
    COMPETING_EXPLANATIONS,
    Controlability,
    FAMILY_REGISTRY,
    IDOR_OBLIGATIONS,
    PredicateSpec,
    competing_explanations,
    declare,
    propose,
    red_obligations,
    undeclared_alternatives,
)

_SUPPORT = PredicateSpec(predicate_id="idor_v1", version="1",
                         required_obligations=IDOR_OBLIGATIONS)


class TestEveryExplanationIsFalsifiable:
    """R1：每条竞争解释都必须能被**具体实验**证伪，不能只有文字。"""

    @pytest.mark.parametrize("family", sorted(COMPETING_EXPLANATIONS))
    def test_has_falsified_by(self, family):
        for item in competing_explanations(family):
            assert item.get("explanation"), "%s 缺 explanation" % family
            fb = item.get("falsified_by")
            assert fb and len(str(fb)) >= 8, (
                "%s 的 '%s' 缺具体证伪方式（文字反对不算反证）"
                % (family, item.get("explanation")))

    @pytest.mark.parametrize("family", sorted(COMPETING_EXPLANATIONS))
    def test_has_obligation(self, family):
        for item in competing_explanations(family):
            assert item.get("obligation"), (
                "%s 的 '%s' 未绑定义务 ⇒ 无法机械判定"
                % (family, item.get("explanation")))


class TestObligationsAreRegistered:
    """R2：引用的 obligation 必须是该族已登记义务（不许凭空引用）。"""

    @pytest.mark.parametrize("family", sorted(COMPETING_EXPLANATIONS))
    def test_obligation_in_family_registry(self, family):
        if family not in FAMILY_REGISTRY:
            pytest.skip("%s 未在 FAMILY_REGISTRY 登记" % family)
        registered = set(FAMILY_REGISTRY[family][0])
        for item in competing_explanations(family):
            ob = item["obligation"]
            assert ob in registered, (
                "%s 的替代解释引用了未登记义务 %r（登记的义务: %s）"
                % (family, ob, sorted(registered)))

    @pytest.mark.parametrize("family", sorted(COMPETING_EXPLANATIONS))
    def test_red_obligations_subset_of_registered(self, family):
        if family not in FAMILY_REGISTRY:
            pytest.skip("%s 未登记" % family)
        registered = set(FAMILY_REGISTRY[family][0])
        assert set(red_obligations(family)) <= registered


class TestFailClosed:
    """R3：未知族不得编造替代解释。"""

    @pytest.mark.parametrize("family", ["", "bogus", None, "IDOR "])
    def test_unknown_family_returns_empty(self, family):
        assert competing_explanations(family) == ()

    def test_unknown_family_red_obligations_empty(self):
        assert red_obligations("bogus") == ()


class TestUndeclaredAlternatives:
    """R4：能暴露"没想到的替代解释"。"""

    def _h(self, alternatives):
        return declare(propose(
            scope={"target": "http://t"}, claim="c",
            alternatives=alternatives, support_predicate=_SUPPORT,
            required_obligations=IDOR_OBLIGATIONS))

    def test_all_undeclared_when_generic_alternatives(self):
        h = self._h(("泛泛的替代解释 A", "泛泛的替代解释 B"))
        missing = undeclared_alternatives(h, "idor")
        assert len(missing) == len(competing_explanations("idor")), (
            "泛泛措辞不应被当成已覆盖")

    def test_covered_when_explanation_present(self):
        items = competing_explanations("idor")
        # 把第一条原文写进 alternatives ⇒ 它应被视为已覆盖
        h = self._h((items[0]["explanation"],))
        missing = undeclared_alternatives(h, "idor")
        assert items[0]["explanation"] not in missing

    def test_unknown_family_returns_empty(self):
        h = self._h(("x",))
        assert undeclared_alternatives(h, "bogus") == ()


class TestIdorSpecificPriorities:
    """IDOR 族必须覆盖 astra 点名的三个替代解释。"""

    def test_covers_the_three_named_by_astra(self):
        text = " ".join(i["explanation"] for i in competing_explanations("idor"))
        for kw in ("共享", "缓存", "伪装"):
            assert kw in text, "astra 点名的替代解释缺：%s" % kw

    def test_includes_false_rejection_case(self):
        """astra 强调的"假拒绝"：4xx 但写入其实成功了 ⇒ 必须回读确认。"""
        text = " ".join(i["falsified_by"] for i in competing_explanations("idor"))
        assert "回读" in text, "缺'写入后回读确认'这条证伪方式"


class TestUploadSeparatesServedFromExecuted:
    """上传族竞争解释必须体现"可访问 ≠ 可执行"。"""

    def test_mentions_static_hosting(self):
        text = " ".join(i["explanation"] for i in competing_explanations("upload_exec"))
        assert "静态" in text

    def test_mentions_reflection(self):
        text = " ".join(i["explanation"] for i in competing_explanations("upload_exec"))
        assert "反射" in text or "回显" in text


class TestSsrpSeparatesDnsFromHttp:
    """SSRF 族必须区分"DNS 解析成功"与"HTTP 真发出"。"""

    def test_mentions_dns_only_case(self):
        text = " ".join(i["explanation"] for i in competing_explanations("ssrf"))
        assert "DNS" in text

    def test_mentions_delayed_retry(self):
        text = " ".join(i["explanation"] for i in competing_explanations("ssrf"))
        assert "重试" in text
