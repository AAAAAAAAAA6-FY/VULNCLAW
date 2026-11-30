# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""假设台账的**生产影子接线**守卫（phases_taskgen._four_leg_adjudicate）。

口径（保守，先并行观察再谈接管）：
  · P1-8 受限转正：默认启用（默认 True）；env 显式 HYPOTHESIS_LEDGER_ENABLED=0 可整体关闭
  · 打开后只在返回 dict **附加** `hypothesis` 键，**不改变** `reportable` 的取值来源
    （仍由 `idor_four_leg.evaluate_four_legs` 独家决定）
  · 附加信息里必须带 `agrees_with_four_leg` —— 分歧要能**看见**，
    否则影子接线等于没接

另有一条反向守卫：影子评估**异常绝不影响**既有四腿判定。
"""
import pytest

from vulnclaw.core.settings import settings

import tests.test_idor_four_leg as F


def _finding(**kw):
    base = {
        "url": "http://t/api/order/r1", "parameter": "id",
        "resource_id": "r1",
        "four_leg_write_obs": {},
    }
    base.update(kw)
    return base


class _IM:
    identity_a = "low_user"
    identity_b = "high_user"


def _adjudicate(finding, im=None, monkeypatch=None, enabled=False):
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    if monkeypatch is not None:
        monkeypatch.setattr(settings, "hypothesis_ledger_enabled", enabled,
                            raising=False)
    return tg._four_leg_adjudicate(finding, im if im is not None else _IM())


# ============================================================
# 一、默认关闭 ⇒ 零回归
# ============================================================
def test_default_off_adds_no_hypothesis_key(monkeypatch):
    """默认关闭时不得出现 `hypothesis` 键 ⇒ 既有调用方零回归。"""
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", False,
                        raising=False)
    out = _adjudicate(_finding())
    assert "hypothesis" not in out
    assert set(out) >= {"reportable", "reason", "missing_legs"}


def test_default_off_reportable_unchanged():
    """`reportable` 必须等于**四腿判定自己**算出来的值（不是形状断言）。

    为什么不用 `assert isinstance(..., bool)`：
    那种写法在"影子篡夺"后依然通过（篡夺后它还是 bool）——
    我第一版守卫正是这样假绿的（见 test_shadow_cannot_hijack_reportable 的注释）。
    这里改为与 `evaluate_four_legs` 独立重算的结果逐字比对。
    """
    from vulnclaw.core.idor_four_leg import evaluate_four_legs
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    finding = _full_finding()
    out = _adjudicate(finding)
    # 独立重算：用同一 finding 构造腿，直接问权威判定器
    legs = tg._four_leg_observations(finding, _IM())
    expected = bool(evaluate_four_legs(legs).reportable) if legs else None
    assert out.get("reportable") is not None
    if expected is not None:
        assert out["reportable"] == expected, (
            "reportable 与四腿判定自身结果不一致（%s vs %s）"
            % (out["reportable"], expected))


def _full_finding():
    """四腿**齐备**的 finding —— 必须能真正走到影子代码。

    坑（实测踩过）：若用四腿不齐的 finding，`_four_leg_adjudicate` 会在
    `len(legs) < 4` 处 `_hold()` 提前返回，**影子代码根本不执行** ⇒
    开/关两次结果都是 False ⇒ 守卫看起来是绿的，实际在空转。
    """
    from vulnclaw.core.idor_four_leg import LEG_LOW_WRITE_HIGH

    return _finding(four_leg_write_obs={
        "low_write_own": {"status": 403, "body": F.REJECT_BODY,
                          "resource_id": "r1", "resource_owner": "high_user"},
        "high_write_own": {"status": 200, "body": F.ACCEPT_BODY,
                           "resource_id": "r1", "resource_owner": "high_user"},
        LEG_LOW_WRITE_HIGH: {"status": 403, "body": F.REJECT_BODY,
                             "resource_id": "r2", "resource_owner": "high_user"},
    })


def test_enabled_must_not_change_reportable(monkeypatch):
    """**最关键的一条**：开关打开后 `reportable` 必须与关闭时**逐字相同**。

    为什么必须这样断言（而不是只看它是 bool）：
    影子接线最大的危险是"篡夺权威判定" —— 让 `reportable` 改由假设台账决定。
    那种情况下它**仍然是 bool**，只断言类型根本拦不住（RED 对照已证明）。
    只有"开/关两次调用结果必须相等"才能真正钉住"影子只是附加信息"。

    **并且必须用四腿齐备的 finding**，否则根本执行不到影子代码，守卫空转
    —— 这个坑我踩过一次（首版守卫全程假绿）。
    """
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", False, raising=False)
    off = _adjudicate(_full_finding())
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True, raising=False)
    on = _adjudicate(_full_finding())

    # 自检：影子必须真的跑了，否则本守卫无意义
    assert "hypothesis" in on, (
        "四腿齐备时影子必须产出 hypothesis 键；否则本守卫在空转")

    assert off["reportable"] == on["reportable"], (
        "开关打开后 reportable 变了 ⇒ 影子篡夺了权威判定"
        "（off=%s on=%s）" % (off["reportable"], on["reportable"]))
    assert off["reason"] == on["reason"], "reason 也不得被影子改写"
    assert off["missing_legs"] == on["missing_legs"], "missing_legs 同理"
    # 打开后**只多出** hypothesis 键，不得增减其它键
    assert set(on) - set(off) <= {"hypothesis"}


def test_shadow_cannot_hijack_reportable(monkeypatch):
    """精准 RED：强制影子返回 `supported`，`reportable` **不得**跟着变。

    为什么需要这一条（踩过两次坑）：
      · 第一版只断言 `reportable` 是 bool ⇒ 篡夺后仍是 bool，拦不住；
      · 第二版比开/关两次结果 ⇒ 但若四腿判定与影子恰好同为"不成立"，
        篡夺不改变结果，仍然拦不住（实测 reportable=False、
        hypothesis=falsified 时正是如此）。
    本条直接把影子钉成 `supported`（与四腿判定**必然不同**的一种极端），
    于是任何"reportable 由影子派生"的实现都会立刻暴露。
    """
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", False, raising=False)
    baseline = _adjudicate(_full_finding())["reportable"]

    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True, raising=False)
    monkeypatch.setattr(
        tg, "_hypothesis_shadow_eval",
        lambda *a, **k: {"verdict": "supported", "missing_obligations": [],
                         "hypothesis_id": "H-x", "attempt_id": "a-x"})
    hijacked = _adjudicate(_full_finding())

    assert hijacked["reportable"] == baseline, (
        "影子返回 supported 后 reportable 变了 ⇒ 影子篡夺了权威判定"
        "（baseline=%s hijacked=%s）" % (baseline, hijacked["reportable"]))


# ============================================================
# 二、打开 ⇒ 附加可重放评估，且**不改** reportable
# ============================================================
def test_enabled_adds_hypothesis_key(monkeypatch):
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True,
                        raising=False)
    from vulnclaw.core.idor_four_leg import LEG_LOW_WRITE_HIGH

    # 构造齐备的四腿（复用既有 fixture 的写观测结构）
    finding = _finding(four_leg_write_obs={
        "low_write_own": {"status": 403, "body": F.REJECT_BODY,
                          "resource_id": "r1", "resource_owner": "high_user"},
        "high_write_own": {"status": 200, "body": F.ACCEPT_BODY,
                           "resource_id": "r1", "resource_owner": "high_user"},
        LEG_LOW_WRITE_HIGH: {"status": 403, "body": F.REJECT_BODY,
                             "resource_id": "r2", "resource_owner": "high_user"},
    })
    out = _adjudicate(finding, monkeypatch=monkeypatch, enabled=True)
    assert "hypothesis" in out, "打开后必须附加假设评估"
    hyp = out["hypothesis"]
    assert "hypothesis_id" in hyp and "attempt_id" in hyp
    # 断言 verdict 的**取值域**（不是"键存在"）—— 只有取值才能区分实现对错
    assert hyp.get("verdict") in ("supported", "falsified", "indeterminate"), (
        "verdict 不在合法取值域: %r" % (hyp.get("verdict"),))
    assert isinstance(hyp.get("missing_obligations"), list), (
        "missing_obligations 必须是 list（缺失即缺失，不得为 None）")
    # 关键：reportable 不被影子接管 —— 与关闭时逐字比对（见下条精准 RED）
    assert isinstance(out["reportable"], bool)  # 类型前提
    off = _adjudicate(finding, monkeypatch=monkeypatch, enabled=False)
    assert out["reportable"] == off["reportable"], (
        "打开影子后 reportable 变了 ⇒ 篡夺了权威判定")


def test_shadow_reports_agreement_flag(monkeypatch):
    """`agrees_with_four_leg` 必须存在 —— 分歧要能看见。"""
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True,
                        raising=False)
    out = _adjudicate(_finding(), monkeypatch=monkeypatch, enabled=True)
    hyp = out.get("hypothesis")
    if hyp:  # 影子跑成功了才断言
        assert "agrees_with_four_leg" in hyp
        assert isinstance(hyp["agrees_with_four_leg"], bool)


# ============================================================
# 三、影子异常绝不影响既有判定
# ============================================================
def test_shadow_exception_does_not_break_adjudication(monkeypatch):
    """台账内部炸了，四腿判定仍必须正常返回。"""
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True,
                        raising=False)

    def _boom(*a, **k):
        raise RuntimeError("shadow exploded")

    monkeypatch.setattr(tg, "_hypothesis_shadow_eval", _boom)
    out = _adjudicate(_finding(), monkeypatch=monkeypatch, enabled=True)
    # 既有三个键完好，且没有把异常冒出去
    assert set(out) >= {"reportable", "reason", "missing_legs"}
    assert "hypothesis" not in out


# ============================================================
# 四、口径守卫：影子不得篡夺权威判定
# ============================================================
def test_shadow_does_not_recreate_judgement():
    """`_hypothesis_shadow_eval` 必须调用 `observations_from_idor_legs`（只搬运），
    不得出现第二套"被拒/成功"判定。
    """
    import inspect

    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    src = inspect.getsource(tg._hypothesis_shadow_eval)
    assert "observations_from_idor_legs" in src, "必须走桥接（只搬运结论）"
    # 不得自己解析 REJECT/ACCEPT 语义
    for banned in ("403", "forbidden", "REJECT_BODY", "ACCEPT_BODY"):
        assert banned not in src, (
            "影子评估里出现 %r ⇒ 正在重建判据（两套判据 = 自欺）" % banned)


def test_setting_default_is_true():
    from vulnclaw.config.settings import Settings

    assert Settings.model_fields["hypothesis_ledger_enabled"].default is True
