# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P1-8：HypothesisLedger 影子转正（受限场景）守卫。

口径（ASTRA 路线图:69 —— 影子从默认关转为受限场景默认启用）：
  · 读取型/参数探索场景（phases_taskgen._four_leg_adjudicate 的 IDOR 四腿影子）默认开；
  · 影子只附加 hypothesis 观测键，reportable 仍由 evaluate_four_legs 独家决定；
  · 链式/实验执行路径由 experiment_protocol_enabled（默认 False）单独把守，维持关；
  · env 显式 HYPOTHESIS_LEDGER_ENABLED=0 仍可整体关闭（显式覆盖压过默认）。
"""

import json

from vulnclaw.config.settings import Settings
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


def _full_finding():
    """四腿齐备的 finding —— 确保影子代码真正执行（否则守卫空转）。"""
    from vulnclaw.core.idor_four_leg import LEG_LOW_WRITE_HIGH

    return _finding(four_leg_write_obs={
        "low_write_own": {"status": 403, "body": F.REJECT_BODY,
                          "resource_id": "r1", "resource_owner": "high_user"},
        "high_write_own": {"status": 200, "body": F.ACCEPT_BODY,
                           "resource_id": "r1", "resource_owner": "high_user"},
        LEG_LOW_WRITE_HIGH: {"status": 403, "body": F.REJECT_BODY,
                             "resource_id": "r2", "resource_owner": "high_user"},
    })


class _IM:
    identity_a = "low_user"
    identity_b = "high_user"


def _adjudicate(finding):
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    return tg._four_leg_adjudicate(finding, _IM())


# ============================================================
# 一、转正默认：读取型场景默认开
# ============================================================
def test_default_promoted_to_true(monkeypatch):
    """静态 + 动态默认：Settings 字段默认 True；env 未设时实例化也是 True。"""
    monkeypatch.delenv("HYPOTHESIS_LEDGER_ENABLED", raising=False)
    assert Settings.model_fields["hypothesis_ledger_enabled"].default is True
    assert Settings().hypothesis_ledger_enabled is True


def test_read_type_scene_records_under_promoted_default(monkeypatch, tmp_path):
    """转正默认下，读取型越权场景（四腿影子）默认产出并落盘到重定向的运行时台账。"""
    monkeypatch.delenv("HYPOTHESIS_LEDGER_ENABLED", raising=False)
    monkeypatch.setenv("VULNCLAW_HYPOTHESIS_LEDGER_DIR", str(tmp_path))
    # 单例值与转正默认对齐（本用例验证的就是"默认"这一档的行为）
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True, raising=False)

    out = _adjudicate(_full_finding())
    assert "hypothesis" in out, "转正默认下读取型场景必须产出影子观测"
    hyp = out["hypothesis"]
    assert hyp.get("verdict") in ("supported", "falsified", "indeterminate"), (
        "verdict 不在合法取值域: %r" % (hyp.get("verdict"),))
    assert isinstance(hyp.get("missing_obligations"), list)
    assert isinstance(hyp.get("agrees_with_four_leg"), bool)
    assert hyp.get("recorded") is True, "台账必须真正落盘（recorded=True）"
    files = list(tmp_path.glob("*.jsonl"))
    assert files, "影子事件必须写入重定向的台账目录"
    rows = [json.loads(line) for line in
            files[0].read_text(encoding="utf-8").splitlines() if line.strip()]
    assert rows and any(r.get("event") == "hypothesis_proposed" for r in rows), (
        "台账里必须有 hypothesis_proposed 事件")
    assert isinstance(out["reportable"], bool), "权威判定仍是 bool，未被影子改写"


# ============================================================
# 二、受限边界：高危/实验执行路径维持关 + 权威判定不被影子接管
# ============================================================
def test_high_risk_experiment_path_stays_closed(monkeypatch):
    """链式/实验执行路径由 experiment_protocol_enabled 单独把守，转正不得波及。"""
    monkeypatch.delenv("EXPERIMENT_PROTOCOL_ENABLED", raising=False)
    monkeypatch.delenv("HYPOTHESIS_LEDGER_ENABLED", raising=False)
    assert Settings.model_fields["experiment_protocol_enabled"].default is False
    assert Settings().experiment_protocol_enabled is False


def test_shadow_cannot_change_authoritative_verdict(monkeypatch):
    """转正后 reportable/reason/missing_legs 必须与显式关闭时逐字相同（只附加观测）。"""
    finding = _full_finding()
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", False, raising=False)
    off = _adjudicate(finding)
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", True, raising=False)
    on = _adjudicate(finding)
    assert on["reportable"] == off["reportable"], (
        "影子改变了 reportable ⇒ 篡夺了权威判定")
    assert on["reason"] == off["reason"], "reason 不得被影子改写"
    assert on["missing_legs"] == off["missing_legs"], "missing_legs 同理"
    assert set(on) - set(off) <= {"hypothesis"}, "打开影子只允许新增 hypothesis 键"


# ============================================================
# 三、env 显式覆盖仍然生效（可整体关停）
# ============================================================
def test_env_explicit_override_beats_default(monkeypatch):
    """HYPOTHESIS_LEDGER_ENABLED=0/1 必须分别压过转正默认 True。"""
    monkeypatch.setenv("HYPOTHESIS_LEDGER_ENABLED", "0")
    assert Settings().hypothesis_ledger_enabled is False
    monkeypatch.setenv("HYPOTHESIS_LEDGER_ENABLED", "1")
    assert Settings().hypothesis_ledger_enabled is True


def test_explicit_off_disables_shadow(monkeypatch):
    """显式关闭（单例口径）时影子不得产出 hypothesis 键 —— 行为级可关。"""
    monkeypatch.setattr(settings, "hypothesis_ledger_enabled", False, raising=False)
    out = _adjudicate(_full_finding())
    assert "hypothesis" not in out, "显式关闭时影子必须整体静默"
    assert set(out) >= {"reportable", "reason", "missing_legs"}
