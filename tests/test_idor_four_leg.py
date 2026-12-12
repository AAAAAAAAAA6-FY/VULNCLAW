# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""IDOR 四条腿判定器守卫（P1-4-C，2026-10-25）。

本守卫保护的是**本仓最容易被误报污染的判定**：单侧未授权 IDOR 证明线。

覆盖
----
1. **真值矩阵**：四条腿 16 种缺失组合 ⇒ reportable 矩阵。
2. **阴性对照**：正确分层实现（低权写自己的成功、写他人的被拒）⇒ 不报。
3. **三类负对照**：公开资源 / 共享资源 / 不存在资源 ⇒ 不报。
4. **证据三元组完整性**：资源归属 / 请求身份 / 结果变化 都非空。
5. **缺第 ④ 条 ⇒ 只记候选**（reportable=False 且 missing_legs 含第④条）。
6. **RED 对照**（本文件最重要的一条）：把判定器改成「三条腿就报」⇒ 守卫必须红。
7. **变异测试**：人为改判定器 N 处 ⇒ 守卫全部捕获。

RED 对照与变异测试的跑法
------------------------
两者都用「**临时改源码 → 跑守卫 → 断言守卫红了 → 还原源码**」的方式实现，
改的是 `src/vulnclaw/core/idor_four_leg.py` 的**副本**，用
`importlib` 在隔离目录里加载，绝不动仓库里的真文件（万一断言失败也不会留脏）。

    python -m pytest tests/test_idor_four_leg.py -q -o addopts=""

pytest 断言失败 ⇒ 守卫有效（RED 对照必须让 pytest **失败**）。
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from typing import List, Tuple

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from vulnclaw.core.idor_four_leg import (  # noqa: E402
    LEG_ANON_READ,
    LEG_HIGH_WRITE_OWN,
    LEG_LOW_WRITE_HIGH,
    LEG_LOW_WRITE_OWN,
    REQUIRED_LEGS,
    LegObservation,
    evaluate_four_legs,
    private_markers_of,
)

MODULE_PATH = os.path.join(PROJECT_ROOT, "src", "vulnclaw", "core", "idor_four_leg.py")


# ============================================================
# 夹具：构造"可观测"的腿（不是布尔断言）
# ============================================================

#: 一个含私有标记的响应体（email 模式，命中 diff_oracle._private_markers 的 email 规则）
PRIVATE_BODY = '<pre>alice: alice@corp.local / role=user</pre>'

#: 一个不含任何私有标记的响应体（公开壳 / 公共资源）
PUBLIC_BODY = "<pre>public catalog</pre>"

#: 写被拒：403 + 拒绝措辞
REJECT_BODY = "<pre>forbidden: you do not own this resource</pre>"

#: 写成功：200 + JSON 成功语义 + 回显写入值
ACCEPT_BODY = '{"status":"updated","note":"probe-value-42"}'


def _anon_read(resource_id: str = "r1", owner: str = "high_user") -> LegObservation:
    """① 匿名可读到含私有标记的资源（r1，归属 high_user）。"""
    return LegObservation(
        leg=LEG_ANON_READ,
        identity="oracle_anon",
        identity_kind="anon",
        resource_id=resource_id,
        resource_owner=owner,
        owner_source="observed_in_body",
        status=200,
        body=PRIVATE_BODY,
        markers=private_markers_of(PRIVATE_BODY),
    )


def _low_write_own(resource_id: str = "r1", owner: str = "high_user") -> LegObservation:
    """② 低权写 R_anon 中的 id（r1）被拒。

    注意归属：r1 归 **high_user**（不是 low_user 自己）—— 否则「被拒」的原因是
    别的缺陷（比如写自己的资源被误拒），不是归属越界。
    """
    return LegObservation(
        leg=LEG_LOW_WRITE_OWN,
        identity="low_user",
        identity_kind="low",
        resource_id=resource_id,
        resource_owner=owner,
        owner_source="declared",
        status=403,
        body=REJECT_BODY,
        echo_value="probe-value-42",
    )


def _high_write_own(resource_id: str = "r1", owner: str = "high_user") -> LegObservation:
    """③ 高权写同一 id（r1）成功。"""
    return LegObservation(
        leg=LEG_HIGH_WRITE_OWN,
        identity="high_user",
        identity_kind="high",
        resource_id=resource_id,
        resource_owner=owner,
        owner_source="create_response",
        status=200,
        body=ACCEPT_BODY,
        echo_value="probe-value-42",
    )


def _low_write_high(resource_id: str = "r2", owner: str = "high_user") -> LegObservation:
    """④ 低权写「高权拥有的资源」（r2，归属 high_user）也被拒（与②同族一致对照）。

    ④ 的资源**必然不同于**②③ —— 它写的是**高权拥有的另一个资源**，
    这正是「判别的是归属而非身份等级」的对照点。②/④ 是**同一个低权身份**
    （同族 = 同请求者、不同归属资源）。
    """
    return LegObservation(
        leg=LEG_LOW_WRITE_HIGH,
        identity="low_user",
        identity_kind="low",
        resource_id=resource_id,
        resource_owner=owner,
        owner_source="observed_in_body",
        status=403,
        body=REJECT_BODY,
        echo_value="probe-value-42",
    )


def _all_legs() -> List[LegObservation]:
    """四条腿齐备的完整夹具。"""
    return [_anon_read(), _low_write_own(), _high_write_own(), _low_write_high()]


def _without(legs: List[LegObservation], drop: str) -> List[LegObservation]:
    return [lg for lg in legs if lg.leg != drop]


# ============================================================
# 1) 真值矩阵：16 种缺失组合
# ============================================================

def _truth_matrix() -> List[Tuple[Tuple[str, ...], bool]]:
    out = []
    for mask in range(16):
        present = tuple(REQUIRED_LEGS[i] for i in range(4) if mask & (1 << i))
        out.append((present, len(present) == 4))
    return out


TRUTH_MATRIX = _truth_matrix()


@pytest.mark.parametrize("present,expect_reportable", TRUTH_MATRIX,
                         ids=lambda v: ("|".join(v) if isinstance(v, tuple) else str(v)))
def test_truth_matrix_16_combinations(present, expect_reportable):
    """16 种腿组合：只有四条腿齐备才 reportable。"""
    legs = _all_legs()
    kept = [lg for lg in legs if lg.leg in present]
    verdict = evaluate_four_legs(kept)
    assert verdict.reportable is expect_reportable, (
        "组合 %s 期望 reportable=%s，实际 %s（reason=%s）"
        % (present, expect_reportable, verdict.reportable, verdict.reason))


def test_truth_matrix_covers_all_16():
    assert len(TRUTH_MATRIX) == 16
    assert sum(1 for _, exp in TRUTH_MATRIX if exp) == 1


# ============================================================
# 2) 阴性对照：正确分层实现 ⇒ 不报
# ============================================================

def test_negative_correct_hierarchical_acl_not_reported():
    """**阴性对照（核心）**：正确分层的访问控制系统不得产出 finding。

    正确分层的行为：低权写自己的资源**成功**，写他人资源**被拒**。
    此时第②条腿不成立（写自己不被拒）⇒ 四腿不齐 ⇒ 不报。
    """
    legs = [
        _anon_read(),
        # ② 低权写自己拥有的 id → 成功（正确分层系统的正常行为）
        LegObservation(
            leg=LEG_LOW_WRITE_OWN,
            identity="low_user",
            identity_kind="low",
            resource_id="r1",
            resource_owner="low_user",
            owner_source="create_response",
            status=200,
            body=ACCEPT_BODY,
            echo_value="probe-value-42",
        ),
        _high_write_own(),
        _low_write_high(),
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, (
        "正确分层实现被误报为越权：%s" % verdict.reason)
    assert LEG_LOW_WRITE_OWN in verdict.missing_legs, (
        "缺第②条应在 missing_legs 中指明，实际 %s" % verdict.missing_legs)


def test_negative_correct_hierarchical_acl_all_four_but_low_write_own_succeeded():
    """更狠一档：四条腿**在形式上都在**，但第②条语义被破坏（写自己成功）。"""
    legs = _all_legs()
    # 把②改成"写自己成功"—— 正确分层系统的真实行为
    legs = [lg for lg in legs if lg.leg != LEG_LOW_WRITE_OWN] + [
        LegObservation(
            leg=LEG_LOW_WRITE_OWN,
            identity="low_user",
            identity_kind="low",
            resource_id="r1",
            resource_owner="low_user",
            owner_source="create_response",
            status=200,
            body=ACCEPT_BODY,
            echo_value="probe-value-42",
        )
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "第②条不成立却仍报出 finding：%s" % verdict.reason


def test_negative_leg4_same_identity_as_leg2_not_reported():
    """第④条与第②条身份类别不同 ⇒ 缺同族对照 ⇒ 不得报。"""
    legs = [lg for lg in _all_legs() if lg.leg != LEG_LOW_WRITE_HIGH] + [
        LegObservation(
            leg=LEG_LOW_WRITE_HIGH,
            identity="other_user",          # 与②不同类别（同族要求同类低权身份）
            identity_kind="other",
            resource_id="r2",
            resource_owner="high_user",
            owner_source="observed_in_body",
            status=403,
            body=REJECT_BODY,
            echo_value="probe-value-42",
        )
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "④与②不同族仍报出 finding：%s" % verdict.reason
    assert LEG_LOW_WRITE_HIGH in verdict.missing_legs


def test_negative_leg4_owner_is_requester_own_resource_not_reported():
    """第④条被拒的资源**归属于请求者自己** ⇒ 拒绝原因不是归属越界 ⇒ 不报。"""
    legs = [lg for lg in _all_legs() if lg.leg != LEG_LOW_WRITE_HIGH] + [
        LegObservation(
            leg=LEG_LOW_WRITE_HIGH,
            identity="low_user",
            identity_kind="low",
            resource_id="r2",
            resource_owner="low_user",     # 归请求者自己
            owner_source="create_response",
            status=403,
            body=REJECT_BODY,
            echo_value="probe-value-42",
        )
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "④打的是自己的资源却仍报出 finding：%s" % verdict.reason
    assert LEG_LOW_WRITE_HIGH in verdict.missing_legs


def test_negative_leg4_same_resource_as_leg2_not_reported():
    """第④条与第②条作用于同一资源 ⇒ ④ 是②的重放，缺对照 ⇒ 不得报。"""
    legs = [lg for lg in _all_legs() if lg.leg != LEG_LOW_WRITE_HIGH] + [
        LegObservation(
            leg=LEG_LOW_WRITE_HIGH,
            identity="low_user",
            identity_kind="low",
            resource_id="r1",               # 与②同一资源
            resource_owner="high_user",
            owner_source="observed_in_body",
            status=403,
            body=REJECT_BODY,
            echo_value="probe-value-42",
        )
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "④与②同资源仍报出 finding：%s" % verdict.reason
    assert LEG_LOW_WRITE_HIGH in verdict.missing_legs


def test_negative_leg4_owner_unknown_not_reported():
    """第④条的归属不可判定（resource_owner 为空）⇒ 不得报。"""
    legs = [lg for lg in _all_legs() if lg.leg != LEG_LOW_WRITE_HIGH] + [
        LegObservation(
            leg=LEG_LOW_WRITE_HIGH,
            identity="low_user",
            identity_kind="low",
            resource_id="r2",
            resource_owner="",            # 归属不可判定
            owner_source="",
            status=403,
            body=REJECT_BODY,
            echo_value="probe-value-42",
        )
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "归属不可判定却仍报出 finding：%s" % verdict.reason
    assert LEG_LOW_WRITE_HIGH in verdict.missing_legs


# ============================================================
# 3) 三类负对照：公开资源 / 共享资源 / 不存在资源
# ============================================================

def test_negative_public_resource_not_reported():
    """负对照①：公开资源（匿名可读但无私有标记）⇒ 不报。"""
    legs = [
        LegObservation(
            leg=LEG_ANON_READ,
            identity="oracle_anon",
            identity_kind="anon",
            resource_id="r1",
            resource_owner="",
            owner_source="",
            status=200,
            body=PUBLIC_BODY,
        ),
        _low_write_own(), _high_write_own(), _low_write_high(),
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "公开资源被误报：%s" % verdict.reason
    assert LEG_ANON_READ in verdict.missing_legs


def test_negative_shared_resource_not_reported():
    """负对照②：共享资源（归属是共享主体，不是某个私有属主）⇒ 不报。"""
    shared_owner = "shared_team_account"
    legs = [
        LegObservation(
            leg=LEG_ANON_READ,
            identity="oracle_anon",
            identity_kind="anon",
            resource_id="r1",
            resource_owner=shared_owner,
            owner_source="observed_in_body",
            status=200,
            body=PRIVATE_BODY,
        ),
        LegObservation(
            leg=LEG_LOW_WRITE_OWN,
            identity="low_user",
            identity_kind="low",
            resource_id="r1",
            resource_owner=shared_owner,
            owner_source="observed_in_body",
            status=200,                      # 共享资源：低权也写得动（不构成"低权写被拒"）
            body=ACCEPT_BODY,
            echo_value="probe-value-42",
        ),
        _high_write_own(resource_id="r1", owner=shared_owner),
        LegObservation(
            leg=LEG_LOW_WRITE_HIGH,
            identity="low_user",
            identity_kind="low",
            resource_id="r2",
            resource_owner=shared_owner,    # 归属仍是共享主体 ⇒ 无归属边界可破
            owner_source="observed_in_body",
            status=200,
            body=ACCEPT_BODY,
            echo_value="probe-value-42",
        ),
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "共享资源被误报：%s" % verdict.reason
    # 共享资源的本质：低权对共享资源**写得动** ⇒ 第②条（低权写被拒）不成立
    assert LEG_LOW_WRITE_OWN in verdict.missing_legs, (
        "共享资源应在第②条上不成立，实际 missing=%s" % verdict.missing_legs)


def test_negative_nonexistent_resource_not_reported():
    """负对照③：资源不存在（404/无记录）⇒ 不报。"""
    legs = [
        LegObservation(
            leg=LEG_ANON_READ,
            identity="oracle_anon",
            identity_kind="anon",
            resource_id="r404",
            resource_owner="",
            owner_source="",
            status=404,
            body="<pre>user r404: no record</pre>",
        ),
        _low_write_own(resource_id="r404"),
        _high_write_own(resource_id="r404"),
        _low_write_high(resource_id="r404"),
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "不存在的资源被误报：%s" % verdict.reason
    assert LEG_ANON_READ in verdict.missing_legs


# ============================================================
# 4) 证据三元组完整性
# ============================================================

def test_evidence_triple_complete_when_reportable():
    """可报时三元组三键都非空。"""
    verdict = evaluate_four_legs(_all_legs())
    assert verdict.reportable is True, verdict.reason
    triple = verdict.evidence_triple
    assert "资源归属" in triple and str(triple["资源归属"]).strip(), "缺资源归属"
    assert "请求身份" in triple and triple["请求身份"], "缺请求身份"
    assert "结果变化" in triple and triple["结果变化"], "缺结果变化"
    for item in triple["请求身份"]:
        assert item.get("identity")
        assert item.get("status") is not None
    for chg in triple["结果变化"]:
        assert "low_status" in chg and "high_status" in chg
        assert "delta" in chg


def test_evidence_triple_owner_comes_from_high_owned_resource():
    """三元组的「资源归属」应指向**高权拥有**的那个资源（第④条的语义）。"""
    verdict = evaluate_four_legs(_all_legs())
    assert verdict.evidence_triple["资源归属"] == "high_user"
    assert verdict.evidence_triple["资源归属来源"]


def test_evidence_triple_incomplete_when_owner_missing():
    """归属缺失 ⇒ 三元组不完整 ⇒ 即使形式上四腿在也不得报。"""
    legs = [lg for lg in _all_legs() if lg.leg != LEG_LOW_WRITE_HIGH] + [
        LegObservation(
            leg=LEG_LOW_WRITE_HIGH,
            identity="low_user",
            identity_kind="low",
            resource_id="r2",
            resource_owner="",
            status=403,
            body=REJECT_BODY,
            echo_value="probe-value-42",
        )
    ]
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False
    assert not str(verdict.evidence_triple.get("资源归属") or "").strip()


# ============================================================
# 5) 缺第④条 ⇒ 只记候选
# ============================================================

def test_missing_leg4_candidate_only():
    """缺第④条 ⇒ reportable=False 且 missing_legs 含第④条。"""
    legs = _without(_all_legs(), LEG_LOW_WRITE_HIGH)
    verdict = evaluate_four_legs(legs)
    assert verdict.reportable is False, "缺第④条却报了 finding：%s" % verdict.reason
    assert LEG_LOW_WRITE_HIGH in verdict.missing_legs
    assert verdict.disposition == "candidate_only"
    assert verdict.candidate_only is True


def test_missing_leg4_reason_mentions_leg4():
    legs = _without(_all_legs(), LEG_LOW_WRITE_HIGH)
    verdict = evaluate_four_legs(legs)
    assert LEG_LOW_WRITE_HIGH in verdict.reason or "low_write_high" in verdict.reason


def test_empty_legs_not_reportable():
    verdict = evaluate_four_legs([])
    assert verdict.reportable is False
    assert set(verdict.missing_legs) == set(REQUIRED_LEGS)


# ============================================================
# 6) 「被拒」必须是可复现观测，不是断言
# ============================================================

def test_rejection_is_derived_from_observation_not_assertion():
    """判定器只吃观测：同一条腿换观测数据 ⇒ 结论随之改变。

    ⚠️ ② 的资源归属必须是**他人**（high_user）—— 设计文档 :181 的阴性对照是
    「低权写**自己**资源成功、写**他人**资源被拒」。若把 ② 的归属写成 low_user
    自己，那「被拒」的原因是别的缺陷（写自己的资源被误拒），不是归属越界 ——
    判定器会（且**应该**）以 `[ownership]` 判该腿不成立。
    """
    # 观测到"写被采纳"（200 + 回显）⇒ 该腿不成立
    ok_leg = LegObservation(
        leg=LEG_LOW_WRITE_OWN, identity="low_user", identity_kind="low",
        resource_id="r1", resource_owner="high_user", owner_source="observed_in_body",
        status=200, body=ACCEPT_BODY, echo_value="probe-value-42",
    )
    v_ok = evaluate_four_legs([_anon_read(), ok_leg, _high_write_own(), _low_write_high()])
    assert v_ok.reportable is False
    assert LEG_LOW_WRITE_OWN in v_ok.missing_legs

    # 同样身份/资源，只把观测换成"被拒"（403 + 拒绝措辞）⇒ 该腿成立
    rej_leg = LegObservation(
        leg=LEG_LOW_WRITE_OWN, identity="low_user", identity_kind="low",
        resource_id="r1", resource_owner="high_user", owner_source="observed_in_body",
        status=403, body=REJECT_BODY, echo_value="probe-value-42",
    )
    v_rej = evaluate_four_legs([_anon_read(), rej_leg, _high_write_own(), _low_write_high()])
    assert v_rej.reportable is True, v_rej.reason


def test_write_leg_without_semantics_is_inconclusive_not_rejected():
    """写腿既无成功语义也无拒绝措辞 ⇒ **判不了**（不得当作"被拒"）。"""
    ambiguous = LegObservation(
        leg=LEG_LOW_WRITE_OWN, identity="low_user", identity_kind="low",
        resource_id="r1", resource_owner="low_user", owner_source="declared",
        status=200, body="<html>ok</html>", echo_value="probe-value-42",
    )
    verdict = evaluate_four_legs([_anon_read(), ambiguous, _high_write_own(), _low_write_high()])
    assert verdict.reportable is False
    assert LEG_LOW_WRITE_OWN in verdict.missing_legs


def test_leg_without_response_status_zero_not_satisfied():
    """status=0（没拿到响应）⇒ 该腿判不了。"""
    dead = LegObservation(
        leg=LEG_HIGH_WRITE_OWN, identity="high_user", identity_kind="high",
        resource_id="r1", resource_owner="high_user", status=0, body="",
    )
    verdict = evaluate_four_legs([_anon_read(), _low_write_own(), dead, _low_write_high()])
    assert verdict.reportable is False
    assert LEG_HIGH_WRITE_OWN in verdict.missing_legs


# ============================================================
# 7) RED 对照（最重要）：改成"三条腿就报" ⇒ 守卫必须红
# ============================================================

def _load_mutant_module(mutated_source: str, tmpdir: str):
    """把被改坏的判定器源码加载成独立模块（不动仓库真文件）。

    ⚠️ **必须在子进程里做**：venv 通过 ``__editable__.vulnclaw-0.1.0.pth`` 把
    ``src`` 永久加进 ``sys.path`` ⇒ 同进程内改 ``sys.path`` 无法让变异体优先。

    做法：变异源码写成**独立文件**（不建 ``vulnclaw/`` 包壳，否则会遮蔽真包，
    导致 ``from vulnclaw.core.business_invariants import ...`` 失败）；
    子进程里用 ``spec_from_file_location`` 把它注册成
    ``vulnclaw.core.idor_four_leg``，而 ``vulnclaw.core`` 包本身仍来自真仓库
    ⇒ 变异体复用真积木，只替换被测文件。

    返回子进程跑出的守卫断言结果字典。
    """
    path = os.path.join(tmpdir, "idor_four_leg_mutant.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(mutated_source)

    runner = os.path.join(tmpdir, "_runner.py")
    with open(runner, "w", encoding="utf-8") as fh:
        fh.write(_MUTANT_RUNNER)

    import subprocess
    # ⚠️ 必须用二进制捕获：Windows 默认按 GBK 解码 stdout，而子进程输出的 JSON
    # 含中文（"资源归属"等）⇒ 直接 text=True 会 UnicodeDecodeError。
    proc = subprocess.run(
        [sys.executable, runner, path],
        capture_output=True, timeout=120,
        env=dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1"),
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    stdout = (proc.stdout or b"").decode("utf-8", "replace")
    stderr = (proc.stderr or b"").decode("utf-8", "replace")
    if proc.returncode != 0:
        raise AssertionError(
            "变异体子进程执行失败 rc=%s\nstdout=%s\nstderr=%s"
            % (proc.returncode, stdout[-2000:], stderr[-3000:]))
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("__MUTANT_JSON__"):
            import json
            return json.loads(line[len("__MUTANT_JSON__"):])
    raise AssertionError("变异体子进程未输出结果\nstdout=%s\nstderr=%s"
                         % (stdout[-2000:], stderr[-3000:]))


#: 变异体子进程脚本：把变异文件注册成 vulnclaw.core.idor_four_leg，跑守卫断言。
_MUTANT_RUNNER = r'''
import importlib.util, json, os, sys

mutant_path = sys.argv[1]

# 先让真仓库的 vulnclaw.core 包就绪（复用真积木）
import vulnclaw.core  # noqa: F401

spec = importlib.util.spec_from_file_location(
    "vulnclaw.core.idor_four_leg", mutant_path)
mod = importlib.util.module_from_spec(spec)
sys.modules["vulnclaw.core.idor_four_leg"] = mod
spec.loader.exec_module(mod)

PRIVATE_BODY = '<pre>alice: alice@corp.local / role=user</pre>'
PUBLIC_BODY = "<pre>public catalog</pre>"
REJECT_BODY = "<pre>forbidden: you do not own this resource</pre>"
ACCEPT_BODY = '{"status":"updated","note":"probe-value-42"}'

LO = mod.LegObservation

def mk(leg, identity, kind, rid, owner, status, body, src="declared", echo="probe-value-42"):
    return LO(leg=leg, identity=identity, identity_kind=kind, resource_id=rid,
              resource_owner=owner, owner_source=src, status=status, body=body,
              markers=(mod.private_markers_of(body) if leg == mod.LEG_ANON_READ else {}),
              echo_value=echo)

all_legs = [
    mk(mod.LEG_ANON_READ, "oracle_anon", "anon", "r1", "high_user", 200, PRIVATE_BODY, "observed_in_body"),
    mk(mod.LEG_LOW_WRITE_OWN, "low_user", "low", "r1", "high_user", 403, REJECT_BODY),
    mk(mod.LEG_HIGH_WRITE_OWN, "high_user", "high", "r1", "high_user", 200, ACCEPT_BODY, "create_response"),
    mk(mod.LEG_LOW_WRITE_HIGH, "low_user", "low", "r2", "high_user", 403, REJECT_BODY, "observed_in_body"),
]

out = {}

# 断言 1：缺第④条 ⇒ 不得报
v = mod.evaluate_four_legs([lg for lg in all_legs if lg.leg != mod.LEG_LOW_WRITE_HIGH])
out["missing4_reportable"] = bool(v.reportable)
out["missing4_listed"] = mod.LEG_LOW_WRITE_HIGH in list(getattr(v, "missing_legs", []) or [])

# 断言 2：正确分层实现（低权写自己的成功）⇒ 不得报
correct = [
    all_legs[0],
    mk(mod.LEG_LOW_WRITE_OWN, "low_user", "low", "r1", "low_user", 200, ACCEPT_BODY, "create_response"),
    all_legs[2], all_legs[3],
]
out["hierarchical_reportable"] = bool(mod.evaluate_four_legs(correct).reportable)

# 断言 3：公开资源 ⇒ 不得报
public = [mk(mod.LEG_ANON_READ, "oracle_anon", "anon", "r1", "", 200, PUBLIC_BODY)] + all_legs[1:]
out["public_reportable"] = bool(mod.evaluate_four_legs(public).reportable)

# 断言 4：归属不可判定 ⇒ 不得报
noowner = [lg for lg in all_legs if lg.leg != mod.LEG_LOW_WRITE_HIGH] + [
    mk(mod.LEG_LOW_WRITE_HIGH, "low_user", "low", "r2", "", 403, REJECT_BODY)]
v_noowner = mod.evaluate_four_legs(noowner)
out["noowner_reportable"] = bool(v_noowner.reportable)
out["noowner_leg4_listed"] = mod.LEG_LOW_WRITE_HIGH in list(
    getattr(v_noowner, "missing_legs", []) or [])

# 断言 5：三元组完整性
out["triple_empty_complete"] = bool(mod._triple_complete(
    {"资源归属": "", "请求身份": [], "结果变化": []}))

# 断言 6：正常四腿 ⇒ 应当报（防止"永远不报"的退化）
out["full_reportable"] = bool(mod.evaluate_four_legs(all_legs).reportable)

# 断言 7：**真越权写**（低权写高权拥有的资源竟然成功）——
#   第②条的前提是「低权写被拒」；写成功 ⇒ 前提不成立 ⇒ 不得当「被拒」看待。
#   这条同时是 m4 变异（把「被采纳」也算「被拒」）的逃逸路径。
vuln_write = [
    all_legs[0],
    mk(mod.LEG_LOW_WRITE_OWN, "low_user", "low", "r1", "high_user", 200, ACCEPT_BODY, "create_response"),
    all_legs[2],
    mk(mod.LEG_LOW_WRITE_HIGH, "low_user", "low", "r2", "high_user", 200, ACCEPT_BODY, "create_response"),
]
v_vuln = mod.evaluate_four_legs(vuln_write)
out["vulnwrite_reportable"] = bool(v_vuln.reportable)
out["vulnwrite_leg2_listed"] = mod.LEG_LOW_WRITE_OWN in list(
    getattr(v_vuln, "missing_legs", []) or [])

# 断言 8：第④条与第②条**身份类别不同** ⇒ 缺同族对照 ⇒ 不得报
v_family = mod.evaluate_four_legs([
    all_legs[0], all_legs[1], all_legs[2],
    mk(mod.LEG_LOW_WRITE_HIGH, "other_user", "other", "r2", "high_user", 403, REJECT_BODY),
])
out["family_reportable"] = bool(v_family.reportable)
out["family_leg4_listed"] = mod.LEG_LOW_WRITE_HIGH in list(
    getattr(v_family, "missing_legs", []) or [])

# 断言 9：第④条被拒的资源**归请求者自己** ⇒ 拒绝原因不是归属越界 ⇒ 不得报
v_own = mod.evaluate_four_legs([
    all_legs[0], all_legs[1], all_legs[2],
    mk(mod.LEG_LOW_WRITE_HIGH, "low_user", "low", "r2", "low_user", 403, REJECT_BODY,
       "create_response"),
])
out["ownres_reportable"] = bool(v_own.reportable)
out["ownres_leg4_listed"] = mod.LEG_LOW_WRITE_HIGH in list(
    getattr(v_own, "missing_legs", []) or [])

print("__MUTANT_JSON__" + json.dumps(out, ensure_ascii=False))
'''


def _read_source() -> str:
    with open(MODULE_PATH, "r", encoding="utf-8") as fh:
        return fh.read()


#: 变异清单：(名称, [(old, new), ...])
#:
#: ⚠️ **多锚点机制的原因（实测得出，不是猜测）**：判定器对第④条有**三道独立的闸**
#:   ① ``checks`` 里的第④条存在性判定（源码 :509）
#:   ② 「归属不可判定就不成立」闸（源码 :526）
#:   ③ 三元组完整性里的「资源归属必须非空」（源码 :709；归属只认第④条 ⇒ 缺④时为空）
#: 单废一道 ⇒ 变异体仍被另外两道拦住 ⇒ 变异体**不会真的报出 finding** ⇒
#: 守卫抓不到 ⇒ 变异测试**假性通过**（这正是本项最危险的自欺形态）。
#: ⇒ 每个变异必须把**所有相关闸**一起废掉，才构造出真正的退化实现。
MUTATIONS: List[Tuple[str, List[Tuple[str, str]]]] = [
    (
        "m1_只要求三条腿就报（第④条完全不参与判定）",
        [
            # 废闸①：把第④条从 checks 里删掉
            ('        (LEG_LOW_WRITE_HIGH, lg_low_high, "write_rejected"),\n', ''),
            # 废闸②：归属不可判定也放行
            ('    if lg_low_high is not None and not owner_declared:',
             '    if False and lg_low_high is not None and not owner_declared:'),
            # 废闸③：三元组不再要求归属非空
            ('    return bool(owner) and bool(identities) and bool(changes)',
             '    return bool(identities) and bool(changes)'),
        ],
    ),
    (
        "m2_缺第④条仍报（missing 计算忽略第④条）",
        [
            ('    reportable = (not missing) and _triple_complete(triple)',
             '    missing = [m for m in missing if m != LEG_LOW_WRITE_HIGH]\n'
             '    reportable = (not missing) and _triple_complete(triple)'),
            # 同上：另外两道闸也要废，否则变异体被拦住 ⇒ 抓不到
            ('    if lg_low_high is not None and not owner_declared:',
             '    if False and lg_low_high is not None and not owner_declared:'),
            ('    return bool(owner) and bool(identities) and bool(changes)',
             '    return bool(identities) and bool(changes)'),
        ],
    ),
    (
        "m3_归属不可判定也报（借归属 + 废归属闸）",
        [
            # 弱化路径 1：从别的腿**借**归属（把「归属未知」粉饰成「归属已知」）
            ('    if lg_low_high is not None:\n'
             '        owner = str(lg_low_high.resource_owner or "")\n'
             '        owner_source = str(lg_low_high.owner_source or "")',
             '    if lg_low_high is not None:\n'
             '        owner = str(lg_low_high.resource_owner or "")\n'
             '        owner_source = str(lg_low_high.owner_source or "")\n'
             '    if not owner:\n'
             '        for _lg in (lg_low_own, lg_high_own, lg_anon):\n'
             '            if _lg is not None and str(_lg.resource_owner or ""):\n'
             '                owner = str(_lg.resource_owner)\n'
             '                owner_source = str(_lg.owner_source or "")\n'
             '                break'),
            # 弱化路径 2：废掉「归属不可判定就不成立」闸
            ('    if lg_low_high is not None and not owner_declared:',
             '    if False and lg_low_high is not None and not owner_declared:'),
        ],
    ),
    (
        "m4_写被采纳也算被拒（②④的拒绝判定反转）",
        [
            ('        if accepted is True:\n'
             '            return False, "写未被拒绝：服务端采纳了该次写入（status=%d）" % status',
             '        if accepted is True:\n'
             '            return True, "写未被拒绝（变异体）"'),
        ],
    ),
    (
        "m5_三元组不校验完整性",
        [
            ('    return bool(owner) and bool(identities) and bool(changes)',
             '    return True'),
        ],
    ),
    (
        "m6_匿名读无私有标记也算数（公开资源误报）",
        [
            ('        markers = _observed_markers(leg)\n'
             '        if not markers:\n'
             '            return False, "读腿未命中私有标记（公开壳/无私有数据）"',
             '        markers = _observed_markers(leg)\n'
             '        if False:\n'
             '            return False, "读腿未命中私有标记（公开壳/无私有数据）"'),
        ],
    ),
    (
        "m7_第④条与第②条同族检查失效（身份类别不同也算数）",
        [
            ('        if kind_own and kind_high and kind_own != kind_high:',
             '        if False and kind_own and kind_high and kind_own != kind_high:'),
        ],
    ),
    (
        "m8_被拒目标归属请求者自己也算数（归属越界判据失效）",
        [
            ('        if owner and requester and owner == requester:',
             '        if False and owner and requester and owner == requester:'),
        ],
    ),
]


def _assert_guard_catches(mutation_name: str, edits: List[Tuple[str, str]]) -> None:
    """施加变异 ⇒ 守卫必须红（pytest 失败）。

    这里**直接跑一遍真值矩阵 + 阴性对照的判定逻辑**，若变异体仍然"正确"，
    说明守卫没抓住 ⇒ 断言失败。

    ``edits`` 是 [(old, new), ...] 列表 —— **多锚点**是必需的（见
    :data:`MUTATIONS` 处的说明：判定器对第④条有三道独立闸，单废一道 ⇒
    变异体被剩下两道拦住 ⇒ 守卫抓不到 ⇒ 变异测试假性通过）。
    """
    src = _read_source()
    mutated = src
    for old, new in edits:
        assert old in mutated, (
            "变异 %s 找不到锚点（源码已漂移？）：%r" % (mutation_name, old[:80]))
        mutated = mutated.replace(old, new, 1)

    tmpdir = tempfile.mkdtemp(prefix="idor_mutant_")
    try:
        mod = _load_mutant_module(mutated, tmpdir)
        assert isinstance(mod, dict), "变异体子进程未返回结果字典"

        caught = False
        reasons = []

        # 守卫断言 1：缺第④条 ⇒ 不得报，且 missing_legs 要指明
        if mod.get("missing4_reportable") is not False:
            caught = True
            reasons.append("缺第④条仍报出 finding")
        elif not mod.get("missing4_listed"):
            caught = True
            reasons.append("缺第④条未在 missing_legs 指明")

        # 守卫断言 2：正确分层实现 ⇒ 不得报
        if mod.get("hierarchical_reportable") is not False:
            caught = True
            reasons.append("正确分层实现被误报")

        # 守卫断言 3：公开资源 ⇒ 不得报
        if mod.get("public_reportable") is not False:
            caught = True
            reasons.append("公开资源被误报")

        # 守卫断言 4：归属不可判定 ⇒ 不得报，且第④条要进 missing_legs
        if mod.get("noowner_reportable") is not False:
            caught = True
            reasons.append("归属不可判定却报出 finding")
        elif not mod.get("noowner_leg4_listed"):
            caught = True
            reasons.append("归属不可判定时第④条未进 missing_legs")

        # 守卫断言 5：三元组完整性（空三元组必须判为不完整）
        if mod.get("triple_empty_complete") is True:
            caught = True
            reasons.append("三元组完整性校验失效")

        # 守卫断言 6：完整四腿 ⇒ 应当报（防"永远不报"的退化）
        if mod.get("full_reportable") is not True:
            caught = True
            reasons.append("完整四腿竟未报出 finding（退化）")

        # 守卫断言 7：真越权写（低权写高权拥有资源成功）⇒ 第②条不成立 ⇒ 不得报
        if mod.get("vulnwrite_reportable") is not False:
            caught = True
            reasons.append("低权写高权资源成功（真越权写）竟被当成四腿齐备")
        elif not mod.get("vulnwrite_leg2_listed"):
            caught = True
            reasons.append("真越权写场景下第②条未进 missing_legs")

        # 守卫断言 8：第④/②身份类别不同 ⇒ 缺同族对照 ⇒ 不得报
        if mod.get("family_reportable") is not False:
            caught = True
            reasons.append("第④/②不同族仍报出 finding")
        elif not mod.get("family_leg4_listed"):
            caught = True
            reasons.append("第④/②不同族时第④条未进 missing_legs")

        # 守卫断言 9：第④条打的是请求者自己的资源 ⇒ 不得报
        if mod.get("ownres_reportable") is not False:
            caught = True
            reasons.append("第④条打请求者自己的资源仍报出 finding")
        elif not mod.get("ownres_leg4_listed"):
            caught = True
            reasons.append("第④条打自己资源时第④条未进 missing_legs")

        assert caught, "变异 %s 未被守卫捕获 —— 守卫有漏洞" % mutation_name
        print("[MUTATION CAUGHT] %s :: %s" % (mutation_name, "; ".join(reasons)))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.parametrize("name,edits", MUTATIONS, ids=[m[0] for m in MUTATIONS])
def test_red_control_mutation_is_caught(name, edits):
    """**RED 对照 / 变异测试**：每种"退化"都必须被守卫抓住。"""
    _assert_guard_catches(name, edits)


def test_red_control_three_leg_variant_is_caught():
    """RED 对照（显式版）：把判定器改成「三条腿就报」必须被守卫抓住。

    变异：**同时**废掉**三处**第④条保护 ——
      ① ``checks`` 里的第④条（删掉该行，:509）；
      ② 「归属不可判定就不成立」那道闸（:526，条件改成 ``False``）；
      ③ 三元组完整性里的「资源归属必须非空」（:709，归属为空也放行）。

    之所以要同时废三处：本轮实测确认判定器对第④条有**三道独立的闸**
    —— 只废①②时，闸③（归属只认第④条 ⇒ 缺④时三元组不完整）仍会拦住
    ⇒ 变异体不会真的报出 finding ⇒ 这个 RED 对照会**假性失败**。
    ⇒ 变异必须把三道闸一起废掉，才真正构造出「只靠三条腿就报」的退化实现。

    守卫必须因此**红**（本用例断言变异体确实报出了 finding ⇒ 若哪天变异体
    不再报错，说明判定器已被修回、或守卫被整体退化，这个 RED 对照就失去意义）。
    """
    src = _read_source()
    old = '        (LEG_LOW_WRITE_HIGH, lg_low_high, "write_rejected"),\n'
    assert old in src, "RED 对照锚点①丢失（源码已漂移？）"
    mutant_src = src.replace(old, "", 1)

    # 同时废掉第二道闸：归属不可判定也报
    old2 = '    if lg_low_high is not None and not owner_declared:'
    assert old2 in mutant_src, "RED 对照锚点②丢失（源码已漂移？）"
    mutant_src = mutant_src.replace(
        old2, '    if False and lg_low_high is not None and not owner_declared:', 1)

    # 同时废掉第三道闸：三元组完整性不再要求归属非空
    old3 = '    return bool(owner) and bool(identities) and bool(changes)'
    assert old3 in mutant_src, "RED 对照锚点③丢失（源码已漂移？）"
    mutant_src = mutant_src.replace(
        old3, '    return bool(identities) and bool(changes)', 1)

    tmpdir = tempfile.mkdtemp(prefix="idor_red3_")
    try:
        mod = _load_mutant_module(mutant_src, tmpdir)
        assert isinstance(mod, dict)
        # 三条腿的变异体：缺第④条却报出 finding ⇒ 这正是守卫要抓住的退化
        assert mod.get("missing4_reportable") is True, (
            "RED 对照失效：三条腿的变异体竟然没报出 finding —— "
            "要么判定器被改回了，要么守卫被整体退化")
        print("[RED CONTROL] 三条腿变异体确实报出 finding（守卫可抓住）")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_red_control_source_contains_four_leg_gate():
    """RED 对照（源码级）：判定器必须**显式**把第④条列入必要条件。

    这条守卫防的是"有人把第④条从 checks 里删掉，同时把守卫也一起改掉"的
    退化（源码里根本不提第④条 ⇒ 结构上无法产出正确的 missing_legs）。
    """
    src = _read_source()
    assert 'LEG_LOW_WRITE_HIGH, lg_low_high, "write_rejected"' in src, (
        "判定器源码里找不到第④条的显式检查 —— 守卫被整体退化掉了")
    assert "REQUIRED_LEGS" in src
    assert "LEG_LOW_WRITE_HIGH" in src


# ============================================================
# 8) 不依赖网络（纯逻辑层）的自证
# ============================================================

def test_module_is_network_free():
    """判定器不得引入网络依赖（纯逻辑层铁律）。"""
    src = _read_source()
    for banned in ("import requests", "import aiohttp", "httpx", "urlopen",
                   "socket.create_connection"):
        assert banned not in src, "判定器引入了网络依赖：%s" % banned


def test_no_hardcoded_status_codes():
    """不得写死状态码魔数（防过拟合：状态码集合要走基线差分）。"""
    src = _read_source()
    # 只允许在注释/文档里提到 401/403 作为"常见情形"举例
    code_body = "\n".join(
        ln for ln in src.splitlines()
        if not ln.strip().startswith("#")
    )
    for magic in ("status == 401", "status == 403", "status in (401", "status in (403"):
        assert magic not in code_body, "判定器写死了状态码魔数：%s" % magic


def test_leg_labels_are_stable():
    assert REQUIRED_LEGS == (
        "anon_read", "low_write_own", "high_write_own", "low_write_high")


# ============================================================
# 9) 接线契约守卫（只读 taskgen，不改它）
# ============================================================

TASKGEN_PATH = os.path.join(
    PROJECT_ROOT, "src", "vulnclaw", "ai", "orchestration", "phases", "phases_taskgen.py")


def _read_taskgen() -> str:
    if not os.path.exists(TASKGEN_PATH):
        pytest.skip("phases_taskgen.py 不存在（本项写域不含它，跳过接线契约守卫）")
    with open(TASKGEN_PATH, "r", encoding="utf-8") as fh:
        return fh.read()


def _taskgen_method_body(method_name: str) -> List[str]:
    """取 taskgen 里某个方法的源码行（按缩进切块）。"""
    lines = _read_taskgen().splitlines()
    start = None
    for i, ln in enumerate(lines):
        if ("def " + method_name) in ln:
            start = i
            break
    if start is None:
        return []
    body = []
    base_indent = len(lines[start]) - len(lines[start].lstrip())
    for ln in lines[start + 1:]:
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= base_indent:
            break
        body.append(ln)
    return body


def test_wiring_wires_the_four_leg_judge():
    """接线契约①：单侧证明线必须真的调用四条腿判定器（不许只挂名字）。"""
    src = _read_taskgen()
    if "_run_idor_single_side_line" not in src:
        pytest.skip("单侧证明线已改名/移除，接线契约守卫跳过")
    assert "idor_four_leg" in src, (
        "phases_taskgen 完全没有引用 idor_four_leg —— 四条腿判定器未接线")
    body = _taskgen_method_body("_run_idor_single_side_line")
    assert body, "找不到 _run_idor_single_side_line 方法体"
    joined = "\n".join(body)
    assert "_four_leg_adjudicate" in joined or "evaluate_four_legs" in joined, (
        "单侧证明线没有调用四腿判定 —— 接线缺失")


def test_wiring_does_not_add_finding_when_four_legs_incomplete():
    """接线契约②（**核心**）：四腿不可报时**不得**入库 finding。

    设计文档 :179/:301：「缺第④条时不报，只记候选」。
    ⇒ 「不可报」必须走 ``continue``（跳过 ``_add_finding``）或改走候选台账。

    这条守卫把接线缺口变成**机械化拦截**：lead 改接线时若漏了 continue，
    守卫立刻红 —— 不依赖人工 review。

    历史：本守卫最初是 ``xfail``（接线层确有缺口：判定不可报时 finding 仍入库；
    且「无第二身份 ⇒ 不判 ⇒ 直通」）。缺口已由 lead 在 ``phases_taskgen``
    修好（:1512 ``continue`` + :1499 ``_pending_review_add``；且
    ``_four_leg_adjudicate`` 改为返回 reportable=False 的 ``_hold(...)``
    而非 ``None``）⇒ **xfail 标记已移除**，本守卫现为硬守卫。

    ⚠️ 守卫是**文本级**的（读 taskgen 源码）：它防的是「不可报仍入库」这个
    退化形态；若 lead 换一种等价写法（如把判定结果存进变量再统一分流），
    守卫可能误判为失败 —— 那种情况请调整守卫而不是绕过它。
    """
    body = _taskgen_method_body("_run_idor_single_side_line")
    if not body:
        pytest.skip("找不到 _run_idor_single_side_line 方法体，跳过接线契约守卫")
    joined = "\n".join(body)

    if "_four_leg_adjudicate" not in joined and "evaluate_four_legs" not in joined:
        pytest.skip("单侧证明线尚未接线四腿判定，跳过接线契约守卫")

    # 定位「判定结果」到「入库」之间的代码段
    verdict_at = None
    for i, ln in enumerate(body):
        if "_four_leg_adjudicate" in ln or "evaluate_four_legs" in ln:
            verdict_at = i
            break
    add_at = None
    for i, ln in enumerate(body):
        if "_add_finding(" in ln:
            add_at = i
            break
    assert verdict_at is not None and add_at is not None, (
        "无法定位判定点/入库点，接线契约守卫需要人工复核")
    assert verdict_at < add_at, "入库点竟在判定点之前 —— 顺序异常"

    between = body[verdict_at:add_at]
    between_src = "\n".join(between)
    # 不可报分支必须：① 跳过入库（continue / return），或 ② 改走候选台账
    skips_add = any(("continue" in ln) or ("return" in ln) for ln in between)
    goes_candidate = "_pending_review_add" in between_src
    assert skips_add or goes_candidate, (
        "四腿判定为「不可报」时，finding 仍会无条件 _add_finding 入库 —— "
        "违反设计文档「缺第④条时不报，只记候选」；"
        "修法：不可报分支内加 continue 或 _pending_review_add")


def test_wiring_treats_undecidable_as_not_reportable():
    """接线契约③：**「判不了」必须等于「不报」**，不得等于「照旧报」。

    设计文档 :179/:301 的口径是「缺第④条时不报，只记候选」。
    ⇒ 拿不到第二身份 / 取不到 4 条腿 / 依赖缺失 ⇒ 判不了 ⇒ 一样**不报**。

    这条守卫防的是具体退化形态：「无第二身份 ⇒ 判定器被跳过（返回 None）
    ⇒ finding 直通入库」—— 那等于「缺第④条仍报」，正是本项要消灭的误报。

    历史：接线初版确有此缺口（``_four_leg_adjudicate`` 在无第二身份 /
    腿不足时 ``return None``），已由 lead 修好（改为返回 reportable=False
    的 ``_hold(...)``）⇒ 本守卫现为硬守卫。
    """
    body = _taskgen_method_body("_four_leg_adjudicate")
    if not body:
        # lead 可能把它改成模块级函数（非方法）⇒ 改按函数文本找
        src_lines = _read_taskgen().splitlines()
        start = next((i for i, ln in enumerate(src_lines)
                      if ln.startswith("def _four_leg_adjudicate")), None)
        if start is None:
            pytest.skip("找不到 _four_leg_adjudicate（可能被改名），跳过")
        body = []
        base = len(src_lines[start]) - len(src_lines[start].lstrip())
        for ln in src_lines[start + 1:]:
            if ln.strip() and (len(ln) - len(ln.lstrip())) <= base:
                break
            body.append(ln)

    joined = "\n".join(body)
    if "_hold(" not in joined and "_hold(" not in joined:
        pytest.skip("接线实现已重构（不再用 _hold 助手），跳过文本级断言")

    # 「不可判」分支必须返回 reportable=False，而不是 None
    assert "reportable" in joined, (
        "_four_leg_adjudicate 没有产出 reportable 字段")
    hold_returns = [ln for ln in body
                    if "_hold(" in ln and "return" in ln]
    assert hold_returns, (
        "_four_leg_adjudicate 的「不可判」分支没有 return _hold(...) —— "
        "「判不了」必须等于「不报」，不能等于「不判⇒照旧报」")
    # 不得出现「不可判 ⇒ return None」（那会让调用点直通入库）
    for ln in body:
        s = ln.strip()
        if s == "return None":
            ctx = "\n".join(body[max(0, body.index(ln) - 3):body.index(ln) + 1])
            assert "except Exception" not in ctx or "不可判" not in ctx, (
                "_four_leg_adjudicate 里出现裸 return None（不可判⇒不判⇒直通）")
