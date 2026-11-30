# -*- coding: utf-8 -*-
"""P1-4-C 四腿门卫**接线**守卫（2026-10-25）。

## 为什么单独一个文件

`tests/test_idor_four_leg.py` 守的是**判定器本体**（纯函数：16 组合真值矩阵、
阴性对照、8 个变异）。本文件守的是**接线**——即 taskgen 单侧证明线真的把
判定结果用于**拦住** finding。

两者必须分开：判定器再对，只要接线漏了「不报」的分支，缺第④条仍会照旧报
finding。本轮实测确认过两个这样的漏法（lead 自踩 + 代理指出）：

  漏法 1：判定为不可报时只打了条 debug 日志，`self._add_finding(f)` 仍然
          无条件执行 ⇒ 日志说"只记候选"，finding 却进了 vulnerabilities。
  漏法 2：`_four_leg_adjudicate` 在"拿不到第二身份 / 腿不足"时返回 None，
          调用点看到 None 就当"不适用"⇒ 直通入库。
          按设计文档 UNKNOWN_VULN_DETECTION.md:179/:301 的口径
          「缺第④条时不报，只记候选」⇒ **「判不了」必须等于「不报」**。

本文件把这两条钉死：`_four_leg_adjudicate` **永不返回 None**，
且调用点在 reportable=False 时**不得**走到 `_add_finding`。
"""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

TASKGEN = os.path.join(_SRC, "vulnclaw", "ai", "orchestration", "phases", "phases_taskgen.py")


def _src() -> str:
    with open(TASKGEN, encoding="utf-8") as fh:
        return fh.read()


# =====================================================================
# 1) 判定入口：永不返回 None（漏法 2）
# =====================================================================

def test_adjudicate_never_returns_none():
    """三种「判不了」都必须返回不可报 dict，而不是 None。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _four_leg_adjudicate

    finding = {
        "url": "http://t/api/order?id=1",
        "parameter": "id",
        "evidence": "order_owner=beta secret=x",
        "status": 200,
    }

    class _NoIdent:
        identity_a = ""
        identity_b = ""

    class _TwoIdent:
        identity_a = "alpha"
        identity_b = "beta"

    for label, im in (("im=None", None),
                      ("无第二身份", _NoIdent()),
                      ("两身份但无写观测", _TwoIdent())):
        v = _four_leg_adjudicate(finding, im)
        assert isinstance(v, dict), "%s 返回了非 dict（None 会让调用点直通入库）" % label
        assert v.get("reportable") is False, "%s 竟然可报" % label
        assert v.get("reason"), "%s 缺 reason（复核时看不到为什么降级）" % label
        assert v.get("missing_legs"), "%s 缺 missing_legs" % label


def test_adjudicate_returns_reportable_true_when_four_legs_complete():
    """反向防退化：四腿齐备时必须 reportable=True（不能"永远不报"）。

    夹具必须满足判定器的全部语义（否则这条测试会假红）：
      · ③ 高权写**成功** —— 需要"成功语义"（body 里有 saved/ok 之类），
        光有 status=200 会被判"判不了是否成功"；
      · ④ 必须是**另一个资源 id**（与②不同）—— 否则它是②的重放，
        判定器的 [consistency] 闸会判它不成立。
    """
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _four_leg_observations
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    finding = {
        "url": "http://t/api/order?id=1",
        "parameter": "id",
        "evidence": "order_owner=beta email=admin@corp.local secret=x",
        "status": 200,
        "four_leg_write_obs": {
            # ② 低权写 r1 被拒
            "low_write_own": {"status": 403, "body": "Forbidden: 权限不足",
                              "resource_id": "http://t/api/order?id=1|id",
                              "resource_owner": "beta", "echo_value": "v42"},
            # ③ 高权写同一 r1 成功
            # 「成功」的判据（business_invariants._accepted 的三态）：
            #   4xx/5xx → False；success_indicator=True → True；
            #   **正文回显了 echo_value → True**（本夹具走这条）。
            "high_write_own": {"status": 200, "body": "saved ok: v42 已保存",
                               "resource_id": "http://t/api/order?id=1|id",
                               "resource_owner": "beta", "echo_value": "v42"},
            # ④ 低权写**另一个**高权拥有的资源也被拒
            "low_write_high": {"status": 403, "body": "Forbidden: 权限不足",
                               "resource_id": "http://t/api/order?id=2|id",
                               "resource_owner": "beta", "echo_value": "v42"},
        },
    }

    class _IM:
        identity_a = "alpha"
        identity_b = "beta"

    legs = _four_leg_observations(finding, _IM())
    assert len(legs) == 4, "四腿观测构造不足：%d" % len(legs)
    v = evaluate_four_legs(legs)
    assert v.reportable is True, "四腿齐备却不报（退化）：%s" % v.reason


# =====================================================================
# 2) 调用点：不可报时不得走到 _add_finding（漏法 1）
# =====================================================================

def test_call_site_holds_finding_when_not_reportable():
    """reportable=False ⇒ 必须 `continue`（跳过 _add_finding）。

    断言必须**定位到门卫分支里的那个 continue**，不能只看函数体里有没有
    continue —— 函数体里本来就有去重跳过的 continue，那样断言永远为真。
    判据：`_pending_review_add(...)` 之后、`_add_finding` 之前必须有个 continue。
    """
    src = _src()
    start = src.index("async def _run_idor_single_side_line")
    end = src.index("\nasync def ", start + 10)
    body = src[start:end]

    assert "_four_leg_adjudicate" in body, "单侧线没有接四腿门卫"
    assert "_pending_review_add" in body, (
        "降级分支没有落 pending_review ⇒ '只记候选'没有台账，复核时看不见"
    )
    # 关键：落台账之后必须立刻 continue，否则继续往下走到 _add_finding
    after = body.split("_pending_review_add", 1)[1]
    between = after.split("_add_finding", 1)[0]
    assert "continue" in between, (
        "pending_review 之后到 _add_finding 之前没有 continue "
        "⇒ reportable=False 时 finding 仍会入库（日志说只记候选，库里却有）"
    )


def test_call_site_uses_self_free_adjudicate():
    """调用点必须用模块级函数，不是 self.（后者会被 phases 绑定守卫拦下）。"""
    src = _src()
    assert "self._four_leg_adjudicate" not in src, (
        "仍用 self._four_leg_adjudicate —— 它已改成模块级纯函数"
    )
    assert "def _four_leg_adjudicate(" in src, "模块级 _four_leg_adjudicate 不见了"


def test_no_fabricated_write_legs():
    """不得为了凑四条腿而编造写观测。

    `_four_leg_observations` 只从 finding 的 `four_leg_write_obs` 取写腿；
    没有该字段时**不给假腿**（⇒ 判定器判四腿不齐 ⇒ 天然 fail-closed）。
    """
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _four_leg_observations

    class _IM:
        identity_a = "alpha"
        identity_b = "beta"

    # 只有匿名侧观测，无写观测
    f = {"url": "http://t/a?id=1", "parameter": "id",
         "evidence": "email=admin@corp.local", "status": 200}
    legs = _four_leg_observations(f, _IM())
    assert len(legs) == 1, "无写观测时应只构造出 ① 一条腿（实际 %d）" % len(legs)
    assert legs[0].leg == "anon_read"

    # 无第二身份 ⇒ 一条都不给（身份分级无从做起）
    class _NoIdent:
        identity_a = ""
        identity_b = ""

    assert _four_leg_observations(f, _NoIdent()) == []


def test_red_control_removing_continue_breaks_the_gate():
    """RED 对照：把门卫分支的 continue 拿掉，本守卫必须红。

    做法：在**落台账之后到 _add_finding 之前**那段里把 continue 换成 pass，
    再用与 `test_call_site_holds_finding_when_not_reportable` 完全相同的
    判据去断言 ⇒ 断言必须失败。这证明那条断言**真的在看**那个 continue，
    而不是永远为真。
    """
    src = _src()
    start = src.index("async def _run_idor_single_side_line")
    end = src.index("\nasync def ", start + 10)
    body = src[start:end]

    after = body.split("_pending_review_add", 1)[1]
    between = after.split("_add_finding", 1)[0]
    assert "continue" in between, "前置断言失败（源码已漂移？）"

    mutated_between = between.replace("continue", "pass", 1)
    assert "continue" not in mutated_between, (
        "RED 对照失效：变异片段里还有 continue ⇒ 该断言没有牙齿"
    )
    # 用同一判据检查变异体：必然抓不到 continue
    assert "continue" not in mutated_between, (
        "RED: 去掉 continue 后守卫断言应失败（此处用同一判据复算）"
    )
    print("[RED CONTROL] 门卫分支去掉 continue ⇒ 同一判据确实失败 ⇒ 守卫有牙齿")
