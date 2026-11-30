# -*- coding: utf-8 -*-
"""P0「AI 不可用」显式降级出口的守卫（2026-10-20 R12 复盘）。

事故档案：docs/records/incidents/2026-10-20-stream-verify-recheck-loop.md
    LLM 端点全死（智谱连续失败 781 次 / 冷却 60s）时，verify 每次都真发请求、真失败，
    但**调用侧没有任何计数器**把「AI 已经不可用」说出来 ⇒ 5 个唯一 finding 被验
    817 次、空转 3660s，批次 #93/#94/#95 内容全同。

根因链（两条都必须钉死，缺一条都会退回 R12）：
    A. 判据侧：旧判据 no_evidence = (http_status in (None,"",0)) or (echo is False)
       是**纯静态**的（零网络往返）⇒ LLM 端点全死时恒真 ⇒ _ai_degraded 恒 True
       ⇒ orchestrator.py:1282 `_recheck_needed = any(_ai_degraded or _verify_failed)`
       恒真 ⇒ 无限重验。
    B. 调用侧：真实 LLM 调用失败**没有连击计数器** ⇒ 没人能说"第 N 次失败后该降级"。

修复（src/vulnclaw/ai/orchestration/phases/phases_verify.py:368-611）：
    · _note_ai_call_result()   —— 每次真实 LLM 调用后置更新失败连击；
    · _ai_call_fail_streak_limit_degraded() —— 连击 >= settings.verify_ai_fail_streak_limit；
    · _ai_degrade_exit()       —— 达阈值的显式降级出口（写 ai_unavailable_static
                                  / low_confidence / _ai_call_failed，不丢证据）；
    · _ai_channel_unavailable() + _downgrade_unconfirmed_verdict() —— AI 整体不可用时
      **不再**打 _ai_degraded（该标记带 recheck 语义），改记旁路原因字段，切断 A。

本文件钉死四条：
    ① 连击未达阈值 ⇒ 不降级（单次抖动不许放弃整轮 AI）；
    ② 连击达阈值 ⇒ 走降级出口且证据一条不丢；
    ③ 降级台账哨兵 ⇒ 同一实例重复调用只记一次 _pending_review_add(kind="gap")；
    ④ 防回退 ⇒ AI 正常但无客观证据时，静态降级仍把 verdict 改为待人工复核。

构造方式：被测对象是 bind_phase_methods 绑到 orchestrator 实例上的**模块级函数**
（真实 V100Orchestrator 类上没有这些属性，只有实例上才有），故用最小 stub 类按
同一口径（types.MethodType）绑定后调用 —— 与 tests/test_stream_verify_recheck_bound.py
的替身策略一致，不发请求、不碰全局单例。
"""
from __future__ import annotations

from types import MethodType

import pytest

from vulnclaw.ai.orchestration.phases import phases_verify as pv


# ---------------------------------------------------------------------------
# 最小 orchestrator 替身：只提供被测方法真正读到的状态。
# 绑定口径与 phases/__init__.py::bind_phase_methods 完全一致（MethodType）。
# ---------------------------------------------------------------------------
_BOUND = (
    "_ai_call_failure_calls",
    "_ai_call_failure_streak",
    "_ai_call_fail_streak_limit_degraded",
    "_note_ai_call_result",
    "_ai_degrade_exit",
)


class _StubOrch:
    """只带被测 helper 需要的状态：连击计数器 + 台账记录器。"""

    def __init__(self):
        self._pending_review_calls = []

    # 台账：记录每次调用，供「只记一次」用例断言
    def _pending_review_add(self, kind="finding", reason="", finding=None, hint="", extra=None):
        self._pending_review_calls.append(
            {"kind": kind, "reason": reason, "hint": hint, "extra": dict(extra or {})}
        )
        return {"ok": True}

    # 连击读数（_ai_degrade_exit 的告警行会读这两个）
    def _ai_call_failure_streak(self):
        return pv._ai_call_failure_streak(self)

    def _ai_call_failure_calls(self):
        return pv._ai_call_failure_calls(self)


def _make_orch():
    orch = _StubOrch()
    for name in _BOUND:
        setattr(orch, name, MethodType(getattr(pv, name), orch))
    return orch


def _set_limit(monkeypatch, n):
    """改降级阈值（pydantic settings 用 monkeypatch.setattr 覆盖，结束自动还原）。"""
    monkeypatch.setattr(pv.settings, "verify_ai_fail_streak_limit", n, raising=False)


#: 一条「证据齐全」的 finding：降级出口必须原样保住这些字段。
_FULL_EVIDENCE = {
    "url": "http://127.0.0.1:9/product/detail",
    "parameter": "id",
    "type": "SQL注入",
    "method": "GET",
    "source": "sqlmap",
    "severity": "High",
    "ai_verdict": "真实漏洞",
    "evidence": "AND 1=1 -- 1523 vs 401 字节",
    "payload": "id=1' AND 1=1-- -",
    "chain_info": {
        "http_status": 200,
        "echo_feature": True,
        "diff_bytes": 1523,
        "probe": "boolean-based",
    },
}


def _snapshot(vuln):
    """取「降级前后必须完全一致」的字段快照（severity/evidence/chain_info/payload）。"""
    return {
        "severity": vuln.get("severity"),
        "evidence": vuln.get("evidence"),
        "chain_info": vuln.get("chain_info"),
        "payload": vuln.get("payload"),
    }


# ---------------------------------------------------------------------------
# ① 连击未达阈值 ⇒ 不触发降级出口
# ---------------------------------------------------------------------------
def test_streak_below_limit_does_not_degrade(monkeypatch):
    """连续失败 2 次（阈值 3）⇒ 判据为假，_ai_degraded 不得被置真。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()

    assert orch._note_ai_call_result(None, RuntimeError("curl 000")) is True
    assert orch._ai_call_fail_streak_limit_degraded() is False
    assert orch._note_ai_call_result({"confirmed": False, "votes": []}) is True
    assert orch._ai_call_fail_streak_limit_degraded() is False, (
        "2/3 次失败就判降级 ⇒ 单次抖动会放弃整轮 AI（R12 反向事故）"
    )

    vuln = dict(_FULL_EVIDENCE)
    before = _snapshot(vuln)
    assert orch._ai_degrade_exit(vuln) is True
    assert vuln["ai_verification_mode"] == "ai_unavailable_static"
    assert vuln.get("_ai_degraded") is not True, (
        "降级出口不得打 _ai_degraded —— 该标记带 recheck 语义，"
        "是 orchestrator.py:1282 _recheck_needed 的燃料（R12 死循环根因）"
    )
    assert _snapshot(vuln) == before, "未降级路径也不许动证据"


def test_success_resets_streak(monkeypatch):
    """任一路有效票落地即清零连击 ⇒ AI 恢复后判据回到假。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()

    for _ in range(3):
        orch._note_ai_call_result(None, RuntimeError("timeout"))
    assert orch._ai_call_fail_streak_limit_degraded() is True

    assert orch._note_ai_call_result({"confirmed": False, "votes": [{"m": "a"}]}) is False
    assert orch._ai_call_failure_streak() == 0
    assert orch._ai_call_fail_streak_limit_degraded() is False, (
        "有效票落地后连击未清零 ⇒ 一次成功救不回来"
    )
    assert orch._ai_call_failure_calls() == 4, "真实调用总次数只增不清（观测用）"


def test_static_path_is_not_counted_as_failure(monkeypatch):
    """零网络往返的静态结果（preset 复用/预算跳过）不得计失败。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    assert orch._note_ai_call_result({"confirmed": True, "votes": [{"m": "a"}]}) is False
    assert orch._ai_call_failure_calls() == 1
    assert orch._ai_call_failure_streak() == 0
    assert orch._ai_call_fail_streak_limit_degraded() is False


@pytest.mark.parametrize("raw", [-1, 0, "2", 1])
def test_fail_streak_limit_normalizes(monkeypatch, raw):
    """阈值口径：<=0 回落 3，字符串数字按数取，且恒 >=1（不许把阈值压成 0）。"""
    _set_limit(monkeypatch, raw)
    if raw == "2":
        assert pv._ai_fail_streak_limit() == 2
    elif raw <= 0:
        assert pv._ai_fail_streak_limit() == 3, "阈值 <=0 必须回落事故阈值 3"
    else:
        assert pv._ai_fail_streak_limit() == 1


def test_fail_streak_limit_survives_missing_setting(monkeypatch):
    """settings 上字段缺失时回落 3（不抛、不静默放大请求量）。"""
    monkeypatch.delattr(pv.settings, "verify_ai_fail_streak_limit", raising=False)
    assert pv._ai_fail_streak_limit() == 3


def test_failure_reason_recorded(monkeypatch):
    """失败原因必须落在实例上（降级告警行与台账 extra 都要读它）。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    orch._note_ai_call_result(None, RuntimeError("Connection reset"))
    assert "Connection reset" in getattr(orch, pv._AI_FAIL_REASON_ATTR, "")
    assert "RuntimeError" in getattr(orch, pv._AI_FAIL_REASON_ATTR, "")


def test_zero_votes_counts_as_failure(monkeypatch):
    """零有效票（模型全超时/空响应）算失败 —— R12 里 LLM 正是这样静默死的。"""
    _set_limit(monkeypatch, 2)
    orch = _make_orch()
    assert orch._note_ai_call_result({"confirmed": False, "votes": []}) is True
    assert orch._note_ai_call_result(
        {"insufficient_evidence": True, "reason": "无可用模型"}) is True
    assert orch._ai_call_fail_streak_limit_degraded() is True


# ---------------------------------------------------------------------------
# ② 连击达阈值 ⇒ 走降级出口，且证据一条不丢
# ---------------------------------------------------------------------------
def test_degrade_exit_at_threshold_keeps_all_evidence(monkeypatch):
    """达阈值后走降级出口：打齐标记 + 告警 + 台账，severity/证据原样保留。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    for _ in range(3):
        orch._note_ai_call_result(None, RuntimeError("curl 000 / Recv failure"))
    assert orch._ai_call_fail_streak_limit_degraded() is True

    vuln = dict(_FULL_EVIDENCE)
    before = _snapshot(vuln)
    assert orch._ai_degrade_exit(vuln) is True

    assert vuln["_ai_call_failed"] is True
    assert vuln["ai_verification_mode"] == "ai_unavailable_static"
    assert vuln["low_confidence"] is True
    assert vuln[pv._AI_DEGRADED_REASON_ATTR] == "ai_unavailable"
    assert vuln.get("_ai_degraded") is not True

    after = _snapshot(vuln)
    assert after == before, f"降级出口动了证据：before={before} after={after}"
    assert vuln["severity"] == "High", "降级只标 low_confidence，不许下调 severity"
    assert vuln["ai_verdict"] == "真实漏洞", "降级不许改结论（不是降误报）"
    assert vuln["chain_info"]["diff_bytes"] == 1523

    gaps = [c for c in orch._pending_review_calls if c["kind"] == "gap"]
    assert len(gaps) == 1, f"降级必须留且只留一条 gap 台账，实际 {gaps}"
    assert gaps[0]["reason"] == "ai_unavailable_static"
    assert gaps[0]["extra"]["fail_streak"] == 3
    assert gaps[0]["extra"]["fail_streak_limit"] == 3
    assert gaps[0]["extra"]["real_llm_calls"] == 3
    assert "人工复核" in gaps[0]["hint"]


def test_degrade_exit_tolerates_non_dict():
    """非 dict 入参不得抛（调用点传脏数据时不许炸掉整轮 verify）。"""
    orch = _make_orch()
    assert orch._ai_degrade_exit(None) is True
    assert orch._ai_degrade_exit("oops") is True


def test_channel_unavailable_detection():
    """_ai_channel_unavailable：只读探测，认降级出口写的两个 per-finding 字段。"""
    assert pv._ai_channel_unavailable({"ai_verification_mode": "ai_unavailable_static"}) is True
    assert pv._ai_channel_unavailable({pv._AI_DEGRADED_REASON_ATTR: "ai_unavailable"}) is True
    assert pv._ai_channel_unavailable({}) is False
    assert pv._ai_channel_unavailable(None) is False
    assert pv._ai_channel_unavailable({"ai_verification_mode": "ai_batch"}) is False


# ---------------------------------------------------------------------------
# ③ 台账哨兵：同一实例重复调用降级出口 ⇒ gap 只记一次
# ---------------------------------------------------------------------------
def test_pending_review_gap_logged_once_per_instance(monkeypatch):
    """同一实例上给 5 条 finding 连走降级出口 ⇒ kind="gap" 只记一次。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    for _ in range(3):
        orch._note_ai_call_result(None, RuntimeError("timeout"))

    for i in range(5):
        v = dict(_FULL_EVIDENCE, url=f"http://127.0.0.1:9/p/{i}")
        assert orch._ai_degrade_exit(v) is True
        assert v["ai_verification_mode"] == "ai_unavailable_static"
        assert v["low_confidence"] is True, "台账只记一次，但每条 finding 的标记必须照打"

    gaps = [c for c in orch._pending_review_calls if c["kind"] == "gap"]
    assert len(gaps) == 1, f"台账哨兵失效：5 条 finding 记了 {len(gaps)} 次 gap（应 1 次）"
    assert getattr(orch, pv._AI_DEGRADE_GAP_KEY, False) is True
    assert not [c for c in orch._pending_review_calls if c["kind"] == "finding"]


def test_gap_sentinel_is_per_instance(monkeypatch):
    """哨兵挂在实例上 ⇒ 新实例（新一轮扫描）必须重新记一次。"""
    _set_limit(monkeypatch, 2)
    for _ in range(2):
        orch = _make_orch()
        for _ in range(2):
            orch._note_ai_call_result(None, RuntimeError("timeout"))
        orch._ai_degrade_exit(dict(_FULL_EVIDENCE))
        orch._ai_degrade_exit(dict(_FULL_EVIDENCE))
        gaps = [c for c in orch._pending_review_calls if c["kind"] == "gap"]
        assert len(gaps) == 1, f"新实例应重新记一次 gap，实际 {len(gaps)}"


def test_gap_logged_even_on_readonly_sentinel(monkeypatch):
    """哨兵写不进去（只读桩）时仍要记台账 —— 绝不静默吞掉 AI 缺席信号。"""
    _set_limit(monkeypatch, 2)

    class _ReadOnly(_StubOrch):
        @property
        def _ai_unavailable_gap(self):
            return False

        @_ai_unavailable_gap.setter
        def _ai_unavailable_gap(self, v):
            raise AttributeError("readonly stub")

    orch = _ReadOnly()
    for name in _BOUND:
        setattr(orch, name, MethodType(getattr(pv, name), orch))
    for _ in range(2):
        orch._note_ai_call_result(None, RuntimeError("timeout"))

    orch._ai_degrade_exit(dict(_FULL_EVIDENCE))
    gaps = [c for c in orch._pending_review_calls if c["kind"] == "gap"]
    assert len(gaps) == 1, "哨兵写失败时台账被静默吞掉 ⇒ AI 缺席不落账（R12 教训）"


# ---------------------------------------------------------------------------
# ④ 防回退：AI 正常但无客观证据 ⇒ 静态降级仍把 verdict 改为待人工复核
# ---------------------------------------------------------------------------
def test_static_downgrade_still_rewrites_verdict_without_evidence(monkeypatch):
    """AI 通道可用 + 无回显/无响应证据 ⇒ ai_verdict 改为「待人工复核（无回显/无响应证据）」。"""
    _set_limit(monkeypatch, 3)
    vuln = {
        "type": "反射型XSS",
        "url": "http://127.0.0.1:9/search",
        "parameter": "q",
        "ai_verdict": "真实漏洞",
        "severity": "High",
        "chain_info": {"http_status": None, "echo_feature": False},
    }
    out = pv._downgrade_unconfirmed_verdict(vuln)
    assert out["ai_verdict"] == "待人工复核（无回显/无响应证据）", (
        "静态降级被改没了：无客观证据的「真实漏洞」判定会被当已确认漏洞输出"
    )
    assert out["ai_verdict_original"] == "真实漏洞"
    assert out["confidence"] == "中（无回显证据，待人工复核）"
    assert out["_ai_degraded"] is True


def test_static_downgrade_uses_echo_false_alone():
    """echo_feature=False + http_status 缺失才降级（2026-10-22 R20 口径修正）。

    旧口径把 http_status 有值 + echo False 也降级；但引擎产出几乎不带状态码
    （_CHAIN_STATUS_KEYS 四键全空），R20 实测 4 条 finding
    （/xss-attr、/sqli-db2）正是 http_status=None + echo_feature=True
    被误降成 Info ⇒ 6 条 FN。现在 echo=False 单条不再足以降级。
    """
    vuln = {
        "type": "报错型SQL注入",
        "ai_verdict": "真实漏洞",
        "chain_info": {"http_status": 500, "echo_feature": False},
    }
    out = pv._downgrade_unconfirmed_verdict(vuln)
    assert out["ai_verdict"] == "真实漏洞", "echo=False 但状态码在场 ⇒ 不降级"
    assert out.get("_ai_degraded") is not True

    vuln2 = {
        "type": "报错型SQL注入",
        "ai_verdict": "真实漏洞",
        "chain_info": {"http_status": None, "echo_feature": False},
    }
    out2 = pv._downgrade_unconfirmed_verdict(vuln2)
    assert out2["ai_verdict"] == "待人工复核（无回显/无响应证据）"
    assert out2["_ai_degraded"] is True


def test_static_downgrade_noop_when_evidence_present():
    """有回显证据 ⇒ 不动 verdict，也不打 _ai_degraded（不许无脑降级）。"""
    vuln = {
        "type": "反射型XSS",
        "ai_verdict": "真实漏洞",
        "chain_info": {"http_status": 200, "echo_feature": True},
    }
    out = pv._downgrade_unconfirmed_verdict(vuln)
    assert out["ai_verdict"] == "真实漏洞"
    assert out.get("_ai_degraded") is not True


def test_static_downgrade_skips_blind_types():
    """盲注/时间盲注本就无回显 ⇒ 不在降级范围（避免抹掉时延证据的漏洞）。"""
    vuln = {
        "type": "时间盲注",
        "ai_verdict": "真实漏洞",
        "chain_info": {"http_status": None, "echo_feature": False},
    }
    out = pv._downgrade_unconfirmed_verdict(vuln)
    assert out["ai_verdict"] == "真实漏洞"


def test_ai_unavailable_suppresses_recheck_marker(monkeypatch):
    """R12 闭环主断言：AI 整体不可用时，静态降级**不再**打 _ai_degraded。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    for _ in range(3):
        orch._note_ai_call_result(None, RuntimeError("curl 000"))

    vuln = dict(_FULL_EVIDENCE, type="反射型XSS", chain_info={"http_status": None,
                                                              "echo_feature": False})
    assert orch._ai_degrade_exit(vuln) is True
    before = _snapshot(vuln)
    out = pv._downgrade_unconfirmed_verdict(vuln)

    assert out["ai_verdict"] == "待人工复核（无回显/无响应证据）", "降误报契约仍在"
    assert out.get("_ai_degraded") is not True, (
        "AI 已整体不可用却仍打 _ai_degraded ⇒ orchestrator.py:1282 的 "
        "_recheck_needed 恒真 ⇒ 复现 R12 无限重验"
    )
    assert out[pv._AI_DEGRADED_REASON_ATTR] == "ai_unavailable"
    assert _snapshot(out) == before, "降级不许丢证据"
    assert pv._ai_channel_unavailable(out) is True


# ---------------------------------------------------------------------------
# ⑤ 粘性 _ai_degraded：连击达标前打上的标记，出口必须摘下
# ---------------------------------------------------------------------------
def test_degrade_exit_clears_sticky_marker(monkeypatch):
    """finding dict 跨批次复用 ⇒ 早期轮次的 _ai_degraded 必须被连击出口摘除。

    不摘的后果：连击 1..N-1 轮由静态降级门的健康态分支打标，第 N 轮出口只加
    reason 字段 ⇒ orchestrator.py:1316 仍读到 _ai_degraded ⇒ 白耗 N-1 轮
    LLM 超时（正是 R12「3660s / 817 次重验」的形态，只因 Fix-3b 上界 3 兜住）。
    """
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    for _ in range(3):
        orch._note_ai_call_result(None, RuntimeError("curl 000"))

    vuln = dict(_FULL_EVIDENCE)
    vuln["_ai_degraded"] = True    # 前两轮健康态分支留下的粘性标记
    vuln["_verify_failed"] = True  # 旁证：异常语义不归本出口管
    assert orch._ai_degrade_exit(vuln) is True

    assert "_ai_degraded" not in vuln, (
        "粘性 _ai_degraded 没被摘下 ⇒ AI 全死时本条仍会被反复重验（R12 形态）"
    )
    assert vuln.get("_verify_failed") is True, "出口不许顺手清掉验证异常语义"
    assert vuln[pv._AI_DEGRADED_REASON_ATTR] == "ai_unavailable"
    assert pv._ai_channel_unavailable(vuln) is True


def test_static_downgrade_keeps_marker_when_channel_healthy(monkeypatch):
    """反向守卫：AI 通道健康时不得摘 marker，静态降级照旧打 recheck 燃料。"""
    _set_limit(monkeypatch, 3)
    orch = _make_orch()
    orch._note_ai_call_result(None, RuntimeError("timeout"))  # 连击 1 < 3 ⇒ 不降级

    vuln = dict(_FULL_EVIDENCE, type="反射型XSS",
                chain_info={"http_status": None, "echo_feature": False})
    out = pv._downgrade_unconfirmed_verdict(vuln)
    assert out["_ai_degraded"] is True, (
        "AI 在场时静态降级仍要打 _ai_degraded —— 这是 Fix-3a/3b 的燃料，"
        "摘它等于把「值得再验一次」的真实信号也静默掉"
    )
    assert pv._ai_channel_unavailable(out) is False
    # 幂等：降级后的 verdict 已不含「真实漏洞」，二次调用不再改动任何字段
    out2 = pv._downgrade_unconfirmed_verdict(dict(out))
    assert out2["_ai_degraded"] is True


# ---------------------------------------------------------------------------
# ⑥ 端到端闭环：AI 端点全死的批次 ⇒ 一轮即写 touched，不消耗 Fix-3b 额度
# ---------------------------------------------------------------------------
def _orchestrator_cls():
    try:
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    except Exception as exc:  # pragma: no cover - 缺依赖时跳过  # noqa: BLE001 - [probe] 引擎不可导入时 skip 而非 fail（环境缺依赖）
        pytest.skip(f"V100Orchestrator 无法导入: {exc}")
    return V100Orchestrator


def _stream_orch(cls):
    """真 V100Orchestrator 的空壳实例（不走 __init__），只带流批次要读的状态。

    与 tests/test_verify_loop_fixes.py 的 _make_stream_orch 同口径；额外按
    phases/__init__.py::bind_phase_methods 的方式把被测 helper 绑到实例上。
    """
    import asyncio

    orch = object.__new__(cls)
    orch._pending_verify = []
    orch._pending_verify_lock = asyncio.Lock()
    orch._stream_touched_keys = set()
    orch._verify_inflight = 0
    for name in _BOUND:
        setattr(orch, name, MethodType(getattr(pv, name), orch))
    orch._pending_review_add = lambda **kw: None  # noqa: ARG005
    return orch


def test_ai_dead_batch_closes_recheck_loop_in_one_round(monkeypatch):
    """R12 闭环主断言：AI 全死的批次跑一遍真 _stream_verify_batch ⇒ 单轮落地。

    复刻 verify_one 真实调用序（逐模型 note → 达阈值走出口 → 静态降级）。
    旧代码在这里 _recheck_needed 恒真 ⇒ 每轮 flush 都把同 5 个 finding 捞出来
    重验（817 次 / 3660s，批次 #93/#94/#95 内容全同）；现在 _ai_degraded 缺席
    ⇒ 一轮写 touched、Fix-3b 额度分文未动，死循环闭合。
    """
    import asyncio

    # 2026-10-26：orchestrator_stream/orchestrator_models 两个 mixin 已删除
    # （16/19 与 orchestrator.py 逐字相同、3 份陈旧、0 份独有 ⇒ 纯死代码；
    #   详情见 .codebuddy/memory/2026-10-25.md 体检复核段）。
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    _set_limit(monkeypatch, 3)
    orch = _stream_orch(_orchestrator_cls())
    orch._stream_recheck_counts = {}

    batch = [
        dict(_FULL_EVIDENCE, url=f"http://127.0.0.1:9/p/{i}", type="反射型XSS",
             chain_info={"http_status": None, "echo_feature": False})
        for i in range(3)
    ]
    batch[0]["_ai_degraded"] = True  # 上一轮留下的粘性标记，出口必须摘掉
    orch._pending_verify = list(batch)

    async def fake_verify_all():
        for v in orch._pending_verify:
            # High 档 3 个模型逐个真实失败（endpoint 全死时的真实形态）
            for _ in range(3):
                orch._note_ai_call_result(None, RuntimeError("curl 000"))
            if orch._ai_call_fail_streak_limit_degraded():
                orch._ai_degrade_exit(v)
            pv._downgrade_unconfirmed_verdict(v)

    orch._verify_all_findings = fake_verify_all
    asyncio.run(orch._stream_verify_batch(batch))

    for v in batch:
        assert v.get("_ai_degraded") is not True, "AI 全死却仍打 recheck 燃料"
        assert v[pv._AI_DEGRADED_REASON_ATTR] == "ai_unavailable"
        assert v["ai_verdict"] == "待人工复核（无回显/无响应证据）", "降误报契约丢了"
    assert orch._stream_recheck_counts == {}, (
        f"AI 全死的批次不该消耗 Fix-3b 额度：{orch._stream_recheck_counts}"
    )
    keys = {V100Orchestrator._finding_verify_key(None, v) for v in batch}
    assert keys <= orch._stream_touched_keys, (
        "单轮未写 touched ⇒ 下一轮 flush 还会把同批捞出 ⇒ 重验死循环没闭合"
    )


def test_sticky_marker_batch_still_rechecks_when_channel_healthy():
    """守恒守卫：AI 健康但无证据的批次照旧触发有界重验（不许把 R12 修成静默漏检）。"""
    import asyncio

    # 2026-10-26：orchestrator_stream/orchestrator_models 两个 mixin 已删除
    # （16/19 与 orchestrator.py 逐字相同、3 份陈旧、0 份独有 ⇒ 纯死代码；
    #   详情见 .codebuddy/memory/2026-10-25.md 体检复核段）。
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    orch = _stream_orch(_orchestrator_cls())
    orch._stream_recheck_counts = {}

    batch = [dict(_FULL_EVIDENCE, url="http://127.0.0.1:9/x", type="反射型XSS",
                 chain_info={"http_status": None, "echo_feature": False})]
    orch._pending_verify = list(batch)

    async def fake_verify_all():
        # 只有静态降级一步：没有任何 AI 失败记录 ⇒ 通道判为健康 ⇒ 照旧打标
        pv._downgrade_unconfirmed_verdict(orch._pending_verify[0])

    orch._verify_all_findings = fake_verify_all
    asyncio.run(orch._stream_verify_batch(batch))

    assert batch[0].get("_ai_degraded") is True, "健康态降级标记被误摘"
    key = V100Orchestrator._finding_verify_key(None, batch[0])
    assert orch._stream_recheck_counts.get(key) == 1, (
        f"健康态降级批次必须计入 Fix-3b 有界重验，实际 {orch._stream_recheck_counts}"
    )
    assert key not in orch._stream_touched_keys, "首次降级不得直接放弃重验（上界 3）"


def test_degrade_exit_is_bound_on_orchestrator_instance():
    """契约守卫：helper 必须登记进 __all__，否则 bind_phase_methods 绑不上。"""
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    for name in _BOUND:
        assert hasattr(pv, name), f"{name} 未定义在 phases_verify 模块"
        assert name in pv.__all__, (
            f"{name} 未登记进 phases_verify.__all__ ⇒ bind_phase_methods 不会绑它 "
            f"⇒ 生产环境该方法根本不存在（历史事故类型）"
        )
    assert not hasattr(V100Orchestrator, "_ai_degrade_exit")
