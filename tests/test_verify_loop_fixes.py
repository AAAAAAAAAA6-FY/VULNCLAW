# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# This file is part of VULNCLAW / pentest_platform.

"""回归测试：verify 死循环（恒 0.002-0.017s 空转）+ cross_confirmed 恒 0 的三条修复。

真实故障（本地实测）：
- scan 阶段 StreamVerify 增量批次把待验证条目全部写进 `_stream_touched_keys`；
  收尾 `_verify_all_findings` 用 touched 过滤后为空 → 在 phases_verify.py 里
  **裸 return**，日志一行都不留 ⇒ 「verify 只跑了 0.002s」永远无法归因。
- `_enrich_finding` 原先只看外部扫描器确认的两个键，而 OOB /
  Collaborator / 双会话这三条独立确认来源的产出键不同 ⇒ cross_confirmed 恒 False。

覆盖：
- Fix-1  收尾空转必须 WARNING 留痕（并能分辨「队列为空」与「全被 touched 跳过」）
- Fix-2  cross_confirmed 覆盖五来源元组 + cross_confirm_source 审计字段
- Fix-3  AI 降级批次不回写 touched；验证异常条目不被 touched 过滤掉
"""
from __future__ import annotations

import asyncio
import logging

import pytest

try:
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    from vulnclaw.ai.orchestration import orchestrator_findings as of
    from vulnclaw.ai.orchestration.phases import phases_verify as pv
except (ImportError, AttributeError) as exc:  # pragma: no cover - 缺依赖时跳过
    pytest.skip(f"verify 修复相关模块无法导入: {exc}", allow_module_level=True)


_URL = "http://127.0.0.1:9/item?id=1"
_TYPE = "SQL注入"

#: 触发 `_apply_final_review_gate` 判「AI 基础设施故障 / 未表态」的 verdict 文本
_INFRA_VERDICT = "Bundle解析失败，采用规则结果"


def _key(v) -> tuple:
    """去重 key：与生产 _finding_verify_key 同源（V100Orchestrator 是唯一实现）。"""
    return V100Orchestrator._finding_verify_key(None, v)


def _vuln(fid: int = 1, **extra) -> dict:
    f = {"type": _TYPE, "url": _URL + "&n=" + str(fid), "parameter": "p" + str(fid),
         "method": "GET", "severity": "High", "payload": "'"}
    f.update(extra)
    return f


# ---------------------------------------------------------------------------
# 1) Fix-1：收尾空转必须留 WARNING
# ---------------------------------------------------------------------------
class _FunnelPhase:
    """最小 verify 阶段替身：真实 `_apply_final_review_gate` + 记账版 _funnel_bump。

    _funnel_bump 复刻 orchestrator.py:1337 的契约（未知 kind 不建新键），
    这样测试里的断言口径与生产一致。
    """

    final_review_gate = True

    def __init__(self, pending, touched):
        self._pending_verify = list(pending)
        self._stream_touched_keys = set(touched)
        self._max_pending_verify = 64
        # 与生产 orchestrator._funnel_bump 的默认字典保持同构（含 dedup_dropped /
        # stream_verified 两个 2026-11-05 新增的合法 key），否则夹具会把生产能记的账
        # 静默吞掉 —— 断言就会变成在测一个更弱的 shim。
        self._funnel = {"engine_hits": 0, "queued_for_verify": 0, "published": 0,
                        "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
        self.findings = []
        self._pending_review = []
        self.candidates = 0          # _verify_candidate_families 被调用的证据
        # 真实 _verify_all_findings 深入后会读这些阶段属性（走到 touched 过滤之后才会用到）
        self._concurrency_semaphore = asyncio.Semaphore(4)
        self._a44_gate = None
        self._llm_degraded = lambda: True
        self._add_finding = lambda v: self.findings.append(v)

    # --- 复刻 _funnel_bump 的合法 key 契约（未知 kind 静默丢弃、不建新键）---
    def _funnel_bump(self, kind: str, n: int = 1, reason: str = "") -> None:
        f = self._funnel
        if kind == "dropped":
            f["dropped"][reason or "unknown"] = int(f["dropped"].get(reason or "unknown", 0)) + int(n)
        elif isinstance(f.get(kind), int):
            f[kind] += int(n)

    @staticmethod
    def _finding_verify_key(v):
        return V100Orchestrator._finding_verify_key(None, v)


def _wire_verify_light(monkeypatch):
    """把 _verify_all_findings 的出站/重型依赖全部换成替身（零网络）。"""
    async def _no_cf(_self):
        return {"candidates": 0}

    async def _no_tech(vuln, session, interactsh_domain=None):  # noqa: ARG001
        return {"exploitable": False, "method": "fixture_tech"}

    for flag, val in (("filter_first_verify", False), ("cross_check_enabled", False),
                      ("verify_batch_ai", False), ("verify_evidence_pack", False),
                      ("verify_probe_before_ai", False),
                      ("candidate_family_verification", False), ("negative_endpoints", "")):
        monkeypatch.setattr(pv.settings, flag, val, raising=False)
    monkeypatch.setattr(pv, "_verify_candidate_families", _no_cf)
    monkeypatch.setattr(pv, "safe_verify_vulnerability", _no_tech)


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]


def test_residual_empty_verify_emits_warning_when_all_touched(monkeypatch, caplog):
    """Fix-1 红：全部条目已被 stream-verify 摸过 ⇒ 收尾不得静默 return。"""
    _wire_verify_light(monkeypatch)
    caplog.set_level(logging.INFO, logger="pentest_agent")
    pending = [_vuln(1)]
    phase = _FunnelPhase(pending, [_key(v) for v in pending])
    before = dict(phase._funnel)

    asyncio.run(pv._verify_all_findings(phase))

    warns = _warnings(caplog)
    assert warns, f"收尾空转没有任何 WARNING 留痕：{_messages(caplog)}"
    hit = [m for m in warns if "StreamVerify" in m]
    assert hit, warns
    # 「全被 touched」的诊断行（跳过告警也含 StreamVerify，取最具体那条）
    detail = [m for m in hit if "全被 touched" in m]
    assert detail, warns
    msg = detail[0]
    assert "touched=1" in msg, msg
    # 2026-11-05 FIX_2：这三笔账原来记的是「engine_hits 涨 / queued 跌 / 记成丢弃」，
    # 全是错方向 —— 这些条目其实**已经验证过了**，只是收尾不必重复验证。
    # 现在只允许 `stream_verified` 这个独立计数上涨，另外三项必须一动不动；
    # 下面这条断言同时钉死了「不许偷偷把 stream_verified 记回 engine_hits」。
    assert phase._funnel["stream_verified"] >= 1, phase._funnel
    assert phase._funnel["engine_hits"] == before["engine_hits"], (
        f"『收尾不必重验』不是引擎命中，engine_hits 不得变动：{before} -> {phase._funnel}")
    assert phase._funnel["queued_for_verify"] == before["queued_for_verify"], (
        f"入队量是历史累计，不得被回调：{before} -> {phase._funnel}")
    assert phase._funnel["dropped"].get("stream_pre_verified_wasted", 0) == 0, (
        f"已验证过的条目不是丢弃，不得记进 dropped：{phase._funnel}")


def test_residual_empty_verify_warns_empty_queue_too(monkeypatch, caplog):
    """Fix-1（补充）：走完候选族验证后 pending 为空，也要能分辨出「队列为空」。"""
    _wire_verify_light(monkeypatch)
    caplog.set_level(logging.INFO, logger="pentest_agent")
    phase = _FunnelPhase([], [])
    before = phase._funnel["dropped"].get("stream_pre_verified_wasted", 0)

    asyncio.run(pv._verify_all_findings(phase))

    hit = [m for m in _warnings(caplog) if "StreamVerify" in m and "队列为空" in m]
    assert hit, _messages(caplog)
    assert phase._funnel["dropped"].get("stream_pre_verified_wasted", 0) == before,         "队列为空不是 StreamVerify 抢跑造成的，不得记 stream 丢弃"


def test_touched_filter_log_is_warning_not_info(monkeypatch, caplog):
    """Fix-1：`收尾阶段跳过 N 条` 必须是 WARNING（原 INFO 被日志级别吃掉）。"""
    _wire_verify_light(monkeypatch)
    caplog.set_level(logging.INFO, logger="pentest_agent")
    pending = [_vuln(1), _vuln(2)]
    # 只 touched 一条 ⇒ 另一条仍会被验证，不会走到空转 return
    phase = _FunnelPhase(pending, [_key(pending[0])])
    phase._verify_cross = _fake_cross
    phase._add_finding = lambda f, source="": phase.findings.append(f)  # noqa: ARG005
    phase._severity_verify_plan = lambda sev, v=None: pv._severity_verify_plan(  # noqa: ARG005
        sev, v)
    phase._should_upgrade_low_info = lambda v: False  # noqa: ARG005
    phase._concurrency_semaphore = asyncio.Semaphore(2)
    phase._collaborator_domain = None
    phase.session = object()

    asyncio.run(pv._verify_all_findings(phase))

    skip_warns = [m for m in _warnings(caplog) if "收尾阶段跳过" in m]
    assert skip_warns, f"跳过告警仍是 INFO 级别：{_messages(caplog)}"


def _messages(caplog):
    return [r.getMessage() for r in caplog.records]


def test_all_touched_message_does_not_claim_verification_never_ran(monkeypatch, caplog):
    """2026-11-18 实测（testaspnet fast, 真实扫描）：24 条全被 touched 跳过时旧日志断言
    「收尾验证实际空转，交叉验证未执行」，但同一轮漏斗明写「流式已验 24 / 入库 24」——
    这 24 条**已经在流式批次跑过同一套 _verify_all_findings 流水线**，收尾跳过正是去重，
    不是覆盖缺口。日志是运维归因的唯一入口，不能把"做完了"写成"没做"。
    """
    _wire_verify_light(monkeypatch)
    caplog.set_level(logging.INFO, logger="pentest_agent")
    pending = [_vuln(1)]
    phase = _FunnelPhase(pending, [_key(v) for v in pending])

    asyncio.run(pv._verify_all_findings(phase))

    msgs = [m for m in _messages(caplog) if "StreamVerify" in m and "全被 touched" in m]
    assert msgs, _messages(caplog)
    msg = msgs[0]
    assert "交叉验证未执行" not in msg, msg
    assert "已在流式批次" in msg, msg
    # 已验证的条目仍要记账，且不得混进"放弃重验"
    assert phase._funnel["stream_verified"] == 1, phase._funnel
    assert phase._funnel["dropped"].get("stream_recheck_gave_up", 0) == 0, phase._funnel


def test_all_touched_reports_recheck_abandoned_separately(monkeypatch, caplog):
    """AI 整窗降级 ⇒ 重验达上限被放弃的那批**确实**没交叉验证，必须单独计数并明写。"""
    _wire_verify_light(monkeypatch)
    caplog.set_level(logging.INFO, logger="pentest_agent")
    pending = [_vuln(1)]
    phase = _FunnelPhase(pending, [_key(v) for v in pending])
    phase._stream_gave_up_keys = {_key(pending[0])}

    asyncio.run(pv._verify_all_findings(phase))

    msgs = [m for m in _messages(caplog) if "StreamVerify" in m and "全被 touched" in m]
    assert msgs, _messages(caplog)
    msg = msgs[0]
    assert "确实" in msg and "放弃" in msg, msg
    assert phase._funnel["dropped"].get("stream_recheck_gave_up", 0) == 1, phase._funnel
    assert phase._funnel["stream_verified"] == 0, (
        "被放弃的条目没有经过交叉验证，不得记进 stream_verified: %s" % (phase._funnel,))


async def _fake_cross(vuln, model_count=3, preferred_model=None):  # noqa: ARG001
    return {"confirmed": False, "votes": [], "verification_method": "fixture"}


async def _never(*a, **k):  # noqa: ARG001
    return None


# ---------------------------------------------------------------------------
# 2) Fix-2：cross_confirmed 覆盖多来源
# ---------------------------------------------------------------------------
class _Enricher(of.FindingEvidenceMixin):
    target = _URL


def _enrich(**extra) -> dict:
    return _Enricher()._enrich_finding(_vuln(**extra))


@pytest.mark.parametrize("source_key", [
    "oob_confirmed",
    "collaborator_callback", "dual_session_confirmed",
])
def test_cross_confirmed_from_each_source(source_key):
    """五个来源任一为真 ⇒ cross_confirmed=True，且记下命中来源名。"""
    f = _enrich(**{source_key: True})
    assert f["cross_confirmed"] is True
    assert f["cross_confirm_source"] == source_key


def test_cross_confirm_source_records_first_hit():
    """多来源同时命中：source 记**第一个**命中键（元组顺序即优先级）。"""
    f = _enrich(oob_confirmed=True, collaborator_callback={"interaction_id": "x"})
    assert f["cross_confirmed"] is True
    assert f["cross_confirm_source"] == "oob_confirmed", f["cross_confirm_source"]


def test_cross_confirmed_false_when_no_source():
    """全假 ⇒ cross_confirmed 仍 False，且不留 cross_confirm_source。"""
    f = _enrich(oob_confirmed=False,
                collaborator_callback=False, dual_session_confirmed=False)
    assert f["cross_confirmed"] is False
    assert "cross_confirm_source" not in f


# ---------------------------------------------------------------------------
# 3) Fix-3：touched 只吃「真验证过」的批次
# ---------------------------------------------------------------------------
def _make_stream_orch():
    orch = object.__new__(V100Orchestrator)
    orch._pending_verify = []
    orch._pending_verify_lock = asyncio.Lock()
    orch._stream_touched_keys = set()
    orch._verify_inflight = 0
    return orch


def _run_batch(orch, batch):
    async def run():
        await orch._stream_verify_batch(batch)
    asyncio.run(run())


def test_ai_degraded_batch_not_marked_touched():
    """Fix-3a 红：批次里有 AI 降级条目 ⇒ 整批不回写 touched（留给收尾重验）。"""
    orch = _make_stream_orch()
    batch = [_vuln(1)]
    orch._pending_verify = list(batch)

    async def fake_verify_all():
        orch._pending_verify[0]["_ai_degraded"] = True

    orch._verify_all_findings = fake_verify_all
    _run_batch(orch, batch)

    # AI 降级/验证失败的批次不得写 touched，否则收尾永远不会重验
    assert _key(batch[0]) not in orch._stream_touched_keys


def test_clean_batch_still_marked_touched():
    """Fix-3a 守恒：真验证过的干净批次照旧写 touched（防重复验证不变）。"""
    orch = _make_stream_orch()
    batch = [_vuln(1)]
    orch._pending_verify = list(batch)

    async def fake_verify_all():
        return None

    orch._verify_all_findings = fake_verify_all
    _run_batch(orch, batch)

    assert _key(batch[0]) in orch._stream_touched_keys


def test_verify_failed_finding_survives_touched_filter(monkeypatch, caplog):
    """Fix-3c：验证异常打过 _verify_failed 的条目，收尾不得被 touched 过滤掉。"""
    _wire_verify_light(monkeypatch)
    caplog.set_level(logging.INFO, logger="pentest_agent")
    pending = [_vuln(1, _verify_failed=True)]
    phase = _FunnelPhase(pending, [_key(v) for v in pending])

    asyncio.run(pv._verify_all_findings(phase))

    assert not [m for m in _warnings(caplog) if "全被 touched" in m], f"带 _verify_failed 的条目被 touched 过滤掉了：{_messages(caplog)}"


def test_ai_degraded_finding_marked(monkeypatch):
    """Fix-3b：终稿门判「AI 未表态」⇒ 必须打 _ai_degraded（喂 3a 的批次判据）。"""
    phase = _FunnelPhase([], [])
    f = _vuln(1, severity="Critical", ai_verdict=_INFRA_VERDICT, verdict="suspicious")
    phase.findings = [f]
    phase._pending_review_add = lambda **k: None  # noqa: ARG005

    pv._apply_final_review_gate(phase)

    assert f.get("_ai_degraded") is True, f
    assert f["verification_state"] == "unbacked"


def test_downgrade_marks_ai_degraded():
    """Fix-3b：`_downgrade_unconfirmed_verdict` 降级的条目同样打标。"""
    v = _vuln(1, type="XSS", ai_verdict="真实漏洞", chain_info={"echo_feature": False})
    out = pv._downgrade_unconfirmed_verdict(v)
    assert out["ai_verdict"].startswith("待人工复核（无回显"), out
    assert out.get("_ai_degraded") is True, out
