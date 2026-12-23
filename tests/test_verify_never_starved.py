# -*- coding: utf-8 -*-
"""R17d 守卫：verify 永不饿死 —— 墙钟到点仍给 30s 本地分类宽限（零网络/AI）。

覆盖：
  · `_run_phase_timeboxed` 墙钟到点、verify 预算被夹到 0 时仍执行 30s 宽限，
    且置 `_verify_local_only=True` 并在 finally 复位；
  · `_verify_all_findings` 在 `_verify_local_only` 时只跑 `_verify_local_classify_only`
    （confirmation.classify + 本地规则），不发网络请求、不写 `_verify_failed`；
  · verify 到点不记 `global_wall_clock` / `phase_timeout` gap（本地分类宽限兜底）；
  · `verify_one` 异常处理在 AI 不可用路径不写 `_verify_failed`（只本地分类）。
"""
from __future__ import annotations

import asyncio
import types

import pytest

from vulnclaw.ai.orchestration import orchestrator as om
from vulnclaw.ai.orchestration.phases import phases_verify as pv


def _vuln(n: int = 1) -> dict:
    return {
        "url": f"http://fixture.local/verify/{n}",
        "type": "SQL注入",
        "parameter": "id",
        "severity": "High",
        "payload": "1'",
        "evidence": "HTTP 500 :: SQL syntax error",
        "engine_confidence": "中",
    }


def _phase(pending):
    class _P:
        pass

    p = _P()
    p._pending_verify = list(pending)
    p._stream_touched_keys = set()
    p._max_pending_verify = 64
    p._pending_review = []
    p.findings = []
    p._funnel = {"engine_hits": 0, "queued_for_verify": 0, "published": 0,
                 "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
    p._verify_local_only = True
    p._local_rule_verify = lambda v: ""
    p._add_finding = lambda v: p.findings.append(v)
    p._pending_review_add = lambda **kw: p._pending_review.append(kw)
    p._funnel_bump = lambda kind, n=1, reason="": p._funnel["dropped"].__setitem__(
        reason or "unknown", p._funnel["dropped"].get(reason or "unknown", 0) + n) if kind == "dropped" else p._funnel.__setitem__(kind, p._funnel.get(kind, 0) + n)
    return p


def test_verify_grace_runs_when_wall_expired_and_clears_flag():
    class _FakeOrch:
        def __init__(self):
            self._wall_deadline_ts = __import__("time").time() - 5
            self._wall_total_s = 900.0
            self._wall_shares = om._allocate_wall_budget(900.0)
            self._wall_report_reserve_s = 135.0
            self._wall_tail_s = 135.0
            self._phase_budgets = {}
            self._phase_timeouts_hit = []
            self._pending_review = []
            self._verify_local_only = False
            self._pending_verify = [_vuln(1)]
            self._stream_touched_keys = set()
            self._stream_errors = 0

        def _recompute_phase_budget(self, name):
            return 900.0

        def _pending_review_add(self, **kw):
            self._pending_review.append(kw)

        async def _run_verify_block(self):
            assert self._verify_local_only is True, "宽限期间必须置本地分类标志"
            out = await pv._verify_all_findings(self)
            return ("ran", out)

    o = _FakeOrch()
    out = asyncio.run(om.V100Orchestrator._run_phase_timeboxed(o, "verify", o._run_verify_block()))
    assert out[0] == "ran", out
    assert o._verify_local_only is False, "宽限结束必须复位标志"
    assert o._phase_budgets["verify"] == 30
    assert not any(r.get("reason") in ("global_wall_clock", "phase_timeout")
                   for r in o._pending_review), o._pending_review


def test_local_classify_only_does_not_call_network_or_mark_failed():
    p = _phase([_vuln(1)])
    calls = {"tech": 0}

    async def _tech(*a, **k):  # noqa: ARG001
        calls["tech"] += 1
        return {"exploitable": False}

    import vulnclaw.ai.orchestration.phases.phases_verify as _pv
    old = _pv.safe_verify_vulnerability
    _pv.safe_verify_vulnerability = _tech
    try:
        n = asyncio.run(pv._verify_local_classify_only(p))
    finally:
        _pv.safe_verify_vulnerability = old
    assert n == 1
    assert calls["tech"] == 0, "本地分类宽限不得发网络请求"
    v = p._pending_verify[0]
    assert v["confirmation"]["verdict"] in ("confirm", "likely", "suspicious")
    assert "missing_checks" in v
    assert not v.get("_verify_failed")
    assert not v.get("_ai_degraded")
    assert any(r.get("reason") == "verify_unconfirmed" for r in p._pending_review)
    assert p.findings, "本地分类后必须保守保留（不得静默丢）"


def test_local_rule_hit_confirms_without_llm():
    p = _phase([_vuln(2)])
    p._local_rule_verify = lambda v: "sql_error_marker"
    asyncio.run(pv._verify_local_classify_only(p))
    v = p._pending_verify[0]
    assert v["verification_method"] == "local_rule:sql_error_marker"
    assert "真实漏洞（本地规则确认）" in v["ai_verdict"]
    assert not v.get("_verify_failed")


def test_verify_all_findings_routes_to_local_only_when_flag():
    p = _phase([_vuln(3)])

    async def _boom(*a, **k):  # noqa: ARG001
        raise AssertionError("_verify_candidate_families 不得在本地宽限下调用")

    orig = pv._verify_candidate_families
    pv._verify_candidate_families = _boom
    try:
        asyncio.run(pv._verify_all_findings(p))
    finally:
        pv._verify_candidate_families = orig
    assert p._pending_verify[0]["confirmation_verdict"] in ("confirm", "likely", "suspicious")
