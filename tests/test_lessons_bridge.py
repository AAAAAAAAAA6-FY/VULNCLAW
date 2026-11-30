# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""教训库接线离线测试（2026-10-18）—— 让 ai/memory/lessons/lesson_store.py 变活。

背景：lesson_store.py 此前全仓零生产调用点（record_lesson / query_lessons /
has_false_positive 只在 lessons/__init__.py re-export），是死代码。本次在
growth/bridges.py 加教训读取端，并接到 3 个真实读取点：

  R1 phases_verify.py:1602-1638  验证 payload 补位（空 payload 时优先用历史 payload）
  R2 phases_verify.py:1889-1921  未确认但引擎证据充分时，追加 lesson_fp_hint 提示
  R3 phases_taskgen.py:2509-2535 任务 suggested_payloads 追加历史 payload 变体

硬门槛（测试锁死）：教训命中只允许产生 payload 变体与提示字段，
**绝不改变 verdict / severity / confidence / ai_verdict / verified_count**。

全部离线：lesson_store 读取用 monkeypatch 替身，AI / exploit / HTTP 全替身。
"""
from __future__ import annotations

import asyncio
import json
import logging
import types

from vulnclaw.ai.memory.lessons import lesson_store as ls
from vulnclaw.ai.memory.lessons.lesson_store import Lesson
from vulnclaw.ai.orchestration.phases import phases_taskgen as tm
from vulnclaw.ai.orchestration.phases import phases_verify as pv
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
from vulnclaw.config.settings import settings
from vulnclaw.growth import bridges
from tests.test_verify_double_count import (  # noqa: F401  复用既有离线夹具
    URL,
    AI_CONFIRMED,
    DEMOTE_EXPLOIT,
    _FakePhase,
    _summary,
    _vuln,
    _wire,
)

TARGET = "http://fixture.local/api/orders/1"
LESSON_CTX = 'payload=id=1 UNION ALL SELECT password FROM users WHERE id=2'


# ---------------------------------------------------------------- 夹具
def _shadow_keys():
    return {
        "recommend_calls": 0, "recommend_hits": 0, "recommend_payloads": 0,
        "suppress_calls": 0, "suppress_hits": 0,
    }


def _iso(monkeypatch, live=False, shadow=True):
    """隔离影子计数 + 设定两个开关（沿用 tests/test_feedback_ledger.py 范式）。"""
    monkeypatch.setattr(bridges, "_SHADOW_STATS", _shadow_keys())
    monkeypatch.setattr(bridges, "_SIG_CACHE", {})
    monkeypatch.setattr(settings, "enable_growth_feedback", live)
    monkeypatch.setattr(settings, "growth_shadow_mode", shadow)


def _lesson(vuln_type="SQL注入", reason="历史命中", context=LESSON_CTX):
    return Lesson(target_hash=bridges.lesson_target_hash(TARGET), vuln_type=vuln_type,
                  reason=reason, context=context)


def _stub_query(monkeypatch, lessons=None, raise_exc=False):
    calls = []

    def _q(target_hash, vuln_type):
        calls.append((target_hash, vuln_type))
        if raise_exc:
            raise RuntimeError("lessons.jsonl unavailable")
        return list(lessons or [])

    monkeypatch.setattr(ls, "query_lessons", _q)
    return calls


def _stub_fp(monkeypatch, hit=False, raise_exc=False):
    def _h(target_hash, vuln_type):
        if raise_exc:
            raise RuntimeError("lessons.jsonl unavailable")
        return hit

    monkeypatch.setattr(ls, "has_false_positive", _h)


# ---------------------------------------------------------------- A1 纯函数
def test_lesson_target_hash_matches_repo_convention():
    """hash 口径与 core/adjudication.py:506/1172 一致（sha256[:16]）。"""
    import hashlib
    assert bridges.lesson_target_hash(TARGET) == hashlib.sha256(
        TARGET.encode("utf-8")).hexdigest()[:16]
    assert bridges.lesson_target_hash("  " + TARGET + " ") == bridges.lesson_target_hash(TARGET)
    assert bridges.lesson_target_hash("") == ""
    assert bridges.lesson_target_hash(None) == ""


def test_payload_extractor_keeps_real_payload_and_drops_url_tail():
    out = bridges._lesson_payload_from_text(
        "' OR 1=1-- - 在 /admin?id= 命中 payload=id=1 UNION ALL SELECT password FROM users")
    assert "id=1 UNION ALL SELECT password FROM users" in out, out
    assert not any("/admin?id=" in p for p in out), out


# ---------------------------------------------------------------- A2 桥接正向
def test_lesson_payload_hints_returns_payloads_when_live(monkeypatch):
    _iso(monkeypatch, live=True)
    calls = _stub_query(monkeypatch, [_lesson()])
    out = bridges.lesson_payload_hints(TARGET, "SQL注入", k=3)
    assert out["calls"] == 1 and out["hits"] == 1, out
    assert out["payloads"] == ["id=1 UNION ALL SELECT password FROM users WHERE id=2"], out
    assert calls == [(bridges.lesson_target_hash(TARGET), "SQL注入")], calls


def test_lesson_fp_hint_true_when_reason_marks_false_positive(monkeypatch):
    _iso(monkeypatch, live=True)
    _stub_fp(monkeypatch, hit=True)
    out = bridges.lesson_fp_hint(TARGET, "SQL注入")
    assert out["fp_hint"] is True and out["count"] == 1, out


# ---------------------------------------------------------------- A3 桥接负向
def test_lesson_hints_empty_on_miss(monkeypatch):
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [])
    _stub_fp(monkeypatch, hit=False)
    q = bridges.lesson_payload_hints(TARGET, "SQL注入")
    f = bridges.lesson_fp_hint(TARGET, "SQL注入")
    assert q["hits"] == 0 and q["payloads"] == [], q
    assert f["fp_hint"] is False and f["count"] == 0, f


def test_both_switches_off_costs_zero_io(monkeypatch):
    """两个开关都关 ⇒ 零读盘零统计（沿用 adaptive_payloads 的零开销口径）。"""
    _iso(monkeypatch, live=False, shadow=False)
    calls = _stub_query(monkeypatch, [_lesson()])
    q = bridges.lesson_payload_hints(TARGET, "SQL注入")
    f = bridges.lesson_fp_hint(TARGET, "SQL注入")
    assert calls == [], calls
    assert q["payloads"] == [] and q["hits"] == 0, q
    assert f["fp_hint"] is False, f
    stats = bridges.shadow_stats()
    assert stats["lesson_query_calls"] == 0, stats


def test_shadow_mode_counts_but_does_not_inject(monkeypatch):
    """影子期：照查照统计，但不产出 payload（默认关＝不影响扫描行为）。"""
    _iso(monkeypatch, live=False, shadow=True)
    _stub_query(monkeypatch, [_lesson()])
    out = bridges.lesson_payload_hints(TARGET, "SQL注入")
    assert out["hits"] == 1, out
    assert out["payloads"] == [], out
    stats = bridges.shadow_stats()
    assert stats["lesson_query_calls"] == 1, stats
    assert stats["lesson_hit_rate"] == 1.0, stats


# ---------------------------------------------------------------- A4 存储故障静默
def test_store_failure_degrades_to_empty_hint(monkeypatch):
    """存储故障（读盘抛错）⇒ 返回空提示、不抛异常、行为回退到未接线。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, raise_exc=True)
    _stub_fp(monkeypatch, raise_exc=True)
    q = bridges.lesson_payload_hints(TARGET, "SQL注入")
    f = bridges.lesson_fp_hint(TARGET, "SQL注入")
    assert q == {"calls": 1, "hits": 0, "payloads": []}, q
    assert f == {"fp_hint": False, "count": 0, "reasons": []}, f


# ---------------------------------------------------------------- A5 门槛锁死
def test_bridge_outputs_cannot_carry_verdict_severity_confidence(monkeypatch):
    """门槛：桥接只产出 payload / 提示，绝不产出判定字段。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [_lesson()])
    _stub_fp(monkeypatch, hit=True)
    forbidden = {"verdict", "severity", "confidence", "ai_verdict", "confirmed",
                 "status", "exploitable", "action"}
    q = bridges.lesson_payload_hints(TARGET, "SQL注入")
    f = bridges.lesson_fp_hint(TARGET, "SQL注入")
    assert not (forbidden & set(q)), q
    assert not (forbidden & set(f)), f
    assert set(q) == {"calls", "hits", "payloads"}, q
    assert set(f) == {"fp_hint", "count", "reasons"}, f


def test_lesson_fp_hint_is_prompt_only_even_when_hit(monkeypatch):
    """误报命中也不产出任何可写回 finding 的判定字段（值只是 bool 提示）。"""
    _iso(monkeypatch, live=True)
    _stub_fp(monkeypatch, hit=True)
    f = bridges.lesson_fp_hint(TARGET, "SQL注入")
    assert f["fp_hint"] is True
    assert isinstance(f["fp_hint"], bool) and f["count"] in (0, 1)
    assert f["reasons"] == [], f


# ---------------------------------------------------------------- B 读取点 R1
def _run_verify(monkeypatch, caplog, vuln, ai_confirmed=True, tech=None):
    """真跑 _verify_all_findings；safe_verify_vulnerability 被替身并抓取补位 payload。"""
    caplog.set_level(logging.INFO, logger="pentest_agent")
    _wire(monkeypatch, {vuln["url"]: DEMOTE_EXPLOIT})
    seen = {}

    async def _tech(v, session, interactsh_domain=None):  # noqa: ARG001
        seen["payload"] = v.get("payload")
        seen["growth_payload_source"] = v.get("growth_payload_source")
        return dict(tech or {"exploitable": False, "method": "fixture_tech"})

    monkeypatch.setattr(pv, "safe_verify_vulnerability", _tech)
    monkeypatch.setattr(bridges, "adaptive_payloads",
                        lambda *a, **k: ["/from-ledger"], raising=False)
    phase = _FakePhase([vuln])
    if not ai_confirmed:
        async def _no(v, model_count=3, preferred_model=None):  # noqa: ARG001
            return {"confirmed": False, "severity": "High", "confidence": "low", "votes": []}
        phase._verify_cross = _no
    asyncio.run(pv._verify_all_findings(phase))
    return phase, seen


def _empty_payload_vuln():
    v = _vuln()
    v["payload"] = ""
    return v


def test_r1_lesson_payload_wins_over_ledger(monkeypatch, caplog):
    """正向：教训命中 ⇒ 验证用历史 payload，source=lesson_recall。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [_lesson()])
    vuln = _empty_payload_vuln()
    phase, seen = _run_verify(monkeypatch, caplog, vuln)
    assert seen["payload"] == "id=1 UNION ALL SELECT password FROM users WHERE id=2", seen
    assert seen["growth_payload_source"] == "lesson_recall", seen
    # 只补位到验证副本，原 finding 字典不被写脏
    assert vuln.get("payload") == "", vuln
    assert vuln.get("growth_payload_source") is None, vuln


def test_r1_lesson_miss_falls_back_to_ledger(monkeypatch, caplog):
    """负向：教训未命中 ⇒ 回落账本推荐，行为与未接线时一致。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [])
    phase, seen = _run_verify(monkeypatch, caplog, _empty_payload_vuln())
    assert seen["payload"] == "/from-ledger", seen
    assert seen["growth_payload_source"] == "ledger_recommend", seen


def test_r1_store_failure_leaves_payload_untouched(monkeypatch, caplog):
    """存储故障 ⇒ 静默回退：不补位、不抛异常。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, raise_exc=True)
    phase, seen = _run_verify(monkeypatch, caplog, _empty_payload_vuln())
    assert seen["payload"] == "/from-ledger", seen  # 账本兜底仍在
    assert phase.findings, phase.findings


def test_r1_never_changes_verdict_or_confidence(monkeypatch, caplog):
    """门槛：有无教训命中，confirmed 计数与落库字段完全一致。"""
    _iso(monkeypatch, live=True)
    # 基线：教训未命中
    _stub_query(monkeypatch, [])
    phase_a, _ = _run_verify(monkeypatch, caplog, _empty_payload_vuln())
    confirmed_a, total_a = _summary(caplog)
    fa = phase_a.findings[0]
    # 对照：教训命中
    caplog.clear()
    _stub_query(monkeypatch, [_lesson()])
    phase_b, _ = _run_verify(monkeypatch, caplog, _empty_payload_vuln())
    assert _summary(caplog) == (confirmed_a, total_a), "教训命中不得改变 confirmed 计数"
    fb = phase_b.findings[0]
    for key in ("ai_verdict", "confidence", "severity", "votes", "cross_tool_confirmed"):
        assert fb.get(key) == fa.get(key), f"{key}: {fa.get(key)} -> {fb.get(key)}"
    assert "lesson_fp_hint" not in fb, fb
    assert fa["confidence"] in ("高", "中（差分级疑似，待人工复核）"), fa


# ---------------------------------------------------------------- C 读取点 R2
def _tech_vuln():
    v = _vuln()
    v["payload"] = "1"
    v["evidence"] = "响应差分显著"
    v["has_response_diff"] = True
    return v


def test_r2_fp_hint_appends_prompt_key_only(monkeypatch, caplog):
    """正向：误报命中 ⇒ 只多出 lesson_fp_hint 提示键，判定字段一字不变。"""
    _iso(monkeypatch, live=True)
    _stub_fp(monkeypatch, hit=True)
    phase, _ = _run_verify(monkeypatch, caplog, _tech_vuln(), ai_confirmed=False)
    f = phase.findings[0]
    assert f["lesson_fp_hint"], f
    assert f["ai_verdict"] == "待人工复核（引擎证据充分，LLM未确认）", f
    assert f["confidence"] == "中（引擎证据，待人工复核）", f
    assert f["severity"] == "High", f
    assert _summary(caplog) == (1, 1), _summary(caplog)
    assert any("[Lesson] 历史误报提示" in r.getMessage() for r in caplog.records)


def test_r2_no_fp_lesson_leaves_finding_identical(monkeypatch, caplog):
    """负向：未命中 ⇒ finding 与计数与命中场景逐字一致（除提示键）。"""
    _iso(monkeypatch, live=True)
    _stub_fp(monkeypatch, hit=False)
    phase, _ = _run_verify(monkeypatch, caplog, _tech_vuln(), ai_confirmed=False)
    f = phase.findings[0]
    assert "lesson_fp_hint" not in f, f
    assert f["ai_verdict"] == "待人工复核（引擎证据充分，LLM未确认）", f
    assert _summary(caplog) == (1, 1), _summary(caplog)


def test_r2_store_failure_silent_and_finding_unchanged(monkeypatch, caplog):
    """存储故障 ⇒ 静默、无提示键、落库与计数不变。"""
    _iso(monkeypatch, live=True)
    _stub_fp(monkeypatch, raise_exc=True)
    phase, _ = _run_verify(monkeypatch, caplog, _tech_vuln(), ai_confirmed=False)
    f = phase.findings[0]
    assert "lesson_fp_hint" not in f, f
    assert f["confidence"] == "中（引擎证据，待人工复核）", f
    assert _summary(caplog) == (1, 1), _summary(caplog)


# ---------------------------------------------------------------- D 读取点 R3
class _FakeMemory:
    def __init__(self, recalled):
        self._recalled = recalled

    async def recall(self, query, n_results=3, exclude_failures=True):  # noqa: ARG002
        return list(self._recalled)


class _InjectSelf:
    def __init__(self, memory):
        self._recon_brief = {"tech_stack": ["php"], "url_params": ["id"]}
        self.target = TARGET
        self.task_queue = SmartTaskQueue()
        self.local_filter = types.SimpleNamespace(should_skip=lambda *a, **k: (False, ""))
        self.batch_processor = None
        self.memory = memory
        self._a32_skipped = 0
        self._rotation_offset = 0

    async def _gen_cve_task(self):
        return None


def _rec_entry():
    return json.dumps({
        "target": "hash0", "target_host": "fixture.local", "vuln_type": "sqli",
        "payload": "/admin?id=1", "success": True, "evidence": "sqli detected on /admin",
    })


def _inject_task(monkeypatch, s):
    asyncio.run(tm._inject_task_memory_hints(s))
    return [t.task_data for t in s.task_queue._pending_tasks.values()
            if t.task_data.get("memory_hint")]


def _make_pending_self(monkeypatch):
    s = _InjectSelf(_FakeMemory([_rec_entry()]))
    asyncio.run(s.task_queue.add_task({
        "type": "engine_bundle", "engines": ["sqli", "xss"], "target": TARGET,
        "param": "id", "priority": 5, "created_at": 0,
    }))
    return s


def test_r3_lesson_payload_appended_after_ledger(monkeypatch):
    """正向：教训 payload 追加到 suggested_payloads，账本推荐仍排在前。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [_lesson()])
    monkeypatch.setattr(bridges, "adaptive_payloads",
                        lambda *a, **k: ["/from-ledger"], raising=False)
    monkeypatch.setattr(tm.settings, "scan_memory_enabled", True, raising=False)
    tds = _inject_task(monkeypatch, _make_pending_self(monkeypatch))
    assert tds, "记忆召回应命中任务"
    td = tds[0]
    assert td["suggested_payloads"] == [
        "/from-ledger", "id=1 UNION ALL SELECT password FROM users WHERE id=2"], td
    # URL 模式 /admin 不在 TARGET 内 ⇒ _match_task_memory 落到引擎分支（既有语义，
    # 教训库不参与 boost/hint 计算，只追加 suggested_payloads）
    assert td["memory_hint"] == {"hint": "历史对 sqli 引擎命中率高", "confidence": 1.0}, td


def test_r3_no_lesson_keeps_ledger_only(monkeypatch):
    """负向：无教训 ⇒ suggested_payloads 只有账本推荐。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [])
    monkeypatch.setattr(bridges, "adaptive_payloads",
                        lambda *a, **k: ["/from-ledger"], raising=False)
    monkeypatch.setattr(tm.settings, "scan_memory_enabled", True, raising=False)
    td = _inject_task(monkeypatch, _make_pending_self(monkeypatch))[0]
    assert td["suggested_payloads"] == ["/from-ledger"], td


def test_r3_store_failure_leaves_task_fields_untouched(monkeypatch):
    """存储故障 ⇒ suggested_payloads 回落为账本推荐，不抛异常。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, raise_exc=True)
    monkeypatch.setattr(bridges, "adaptive_payloads",
                        lambda *a, **k: ["/from-ledger"], raising=False)
    monkeypatch.setattr(tm.settings, "scan_memory_enabled", True, raising=False)
    td = _inject_task(monkeypatch, _make_pending_self(monkeypatch))[0]
    assert td["suggested_payloads"] == ["/from-ledger"], td
    assert td["memory_boost"] > 0, td


def test_r3_never_touches_priority_or_boost(monkeypatch):
    """门槛：R3 只增 suggested_payloads，priority / memory_boost 不受影响。"""
    _iso(monkeypatch, live=True)
    _stub_query(monkeypatch, [_lesson()])
    monkeypatch.setattr(bridges, "adaptive_payloads", lambda *a, **k: [], raising=False)
    monkeypatch.setattr(tm.settings, "scan_memory_enabled", True, raising=False)
    td = _inject_task(monkeypatch, _make_pending_self(monkeypatch))[0]
    assert td["priority"] == 5, td
    assert td["memory_boost"] == 1.0, td
    assert td["type"] == "engine_bundle", td
    assert td["suggested_payloads"] == [
        "id=1 UNION ALL SELECT password FROM users WHERE id=2"], td
    assert "lesson_fp_hint" not in td and "verdict" not in td, td


# ---------------------------------------------------------------------------
# 写端接线守卫（2026-10-18）：A4.4 两个终态分支（本地规则确认 / 粗筛误报候选）
# 必须各含一次 lesson_record 调用。摘掉任一接线（回归死代码病）本测试红。
import ast as _ast
import pathlib as _pl

_PV_SRC = _pl.Path(pv.__file__).read_text(encoding="utf-8")


def _lesson_record_calls_in_a44_branches() -> list[tuple[str, int]]:
    """返回 [(reason_literal, lineno), ...]，只在 A4.4 for 循环体内找。"""
    tree = _ast.parse(_PV_SRC)
    hits: list[tuple[str, int]] = []
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.For) or "prescreen_local" not in _ast.dump(node.iter):
            continue
        for sub in _ast.walk(node):
            if isinstance(sub, _ast.Call):
                fn = sub.func
                name = fn.id if isinstance(fn, _ast.Name) else (fn.attr if isinstance(fn, _ast.Attribute) else "")
                if name in ("lesson_record", "_lesson_record", "_lesson_record_fp"):
                    reason = ""
                    if len(sub.args) >= 3 and isinstance(sub.args[2], _ast.Constant):
                        reason = str(sub.args[2].value)
                    hits.append((reason, sub.lineno))
    return hits


class TestLessonWriteSideWiring:
    """写端接线守卫：phases_verify A4.4 两分支的 lesson_record 必须在位。"""

    def test_confirmed_branch_records_lesson(self):
        hits = _lesson_record_calls_in_a44_branches()
        reasons = {r for r, _ in hits}
        assert "local_rule_confirmed" in reasons, (
            f"A4.4 确认分支缺 lesson_record 接线（reason=local_rule_confirmed），命中: {hits}")

    def test_fp_branch_records_lesson(self):
        hits = _lesson_record_calls_in_a44_branches()
        reasons = {r for r, _ in hits}
        assert "prescreen_fp_candidate" in reasons, (
            f"A4.4 误报分支缺 lesson_record 接线（reason=prescreen_fp_candidate），命中: {hits}")