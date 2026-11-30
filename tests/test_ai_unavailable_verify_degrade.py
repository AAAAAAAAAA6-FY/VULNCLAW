"""AI 整体不可用 => verify 整体确定性降级（2026-10-20 P0，R12 空转 36 分钟事故回归）。

背景：R12 全量扫描中 LLM 全程不可用（供应商连续失败进入冷却），
verify 阶段仍对每条 finding 逐条发 AI 请求，每次等满超时再各自降级，
单轮空转 36 分钟，日志里看不到「本轮 AI 整体缺席」这个事实。

本文件锁定 V100Orchestrator._maybe_trip_ai_unavailable_breaker 的判据、
一次性记账、fail-safe 语义，以及「不降级 finding 等级」的硬边界。
"""
import asyncio
import inspect
import sys
import types

import pytest

sys.path.insert(0, "src")

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator


def _stats(items):
    return {
        key: {
            "name": key,
            "available": available,
            "consecutive_failures": 3,
            "cooldown_remaining": remaining,
        }
        for key, available, remaining in items
    }


@pytest.fixture
def fo(monkeypatch):
    holder = {}

    def _install(breakers):
        holder["breakers"] = breakers
        fo_obj = types.SimpleNamespace(get_status=lambda: dict(holder["breakers"]))
        monkeypatch.setattr(
            "vulnclaw.ai.provider_failover._failover", fo_obj, raising=False
        )
        return fo_obj

    return _install


def _make_orch(stats, n_findings=3):
    orch = types.SimpleNamespace(
        balancer=types.SimpleNamespace(get_stats=lambda: dict(stats)),
        findings=[{"id": i} for i in range(n_findings)],
        _pending_review_add=lambda **kw: None,
        rate_limiter=None,
    )
    # 像真实 orchestrator 一样把方法绑到实例上（实例属性优先级最高，测试桩可覆盖）
    orch._maybe_trip_ai_unavailable_breaker = (
        V100Orchestrator._maybe_trip_ai_unavailable_breaker.__get__(orch)
    )
    return orch


def test_method_is_class_attribute():
    assert "_maybe_trip_ai_unavailable_breaker" in V100Orchestrator.__dict__
    assert inspect.isfunction(V100Orchestrator._maybe_trip_ai_unavailable_breaker)


def test_trips_when_all_providers_in_cooldown(fo):
    fo({})
    orch = _make_orch(_stats([("zhipu", False, 42.0), ("aliyun", False, 30.0)]))
    assert orch._maybe_trip_ai_unavailable_breaker() is True
    assert orch._ai_unavailable_degraded is True
    assert orch._llm_degraded() is True


def test_no_trip_when_one_provider_available(fo):
    fo({})
    orch = _make_orch(_stats([("zhipu", False, 42.0), ("aliyun", True, 0)]))
    assert orch._maybe_trip_ai_unavailable_breaker() is False
    assert not hasattr(orch, "_ai_unavailable_degraded")
    assert "_llm_degraded" not in orch.__dict__


def test_no_trip_when_all_down_but_no_cooldown_window(fo):
    fo({})
    orch = _make_orch(_stats([("zhipu", False, 0.0)]))
    assert orch._maybe_trip_ai_unavailable_breaker() is False


def test_no_trip_when_a_model_breaker_is_closed(fo):
    fo({"zhipu": {"state": "CLOSED"}})
    orch = _make_orch(_stats([("zhipu", False, 42.0)]))
    assert orch._maybe_trip_ai_unavailable_breaker() is False


def test_trips_when_every_breaker_is_open(fo):
    fo({"zhipu": {"state": "OPEN"}, "aliyun": {"state": "OPEN"}})
    orch = _make_orch(_stats([("zhipu", False, 42.0)]))
    assert orch._maybe_trip_ai_unavailable_breaker() is True


def test_empty_stats_is_fail_safe(fo):
    fo({"zhipu": {"state": "CLOSED"}})
    orch = _make_orch({})
    assert orch._maybe_trip_ai_unavailable_breaker() is False


def test_missing_attributes_is_fail_safe(fo):
    fo({})
    assert V100Orchestrator._maybe_trip_ai_unavailable_breaker(
        types.SimpleNamespace()
    ) is False


def test_raising_balancer_is_fail_safe(fo):
    fo({})

    def boom():
        raise RuntimeError("balancer down")

    orch = types.SimpleNamespace(
        balancer=types.SimpleNamespace(get_stats=boom), findings=[]
    )
    assert V100Orchestrator._maybe_trip_ai_unavailable_breaker(orch) is False


def test_logs_and_accounts_once(fo, caplog):
    entries = []
    fo({})
    orch = _make_orch(_stats([("zhipu", False, 42.0)]), n_findings=5)
    orch._pending_review_add = lambda **kw: entries.append(kw)

    assert orch._maybe_trip_ai_unavailable_breaker() is True
    assert orch._maybe_trip_ai_unavailable_breaker() is False  # 幂等，不再记一次

    warnings = [r.message for r in caplog.records if r.levelname == "WARNING"]
    assert any("[AI 熔断]" in m for m in warnings), warnings
    hit = [m for m in warnings if "[AI 熔断]" in m][0]
    # 不静默：降级了哪些能力 / 持续多久 / 影响了多少 finding 三件事都在日志里
    assert "_verify_cross" in hit
    assert "s" in hit
    assert "5" in hit

    assert len(entries) == 1
    entry = entries[0]
    assert entry["kind"] == "gap"
    assert entry["reason"] == "ai_unavailable_for_round"
    assert entry["hint"]  # reason 未在 pending_review.REASONS 登记，必须显式带 hint
    extra = entry["extra"]
    assert extra["affected_findings"] == 5
    assert extra["providers_down"] == extra["providers_total"] == 1
    assert extra["cooldown_remaining_s"] == 42
    assert extra["failure_threshold"] == 3
    assert extra["cooldown_seconds"] == 60
    assert extra["degraded_capabilities"]


def test_llm_capabilities_are_short_circuited(fo):
    fo({})
    orch = _make_orch(_stats([("zhipu", False, 42.0)]))
    assert orch._maybe_trip_ai_unavailable_breaker() is True
    # 批量粗判直接跳过（不 consume 预算）
    assert asyncio.run(orch._verify_cross_batch([object()])) is None
    # 其它 verify/report 阶段的 LLM 调用快速失败而不是各等满超时
    with pytest.raises(RuntimeError, match="AI 整体不可用"):
        asyncio.run(orch._ask_ai("prompt"))
    # phases_verify 的降级日志会读 rate_limiter.current_qps，必须已被兜底
    assert orch.rate_limiter is not None
    assert float(orch.rate_limiter.current_qps) >= 0


def test_never_touches_severity_or_verdict():
    src = inspect.getsource(V100Orchestrator._maybe_trip_ai_unavailable_breaker)
    for forbidden in ('"severity"', "'severity'", "_add_finding", "_apply_final_review_gate",
                      '"verdict"', "'verdict'", "_classify_finding_verdict",
                      "settings.ai_mode", "settings.ai_models"):
        assert forbidden not in src, forbidden


def test_call_site_sits_at_verify_stage_entry():
    run_src = inspect.getsource(V100Orchestrator.run)
    assert 'async with self._stage("verify"):' in run_src
    assert "self._maybe_trip_ai_unavailable_breaker()" in run_src
    assert run_src.index("self._maybe_trip_ai_unavailable_breaker()") < run_src.index(
        "_run_phase_timeboxed(\"verify\""
    )
