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
    assert entry["hint"]  # 熔断条目必须显式带 hint（审计可读性合同），REASONS 登记只是兜底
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


def test_reasons_registry_covers_degraded_tokens():
    """2026-12-08 收账实战:ai_unavailable_static/global_wall_clock 曾未登记,落拒收桶 __invalid_reason__,台账可读性受损。"""
    from vulnclaw.core.pending_review import REASONS, _INVALID_REASON

    assert "ai_unavailable_static" in REASONS
    assert "global_wall_clock" in REASONS
    assert "ai_unavailable_for_round" in REASONS
    # 生产产出 token 必须在白名单内——拒收桶只应收真正未预期的 token
    assert _INVALID_REASON in REASONS


def test_all_pending_review_call_site_reasons_registered():
    """机械化守卫:src 全部 _pending_review_add 调用点的 reason 字面量必须在 REASONS 登记(2026-12-08 三次实战漏登记后泛化)。"""
    import re as _re
    import pathlib as _pl
    from vulnclaw.core.pending_review import REASONS, _INVALID_REASON

    root = _pl.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
    produced = set()
    for p in root.rglob("*.py"):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        # 只抓 _pending_review_add(...) 调用括号内的 reason —— 其他子系统的 reason 字段不经白名单校验
        for m in _re.finditer(r'_pending_review_add\(([^)]{0,600}?)\)', txt, _re.S):
            for t in _re.finditer(r'reason\s*=\s*"([a-z0-9_]+)"', m.group(1)):
                produced.add(t.group(1))
    missing = sorted(t for t in produced if t not in REASONS and t != _INVALID_REASON)
    assert "chain_executed_unproven" in REASONS  # line.py:463 变量二选一分支,静态正则抓不到,专项锁
    assert not missing, f"未登记的 pending_review reason token: {missing}"





def test_build_entry_direct_call_reasons_registered():

    """R100 泛化:build_entry 直调点(deep_dive/net_ssrf 绕过 _pending_review_add)的 reason 也必须登记。"""

    import re as _re

    import pathlib as _pl

    from vulnclaw.core.pending_review import REASONS, _INVALID_REASON, _DYNAMIC_REASON_PREFIXES



    root = _pl.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"

    produced = set()

    for p in root.rglob("*.py"):

        txt = p.read_text(encoding="utf-8", errors="ignore")

        for m in _re.finditer(r'build_entry\(([^)]{0,600}?)\)', txt, _re.S):

            for t2 in _re.finditer(r'reason\s*=\s*"([a-z0-9_]+)"', m.group(1)):

                produced.add(t2.group(1))

    missing = sorted(t2 for t2 in produced if t2 not in REASONS and t2 != _INVALID_REASON

                    and not any(t2.startswith(pre) for pre in _DYNAMIC_REASON_PREFIXES))

    # 三个历史漏登记 token 专项锁(2026-12-08 直调点实战 222 条拒收桶哑数据)

    assert "oob_unconfirmed" in REASONS

    assert "agent_claim_uncontracted" in REASONS

    assert "agent_feedback" in REASONS

    assert not missing, f"未登记的 build_entry 直调 reason token: {missing}"





def test_dynamic_reason_prefix_resolves():

    """R100:agent_feedback:<kind> 动态前缀必须解析进静态词条,不落拒收桶。"""

    from vulnclaw.core.pending_review import build_entry



    for kind in ("engine_miss", "false_positive", "judge_too_wide", "missing_capability"):

        e = build_entry("gap", "agent_feedback:%s" % kind)

        assert e["reason"] == "agent_feedback", e

    e2 = build_entry("finding", "oob_unconfirmed")

    assert e2["reason"] == "oob_unconfirmed", e2

    e3 = build_entry("finding", "agent_claim_uncontracted")

    assert e3["reason"] == "agent_claim_uncontracted", e3


class TestDifferentialConfirmedIsHardProof:
    """2026-12-08 守卫: differential_confirmed 是 exploit_verify 引擎级差分确认
    标志，final_review_gate 必须把它当实锤证据豁免降级。

    Round104 实证：LFI 差分回显 root:x:0:0（differential_confirmed）被
    降级 Info 进 low_confidence 桶——实锤漏洞被压成低置信是漏判。"""

    def _gate(self, finding):
        from vulnclaw.ai.orchestration.phases.phases_verify import (
            _apply_final_review_gate,
        )
        orch = types.SimpleNamespace(
            findings=[finding],
            _pending_review_add=lambda **kw: None,
        )
        _apply_final_review_gate(orch)
        return finding

    @pytest.mark.parametrize("proof_key", [
        "differential_confirmed",   # exploit_verify 差分确认（Round106）
        "probe_confirmed",          # verification_gateway 主动探测确认（Round107）
        "deser_confirmed",          # 无害 gadget 盲验证实锤（Round107）
    ])
    def test_engine_proof_key_not_downgraded(self, proof_key):
        f = {"type": "LFI(win.ini)", "severity": "Critical",
             "ai_verdict": "待人工复核（引擎证据充分）", "verdict": "suspicious",
             "evidence": "root:x:0:0", proof_key: True}
        out = self._gate(f)
        assert out.get("verdict") != "pending_review", out
        assert out.get("severity") == "Critical", out

    def test_hard_proof_keys_single_source(self):
        # 2026-12-08（Round108）：硬证据键单一权威=core/pending_review.HARD_PROOF_KEYS，
        # gate 豁免与台账落盘共用，防双源漂移。
        from vulnclaw.core.pending_review import HARD_PROOF_KEYS
        for key in ("cross_confirmed", "cross_tool_confirmed", "exploited",
                    "oob_confirmed", "oob_callback", "technical_confirmed",
                    "browser_verified", "differential_confirmed",
                    "probe_confirmed", "deser_confirmed"):
            assert key in HARD_PROOF_KEYS, key
        # 2026-12-08（Round118）：引擎级 *_verified/*_confirmed 实锤键并入后必须全锁——
        # 防后续盘点再漏键族（Round107 漏 *_verified 教训）。
        for key in ("lfi_verified", "ab_verified", "reflection_verified",
                    "time_verified", "context_verified", "digit_skeleton_verified",
                    "upload_verified", "rce_confirmed"):
            assert key in HARD_PROOF_KEYS, key
        # 权威清单交集一致：models._REPRO_SIGNAL_KEYS 与 base._ECHO_VERIFIED_FLAGS 中
        # 的确认型布尔键必须全部登记进 HARD_PROOF_KEYS（oob_callback 类读取侧兼容键除外）。
        from vulnclaw.core.models import _REPRO_SIGNAL_KEYS
        from vulnclaw.engines.base import _ECHO_VERIFIED_FLAGS
        # 非实锤键排除集（Round119 定案, Round120 收窄）：revalidated=chain_verifier_plan
        # vexec 计数器非 finding 布尔（exploit_reproduced 已于 Round120 补写入点激活并入）。
        _not_proof = {"revalidated"}
        for key in (set(_REPRO_SIGNAL_KEYS) | set(_ECHO_VERIFIED_FLAGS)) - _not_proof:
            assert key in HARD_PROOF_KEYS, f"权威清单键未并入 HARD_PROOF_KEYS: {key}"

    def test_build_entry_carries_hard_proof_keys(self):
        # 2026-12-08（Round108）：带实锤的 finding 进 pending_review 台账时，
        # 实锤字段必须随条目落盘（此前 15 对字段映射不含 proof 键=证据蒸发）。
        from vulnclaw.core.pending_review import build_entry, HARD_PROOF_KEYS
        f = {"type": "SQLi", "severity": "High", "url": "http://t/",
             "probe_confirmed": True, "deser_confirmed": True, "cross_confirmed": True}
        entry = build_entry("finding", "low_confidence", f)
        for key in ("probe_confirmed", "deser_confirmed", "cross_confirmed"):
            assert entry.get(key) is True, key
        clean = build_entry("finding", "low_confidence",
                            {"type": "SQLi", "severity": "High", "url": "http://t/"})
        assert not any(k in clean for k in HARD_PROOF_KEYS)

    def test_to_markdown_shows_hard_proof_keys(self):
        # 2026-12-08（Round108 续）：md 渲染面必须展示实锤标记，
        # 否则 jsonl 有键、md 一屏看不到（人工复核半截缺口）。
        from vulnclaw.core.pending_review import build_entry, to_markdown
        e = build_entry("finding", "low_confidence",
                        {"type": "SQLi", "severity": "High", "url": "http://t/",
                         "probe_confirmed": True})
        md = to_markdown([e], target="http://t/")
        assert "引擎实锤标记" in md
        assert "`probe_confirmed`" in md

    def test_control_without_differential_still_downgraded(self):
        f = {"type": "LFI(win.ini)", "severity": "Critical",
             "ai_verdict": "待人工复核（引擎证据充分）", "verdict": "suspicious",
             "evidence": "root:x:0:0"}
        out = self._gate(f)
        assert out.get("verdict") == "pending_review", out


class TestGapMarkdownTitleReadable:
    """Round123: gap 条目 md 标题可读化——裸 gap 无信息量，engine_timeout 需带 engine@param。"""

    def test_engine_timeout_title_has_engine_param(self):
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-1", "kind": "gap", "reason": "engine_timeout", "status": "open",
             "extra": {"engine": "xss", "param": "q", "target": "http://t/search"}}
        md = to_markdown([e])
        assert "引擎超时: xss @ q" in md

    def test_phase_gap_title_fallback_kept(self):
        # Round124 更新口径：phase 类 gap 标题中文化（阶段中断: 中文名（phase名））。
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-2", "kind": "gap", "reason": "global_wall_clock", "status": "open",
             "extra": {"phase": "ai_correlate"}}
        md = to_markdown([e])
        assert "阶段中断: ai_correlate（ai_correlate）" in md

    def test_gap_without_meta_uses_reason_cn(self):
        # Round125：gap 无 engine/phase（如 ai_unavailable_static）标题用 reason_cn。
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-4", "kind": "gap", "reason": "ai_unavailable_static", "status": "open",
             "reason_cn": "LLM 连续失败，verify 已降级为静态判定（fail_streak 达限）"}
        md = to_markdown([e])
        assert "[RV-4] LLM 连续失败" in md
    def test_finding_title_unchanged(self):
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-3", "kind": "finding", "reason": "low_confidence", "status": "open",
             "type": "SQLi"}
        md = to_markdown([e])
        assert "[RV-3] SQLi" in md


class TestPhaseGapTitleChinese:
    """Round124: phase 类 gap 标题中文化——裸英文 phase 名无语义，未知 phase 原样保留。"""

    def test_known_phase_title_chinese(self):
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-1", "kind": "gap", "reason": "phase_timeout", "status": "open",
             "extra": {"phase": "extras", "budget_s": 900}}
        md = to_markdown([e])
        assert "阶段中断: 附加探测（extras）" in md

    def test_unknown_phase_kept_verbatim(self):
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-2", "kind": "gap", "reason": "phase_timeout", "status": "open",
             "extra": {"phase": "brand_new_phase", "budget_s": 100}}
        md = to_markdown([e])
        assert "brand_new_phase" in md

    def test_engine_timeout_still_wins(self):
        from vulnclaw.core.pending_review import to_markdown
        e = {"review_id": "RV-3", "kind": "gap", "reason": "engine_timeout", "status": "open",
             "extra": {"engine": "xss", "param": "q"}}
        md = to_markdown([e])
        assert "引擎超时: xss @ q" in md