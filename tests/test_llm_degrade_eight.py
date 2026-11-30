# -*- coding: utf-8 -*-
"""P0-3: LLM 全熔断八条退化路径 —— 第 1/6/8 条落地验收。

对应 docs/design/INTERNAL_AGENT_NECESSITY_AND_REA_PARITY.md:414-423（§6.2 八条清单）：
  第1条 入口健康快检 —— is_lm_healthy / LMUnavailableError / ask 入口闸门；
  第6条 not_executed 分因计数 —— 第四因 skipped_lm_unavailable；
  第8条 回归基线排除 —— degradation.regression_baseline_exclude（报告层可见）。
"""
import time

import pytest

from vulnclaw.ai.core import (
    LMUnavailableError,
    LLMClient,
    is_lm_healthy,
)
from vulnclaw.core.coverage import (
    CoverageLedger,
    NOT_EXECUTED_SKIP_LM,
)


@pytest.fixture(autouse=True)
def _isolate_llm_shared_state(monkeypatch):
    """隔离进程级共享状态（沿用 test_llm_cache / test_core_imports 的口径）。

    用例内部需要定制熔断器时，自行 monkeypatch
    `vulnclaw.ai.provider_failover._failover`（monkeypatch 自动还原，不外泄）。
    """
    try:
        from vulnclaw.ai.provider_failover import get_provider_failover
        for cb in get_provider_failover()._breakers.values():
            cb._state = "CLOSED"
            cb._failures = 0
            cb._last_fail_time = None
    except Exception:  # noqa: BLE001 - 隔离失败不阻断用例本身
        pass
    monkeypatch.setattr(LLMClient, "_blocked_models", set())
    monkeypatch.setattr(LLMClient, "_last_rate_limit_time", 0)
    yield


async def _open_breaker(cb):
    """把熔断器打到 OPEN（连续失败 3 次，与 provider_failover 默认阈值一致）。"""
    for _ in range(3):
        await cb.on_failure()
    assert cb.state == "OPEN"


class TestIsLmHealthy:
    """第1条: 入口健康快检三态（健康 / 全线熔断 / 限流冷却），各一。"""

    @staticmethod
    def _fresh_fo(monkeypatch):
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=["zhipu"])
        monkeypatch.setattr("vulnclaw.ai.provider_failover._failover", fo)
        return fo

    def test_state_healthy_when_no_breaker_open(self, monkeypatch):
        """三态之一：无任何熔断 ⇒ 健康。"""
        fo = self._fresh_fo(monkeypatch)
        assert is_lm_healthy(["glm-4-flash"]) is True
        assert fo.breaker_for("zhipu").state == "CLOSED"

    @pytest.mark.asyncio
    async def test_state_unhealthy_when_all_breakers_open(self, monkeypatch):
        """三态之二：候选池唯一熔断分组 OPEN ⇒ 不健康（触发条件 2 全线熔断）。"""
        fo = self._fresh_fo(monkeypatch)
        await _open_breaker(fo.breaker_for("zhipu"))
        assert is_lm_healthy(["glm-4-flash"]) is False

    def test_state_unhealthy_within_rate_limit_cooldown(self, monkeypatch):
        """三态之三：breaker 全关但处于全局限流冷却 ⇒ 不健康（只比时间戳，不触网）。"""
        self._fresh_fo(monkeypatch)
        # 前置验证：breaker 全 CLOSED 时确实走到"短路返回 True"那条路径
        assert is_lm_healthy(["glm-4-flash"]) is True
        monkeypatch.setattr(LLMClient, "_last_rate_limit_time", time.time())
        monkeypatch.setattr(LLMClient, "_rate_limit_cooldown", 60)
        assert (
            is_lm_healthy(["glm-4-flash"]) is False
        ), "全局限流冷却期内快检不得放行"

    def test_half_open_breaker_stays_healthy_for_recovery(self, monkeypatch):
        """HALF_OPEN（冷却到期试探态）必须判**健康**。

        试探调用由 ask 循环发起、成功才回 CLOSED；快检若拦住 HALF_OPEN，
        没有任何调用能触发 on_success ⇒ 熔断器永久钉死在试探态（恢复死锁）。
        """
        fo = self._fresh_fo(monkeypatch)
        cb = fo.breaker_for("zhipu")
        cb._state = "OPEN"
        cb._last_fail_time = time.time() - (cb.timeout_seconds + 10)
        assert cb.state == "HALF_OPEN"
        assert (
            is_lm_healthy(["glm-4-flash"]) is True
        ), "拦住 HALF_OPEN 会切断熔断恢复路径（无调用即无 on_success）"

    @pytest.mark.asyncio
    async def test_fast_check_makes_zero_network_calls(self, monkeypatch):
        """第1条硬约束：快检只读内存状态——网络会话 mock 计数必须为 0。

        健康与不健康两条路径都要走：任何一条触网都是缺陷。
        """
        fo = self._fresh_fo(monkeypatch)
        hits = {"session": 0}

        async def _no_session(*args, **kwargs):
            hits["session"] += 1
            raise AssertionError("健康快检不得创建网络会话")

        monkeypatch.setattr(LLMClient, "_get_session", _no_session)
        assert is_lm_healthy(["glm-4-flash"]) is True
        await _open_breaker(fo.breaker_for("zhipu"))
        assert is_lm_healthy(["glm-4-flash"]) is False
        assert hits["session"] == 0, "快检触发了网络会话创建"


class TestAskEntryGate:
    """第1条: ask() 入口快检闸门——全线熔断时零调用、零记账、快失败。"""

    @pytest.mark.asyncio
    async def test_ask_fast_fails_with_lm_unavailable(self, monkeypatch):
        """全线熔断 ⇒ 入口直接抛 LMUnavailableError；模型循环一次都不进。"""
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=["zhipu"])
        monkeypatch.setattr("vulnclaw.ai.provider_failover._failover", fo)
        await _open_breaker(fo.breaker_for("zhipu"))
        monkeypatch.setattr(LLMClient, "_blocked_models", set())
        c = LLMClient(provider="zhipu", api_key="k", models=["glm-4-flash"],
                      api_base="http://x")
        calls = {"n": 0}

        async def _must_not_call(*args, **kwargs):
            calls["n"] += 1
            return "SHOULD_NOT_BE_CALLED"

        monkeypatch.setattr(c, "_call_model_once", _must_not_call)
        with pytest.raises(LMUnavailableError):
            await c.ask("hi", use_cache=False)
        assert calls["n"] == 0, "快检拦截后模型调用层仍被触碰"
        assert fo.breaker_for("zhipu").failures == 3, "入口快检不得改写熔断记账"

    @pytest.mark.asyncio
    async def test_healthy_path_still_reaches_model_loop(self, monkeypatch):
        """回归守卫：无熔断时 ask() 行为不变（闸门不得误杀健康链路）。"""
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=["zhipu"])
        monkeypatch.setattr("vulnclaw.ai.provider_failover._failover", fo)
        monkeypatch.setattr(LLMClient, "_blocked_models", set())
        c = LLMClient(provider="zhipu", api_key="k", models=["glm-4-flash"],
                      api_base="http://x")

        async def _ok(model, prompt, system, temperature, max_tokens, usage_site=None):
            return "FINE"

        monkeypatch.setattr(c, "_call_model_once", _ok)
        out = await c.ask("hi", use_cache=False)
        assert out == "FINE"

    def test_lm_unavailable_error_is_runtime_error(self):
        """兼容契约：既有调用方按 RuntimeError 捕获的路径不破坏。"""
        assert issubclass(LMUnavailableError, RuntimeError)


class TestNotExecutedFourthBucket:
    """第6条: not_executed 分因计数——快检拦下独立成第四因。"""

    def test_skipped_lm_unavailable_is_fourth_bucket(self):
        """skipped_lm_unavailable 与 ai_unavailable / guard_rejected 三向不混计。"""
        l = CoverageLedger(target="http://t.example.com")  # noqa: E741 - 沿用既有变量名
        l.record_not_executed("http://t.example.com", "phase_recon", NOT_EXECUTED_SKIP_LM)
        l.record_not_executed("http://t.example.com", "phase_exploit", NOT_EXECUTED_SKIP_LM)
        l.record_not_executed("http://t.example.com", "engine_x", "breaker_open")
        l.record_not_executed("http://t.example.com", "engine_y", "guard_rejected")
        neb = l.not_executed_by_reason
        assert neb.get("skipped_lm_unavailable") == 2, "第四因计数缺失或混计"
        assert neb.get("ai_unavailable") == 1
        assert neb.get("guard_rejected") == 1
        assert l.skipped_lm_phases == ["phase_recon", "phase_exploit"]
        snap = l.snapshot()
        rows = [r for r in snap["rows"] if r["reason"] == NOT_EXECUTED_SKIP_LM]
        assert rows and all(r["status"] == "skipped" for r in rows)

    def test_snapshot_reports_regression_baseline_exclude(self):
        """第8条: 快检拦下 ⇒ degradation.regression_baseline_exclude 置位（报告层可见）。"""
        l = CoverageLedger(target="http://t.example.com")  # noqa: E741 - 沿用既有变量名
        assert l.snapshot()["degradation"]["regression_baseline_exclude"] is False
        l.record_not_executed("http://t.example.com", "phase_recon", NOT_EXECUTED_SKIP_LM)
        deg = l.snapshot()["degradation"]
        assert deg["regression_baseline_exclude"] is True
        assert deg["skipped_lm_unavailable"] == 1
        assert "phase_recon" in deg["skipped_lm_phases"]
        # 第7条兼容：显式 mark_ai_degraded 的原有语义同样触发排除
        l2 = CoverageLedger()  # noqa: E741 - 沿用既有变量名
        l2.mark_ai_degraded("recon", reason="ai_circuit_open")
        assert l2.snapshot()["degradation"]["regression_baseline_exclude"] is True

    def test_write_json_carries_exclude_flag(self, tmp_path):
        """第7+8条联合: 排除标记随 coverage.json 落盘（回归工具可读文件）。"""
        import json as _json

        l = CoverageLedger(target="t")  # noqa: E741 - 沿用既有变量名
        l.record_not_executed("t", "phase_a", NOT_EXECUTED_SKIP_LM)
        out = l.write(out_path=str(tmp_path / "cov.json"))
        with open(out, encoding="utf-8") as f:
            obj = _json.load(f)
        assert obj["degradation"]["regression_baseline_exclude"] is True
        assert obj["degradation"]["not_executed_by_reason"]["skipped_lm_unavailable"] == 1


class TestDegradedChainEndToEnd:
    """第1→6→8条全链：熔断 ⇒ 快检 False ⇒ 调用方跳过落账 ⇒ 回归排除置位。"""

    @pytest.mark.asyncio
    async def test_breaker_open_to_skipped_ledger_chain(self, monkeypatch):
        """清单第1条的调用方处置（跳过 + 标 skipped_lm_unavailable）落到账本并传导到第8条。"""
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=["zhipu"])
        monkeypatch.setattr("vulnclaw.ai.provider_failover._failover", fo)
        await _open_breaker(fo.breaker_for("zhipu"))
        assert is_lm_healthy(["glm-4-flash"]) is False
        ledger = CoverageLedger(target="http://t.example.com")  # noqa: E741 - 沿用既有变量名
        ledger.record_not_executed("http://t.example.com", "phase_recon", NOT_EXECUTED_SKIP_LM)
        deg = ledger.snapshot()["degradation"]
        assert deg["not_executed_by_reason"]["skipped_lm_unavailable"] == 1
        assert deg["regression_baseline_exclude"] is True


class TestEightChecklistMapping:
    """八条清单（design §6.2）→ 实现符号逐条映射守卫，漂移即红。

    防两类回归：删实现不删清单（映射断言红）；加功能不改清单（同红）。
    """

    @staticmethod
    def _eight_map():
        import inspect

        import vulnclaw.ai.core as aicore
        import vulnclaw.core.coverage as covmod

        ask_src = inspect.getsource(aicore.LLMClient.ask)
        gate_src = inspect.getsource(aicore.is_lm_healthy)
        deg_keys = set(
            covmod.CoverageLedger(target="m").snapshot()["degradation"].keys()
        )
        return {
            # 1 入口健康快检：只查 breaker 状态不调模型，失败标 skipped_lm_unavailable
            1: [
                hasattr(aicore, "is_lm_healthy"),
                hasattr(aicore, "LMUnavailableError"),
                "is_lm_healthy(" in ask_src,
                "time.time" in gate_src and "post" not in gate_src,
            ],
            # 2 停止新增模型依赖动作：全线熔断 ⇒ ask 入口拒绝，不进模型循环
            2: ['not is_lm_healthy' in ask_src],
            # 3 需模型生成的任务显式跳过并写明原因：异常文案带第四因指令
            3: [
                covmod.NOT_EXECUTED_SKIP_LM == "skipped_lm_unavailable",
                "skipped_lm_unavailable" in ask_src,
            ],
            # 4 基础扫描/持久化拥有独立资源：引擎确定性记账层独立于 AI 存在
            4: [
                hasattr(covmod.CoverageLedger, "record_run"),
                hasattr(covmod.CoverageLedger, "write"),
            ],
            # 5 覆盖率口径：不止 degraded=true，还有分因与阶段清单
            5: [
                {"not_executed_by_reason", "degraded_phases", "degrade_reasons"}
                <= deg_keys,
            ],
            # 6 not_executed 分因计数：第四因独立键
            6: [
                hasattr(covmod.CoverageLedger, "record_not_executed"),
                "skipped_lm_unavailable" in deg_keys,
            ],
            # 7 降级状态持久化：degradation 段随 snapshot/write 落盘
            7: [
                {"ai_degraded", "degraded_phases"} <= deg_keys,
                hasattr(covmod.CoverageLedger, "mark_ai_degraded"),
            ],
            # 8 回归基线排除：显式布尔键，报告层经 _degraded_snapshot 全段透传
            8: ['regression_baseline_exclude' in deg_keys],
        }

    def test_every_item_has_live_artifact(self):
        """八条逐条断言；任一条缺映射即列出条号。"""
        mapping = self._eight_map()
        missing = [item for item, checks in mapping.items() if not all(checks)]
        assert not missing, f"八条清单缺实现映射的条目: {missing}"


__all__ = []
