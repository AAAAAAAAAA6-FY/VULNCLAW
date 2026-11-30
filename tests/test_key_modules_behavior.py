# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""P1-4（audit-test ②-2）：KEY_MODULES 四模块行为级测试补齐。

audit 口径（scripts/test_coverage_audit.py G-02）：测试文件真 import vulnclaw
包内该模块，且测试函数体内有断言。此前 rate_limiter / dedupe / cost_router /
adaptive_concurrency 四个 KEY_MODULES 在 tests/ 中 behavior=0（只 import 不使用）。

每模块 ≥2 个真实行为用例：真实实例 + 公开方法 + 断言状态迁移/返回值，零网络外连。
asyncio 场景统一用 run() 包单个 scenario 协程（同一事件循环内完成多步状态迁移，
规避跨 loop 复用 asyncio.Lock 的坑），口径与 tests/test_target_capacity_probe.py
的 run() 助手一致。
"""

import asyncio
import time

import pytest

from vulnclaw.ai.cost_router import (
    PRESCREEN_SITE,
    VerifyBudgetGate,
    pre_screen_candidates,
)
from vulnclaw.ai.orchestration.rate_limiter import AdaptiveRateLimiter
from vulnclaw.config.settings import settings
from vulnclaw.core.adaptive_concurrency import AdaptiveConcurrency
from vulnclaw.core.dedupe import (
    deterministic_dedupe,
    findings_fingerprint,
    merge_llm_verdict,
)


def run(coro):
    """与 test_target_capacity_probe 同款：同步驱动单个 async 场景。"""
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# 1. rate_limiter.AdaptiveRateLimiter
# ---------------------------------------------------------------------------


class TestRateLimiterBehavior:
    def test_set_qps_then_acquire_throttles_avg_gap(self):
        """set_qps(8) 后 acquire 严格节流：平均真实发送间隔 ≥ 0.9/qps。

        口径复用 tests/test_target_capacity_probe.py::TestSetQps：acquire 返回值
        是本次睡眠量，真实发送时刻 = 调用时刻 + 睡眠量；sleep 超调只会拉长间隔，
        因此 avg_gap 是稳定下界（逐区间断言是抖动 flake，2026-11-17 已废弃）。
        """

        async def scenario():
            rl = AdaptiveRateLimiter(initial_qps=3)
            await rl.set_qps(8)
            assert rl.current_qps == 8
            assert rl._model_qps["glm-4-flash"] == 8
            stamps, waits = [], []
            for _ in range(3):
                stamps.append(time.monotonic())
                waits.append(await rl.acquire("glm-4-flash"))
            return stamps, waits

        stamps, waits = run(scenario())
        assert waits[0] == 0  # 首许可不等待（history 为空）
        sent = [s + w for s, w in zip(stamps, waits)]
        gaps = [b - a for a, b in zip(sent, sent[1:])]
        need = 1.0 / 8
        avg_gap = sum(gaps) / len(gaps)
        assert avg_gap >= need * 0.9, (
            f"qps=8 未按节流（平均发送间隔 {avg_gap:.4f}s < {need * 0.9:.4f}s）: {gaps}"
        )

    def test_record_failure_500_downgrades_qps_and_cooldowns(self):
        """record_failure(500) 真实状态迁移：QPS ×0.7 降档 + 进入冷却不可用。"""

        async def scenario():
            rl = AdaptiveRateLimiter(initial_qps=3)
            await rl.set_qps(8)
            await rl.record_failure(
                "glm-4-flash", status_code=500, error_msg="Internal Server Error"
            )
            stats = await rl.get_stats()
            return rl, stats

        rl, stats = run(scenario())
        downgraded = max(rl._min_qps, 8 * 0.7)
        assert rl._model_qps["glm-4-flash"] == pytest.approx(downgraded)
        assert rl.current_qps == pytest.approx(downgraded)
        assert rl.get_wait_time("glm-4-flash") > 0  # 冷却未结束
        assert rl.is_available("glm-4-flash") is False
        assert stats["current_qps"] == pytest.approx(downgraded)


# ---------------------------------------------------------------------------
# 2. core.dedupe（真实去重键 = findings_fingerprint："url|method|type|param"）
# ---------------------------------------------------------------------------


def _finding(**over):
    d = {
        "url": "http://t.example.com/a.php?id=1",
        "type": "SQL Injection",
        "parameter": "id",
        "method": "GET",
        "severity": "High",
        "verdict": "likely",
        "confidence": "high",
        "evidence": "error-based union proof",
    }
    d.update(over)
    return d


class TestDedupeBehavior:
    def test_same_finding_reenqueued_is_deduped(self):
        """同任务二次入队（同指纹）被去重：kept=1，强者保留。"""
        first = _finding(severity="High")
        requeue = _finding(severity="Critical", evidence="stronger proof")
        # 真实去重键命中：同 url+method+type+param → 同指纹
        assert findings_fingerprint(first) == findings_fingerprint(requeue)
        kept, ambiguous = deterministic_dedupe([first, requeue])
        assert len(kept) == 1
        assert ambiguous == []
        assert kept[0]["severity"] == "Critical"  # 合并保留强度最高者

    def test_diff_param_not_merged_then_llm_verdict_drops(self):
        """不同参数不合并但进 ambiguous 组；LLM 裁决 True 后按真实键丢弃。"""
        a = _finding(parameter="id")
        b = _finding(parameter="name")
        kept, ambiguous = deterministic_dedupe([a, b])
        assert len(kept) == 2
        assert len(ambiguous) == 1
        assert ambiguous[0]["count"] == 2
        g = ambiguous[0]
        # merge_llm_verdict 的丢弃键 = location|type|param（与源码键格式一致）
        drop_key = f"{g['location']}|{g['type']}|name"
        out = merge_llm_verdict(kept, ambiguous, {drop_key: True})
        assert [f["parameter"] for f in out] == ["id"]
        # 未裁决（空 decisions）的疑似组全部保留（宁多报不漏报）
        untouched = merge_llm_verdict(kept, ambiguous, {})
        assert [f["parameter"] for f in untouched] == ["id", "name"]


# ---------------------------------------------------------------------------
# 3. ai.cost_router（预算门 + 档位路由分支）
# ---------------------------------------------------------------------------


class _FakeOrch:
    """最小 orchestrator 替身：路由开启时不应被调用。"""

    def __init__(self):
        self.calls = 0

    async def _ask_ai(self, prompt, **kwargs):
        self.calls += 1
        raise AssertionError("model_tier_routing=True 时不允许回退 orch._ask_ai")


class _TierClient:
    """档位客户端替身：记录 ask() 关键字实参并返回固定 JSON。"""

    def __init__(self, raw):
        self.raw = raw
        self.calls = []

    async def ask(self, prompt, **kwargs):
        self.calls.append(kwargs)
        return self.raw


class TestCostRouterBehavior:
    def test_pre_screen_routes_to_tier_client_when_enabled(self, monkeypatch):
        """成本路由分支：model_tier_routing=True → 档位直调，不走 orch._ask_ai。"""
        monkeypatch.setattr(settings, "model_tier_routing", True)

        client = _TierClient('{"false_positives": [1]}')

        async def fake_get_tier_client(tier):
            assert tier == "cheap"  # 粗筛默认走便宜档
            return client, "provider", "cheap-model"

        monkeypatch.setattr(
            "vulnclaw.ai.orchestration.provider_balancer.get_tier_client",
            fake_get_tier_client,
        )
        cands = [
            {"type": "sqli", "url": "http://t/p", "parameter": "q", "evidence": f"err {i}"}
            for i in range(3)
        ]
        orch = _FakeOrch()
        fp_ids, calls = run(pre_screen_candidates(orch, cands, batch_size=10))
        assert calls == 1
        assert fp_ids == {id(cands[1])}  # 真实解析档位模型输出并标记误报
        assert orch.calls == 0  # 未回退原路径
        assert client.calls, "档位客户端必须被真实调用"
        assert client.calls[0].get("usage_site") == PRESCREEN_SITE  # 成本量化标签
        assert client.calls[0].get("wrap_data") is True

    def test_budget_gate_blocks_verify_after_exhaustion(self):
        """预算门：预算耗尽后 allow() 关闭，超预算 consume 返回 False。"""
        gate = VerifyBudgetGate(2)
        assert gate.allow() is True
        assert gate.consume() is True  # 第 1 次 verify 调用放行
        assert gate.allow() is True
        assert gate.consume() is True  # 第 2 次（预算内最后一次）放行
        assert gate.allow() is False  # 超门 → 剩余候选降级本地验证（0 LLM 成本）
        assert gate.consume() is False
        assert gate.stats() == {"used": 3, "max": 2}

    def test_budget_gate_batch_consume_counts(self):
        """批量 consume 的计数语义：批量超卖同样判超门。"""
        gate = VerifyBudgetGate(3)
        assert gate.consume(2) is True  # used=2 ≤ 3
        assert gate.consume(2) is False  # used=4 > 3
        assert gate.allow() is False
        assert gate.stats() == {"used": 4, "max": 3}


# ---------------------------------------------------------------------------
# 4. core.adaptive_concurrency.AdaptiveConcurrency（档位随负载升降）
# ---------------------------------------------------------------------------


class TestAdaptiveConcurrencyBehavior:
    def test_adjust_rises_on_fast_healthy_metrics_and_caps(self):
        """健康指标（avg_rt<1s 且 err<5%）升档；到 max_val 封顶。"""

        async def scenario():
            ac = AdaptiveConcurrency(initial=3, min_val=1, max_val=20)
            first = await ac.adjust({"avg_rt": 0.4, "error_rate": 0.0})
            capped_ac = AdaptiveConcurrency(initial=20, min_val=1, max_val=20)
            capped = await capped_ac.adjust({"avg_rt": 0.2, "error_rate": 0.0})
            return ac, first, capped_ac, capped

        ac, first, capped_ac, capped = run(scenario())
        assert first == 4  # 3 → 4
        assert ac.get_current() == 4
        assert ac.current == 4
        assert capped == 20  # 已在 max_val，不再上升

    def test_adjust_drops_on_slow_and_half_timeout_then_recovers(self):
        """慢响应降 1 档；≥50% 错误率直接落 min 地板；恢复后可再升。"""

        async def scenario():
            ac = AdaptiveConcurrency(initial=5, min_val=1, max_val=20)
            slow = await ac.adjust({"avg_rt": 6.0, "error_rate": 0.0})  # avg_rt>5s → -1
            floor = await ac.adjust({"avg_rt": 0.5, "error_rate": 0.6})  # ≥50% → min
            recovered = await ac.adjust({"avg_rt": 0.3, "error_rate": 0.0})  # 健康 → +1
            return ac.get_current(), slow, floor, recovered

        current, slow, floor, recovered = run(scenario())
        assert slow == 4
        assert floor == 1  # 地板 min_val=1
        assert recovered == 2
        assert current == 2

