# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""A4.4: 任务分层成本路由 单元测试。

覆盖：粗筛标记明显误报 / 解析失败放行 / 调用异常中断；
      VerifyBudgetGate 预算门 consume/allow 语义；usage_site 标签传递。
"""
import pytest

from vulnclaw.ai.cost_router import PRESCREEN_SITE, VerifyBudgetGate, pre_screen_candidates
from vulnclaw.config.settings import settings


class _FakeOrch:
    """最小 orchestrator 替身：只实现 _ask_ai（记录 task_type/usage_site）。"""

    def __init__(self, raw=None, exc=None):
        self.raw = raw
        self.exc = exc
        self.calls = 0
        self.kwargs = None

    async def _ask_ai(self, prompt, system="", temperature=0.1, max_tokens=2048,
                      compress=False, use_cache=False, task_type="default",
                      usage_site=""):
        self.calls += 1
        self.kwargs = {"task_type": task_type, "usage_site": usage_site}
        if self.exc:
            raise self.exc
        return self.raw


def _candidates(n=4):
    return [
        {"type": "sqli", "url": "http://t/p", "parameter": "q", "evidence": f"err {i}"}
        for i in range(n)
    ]


@pytest.mark.asyncio
async def test_prescreen_marks_false_positives(monkeypatch):
    # 显式关闭档位路由：本用例验证"原路径"粗筛的 FP 标记 + filter 档台账（SP24 默认开档位路由，故需钉死此场景）
    monkeypatch.setattr(settings, "model_tier_routing", False)
    orch = _FakeOrch(raw='{"false_positives": [0, 2]}')
    cands = _candidates(4)
    fp_ids, calls = await pre_screen_candidates(orch, cands, batch_size=10)
    assert calls == 1
    assert fp_ids == {id(cands[0]), id(cands[2])}
    # 粗筛必须走 filter 档 + 台账标签（A4.4 成本量化依据）
    assert orch.kwargs["task_type"] == "filter"
    assert orch.kwargs["usage_site"] == PRESCREEN_SITE


@pytest.mark.asyncio
async def test_prescreen_parse_fail_releases_all(monkeypatch):
    monkeypatch.setattr(settings, "model_tier_routing", False)
    orch = _FakeOrch(raw="不是 JSON 的垃圾输出")
    cands = _candidates(3)
    fp_ids, calls = await pre_screen_candidates(orch, cands)
    assert calls == 1
    assert fp_ids == set()  # 解析失败 → 全量放行进 verify（宁漏筛勿误杀）


@pytest.mark.asyncio
async def test_prescreen_exception_stops(monkeypatch):
    monkeypatch.setattr(settings, "model_tier_routing", False)
    orch = _FakeOrch(exc=RuntimeError("model down"))
    cands = _candidates(5)
    fp_ids, calls = await pre_screen_candidates(orch, cands, batch_size=2)
    assert calls == 1  # 第一批失败即中断
    assert fp_ids == set()


@pytest.mark.asyncio
async def test_prescreen_batching():
    orch = _FakeOrch(raw='{"false_positives": []}')
    cands = _candidates(5)
    _, calls = await pre_screen_candidates(orch, cands, batch_size=2)
    assert calls == 3  # ceil(5/2)


@pytest.mark.asyncio
async def test_prescreen_empty():
    fp_ids, calls = await pre_screen_candidates(_FakeOrch(), [])
    assert fp_ids == set() and calls == 0


def test_budget_gate_semantics():
    gate = VerifyBudgetGate(2)
    assert gate.allow()
    assert gate.consume()  # 第 1 次调用被允许
    assert gate.allow()
    assert gate.consume()  # 第 2 次（最后一次预算内）调用仍被允许
    assert not gate.allow()  # 第 3 次起一律拒绝
    assert not gate.consume()  # used=3 → 超预算
    assert gate.stats() == {"used": 3, "max": 2}


# ==========================================================================
# 档位路由必须真的能解析到 provider（2026-10-05，铁律 15「声明≠接线」）
#
# 实测缺陷：`ProviderBalancer.providers` 原先是**硬编码**的
#   glm-4-flash / qwen-plus-2025-07-28 / nvidia/nemotron-...:free
# 而档位码经 `AI_MODEL_ALIASES` 解析出 glm-4-flash / qwen3.7-flash / **glm-4.7**
# ⇒ `_providers_for_codes(['4','5'])` **恒为空** ⇒ `get_client_for_tier('expensive')`
# 走"无匹配供应商 → 回退全量池"，而池里没有 glm-4.7
# ⇒ 「验证/计划用大模型」**从未生效**（账本佐证：glm-4.7 仅 6/534 次调用）。
# ==========================================================================
def test_tier_codes_resolve_to_real_providers():
    """每个档位的模型码都必须匹配到 provider 条目（不得静默回退全量池）。"""
    from vulnclaw.ai.orchestration.provider_balancer import ProviderBalancer

    balancer = ProviderBalancer()
    pool_models = sorted(str(c.get("model", "")).strip()
                         for c in balancer.providers.values())
    for tier in ("cheap", "expensive"):
        codes = balancer._tier_codes(tier)
        keys = balancer._providers_for_codes(codes)
        assert keys, (
            f"档位 {tier} 的码 {codes!r} 匹配不到任何 provider "
            f"⇒ get_client_for_tier 会静默回退全量池（档位语义丢失）。"
            f"池中模型: {pool_models}")


def test_every_enabled_model_is_in_provider_pool():
    """`AI_MODELS` 里**每个已启用模型**都必须在 provider 池里有条目。

    这是比上一条更强的断言：它直接在"配置启用"与"路由可见"之间建等式，
    任何一边新增模型而另一边没跟上，立刻红。
    """
    from vulnclaw.ai.orchestration.provider_balancer import ProviderBalancer

    balancer = ProviderBalancer()
    pool_models = {str(c.get("model", "")).strip()
                   for c in balancer.providers.values()}
    aliases = dict(getattr(settings, "ai_model_aliases", None) or {})
    enabled = [str(aliases.get(str(code), str(code)))
               for code in (getattr(settings, "ai_models", None) or [])]
    missing = [m for m in enabled if m and m not in pool_models]
    assert not missing, (
        f"这些已启用模型不在档位路由的 provider 池里（档位路由永远用不到它们）: "
        f"{missing}；池中模型: {sorted(pool_models)}")
