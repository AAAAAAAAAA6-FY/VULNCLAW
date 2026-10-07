# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SP23 A4.4: 任务分层模型路由 单元测试。

覆盖：开关关闭回退全量池（与 get_client 等价）/ 开关开启 cheap/expensive 落位对应
      模型码子集 / 档位子集内故障路由仍生效 / 未配置 tier 字段零报错回退 /
      cost_router 粗筛接线（开关关闭走原路径、开启走 cheap 档、异常回退）。
零外网依赖：直接构造 ProviderBalancer 并注入 fake client，不真调 API。
"""
import pytest

from vulnclaw.ai.cost_router import PRESCREEN_SITE, pre_screen_candidates
from vulnclaw.ai.v100.provider_balancer import ProviderBalancer, get_tier_client
from vulnclaw.core.settings import settings


class _FakeClient:
    """最小 client 替身：只承载 model 属性，不触网。"""

    def __init__(self, model: str):
        self.model = model


def _make_balancer() -> ProviderBalancer:
    b = ProviderBalancer()
    b._initialized = True
    for cfg in b.providers.values():
        cfg["client"] = _FakeClient(cfg["model"])
        cfg["available"] = True
    return b


def _canonical_aliases(b):
    """与 balancer 硬编码 provider 模型一致的别名表（保证测试与运行环境解耦）。"""
    return {
        "1": b.providers["zhipu"]["model"],
        "2": b.providers["aliyun"]["model"],
        # 2026-09-27：硅基流动已下线（余额耗尽 402），expensive 档位改由 aliyun 承接
        "4": b.providers["aliyun"]["model"],
        "5": "glm-4.7",
    }


def _enable_tier(monkeypatch, b):
    monkeypatch.setattr(settings, "model_tier_routing", True)
    monkeypatch.setattr(settings, "ai_model_aliases", _canonical_aliases(b))
    return b


@pytest.mark.asyncio
async def test_off_switch_returns_same_pool_as_get_client(monkeypatch):
    monkeypatch.setattr(settings, "model_tier_routing", False)
    b = _make_balancer()
    _c, provider, _m = await b.get_client_for_tier("cheap")
    assert provider in b.get_all_providers()
    # 开关关闭时与 get_client 等价：即使 cheap 子集全挂，仍可命中 expensive-only 供应商
    for _ in range(3):
        await b.record_result("zhipu", False)
        await b.record_result("aliyun", False)
    _c, provider, _m = await b.get_client_for_tier("cheap")
    assert provider in b.get_all_providers()


@pytest.mark.asyncio
async def test_on_switch_lands_on_model_code_subsets(monkeypatch):
    b = _enable_tier(monkeypatch, _make_balancer())
    _c, p1, m1 = await b.get_client_for_tier("cheap")
    assert p1 in ("zhipu", "aliyun")
    assert m1 in ("glm-4-flash", "qwen-plus-2025-07-28")
    _c, p2, m2 = await b.get_client_for_tier("expensive")
    assert p2 == "aliyun"
    assert m2 == b.providers["aliyun"]["model"]


@pytest.mark.asyncio
async def test_failover_within_tier_subset(monkeypatch):
    b = _enable_tier(monkeypatch, _make_balancer())
    # cheap 子集内：zhipu 连续失败 3 次进入冷却 → 自动切到同子集 aliyun
    for _ in range(3):
        await b.record_result("zhipu", False)
    _c, p, _m = await b.get_client_for_tier("cheap")
    assert p == "aliyun"
    assert b.providers["zhipu"]["available"] is False
    # expensive 子集不受 cheap 故障影响
    _c, p2, _m = await b.get_client_for_tier("expensive")
    assert p2 == "aliyun"


@pytest.mark.asyncio
async def test_vendor_health_shared_across_expanded_entries(monkeypatch):
    """vendor 进冷却后，同 vendor 的 `<provider>::<model>` 兄弟条目必须**一起**不可用。

    2026-10-05：`_expand_enabled_models` 新增的条目与基条目**共用同一端点与账户配额**
    （实测 429 是账户级的"余额不足或无可用资源包"，影响该 vendor 全部模型）。
    若不共享健康状态，vendor 故障后兄弟条目照样把流量打进刚失败的供应商 ——
    对 expensive 档（verify / planning）尤其致命。

    本守卫固化"vendor 级连坐"，**两个方向都查**（基 → 兄弟、兄弟 → 基）。
    """
    b = _enable_tier(monkeypatch, _make_balancer())
    sibs = {k: c["_base_provider"] for k, c in b.providers.items()
            if c.get("_base_provider")}
    if not sibs:
        pytest.skip("当前配置没有扩展出的兄弟条目（AI_MODELS 的模型都已有基条目）")
    sib = next(k for k, base in sibs.items() if base == "zhipu")

    # 方向一：基条目失败 → 兄弟条目一起冷却
    for _ in range(3):
        await b.record_result("zhipu", False)
    assert b.providers["zhipu"]["available"] is False
    assert b.providers[sib]["available"] is False, "vendor 冷却未连坐到兄弟条目"
    assert b.providers[sib]["cooldown_until"] > 0, "兄弟条目没有继承冷却截止时间"

    # 方向二：兄弟条目失败 → 基条目（及同 vendor 其他条目）一起冷却
    b2 = _enable_tier(monkeypatch, _make_balancer())
    for _ in range(3):
        await b2.record_result(sib, False)
    assert b2.providers[sib]["available"] is False
    assert b2.providers["zhipu"]["available"] is False, "兄弟条目失败未连坐到基条目"

    # ============ 2026-10-07（T2-5）：补「真会切走」断言 ============
    # ⚠️ 本测试原先**只断言状态标记**（available / cooldown_until），
    #   **从不调用 `get_client_for_tier`** ⇒ 子代理三重验证发现：
    #   把 `get_client_for_tier` 冻成"永远返回已冷却的 zhipu"，
    #   **上面三条断言依然全绿** ⇒ 守卫"看着在查路由、其实没查"。
    # ⇒ 补：造一个「可达厂商 > 1」的前提，然后断言**路由真的切到别的厂商**。
    b3 = _enable_tier(monkeypatch, _make_balancer())
    keys3 = b3._providers_for_codes(b3._tier_codes("cheap"))
    vendors3 = {k.split("::")[0] for k in keys3}
    if len(vendors3) < 2:
        # 单厂商配置下无法验证跨厂商切换 ⇒ 明确 skip 而不是静默通过
        pytest.skip(
            f"cheap 档只有单一厂商可达（{sorted(vendors3)}）"
            " ⇒ 无法验证'切走'（本机 .env 只配了 zhipu 时属预期）"
        )
    # 先确认切换前确实落在某个厂商
    _c0, p0, _m0 = await b3.get_client_for_tier("cheap")
    assert p0, "切换前就拿不到 provider_key ⇒ 前提失效"
    # 把 cheap 档**所有**候选都打下 ⇒ 应当切到别的厂商（或明确回退告警）
    for k in keys3:
        for _ in range(3):
            await b3.record_result(k, False)
    _c1, p1, _m1 = await b3.get_client_for_tier("cheap")
    # 全冷却 ⇒ 允许回退全量池，但**必须换厂商**（否则路由被冻死）
    assert p1.split("::")[0] != p0.split("::")[0], (
        f"cheap 档全部候选已冷却，路由却仍返回同一厂商 {p0!r}"
        " ⇒ 路由被冻死（守卫只查标记不查切走 ⇒ 查不出来）"
    )


@pytest.mark.asyncio
async def test_unconfigured_tier_fields_default_fallback(monkeypatch):
    monkeypatch.delattr(settings, "model_tier_routing", raising=False)
    monkeypatch.delattr(settings, "tier_cheap_codes", raising=False)
    monkeypatch.delattr(settings, "tier_expensive_codes", raising=False)
    b = _make_balancer()
    _c, p, _m = await b.get_client_for_tier("cheap")
    assert p in b.get_all_providers()
    _c, p2, _m = await b.get_client_for_tier("expensive")
    assert p2 in b.get_all_providers()


@pytest.mark.asyncio
async def test_empty_tier_subset_falls_back_to_full_pool(monkeypatch):
    b = _enable_tier(monkeypatch, _make_balancer())
    monkeypatch.setattr(settings, "tier_cheap_codes", ["99", "98"])
    _c, p, _m = await b.get_client_for_tier("cheap")
    assert p in b.get_all_providers()  # 无匹配 → 回退全量池，不报错


@pytest.mark.asyncio
async def test_unknown_tier_falls_back(monkeypatch):
    b = _enable_tier(monkeypatch, _make_balancer())
    _c, p, _m = await b.get_client_for_tier("ultra")
    assert p in b.get_all_providers()


@pytest.mark.asyncio
async def test_get_tier_client_module_helper(monkeypatch):
    import vulnclaw.ai.v100.provider_balancer as pb

    b = _enable_tier(monkeypatch, _make_balancer())
    monkeypatch.setattr(pb, "_balancer", b)
    _c, p, _m = await get_tier_client("cheap")
    assert p in ("zhipu", "aliyun")
    _c, p2, _m = await get_tier_client("expensive")
    assert p2 == "aliyun"


@pytest.mark.asyncio
async def test_prescreen_off_switch_uses_original_path(monkeypatch):
    monkeypatch.setattr(settings, "model_tier_routing", False)
    seen = {}

    class _FakeOrch:
        async def _ask_ai(self, prompt, system="", temperature=0.1, max_tokens=2048,
                          compress=False, use_cache=False, task_type="default", usage_site=""):
            seen["task_type"] = task_type
            seen["usage_site"] = usage_site
            return '{"false_positives": []}'

    cands = [{"type": "sqli", "url": "http://t/p", "parameter": "q", "evidence": "e"}]
    fp_ids, calls = await pre_screen_candidates(_FakeOrch(), cands, batch_size=10)
    assert calls == 1
    assert seen.get("task_type") == "filter"
    assert seen.get("usage_site") == PRESCREEN_SITE
    assert fp_ids == set()


@pytest.mark.asyncio
async def test_prescreen_uses_cheap_tier_when_enabled(monkeypatch):
    import vulnclaw.ai.v100.provider_balancer as pb

    monkeypatch.setattr(settings, "model_tier_routing", True)
    captured = {}
    called = {"client_ask": 0, "orch": 0}

    class _FakeClient:
        async def ask(self, prompt, **kwargs):
            called["client_ask"] += 1
            return '{"false_positives": [0]}'

    fake_client = _FakeClient()

    async def _tier_client(tier):
        captured["tier"] = tier
        return fake_client, "zhipu", "glm-4-flash"

    monkeypatch.setattr(pb, "get_tier_client", _tier_client)

    class _FakeOrch:
        async def _ask_ai(self, *args, **kwargs):
            called["orch"] += 1
            return '{"false_positives": []}'

    cands = [{"type": "sqli", "url": "http://t/p", "parameter": "q", "evidence": "e"}]
    fp_ids, calls = await pre_screen_candidates(_FakeOrch(), cands, batch_size=10)
    assert calls == 1
    assert captured["tier"] == "cheap"
    assert called["client_ask"] == 1
    assert called["orch"] == 0  # 档位直调成功，未走 orch._ask_ai
    assert fp_ids == {id(cands[0])}


@pytest.mark.asyncio
async def test_prescreen_tier_failure_falls_back_to_orch(monkeypatch):
    import vulnclaw.ai.v100.provider_balancer as pb

    monkeypatch.setattr(settings, "model_tier_routing", True)

    async def _boom(tier):
        raise RuntimeError("tier client down")

    monkeypatch.setattr(pb, "get_tier_client", _boom)
    seen = {}

    class _FakeOrch:
        async def _ask_ai(self, prompt, system="", temperature=0.1, max_tokens=2048,
                          compress=False, use_cache=False, task_type="default", usage_site=""):
            seen["task_type"] = task_type
            seen["usage_site"] = usage_site
            return '{"false_positives": []}'

    cands = [{"type": "sqli", "url": "http://t/p", "parameter": "q", "evidence": "e"}]
    fp_ids, calls = await pre_screen_candidates(_FakeOrch(), cands, batch_size=10)
    assert calls == 1
    assert seen.get("task_type") == "filter"
    assert seen.get("usage_site") == PRESCREEN_SITE
    assert fp_ids == set()
