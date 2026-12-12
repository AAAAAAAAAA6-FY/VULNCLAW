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
from vulnclaw.ai.orchestration.provider_balancer import ProviderBalancer, get_tier_client
from collections import deque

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


def _add_sibling(b: ProviderBalancer, base_key: str, model: str) -> str:
    """为 `base_key` 造一条 `<base_key>::<model>` 兄弟条目（路由语义自备 fixture）。

    2026-10-20（本机 .env 换模后暴露）：本守卫原先**依赖运行环境恰好展开出兄弟条目**。
    而 `_expand_enabled_models`（src/vulnclaw/ai/orchestration/provider_balancer.py:135）
    在 `ProviderBalancer.__init__` 内读 `settings.ai_models` / `ai_model_aliases`，
    **发生在任何 monkeypatch 之前** ⇒ 测试无法事后注入，
    只有 `pytest.skip` 那条假保险兜着 ⇒ `.env` 的 AI_MODELS 一换模型
    （claude-sonnet-5 → glm-4-flash/qwen-plus），`next(...)` 直接 StopIteration，
    守卫从"查 vendor 连坐"退化成"查本机配置"（声明 ≠ 接线的老毛病）。
    ⇒ 兄弟条目由测试自己造，路由语义与本机配置彻底解耦。
    """
    sib_key = f"{base_key}::{model}"
    base = b.providers[base_key]
    b.providers[sib_key] = {
        "name": sib_key,
        "model": model,
        "weight": base.get("weight", 6),
        "qps_limit": base.get("qps_limit", 5),
        "available": True,
        "fail_count": 0,
        "success_count": 0,
        "last_fail": 0,
        "client": _FakeClient(model),
        "current_qps": 0,
        "cooldown_until": 0,
        "consecutive_failures": 0,
        "endpoint": base.get("endpoint", ""),
        "api_key": base.get("api_key", ""),
        "_base_provider": base_key,
    }
    b._history.setdefault(sib_key, deque(maxlen=60))
    return sib_key


def _enable_tier(monkeypatch, b):
    monkeypatch.setattr(settings, "model_tier_routing", True)
    monkeypatch.setattr(settings, "ai_model_aliases", _canonical_aliases(b))
    # 2026-10-18：本测试的隔离前提是"档位码表也自备"——原先只 patch 别名表，
    #   _tier_codes 走 settings 默认 ["4","5"]；.env 引入 TIER_EXPENSIVE_CODES
    #   （随 AI_MODELS 换模型而配）后，默认值被本机配置覆盖 ⇒ expensive 子集
    #   落到本机网关条目而非 aliyun（前提泄漏，不是路由坏了）。
    #   与 _canonical_aliases 同理：码表也是"测试与运行环境解耦"的一部分。
    monkeypatch.setattr(settings, "tier_cheap_codes", ["1", "2"])
    monkeypatch.setattr(settings, "tier_expensive_codes", ["4", "5"])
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
    # 2026-10-20：原先硬编码 `m1 in ("glm-4-flash", "qwen-plus-2025-07-28")`，
    # 一旦基条目模型名或 .env 变动就漂；改为自指断言（档位码子集必须落在所选供应商的模型上）
    assert m1 == b.providers[p1]["model"]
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
    sib = _add_sibling(b, "zhipu", "glm-4.7-sibling-fixture")
    assert b.providers[sib]["_base_provider"] == "zhipu"

    # 方向一：基条目失败 → 兄弟条目一起冷却
    for _ in range(3):
        await b.record_result("zhipu", False)
    assert b.providers["zhipu"]["available"] is False
    assert b.providers[sib]["available"] is False, "vendor 冷却未连坐到兄弟条目"
    assert b.providers[sib]["cooldown_until"] > 0, "兄弟条目没有继承冷却截止时间"

    # 方向二：兄弟条目失败 → 基条目（及同 vendor 其他条目）一起冷却
    b2 = _enable_tier(monkeypatch, _make_balancer())
    sib2 = _add_sibling(b2, "zhipu", "glm-4.7-sibling-fixture")
    assert sib2 == sib, "兄弟条目键必须可复现（同一 base+model）"
    for _ in range(3):
        await b2.record_result(sib2, False)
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
    import vulnclaw.ai.orchestration.provider_balancer as pb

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
    import vulnclaw.ai.orchestration.provider_balancer as pb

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
    import vulnclaw.ai.orchestration.provider_balancer as pb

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

def test_init_clients_skips_undeclared_provider(monkeypatch):
    """值级守卫：只给 AI_MODEL_CONFIGS 声明过的供应商建客户端（2026-11-11）。

    硬编码池里的 aliyun/qwen-plus 在删掉欠费供应商后没有对应 config，却仍被
    init_clients 建成 available=True 的真 client → _select_client 会选它去打
    ai_api_base 返 400「模型不存在」。这条真跑 init_clients，钉住「未声明 ⇒
    client=None / available=False / get_llm_client 从未收到 qwen-plus」——
    防的是只看名字不查值的静态守卫。
    """
    import vulnclaw.ai.orchestration.provider_balancer as pb

    monkeypatch.setattr(settings, "ai_model_configs", {"zhipu": {"models": "[]"}})
    # R141: 部署池也自备——本机 .env 换 deepseek 后 settings.ai_models 展开
    # {deepseek-flash, deepseek-v4-pro}，zhipu 基条目 model=glm-4-flash 不在池内
    # 被 init_clients 的 deployed-pool 过滤跳过（前提泄漏，不是过滤坏了）。
    # 与 _canonical_aliases 同理：部署池与运行环境解耦。
    monkeypatch.setattr(settings, "ai_models", ["glm-4-flash"])
    calls = []

    class _F:
        def __init__(self, model):
            self.model = model

    def _fake_get_llm_client(force_new=False, models=None):
        calls.append(list(models or []))
        return _F((models or ["?"])[0])

    monkeypatch.setattr(pb, "get_llm_client", _fake_get_llm_client)
    b = ProviderBalancer()
    b.init_clients()

    assert b.providers["aliyun"]["client"] is None
    assert b.providers["aliyun"]["available"] is False
    assert b.providers["zhipu"]["client"] is not None
    assert b.providers["zhipu"]["available"] is True
    assert ["qwen-plus"] not in calls, "qwen-plus 仍被建成客户端（空壳没清干净）"

def test_init_clients_skips_declared_but_undeployed_model(monkeypatch):
    """2026-11-16 Patch C: adding an aliyun declaration must NOT revive qwen-plus.

    The hardcoded pool still names qwen-plus (provider_balancer.py:55-68) while the
    single ai_api_base cannot serve it (400 code 1211). Guard the deployed-pool
    filter so a future AI_MODEL_CONFIGS edit cannot silently re-enable it.
    """
    import vulnclaw.ai.orchestration.provider_balancer as pb

    pool = ["glm-4-flash", "glm-5.3-flashx", "glm-5.3-flash"]
    monkeypatch.setattr(settings, "ai_model_configs", {"zhipu": {"models": "[]"}, "aliyun": {"models": "[]"}})
    monkeypatch.setattr(pb, "get_configured_ai_models", lambda: list(pool))
    calls = []

    class _F:
        def __init__(self, model):
            self.model = model

    def _fake_get_llm_client(force_new=False, models=None):
        calls.append(list(models or []))
        return _F((models or ["?"])[0])

    monkeypatch.setattr(pb, "get_llm_client", _fake_get_llm_client)
    b = ProviderBalancer()
    b.init_clients()

    assert b.providers["aliyun"]["client"] is None
    assert b.providers["aliyun"]["available"] is False
    assert ["qwen-plus"] not in calls, "qwen-plus was revived by declaring aliyun"
    assert b.providers["zhipu"]["available"] is True


def test_recommend_primary_model_never_returns_undeployed_model(monkeypatch):
    """2026-11-16 Patch E: recommend_primary_model must use the deployed-pool filter.

    Raw TASK_MODEL_MAPPING still lists qwen-plus as recommended[0] for several
    tasks; returning it handed an unreachable name to orchestrator.py:723.
    """
    import vulnclaw.ai.core as ai_core

    pool = ["glm-4-flash", "glm-5.3-flashx", "glm-5.3-flash"]
    monkeypatch.setattr(ai_core, "get_configured_ai_models", lambda: list(pool))
    monkeypatch.setattr(ai_core.LLMClient, "_blocked_models", set())
    router = ai_core.ModelRouter()
    for task in ("plan", "strategy_decision", "red_blue_judge", "multi_ai_negotiate", "verify", "default"):
        primary = router.recommend_primary_model(task)
        assert primary in pool, f"{task} primary={primary!r} is not in the deployed pool"


def test_init_clients_skips_undeclared_gateway_model(monkeypatch):
    """2026-11-16: a gateway name alone must not exempt an unreachable model.

    _r2_main.log logged 45x HTTP 400 code 1211 for openrouter/z-ai/glm-5.3-flash:
    AI_MODEL_CONFIGS declares no openrouter section and the model is absent from
    AI_MODELS, so _resolve_provider_for_models cannot select a working endpoint.
    """
    import vulnclaw.ai.orchestration.provider_balancer as pb

    monkeypatch.setattr(settings, "ai_model_configs", {"zhipu": {"models": "[]"}})
    monkeypatch.setattr(pb, "get_configured_ai_models", lambda: ["glm-4-flash"])
    calls = []

    class _F:
        def __init__(self, model):
            self.model = model

    def _fake_get_llm_client(force_new=False, models=None):
        calls.append(list(models or []))
        return _F((models or ["?"])[0])

    monkeypatch.setattr(pb, "get_llm_client", _fake_get_llm_client)
    b = ProviderBalancer()
    b.init_clients()

    assert b.providers["openrouter"]["client"] is None
    assert b.providers["openrouter"]["available"] is False
    assert ["z-ai/glm-5.3-flash"] not in calls
    assert b.providers["zhipu"]["available"] is True


def test_gateway_model_in_deployed_pool_is_allowed(monkeypatch):
    """Counter-check: a gateway model that IS deployed must still get a client.

    The filter is about reachability, not about the provider label.
    """
    import vulnclaw.ai.orchestration.provider_balancer as pb

    monkeypatch.setattr(settings, "ai_model_configs", {
        "zhipu": {"models": "[]"},
        "openrouter": {"models": "[]"},
    })
    monkeypatch.setattr(pb, "get_configured_ai_models", lambda: ["z-ai/glm-5.3-flash"])
    class _F:
        def __init__(self, model):
            self.model = model

    monkeypatch.setattr(pb, "get_llm_client", lambda force_new=False, models=None: _F((models or ["?"])[0]))
    b = ProviderBalancer()
    b.init_clients()
    assert b.providers["openrouter"]["available"] is True
    assert b.providers["openrouter"]["client"] is not None
