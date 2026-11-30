# -*- coding: utf-8 -*-
"""SP8: AI 成本/用量台账测试（UsageLedger + ask() 透传埋点）。"""
import pytest

from vulnclaw.core_modules.metrics import UsageLedger
from vulnclaw.ai.core import LLMClient, TokenBudget


@pytest.fixture(autouse=True)
def _isolate_provider_failover(monkeypatch):
    """隔离全局 ProviderFailover 熔断状态与模型黑名单，保证台账链路用例不被跨用例状态污染。"""
    from vulnclaw.ai.provider_failover import ProviderFailover

    monkeypatch.setattr(
        "vulnclaw.ai.provider_failover._failover",
        ProviderFailover(priority=["__test__"]),
    )
    monkeypatch.setattr(LLMClient, "_blocked_models", set())


class TestUsageLedger:
    def test_record_and_breakdown(self, tmp_path, monkeypatch):
        monkeypatch.setattr(UsageLedger, "path", lambda: tmp_path / "usage.jsonl")
        UsageLedger.reset()
        UsageLedger.record("p1", "m1", 100, 50, 10.2, ok=True, site="react")
        UsageLedger.record("p1", "m1", 200, 100, 20.5, ok=True, site="react")
        UsageLedger.record("p2", "m2", 10, 5, 1.0, ok=True, site="verify")
        agg = UsageLedger.breakdown()
        assert agg[("p1", "m1")]["calls"] == 2
        assert agg[("p1", "m1")]["completion_tokens"] == 150
        assert agg[("p2", "m2")]["calls"] == 1
        tbl = UsageLedger.table(by=("provider", "model"))
        assert "p1" in tbl and "| 2 |" in tbl

    def test_record_ok_flag(self, tmp_path, monkeypatch):
        monkeypatch.setattr(UsageLedger, "path", lambda: tmp_path / "usage.jsonl")
        UsageLedger.reset()
        UsageLedger.record("p", "m", 1, 1, 1.0, ok=False, site="x")
        rows = UsageLedger.rows()
        assert rows and rows[0]["ok"] is False
        agg = UsageLedger.breakdown(by=("provider",))
        assert agg[("p",)]["ok"] == 0

    def test_by_site_dimension(self, tmp_path, monkeypatch):
        monkeypatch.setattr(UsageLedger, "path", lambda: tmp_path / "usage.jsonl")
        UsageLedger.reset()
        UsageLedger.record("p1", "m1", 1, 1, 1.0, ok=True, site="react:exploit")
        UsageLedger.record("p1", "m1", 1, 1, 1.0, ok=True, site="verify:cross")
        agg = UsageLedger.breakdown(by=("site",))
        assert set(agg.keys()) == {("react:exploit",), ("verify:cross",)}

    def test_breakdown_skips_bad_rows(self, tmp_path, monkeypatch):
        p = tmp_path / "usage.jsonl"
        monkeypatch.setattr(UsageLedger, "path", lambda: p)
        p.write_text("not-json\n{\"valid\":1}\n", encoding="utf-8")
        rows = UsageLedger.rows()
        assert rows and rows[0].get("valid") == 1
        assert UsageLedger.breakdown()[("", "")]["calls"] == 1


@pytest.mark.asyncio
async def test_ask_passes_usage_site_to_ledger(tmp_path, monkeypatch):
    """ask() -> _call_model_once 透传 usage_site，台账行 site 正确。"""
    monkeypatch.setattr(UsageLedger, "path", lambda: tmp_path / "usage.jsonl")
    UsageLedger.reset()

    async def _fake_call(self, model, prompt, system, temperature, max_tokens,
                         usage_site=None):
        UsageLedger.record(provider=self.provider, model=model, prompt_tokens=100,
                           completion_tokens=50, ms=3.2, ok=True, site=usage_site)
        return "ok-response"

    monkeypatch.setattr(LLMClient, "_call_model_once", _fake_call)
    c = LLMClient(provider="test", api_key="k", models=["m1"], api_base="http://x",
                  budget=TokenBudget(max_total_tokens=1_000_000, max_rounds=999999))
    c._semaphore = None
    c._session = None
    out = await c.ask("hi", use_cache=False, usage_site="react:general")
    assert out == "ok-response"
    rows = UsageLedger.rows()
    assert len(rows) >= 1
    r = rows[-1]
    assert r["provider"] == "test"
    assert r["model"] == "m1"
    assert r["site"] == "react:general"
    assert r["ok"] is True


@pytest.mark.asyncio
async def test_ask_default_site_is_auto_tagged(tmp_path, monkeypatch):
    """未传 usage_site 时，台账行 site 必须被**兜底标注**为调用方（`auto:<函数名>`）。

    ⚠️ 契约变更（2026-10-05）：原契约是"未传则为空串"，本测试原先断言 `site == ""`。
    改的理由有实测数据支撑：账本里 `site=""` 的调用占 **38% 的 token 且无法归因**
    （`<none>` 172 次 / 91,690 tokens）——**看不见的消耗没法优化**，而这正是
    "成本台账"存在的唯一目的。故未标注时兜底成调用方函数名。

    注意仍要求是**字符串**（不写 None）——这一条原契约不变。
    """
    monkeypatch.setattr(UsageLedger, "path", lambda: tmp_path / "usage.jsonl")
    UsageLedger.reset()

    async def _fake_call(self, model, prompt, system, temperature, max_tokens,
                         usage_site=None):
        UsageLedger.record(provider=self.provider, model=model, prompt_tokens=1,
                           completion_tokens=1, ms=1.0, ok=True, site=usage_site)
        return "resp"

    monkeypatch.setattr(LLMClient, "_call_model_once", _fake_call)
    c = LLMClient(provider="test", api_key="k", models=["m1"], api_base="http://x",
                  budget=TokenBudget(max_total_tokens=1_000_000, max_rounds=999999))
    c._semaphore = None
    c._session = None
    await c.ask("hi", use_cache=False)
    site = UsageLedger.rows()[-1]["site"]
    assert isinstance(site, str) and site, "site 必须是非空字符串（不得为 None/空）"
    # ask() 的**直接调用方**是本测试函数 ⇒ 标签应指向它
    assert site == "auto:test_ask_default_site_is_auto_tagged", (
        f"未标注调用应兜底成调用方函数名，实际: {site!r}")


@pytest.mark.asyncio
async def test_explicit_usage_site_is_preserved(tmp_path, monkeypatch):
    """显式传入的 usage_site 必须**原样保留**，不得被 auto 兜底覆盖。"""
    monkeypatch.setattr(UsageLedger, "path", lambda: tmp_path / "usage.jsonl")
    UsageLedger.reset()

    async def _fake_call(self, model, prompt, system, temperature, max_tokens,
                         usage_site=None):
        UsageLedger.record(provider=self.provider, model=model, prompt_tokens=1,
                           completion_tokens=1, ms=1.0, ok=True, site=usage_site)
        return "resp"

    monkeypatch.setattr(LLMClient, "_call_model_once", _fake_call)
    c = LLMClient(provider="test", api_key="k", models=["m1"], api_base="http://x",
                  budget=TokenBudget(max_total_tokens=1_000_000, max_rounds=999999))
    c._semaphore = None
    c._session = None
    await c.ask("hi", use_cache=False, usage_site="filter:prescreen")
    assert UsageLedger.rows()[-1]["site"] == "filter:prescreen"


# ==========================================================================
# token 用量必须能进报告（2026-10-05）
#
# 背景：报告 `ai_model_usage` 原先只有 `total_calls` / `per_model`（**调用次数**），
# 没有 token 数 ⇒ 事后无法回答"这次扫描花了多少 token / 多少钱"。
# 全局账本 `metrics/usage.jsonl` 是跨扫描的，替代不了"按扫描切分"。
# ==========================================================================
def test_token_budget_accumulates_per_model_and_resets():
    """`TokenBudget` 必须按模型累计 token，且可重置（报告按轮取快照）。"""
    from vulnclaw.ai.core import TokenBudget

    TokenBudget.reset_token_totals()
    try:
        b = TokenBudget(max_total_tokens=10_000_000, max_rounds=999999)
        _run(b.consume(1000, 500, model="m-a"))
        _run(b.consume(200, 100, model="m-a"))
        _run(b.consume(50, 10, model="m-b"))
        snap = TokenBudget.totals_snapshot()
        assert snap["m-a"] == {"prompt_tokens": 1200, "completion_tokens": 600,
                               "total_tokens": 1800}, snap
        assert snap["m-b"]["total_tokens"] == 60, snap
        # 成本折算必须按**真实单价**（默认档 0.5/1.0 USD 每百万）:
        #   consume(1000,500,m-a) -> 1000/1e6*0.5 + 500/1e6*1.0 = 0.001
        #   consume(200,100,m-a)  -> 0.0001 + 0.0001           = 0.0002
        #   consume(50,10,m-b)    -> 0.000025 + 0.00001        = 0.000035
        # 合计 0.001235。**旧实现（写死 $10/百万）会得 0.015**（差 12 倍）——
        # 故断言上界 0.005 具备判别力，能杀掉"退回硬编码单价"的变异。
        assert b.cost_estimate < 0.005, (
            f"成本折算疑似退回硬编码单价（$10/百万）：{b.cost_estimate}")
        # 逐模型累计必须真进快照，否则报告里的 total_tokens 会是 0
        TokenBudget.reset_token_totals()
        assert TokenBudget.totals_snapshot() == {}, "reset_token_totals 没生效"
    finally:
        TokenBudget.reset_token_totals()


def _run(coro):
    """跑一个协程（不引入 pytest-asyncio 依赖的轻量写法）。"""
    import asyncio

    return asyncio.new_event_loop().run_until_complete(coro)


def test_both_get_model_stats_expose_token_totals():
    """`_get_model_stats` 必须暴露 token 用量（铁律 12）。

    2026-10-26 更新：原先有**两份**同源实现（orchestrator.py 与
    orchestrator_models.py 各一份逐字相同），本测试钉住两份。同日体检复核
    （memory 2026-10-25）实测 mixin 文件 16/19 逐字相同、3 份陈旧、0 份独有
    ⇒ 已删除 mixin、以 orchestrator.py 为唯一实现，本测试改为只钉这一份。

    ⚠️ 断言必须**有判别力**（变异验证实测过两次教训）：只找 `"total_tokens"`
    这个字符串常量是**不够的** —— 异常兜底那行 `stats["total_tokens"] = 0`
    里也有它，删掉真正的求和赋值后守卫照样绿（SURVIVED）。
    故这里要求的是**一次 `stats["total_tokens"] = sum(...)` 赋值**。
    """
    import ast
    import os

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    targets = [
        os.path.join(root, "src", "vulnclaw", "ai", "orchestration", "orchestrator.py"),
    ]
    missing = []
    for path in targets:
        with open(path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        found = False
        for node in ast.walk(tree):
            if not (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name == "_get_model_stats"):
                continue
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Assign) or not sub.targets:
                    continue
                tgt = sub.targets[0]
                if not (isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.slice, ast.Constant)
                        and tgt.slice.value == "total_tokens"):
                    continue
                val = sub.value
                if (isinstance(val, ast.Call) and isinstance(val.func, ast.Name)
                        and val.func.id == "sum"):
                    found = True
        if not found:
            missing.append(os.path.basename(path))
    assert not missing, (
        "这些文件的 _get_model_stats 没有 `stats[\"total_tokens\"] = sum(...)` "
        f"⇒ 报告拿不到 token 用量（只有调用次数）: {missing}")


@pytest.mark.asyncio
async def test_ask_breaker_skipped_raises_actionable_error(tmp_path, monkeypatch):
    """全部模型被熔断跳过（而非调用失败）时：报错必须可操作（含被跳过模型与处置建议），
    不再出现笼统的 "所有模型调用均失败: None"。"""
    import time as _time

    from vulnclaw.ai.provider_failover import ProviderFailover

    async def _should_not_be_called(self, model, prompt, system, temperature,
                                    max_tokens, usage_site=None):
        raise AssertionError("熔断跳过场景不应真正发起模型调用")

    monkeypatch.setattr(LLMClient, "_call_model_once", _should_not_be_called)
    fo = ProviderFailover(priority=["zhipu"])
    fo._breakers["zhipu"]._state = "OPEN"
    # 未来时间戳保持 OPEN 不自动转 HALF_OPEN（模拟熔断期内）
    fo._breakers["zhipu"]._last_fail_time = _time.time() + 9999
    c = LLMClient(provider="zhipu", api_key="k", models=["m1"], api_base="http://x",
                  budget=TokenBudget(max_total_tokens=1_000_000, max_rounds=999999))
    c._failover = fo
    c._semaphore = None
    c._session = None
    with pytest.raises(RuntimeError) as ei:
        await c.ask("hi", use_cache=False)
    msg = str(ei.value)
    assert "熔断" in msg
    assert "均失败: None" not in msg
