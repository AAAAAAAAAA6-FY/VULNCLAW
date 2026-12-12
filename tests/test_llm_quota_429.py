# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""429 双语义分流钉子（2026-10-21 R16 事故）。

事故形态（实测，不是推断）：
    智谱 glm-4.7 账户余额耗尽，POST /chat/completions 返回
        HTTP 429  {"error":{"code":"1113","message":"余额不足或无可用资源包,请充值。"}}
而旧实现把 **所有** 429 一律当"限流"：
    LLMClient._last_rate_limit_time = time.time()
    -> 后续每次调用入口都命中「全局限流冷却」门
    -> _rate_limit_cooldown = 60
=> **一个余额不足的死模型，把整个模型池（含健康模型）冻住 60 秒**。
    R16 全程刷「全局限流冷却中，等待 59.x s...」、glm-4.7 反复 429、
    QPS 只能靠 glm-4-flash 单个模型慢慢爬，就是这条链。

现语义（本测试钉死）：
    (1) 响应体证明是"余额/额度耗尽" => 该模型进 _blocked_models（跨调用永久跳过），
        不置全局冷却、不 sleep、抛出可识别的 quota exhausted 错误；
    (2) 响应体只是真限流（或读不到体）=> 维持旧语义（置全局冷却 + 退避 + Rate limited）；
    (3) 行为面：进黑名单后下一次模型列表里不再含它。
"""
import asyncio
from unittest.mock import AsyncMock

import pytest

from vulnclaw.ai.core import LLMClient, TokenBudget, _is_quota_error_body, resolve_model_aliases


def _make_client(models=None):
    c = LLMClient(
        provider="test", api_key="k", models=models or ["m1"], api_base="http://x",
        budget=TokenBudget(max_total_tokens=10 ** 9, max_rounds=10 ** 6),
    )
    c._semaphore = asyncio.Semaphore(1)
    c._session = None
    return c


def _patch_429(monkeypatch, body):
    """把 session 换成恒返 429 的假响应，并捕获 sleep 时长。"""
    c = _make_client()

    class _Resp:
        status = 429

        def __init__(self):
            self.headers = {}

        async def text(self):
            return body

    class _CM:
        async def __aenter__(self):
            return _Resp()

        async def __aexit__(self, *exc):
            return False

    class _Session:
        def post(self, *a, **k):
            return _CM()

    monkeypatch.setattr(c, "_get_session", AsyncMock(return_value=_Session()))
    monkeypatch.setattr(LLMClient, "_last_rate_limit_time", 0)
    monkeypatch.setattr(LLMClient, "_blocked_models", set())
    slept = []

    async def _fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("vulnclaw.ai.core.asyncio.sleep", _fake_sleep)
    return c, slept


class TestQuotaBodyClassifier:
    """分类器本身：只认"确实说明余额/额度不可用"的体。"""

    @pytest.mark.parametrize("body", [
        '{"error":{"code":"1113","message":"余额不足或无可用资源包,请充值。"}}',
        '{"error":{"message":"余额不足"}}',
        '{"error":{"message":"账户额度不足，请充值后重试"}}',
        '{"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}',
        '{"error":{"message":"insufficient balance"}}',
        '{"error":{"message":"quota exceeded"}}',
    ])
    def test_quota_bodies_detected(self, body):
        assert _is_quota_error_body(body) is True

    @pytest.mark.parametrize("body", [
        "",
        "   ",
        '{"error":{"message":"Rate limit reached for requests"}}',
        '{"error":{"code":"1301","message":"系统繁忙，请稍后重试"}}',
        '{"error":{"message":"too many requests"}}',
        '{"error":{"message":"invalid api key"}}',
        "not json at all",
    ])
    def test_non_quota_bodies_not_detected(self, body):
        assert _is_quota_error_body(body) is False, (
            f"{body!r} 不是余额错误，误归会再次把健康模型一起拉黑")


class Test429Split:
    @pytest.mark.asyncio
    async def test_quota_429_blocks_model_without_global_cooldown(self, monkeypatch):
        """核心断言：余额耗尽的 429 不得冻住全局池。"""
        body = '{"error":{"code":"1113","message":"余额不足或无可用资源包,请充值。"}}'
        c, slept = _patch_429(monkeypatch, body)
        with pytest.raises(RuntimeError, match="quota exhausted"):
            await c._call_model_once("m1", "hi", "", 0.7, 100)
        assert "m1" in LLMClient._blocked_models, "余额耗尽的模型必须进黑名单"
        assert LLMClient._last_rate_limit_time == 0, (
            "余额耗竭不是限流：置全局冷却会把整个模型池冻住 60s（R16 事故根因）")
        assert slept == [], "永久错误不该 sleep 退避"

    @pytest.mark.asyncio
    async def test_true_rate_limit_keeps_old_semantics(self, monkeypatch):
        """对照：真限流仍走旧路径（冷却 + 退避），不得被新分支吞掉。"""
        body = '{"error":{"message":"Rate limit reached for requests"}}'
        c, slept = _patch_429(monkeypatch, body)
        with pytest.raises(RuntimeError, match="Rate limited"):
            await c._call_model_once("m1", "hi", "", 0.7, 100)
        assert LLMClient._last_rate_limit_time > 0, "真限流必须置全局冷却"
        assert slept == [30], "真限流必须退避（默认 30s）"
        assert "m1" not in LLMClient._blocked_models, "真限流不得拉黑模型"

    @pytest.mark.asyncio
    async def test_unreadable_body_falls_back_to_rate_limit(self, monkeypatch):
        """读不到响应体 => 按真限流处理（保守，不误拉黑）。"""
        c, slept = _patch_429(monkeypatch, "")
        with pytest.raises(RuntimeError, match="Rate limited"):
            await c._call_model_once("m1", "hi", "", 0.7, 100)
        assert LLMClient._last_rate_limit_time > 0
        assert "m1" not in LLMClient._blocked_models

    def test_blocked_model_drops_out_of_pool(self, monkeypatch):
        """进黑名单后，下一次解析出的模型列表里必须已经不含它。"""
        monkeypatch.setattr(LLMClient, "_blocked_models", {"glm-4.7"})
        models = resolve_model_aliases(["glm-4.7", "ok-model"])
        models = [m for m in models if m not in LLMClient._blocked_models]
        assert models == ["ok-model"]


class TestNon429QuotaBlacklistReachable:
    """2026-12-08 守卫: 非 429 分支（402 等）的 quota 黑名单必须是活代码。

    旧实现 raise RuntimeError(f"API error ...") 先行，quota 判定块永远不可达
    （dead code）——402/非429 余额错误的模型每轮都被重试。修复后判定提到
    raise 之前。静态锁死调用顺序。"""

    def test_quota_blacklist_precedes_api_error_raise(self):
        src = open("src/vulnclaw/ai/core.py", encoding="utf-8").read()
        i_judge = src.find("if (resp.status == 402) or _is_quota_error_body(error_text):")
        i_raise = src.find('raise RuntimeError(f"API error {resp.status}')
        assert i_judge != -1, "quota 判定块丢失"
        assert i_raise != -1, "API error raise 丢失"
        assert i_judge < i_raise, "quota 判定必须在 API error raise 之前（防 dead code 回归）"
        assert "_perm_quota" not in src, "旧 dead 块残余 _perm_quota 必须清除"


class TestAskLoopSingleModelDegradation:
    """2026-12-08 Round134 守卫: ask 循环单模型降级健康度。

    行为探针定案: 场景A BLOCKED=[] 曾误判为 quota 黑名单未触发疑点，
    实际是循环短路语义（存活模型在列表首位先成功 return，后续模型
    不再尝试）——异常分类链 :963-981 完全健康。此守卫锁死三个行为:
    ① quota 异常进类级黑名单（模型降级跨调用持久）
    ② 唯一模型瞬时限流退避可控（1+extra_rounds 次调用后 raise，不死循环）
    ③ 全黑名单 fail-fast（「没有可用的模型」语义）
    """

    def _mk_client(self, models):
        c = LLMClient.__new__(LLMClient)
        c.api_key = "fake-key"
        c.models = list(models)
        c._failover = None
        c.budget = type("B", (), {"is_degraded": lambda s: False,
                                  "degraded_streaks": lambda s: 0})()
        return c

    @pytest.mark.asyncio
    async def test_quota_error_adds_model_to_blocklist(self, monkeypatch):
        """quota exhausted 异常必须把模型加入类级黑名单（不退避）。"""
        LLMClient._blocked_models.clear()
        c = self._mk_client(["glm-5.3-flash", "glm-4-flash"])
        async def fake_once(*args, **kw):
            model = kw.get("model") or (args[1] if len(args) > 1 else "")
            if "glm-5.3-flash" in str(model):
                raise RuntimeError("quota exhausted: code=1113")
            return "AI_OK_RESULT"
        monkeypatch.setattr(LLMClient, "_call_model_once", fake_once)
        r = await c.ask("hello", usage_site="guard:r134a")
        assert r == "AI_OK_RESULT"
        assert "glm-5.3-flash" in LLMClient._blocked_models, \
            "quota 异常必须加入黑名单"
        LLMClient._blocked_models.clear()

    @pytest.mark.asyncio
    async def test_sole_model_rate_limit_backoff_bounded(self, monkeypatch):
        """唯一存活模型连续 429：退避重试有界（1+extra_rounds 次），不死循环。"""
        LLMClient._blocked_models.clear()
        c = self._mk_client(["glm-4-flash"])
        calls = []
        async def fake_429(*args, **kw):
            calls.append(1)
            raise RuntimeError("HTTP 429 RateLimit hit")
        monkeypatch.setattr(LLMClient, "_call_model_once", fake_429)
        from vulnclaw.core.settings import settings as _settings
        monkeypatch.setattr(_settings, "llm_retry_rounds", 2)
        monkeypatch.setattr(_settings, "llm_backoff_base", 0.0)
        async def _fast_sleep(_):
            return None
        monkeypatch.setattr("vulnclaw.ai.core.asyncio.sleep", _fast_sleep)
        with pytest.raises(RuntimeError, match="所有模型调用均失败"):
            await c.ask("hello", usage_site="guard:r134b")
        assert len(calls) == 3, f"期望 1+extra_rounds=3 次调用, 实得 {len(calls)}"
        assert "glm-4-flash" not in LLMClient._blocked_models, "限流不得拉黑"
        LLMClient._blocked_models.clear()

    @pytest.mark.asyncio
    async def test_all_blocked_models_fail_fast(self, monkeypatch):
        """全黑名单时 ask 必须 fail-fast 而非发请求。"""
        LLMClient._blocked_models.clear()
        LLMClient._blocked_models.update(["glm-4-flash", "glm-5.3-flash"])
        c = self._mk_client(["glm-4-flash", "glm-5.3-flash"])
        async def boom(*a, **kw):
            raise AssertionError("全黑名单时不得发起任何调用")
        monkeypatch.setattr(LLMClient, "_call_model_with_reasoning_retry", boom)
        with pytest.raises(RuntimeError, match="没有可用的模型"):
            await c.ask("hello", usage_site="guard:r134c")
        LLMClient._blocked_models.clear()
