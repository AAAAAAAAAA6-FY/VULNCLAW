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
