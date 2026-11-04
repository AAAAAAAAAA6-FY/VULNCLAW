# -*- coding: utf-8 -*-
"""AI 探针接线测试（2026-09-16）。

背景
----
``BaseEngine._ai_probe``（AI 为参数生成 2-3 个针对性探针）**早已实现，但全项目
没有任何调用点** —— 属"已定义但悬空"的能力，文档里承诺的"AI 层2"实际从未生效。

本轮新增 ``BaseEngine._probe_payloads`` 把它接到 payload 流程上，XSS 引擎
（``web_engines.XSSEngine.check``）为首个接线方。

本测试钉死三条不可退让的不变量
------------------------------
1. **AI 探针前置**：探针排在最前，用于争取"早命中早返回"；
2. **固定 payload 列表完整保留**：探针**只前置、不替代**。
   理由：探针只能提高"优先命中"概率，**无法证明漏洞不存在**；一旦用探针替代
   固定列表，AI 判断失误就直接变成漏报（本项目铁律：宁可少误报，不可多漏报）。
3. **fail-open 到原行为**：开关关闭 / 无参数 / 探针为空 / 任何异常 → 原样返回固定列表，
   绝不因 AI 故障而少发一条 payload。

注意（踩坑记录）
----------------
断言"固定列表"时**不要硬编码 payload 全集**：``BaseEngine.get_payloads`` 有自己的
既有策略（非 priority 参数时只取"一半、至少 3 条"，见 ``base.py``），所以 4 条
payload 的引擎在 ``param="q"`` 下只返回 3 条。测试一律以 ``get_payloads`` 的**实际
返回**为基准（``_base_keys``），避免把既有设计误判成回归。
"""
import pytest

from vulnclaw.engines.base import BaseEngine


class _DummyEngine(BaseEngine):
    """最小可实例化引擎：只为验证 ``_probe_payloads`` 的拼接语义。"""

    name = "dummy_probe"
    description = "测试用引擎"
    payloads = [("p1", "d1"), ("p2", "d2"), ("p3", "d3"), ("p4", "d4")]

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None


def _keys(pairs):
    return [p for p, _ in pairs]


def _base_keys(engine, param="q"):
    """固定列表的**实际**返回（遵循 get_payloads 既有的"取一半/至少3条"策略）。"""
    return _keys(engine.get_payloads(param))


class TestAiProbeWiring:
    @pytest.mark.asyncio
    async def test_probes_prepended_and_base_fully_kept(self, monkeypatch):
        """核心不变量：AI 探针在前，固定列表一条不少。"""
        e = _DummyEngine()
        expected = _base_keys(e)
        # 环境可能带 AI_PROBE_ENABLED=0（离线跑法），本用例测的是"开着时探针前置"
        monkeypatch.setattr(
            "vulnclaw.engines.base.settings.ai_probe_enabled", True, raising=False
        )

        async def _fake_probe(engine, url, param, hint=""):
            return {"ai1": "用途1", "ai2": "用途2"}

        monkeypatch.setattr(e, "_ai_probe", _fake_probe)
        out = await e._probe_payloads("http://t/", "q")

        assert _keys(out)[:2] == ["ai1", "ai2"], "AI 探针必须前置"
        for k in expected:
            assert k in _keys(out), f"固定 payload {k} 被探针挤掉了（会导致漏报）"
        assert out[0][1].startswith("[AI探针]"), "探针应带可识别标记便于排查"

    @pytest.mark.asyncio
    async def test_probe_exception_falls_back_to_base(self, monkeypatch):
        """AI 故障 → 必须退回纯固定列表（fail-open，不得少发）。"""
        e = _DummyEngine()
        expected = _base_keys(e)

        async def _boom(*a, **k):
            raise RuntimeError("llm down")

        monkeypatch.setattr(e, "_ai_probe", _boom)
        out = await e._probe_payloads("http://t/", "q")
        assert _keys(out) == expected

    @pytest.mark.asyncio
    async def test_empty_probes_keep_base(self, monkeypatch):
        """AI 返回空（如判断该参数与引擎无关）→ 仍按原列表穷举。"""
        e = _DummyEngine()
        expected = _base_keys(e)

        async def _empty(*a, **k):
            return {}

        monkeypatch.setattr(e, "_ai_probe", _empty)
        out = await e._probe_payloads("http://t/", "q")
        assert _keys(out) == expected

    @pytest.mark.asyncio
    async def test_disabled_switch_never_calls_llm(self, monkeypatch):
        """开关关闭 → 连 LLM 都不该被调用（测试/离线环境的关键保证）。"""
        e = _DummyEngine()
        expected = _base_keys(e)
        calls = {"n": 0}

        async def _count(*a, **k):
            calls["n"] += 1
            return {"ai1": "x"}

        monkeypatch.setattr(e, "_ai_probe", _count)
        monkeypatch.setattr(
            "vulnclaw.engines.base.settings.ai_probe_enabled", False, raising=False
        )
        out = await e._probe_payloads("http://t/", "q")
        assert calls["n"] == 0
        assert _keys(out) == expected

    @pytest.mark.asyncio
    async def test_missing_param_never_calls_llm(self, monkeypatch):
        """无参数名 → 无意义，不得触发 LLM。"""
        e = _DummyEngine()
        calls = {"n": 0}

        async def _count(*a, **k):
            calls["n"] += 1
            return {"ai1": "x"}

        monkeypatch.setattr(e, "_ai_probe", _count)
        await e._probe_payloads("http://t/", "")
        assert calls["n"] == 0

    @pytest.mark.asyncio
    async def test_caller_supplied_base_is_respected(self, monkeypatch):
        """调用方可传自己的 base（XSS 引擎传的是"按参数名重排"结果），不得被覆盖。"""
        e = _DummyEngine()
        # 环境可能带 AI_PROBE_ENABLED=0（离线跑法），本用例测的是"开着时探针前置"
        monkeypatch.setattr(
            "vulnclaw.engines.base.settings.ai_probe_enabled", True, raising=False
        )

        async def _fake(engine, url, param, hint=""):
            return {"ai1": "x"}

        monkeypatch.setattr(e, "_ai_probe", _fake)
        out = await e._probe_payloads("http://t/", "q", base_payloads=[("custom", "d")])
        assert _keys(out) == ["ai1", "custom"]

    @pytest.mark.asyncio
    async def test_duplicate_probe_not_sent_twice(self, monkeypatch):
        """AI 探针与固定列表撞车时去重（同一个 payload 不发两次）。"""
        e = _DummyEngine()

        async def _fake(engine, url, param, hint=""):
            return {"p1": "与固定列表重复"}

        monkeypatch.setattr(e, "_ai_probe", _fake)
        out = await e._probe_payloads("http://t/", "q")
        assert _keys(out).count("p1") == 1
        assert _keys(out)[0] == "p1"

    @pytest.mark.asyncio
    async def test_context_hint_forwarded(self, monkeypatch):
        """上下文提示要真正传给 AI（XSS 传的是反射上下文，直接影响探针质量）。"""
        e = _DummyEngine()
        seen = {}
        # 环境可能带 AI_PROBE_ENABLED=0（离线跑法），本用例测的是"开着时提示转发"
        monkeypatch.setattr(
            "vulnclaw.engines.base.settings.ai_probe_enabled", True, raising=False
        )

        async def _spy(engine, url, param, hint=""):
            seen["hint"] = hint
            return {}

        monkeypatch.setattr(e, "_ai_probe", _spy)
        await e._probe_payloads("http://t/", "q", context_hint="反射上下文=attr")
        assert seen["hint"] == "反射上下文=attr"

    @pytest.mark.asyncio
    async def test_settings_field_actually_exists(self):
        """回归门禁：`ai_probe_enabled` 必须是 settings 的**真实字段**。

        此前 `_ai_probe` 用 getattr(settings, "ai_probe_enabled", True) 读取，
        但 settings 从未定义该字段 → 恒为 True、**无法关闭**（离线环境无法禁用 LLM）。
        本断言防止再次退化成"读一个不存在的配置项"。
        """
        from vulnclaw.config.settings import Settings

        assert hasattr(Settings(), "ai_probe_enabled"), (
            "ai_probe_enabled 必须在 settings 中显式定义，否则 getattr 兜底会让开关永远为 True"
        )
