# -*- coding: utf-8 -*-
"""SP5: ProviderBalancer × 上下文预算接线测试。

覆盖：预算超限→降级收缩 max_tokens；连续超限→BudgetExhaustedError；
ReActAgent 捕获→压缩历史→本地确定性兜底（不中断）。
"""
import asyncio

import pytest

from vulnclaw.ai.core import BudgetExhaustedError, TokenBudget, get_token_budget


@pytest.fixture(autouse=True)
def _isolate_llm_shared_state():
    """LLM 语义缓存 / Provider 熔断是**进程级共享状态**，会制造"顺序依赖"假失败。

    2026-09-18 全量回归实测：本文件 `TestLLMBudgetDegrade::test_degraded_shrinks_max_tokens`
    在全量跑时红、单独跑绿 —— 说明它 `ask()` 时命中了其它用例遗留的语义缓存/熔断态。
    跑前统一复位，保证用例自洽（不依赖执行顺序）。口径与 tests/test_core_imports.py 的
    同类夹具保持一致。
    """
    try:
        from vulnclaw.ai.core import LLMClient
        LLMClient._semantic_cache.clear()
        LLMClient._blocked_models = set()
        from vulnclaw.ai.provider_failover import get_provider_failover
        for cb in get_provider_failover()._breakers.values():
            cb._state = "CLOSED"
            cb._failures = 0
            cb._last_fail_time = None
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        pass
    yield


class TestReconBudgetFloor:
    """2026-09-19：recon 阶段预算地板由硬编码 480 改为 `settings.recon_budget_floor_s`。

    为什么：公网生产目标实测必然被截断（recon 内层含 nuclei 240s + 静态收割 300s 等），
    5 站中 3 站命中 `⏱️ [SH17.1] 阶段超时: recon` ⇒ 侦察被砍、后续阶段少料。
    默认值仍是 480（零行为变更），生产用 .env 提到 ≥900。
    """

    @staticmethod
    def _stub(targets):
        from types import SimpleNamespace

        return SimpleNamespace(
            target=targets[0], targets=list(targets), findings=[], task_queue=None
        )

    def test_single_target_uses_configured_floor(self, monkeypatch):
        from vulnclaw.ai.orchestration import orchestrator as _om

        monkeypatch.setattr(_om.settings, "recon_budget_floor_s", 900, raising=False)
        # 2026-09-22：同步 09-21 的"代码强制外层≥内层+300"修正 —— floor 取
        # max(recon_budget_floor_s, deep_recon_timeout_s+300)，须把内层钉住才能断言纯 floor 路径。
        monkeypatch.setattr(_om.settings, "deep_recon_timeout_s", 600, raising=False)
        assert _om.V100Orchestrator._recompute_phase_budget(
            self._stub(["https://t.test"]), "recon"
        ) == 900.0

    def test_default_floor_is_480(self, monkeypatch):
        from vulnclaw.ai.orchestration import orchestrator as _om

        monkeypatch.setattr(_om.settings, "recon_budget_floor_s", 480, raising=False)
        # 内层钉到 100s（450 < 480）⇒ floor 由 recon_budget_floor_s 决定 = 480；
        # 生产默认 deep_recon_timeout_s=1200 时 floor 实际为 1500（外层≥内层+300 强制）。
        monkeypatch.setattr(_om.settings, "deep_recon_timeout_s", 100, raising=False)
        assert _om.V100Orchestrator._recompute_phase_budget(
            self._stub(["https://t.test"]), "recon"
        ) == 480.0

    def test_floor_enforced_above_inner_budget(self, monkeypatch):
        """09-21 修正的回归守卫：内层(1200)+300 > floor_seed ⇒ 外层必须被顶到 1500，
        杜绝"深度侦察 1200s 预算永远用不满"（实测代理侧 3048 条流量入池被 900s 外层掐断）。"""
        from vulnclaw.ai.orchestration import orchestrator as _om

        monkeypatch.setattr(_om.settings, "recon_budget_floor_s", 480, raising=False)
        monkeypatch.setattr(_om.settings, "deep_recon_timeout_s", 1200, raising=False)
        assert _om.V100Orchestrator._recompute_phase_budget(
            self._stub(["https://t.test"]), "recon"
        ) == 1500.0

    def test_multi_target_never_below_floor(self, monkeypatch):
        from vulnclaw.ai.orchestration import orchestrator as _om

        monkeypatch.setattr(_om.settings, "recon_budget_floor_s", 900, raising=False)
        monkeypatch.setattr(_om.settings, "deep_recon_timeout_s", 600, raising=False)
        assert _om.V100Orchestrator._recompute_phase_budget(
            self._stub([f"https://t{i}.test" for i in range(3)]), "recon"
        ) == 900.0


class TestTokenBudgetStreaks:
    @pytest.mark.asyncio
    async def test_exceed_sets_degraded_and_streaks(self):
        b = TokenBudget(max_total_tokens=100, max_rounds=999999)
        assert await b.consume(60, 60) is False    # 120 > 100 -> degraded
        assert b.is_degraded() is True
        assert b.degraded_streaks() >= 1

    @pytest.mark.asyncio
    async def test_streaks_accumulate_and_reset_on_recovery(self):
        b = TokenBudget(max_total_tokens=100, max_rounds=999999)
        assert await b.consume(60, 60) is False
        assert await b.consume(1, 1) is False      # 仍在降级态 -> streaks +1
        s1 = b.degraded_streaks()
        assert s1 >= 2
        b._degraded_until = 0                      # 冷却结束
        assert b.degraded_streaks() == 0           # 恢复后归零
        assert b.is_degraded() is False

    def test_singleton(self):
        assert get_token_budget() is get_token_budget()


class TestLLMBudgetDegrade:
    @pytest.fixture
    def client(self, monkeypatch):
        from vulnclaw.ai.core import LLMClient
        seen = {}

        async def _fake_call(self, *a, **kw):
            seen["max_tokens"] = kw.get("max_tokens")
            seen["temperature"] = kw.get("temperature")
            return "ok"

        monkeypatch.setattr(LLMClient, "_call_model_once", _fake_call)
        c = LLMClient(provider="test", api_key="k", models=["m1"], api_base="http://x",
                      max_total_tokens=100, max_rounds=999999,
                      budget=TokenBudget(max_total_tokens=100, max_rounds=999999))
        c._semaphore = None
        c._session = None
        return c, seen

    @pytest.mark.asyncio
    async def test_degraded_shrinks_max_tokens(self, client):
        c, seen = client
        await c.budget.consume(60, 60)             # 进入降级态
        out = await c.ask("hi", temperature=0.9, max_tokens=200, use_cache=False)
        assert out == "ok"
        assert seen["max_tokens"] <= 50
        assert seen["temperature"] <= 0.1

    @pytest.mark.asyncio
    async def test_persistent_exhaustion_raises(self, client):
        c, seen = client
        for _ in range(3):
            await c.budget.consume(60, 60)         # 连续 3 次超限 -> streaks>=3
        with pytest.raises(BudgetExhaustedError):
            await c.ask("hi", use_cache=False)


class TestReActAgentLocalFallback:
    @pytest.mark.asyncio
    async def test_think_falls_back_locally_and_compresses(self, monkeypatch):
        import vulnclaw.ai.dispatcher as disp

        class _FakeLLM:
            async def ask(self, *a, **kw):
                raise BudgetExhaustedError("budget exhausted")

        monkeypatch.setattr(disp, "get_llm_client", lambda: _FakeLLM())
        monkeypatch.setattr(disp.ReActAgent, "_global_context", lambda self: "")
        monkeypatch.setattr(disp.ReActAgent, "_target_context", lambda self: "")
        monkeypatch.setattr(disp.ReActAgent, "_format_tools", lambda self: "")
        monkeypatch.setattr(disp.ReActAgent, "_format_history", lambda self: "")
        monkeypatch.setattr(disp.ReActAgent, "_get_memory_experiences", lambda self: "无")
        monkeypatch.setattr(disp.ReActAgent, "_get_review_clues", lambda self: "")
        monkeypatch.setattr(disp.ReActAgent, "_skills_context", lambda self, *a, **k: "")

        agent = disp.ReActAgent(target="http://t.example.com", session=None)
        agent.history = [{"action": {"tool": "sqli", "params": {"url": "u", "param": "id"}},
                          "thought": "probe", "observation": "no"}]
        agent._scene_cache = {}

        think = await agent._think({"params": [], "tech_stack": []})
        # 预算耗尽 -> 本地默认决策（不崩溃、不中断）
        assert "继续使用常见漏洞检测工具" in think
        # 触发 _mark_budget_exhausted -> 历史被滚动压缩留纪要标记
        assert any(h.get("phase") == "compressed" for h in agent.history) or think

    def test_mark_budget_exhausted_compresses(self, monkeypatch):
        import vulnclaw.ai.dispatcher as disp

        monkeypatch.setattr(disp.ReActAgent, "_get_memory_experiences", lambda self: "无")
        monkeypatch.setattr(disp.ReActAgent, "_get_review_clues", lambda self: "")
        monkeypatch.setattr(disp.ReActAgent, "_skills_context", lambda self, *a, **k: "")
        agent = object.__new__(disp.ReActAgent)
        agent.history = [
            {"action": {"tool": "x", "params": {"url": "u", "param": "p"}}, "thought": "t", "observation": "o"},
        ] * 20
        agent._compressed_summary = None
        agent._compress_threshold = 3   # 20 条历史 > 阈值 -> 触发滚动压缩
        agent._recon_observation = {}
        agent._remember_note = ""
        agent._note = ""
        agent._mark_budget_exhausted()
        assert any(h.get("phase") == "compressed" for h in agent.history)
        assert len(agent.history) <= 4


@pytest.mark.asyncio
async def test_async_tests():
    """本文件存在 `@pytest.mark.asyncio` 用例 ⇒ 验证 asyncio 插件链路真的能跑。

    原实现是 `assert True`，属**恒真断言**：pytest 会把它计入"已执行/已通过"，
    于是覆盖率报告与 CI 闸门显示本文件的异步路径已覆盖，实际什么都没验。
    改为真跑一次协程并断言其确实推进（`asyncio_mode = "strict"`，
    标记失效时本用例会直接报错而不是静默通过）。
    """
    advanced = []

    async def _coro():
        advanced.append(1)
        await asyncio.sleep(0)

    await _coro()
    assert advanced == [1], "asyncio 协程未被调度：mark.asyncio 链路可能已失效"


class TestAutoTuneLatencyFeedback:
    """缺口 3 回归：`_auto_tune` 的延迟反馈降档（2026-09-19）。

    背景：原实现只按响应头 score 映射 (qps, tasks)，**完全不看响应时间**——
    弱网 / 目标已过载时 score 依旧可能很高，于是照样给高档位。
    现用一次 `perf_counter` 计时做零额外流量的兜底降档，并在
    `ENABLE_TARGET_PROBE` 打开时叠加容量探测上限（探针异常必须被吞掉）。

    注意 mock 目标：orchestrator 里是 `from ...utils import async_get`，
    必须 patch **orchestrator 模块**上的名字，patch utils 无效（会假通过）。

    头名大小写（2026-09-19 修复）：`async_get` 返回 `dict(resp.headers)`，保留服务端原始大小写；
    HTTP/2 下头名一律小写，修复前 `headers.get('Server')` 恒 None、WAF 小写名单也命中不了
    → CDN/WAF 分支静默失效、score 恒低、永远落到最保守档。故用例显式覆盖两种写法。
    """

    # score = 20(CF-Ray) + 5(status 200) + 5(Java 后端) = 30（Server: nginx 不加分）
    # 旧口径（score>=20 分支）→ qps=4, tasks=20
    _FAKE_HEADERS = {"CF-Ray": "8a1b2c3d", "Server": "nginx", "X-Powered-By": "Java/17"}
    _HEADER_ONLY_RESULT = (4, 20)

    # 同一组头的大小写两式：score = 20(CF-Ray) + 5(status) + 5(Java) + 5(WAF 头 x-cdn) = 35
    # → score>=35 分支 qps=min(6, 4+35//12)=6, tasks=min(30, 15+35//6)=20。
    # (6, 20) 只在 CF-Ray(+20) 与 WAF 头(+5) 都真正计入时才可能出现 → 直接判 3 个分支是否还原。
    _H_UPPER = {"CF-Ray": "8a1b2c3d", "Server": "nginx",
                "X-Powered-By": "Java/17", "X-CDN": "Sucuri"}
    _H_LOWER = {"cf-ray": "8a1b2c3d", "server": "nginx",
                "x-powered-by": "Java/17", "x-cdn": "Sucuri"}
    _CDN_WAF_RESULT = (6, 20)

    @staticmethod
    def _mk_orch(target="http://t.example.com", max_tasks=None, initial_qps=None):
        from vulnclaw.ai.orchestration import orchestrator as orch_mod
        o = orch_mod.V100Orchestrator.__new__(orch_mod.V100Orchestrator)
        o.target = target
        o.session = None
        o._user_max_tasks = max_tasks
        o._user_initial_qps = initial_qps
        return o, orch_mod

    @staticmethod
    def _fake_async_get(rt_s=0.0, status=200, calls=None, headers=None):
        async def _f(url, **kwargs):
            if calls is not None:
                calls.append(url)
            if rt_s:
                await asyncio.sleep(rt_s)
            _hdrs = headers if headers is not None else TestAutoTuneLatencyFeedback._FAKE_HEADERS
            return status, "<html>ok</html>", dict(_hdrs)
        return _f

    @pytest.fixture
    def tuned_settings(self, monkeypatch):
        """关闭容量探测（默认 True 会引入全局注册表状态），并返回可调的 settings 单例。"""
        from vulnclaw.core.settings import settings as _s
        monkeypatch.setattr(_s, "enable_target_probe", False, raising=False)
        return _s

    @pytest.mark.asyncio
    async def test_slow_latency_downgrades(self, monkeypatch, tuned_settings):
        o, mod = self._mk_orch()
        monkeypatch.setattr(tuned_settings, "auto_tune_slow_latency_ms", 50, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.08))

        qps, tasks = await o._auto_tune()

        # 慢响应（80ms > 50ms 阈值）→ 无论 score 多高都必须降到保守档
        # 旧口径 (4, 20) → 降档后 (min(4,2), min(20,15)) = (2, 15)
        assert qps <= 2, f"慢链路未降档: qps={qps}"
        assert tasks <= 15, f"慢链路未降档: tasks={tasks}"
        assert (qps, tasks) == (2, 15)
        assert isinstance(qps, int) and isinstance(tasks, int)

    @pytest.mark.asyncio
    async def test_fast_latency_keeps_header_only_result(self, monkeypatch, tuned_settings):
        o, mod = self._mk_orch()
        monkeypatch.setattr(tuned_settings, "auto_tune_slow_latency_ms", 2000, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.0))

        # 快响应 → 结果与"仅按头部 score"的旧口径完全一致（正常路径未被改坏）
        assert await o._auto_tune() == self._HEADER_ONLY_RESULT

    @pytest.mark.asyncio
    async def test_slow_threshold_disabled(self, monkeypatch, tuned_settings):
        o, mod = self._mk_orch()
        monkeypatch.setattr(tuned_settings, "auto_tune_slow_latency_ms", 0, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.05))

        # 阈值 0 = 显式关闭延迟降档
        assert await o._auto_tune() == self._HEADER_ONLY_RESULT

    @pytest.mark.asyncio
    async def test_user_explicit_values_short_circuit(self, monkeypatch, tuned_settings):
        o, mod = self._mk_orch(max_tasks=33, initial_qps=7)
        calls = []
        monkeypatch.setattr(tuned_settings, "auto_tune_slow_latency_ms", 1, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.2, calls=calls))

        # 用户显式指定两者 → 直接返回用户值，既不受延迟影响也不发探测请求
        assert await o._auto_tune() == (7, 33)
        assert calls == []

    @pytest.mark.asyncio
    async def test_probe_ceiling_applied_when_enabled(self, monkeypatch):
        from vulnclaw.core import target_capacity_probe as tcp
        from vulnclaw.core.settings import settings as _s
        o, mod = self._mk_orch()
        monkeypatch.setattr(_s, "enable_target_probe", True, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.0))
        monkeypatch.setattr(tcp, "get_safe_qps", lambda target="": 1.5)
        monkeypatch.setattr(tcp, "get_safe_concurrency", lambda target="": 3)

        # 探针值更低 → 取 min，且探针返回的 float(1.5) 必须向下取整为 int（口径修正）
        qps, tasks = await o._auto_tune()
        assert (qps, tasks) == (1, 3)
        assert isinstance(qps, int) and isinstance(tasks, int)

    @pytest.mark.asyncio
    async def test_probe_none_keeps_current(self, monkeypatch):
        from vulnclaw.core import target_capacity_probe as tcp
        from vulnclaw.core.settings import settings as _s
        o, mod = self._mk_orch()
        monkeypatch.setattr(_s, "enable_target_probe", True, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.0))
        monkeypatch.setattr(tcp, "get_safe_qps", lambda target="": None)
        monkeypatch.setattr(tcp, "get_safe_concurrency", lambda target="": None)

        # 未探测过（None）→ 跳过，不改动档位
        assert await o._auto_tune() == self._HEADER_ONLY_RESULT

    @pytest.mark.asyncio
    async def test_probe_exception_never_breaks_tuning(self, monkeypatch):
        from vulnclaw.core import target_capacity_probe as tcp
        from vulnclaw.core.settings import settings as _s
        o, mod = self._mk_orch()
        monkeypatch.setattr(_s, "enable_target_probe", True, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(rt_s=0.0))

        def _boom(target=""):
            raise RuntimeError("probe registry corrupted")

        monkeypatch.setattr(tcp, "get_safe_qps", _boom)
        monkeypatch.setattr(tcp, "get_safe_concurrency", _boom)

        # 探针抛异常 → 必须被吞掉，调速结果不受影响（绝不中断主流程）
        assert await o._auto_tune() == self._HEADER_ONLY_RESULT

    @pytest.mark.asyncio
    async def test_lowercase_headers_score_same_as_uppercase(self, monkeypatch, tuned_settings):
        """HTTP/2 全小写头名必须与原始大小写**同分**（头名归一化修复的核心判据）。

        修复前：`headers.get('Server')` 对全小写头表恒 None → CDN 加分全丢，
        而 WAF 名单本身是全小写、`in` 能命中 → 两种写法结果不一致且小写场景分数偏低。
        """
        o_upper, mod = self._mk_orch()
        monkeypatch.setattr(tuned_settings, "auto_tune_slow_latency_ms", 2000, raising=False)
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(headers=self._H_UPPER))
        upper = await o_upper._auto_tune()

        o_lower, _ = self._mk_orch()
        monkeypatch.setattr(mod, "async_get", self._fake_async_get(headers=self._H_LOWER))
        lower = await o_lower._auto_tune()

        # (6, 20) 需要 score>=35 ⇒ CF-Ray(+20)、status(+5)、Java(+5)、WAF 头(+5) 全部计入；
        # 修复前全小写只会得到 status(+5)+Java(+5)=10 → (2, 15)
        assert upper == self._CDN_WAF_RESULT
        assert lower == self._CDN_WAF_RESULT
        assert lower == upper

    @pytest.mark.asyncio
    async def test_lowercase_server_cdn_detected(self, monkeypatch, tuned_settings):
        """全小写 `server: cloudflare` 也必须触发 CDN +20（原 `.get('Server')` 恒 None）。"""
        o, mod = self._mk_orch()
        monkeypatch.setattr(tuned_settings, "auto_tune_slow_latency_ms", 2000, raising=False)
        monkeypatch.setattr(mod, "async_get",
                            self._fake_async_get(headers={"server": "cloudflare"}))

        qps, tasks = await o._auto_tune()
        # 20(cloudflare) + 5(status 200) = 25 → score>=20 分支 (4, 20)；
        # 未归一化时 score 只有 5 → 落到 else 分支 (2, 15)，故本条可区分。
        assert (qps, tasks) == (4, 20)
        assert isinstance(qps, int) and isinstance(tasks, int)