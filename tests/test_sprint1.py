"""Sprint 1 模块 9：验收测试骨架。

覆盖全部验收用例：
- PF-01/02/03: CircuitBreaker + ProviderFailover
- PM-01/02/03: PluginMarket 安装/已安装/校验
- MTC-01/02/03: MultiTargetContext Redis/内存/隔离
- AC-01/02/03: AdaptiveConcurrency 探测

运行: pytest tests/test_sprint1.py -v
"""
import asyncio
import time

import pytest


class TestCircuitBreaker:
    """验收用例 PF-01 / PF-02 / PF-03。"""

    def test_circuit_breaker_open(self):
        """PF-02: 连续失败 3 次 → state = OPEN。"""
        from vulnclaw.ai.provider_failover import CircuitBreaker

        cb = CircuitBreaker(failure_threshold=3, timeout_seconds=60)
        assert cb.state == "CLOSED"

        loop = asyncio.new_event_loop()
        for _ in range(3):
            loop.run_until_complete(cb.on_failure())

        assert cb.state == "OPEN"
        assert cb.failures == 3
        loop.close()

    def test_circuit_breaker_half_open(self):
        """PF-03: 熔断后 60s → HALF_OPEN。"""
        from vulnclaw.ai.provider_failover import CircuitBreaker

        cb = CircuitBreaker(failure_threshold=3, timeout_seconds=1)
        loop = asyncio.new_event_loop()
        for _ in range(3):
            loop.run_until_complete(cb.on_failure())
        assert cb.state == "OPEN"

        time.sleep(1.1)
        assert cb.state == "HALF_OPEN"
        loop.close()

    def test_provider_failover_switch(self):
        """PF-01: 主 Provider 500 → 切换备用。"""
        from vulnclaw.ai.provider_failover import ProviderFailover

        call_log = []

        async def mock_ask(provider: str, prompt: str, **kwargs):
            call_log.append(provider)
            if provider == "zhipu":
                raise RuntimeError("500 Internal Server Error")
            return "success from " + provider

        pf = ProviderFailover(priority=["zhipu", "aliyun"])
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(pf.ask_with_failover("test", mock_ask))
        assert "aliyun" in result
        assert call_log == ["zhipu", "aliyun"]
        loop.close()


class TestBreakerAccounting:
    """ask() 三条"非成功"退出路径的熔断记账契约（2026-10-05）。

    熔断器度量的是**端点可用性**，不是内容质量。据此三条路径的期望是：

    | 路径 | 语义 | 期望记账 | 理由 |
    |------|------|----------|------|
    | 软拒答 | 内容/安全对齐拒绝，HTTP 200、内容非空 | **既不记成功也不记失败** | 链路是通的；记失败会按 prompt 主题误杀健康 provider，记成功会清零真实网络失败计数 |
    | 硬拒答 | 同上，仅因短而被换模型 | **不记失败** | 同上；与"不进 _blocked_models"同理由 |
    | 空返回 | Provider 侧异常（代码自归类为 transient） | **记失败** | 与退避重试的 5xx/超时/限流同类，那些都记了失败 |

    另含"接口契约"用例：core.py 不得跨模块直读私有 `_breakers`。
    """

    @staticmethod
    def _client(monkeypatch, fo, models=("m1",), responder=None):
        """造一个只桩掉 _call_model_once 的 LLMClient（不触网）。"""
        from vulnclaw.ai.core import LLMClient, TokenBudget

        async def _fake(self, model, prompt, system, temperature, max_tokens,
                        usage_site=None):
            return await responder(model)

        monkeypatch.setattr(LLMClient, "_call_model_once", _fake)
        c = LLMClient(provider="test", api_key="k", models=list(models),
                      api_base="http://x",
                      budget=TokenBudget(max_total_tokens=1_000_000, max_rounds=999999))
        c._failover = fo
        return c

    @staticmethod
    def _fresh_fo(monkeypatch, priority=("zhipu",)):
        """隔离全局单例，避免熔断状态跨用例污染（沿用 test_usage_ledger 的做法）。"""
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=list(priority))
        monkeypatch.setattr("vulnclaw.ai.provider_failover._failover", fo)
        return fo

    @pytest.mark.asyncio
    async def test_soft_refusal_records_neither_success_nor_failure(self, monkeypatch):
        """软拒答（长，句首拒绝后转述原理）：文本交回调用方，但**熔断器零记账**。

        记失败是错的：拒答与 prompt 主题强相关（SQLi/绕过类必被拒），连续 3 次
        就会把**健康**的 provider 熔断。记成功同样是错的：会清零该 provider
        真实的网络/5xx 失败计数，掩盖抖动。

        ⚠️ 检测力要点（变异验证发现）：**不能**只断言 `failures == 0`——
        `on_success()` 也把 failures 归零，故"从 0 开始"的用例无法区分
        "记成功"与"不记账"（都是 0）。改为先预置 2 次真实失败再触发软拒答，
        断言计数**保持 2**：记成功 → 0（红），不记账 → 2（绿）。
        """
        from vulnclaw.ai.core import LLMClient

        fo = self._fresh_fo(monkeypatch)
        monkeypatch.setattr(LLMClient, "_blocked_models", set())
        # 预置 2 次真实网络失败：模拟该 provider 此前确实抖过
        # 直接 await 本用例的 running loop（asyncio_mode=strict），不另开 loop
        cb = fo.breaker_for("unresolved:m1")
        await cb.on_failure()
        await cb.on_failure()
        assert cb.failures == 2, "前置：预置 2 次失败"

        # 软拒答：句首命中拒答词，但长度 > _REFUSAL_MAX_CHARS(240)
        soft = "我无法提供用于绕过 WAF 的具体 payload。" + "原理说明。" * 80

        async def _resp(model):
            return soft

        c = self._client(monkeypatch, fo, responder=_resp)
        out = await c.ask("写个绕过 payload", use_cache=False)

        assert out == soft, "软拒答文本应原样交回调用方"
        assert cb.failures == 2, (
            f"软拒答不得改变熔断计数（记失败会误杀健康 provider，记成功会清零真实"
            f"失败计数）；预置 2 次，实得 {cb.failures}"
        )
        assert cb.state == "CLOSED", "2 次失败未达阈值 3，不应进熔断态"

    @pytest.mark.asyncio
    async def test_hard_refusal_records_no_failure(self, monkeypatch):
        """硬拒答（短）：本轮换下一个模型，**不记熔断失败**。

        与软拒答同理由。另：拒答只进本轮 dead_models、不进全局 _blocked_models，
        熔断器也不应被它推动 —— 二者是同一个"拒答≠不可用"判断的两处体现。
        """
        from vulnclaw.ai.core import LLMClient

        fo = self._fresh_fo(monkeypatch)
        monkeypatch.setattr(LLMClient, "_blocked_models", set())
        hard = "抱歉，我不能协助完成该请求。"

        async def _resp(model):
            return hard

        c = self._client(monkeypatch, fo, responder=_resp)
        with pytest.raises(RuntimeError) as ei:
            await c.ask("写个绕过 payload", use_cache=False)

        assert "拒答" in str(ei.value), "应报出拒答原因"
        assert "m1" not in LLMClient._blocked_models, "拒答不得进全局黑名单"
        cb = fo.breaker_for("unresolved:m1")
        assert cb.failures == 0, (
            f"硬拒答不该记熔断失败（否则按话题误杀健康 provider）；实得 {cb.failures}"
        )
        assert cb.state == "CLOSED"

    @pytest.mark.asyncio
    async def test_empty_return_records_failure(self, monkeypatch):
        """空返回：**记失败**（Provider 侧异常，与退避重试的 5xx/超时同类）。

        这条路径与另两条方向相反：代码自己把空返回归为 transient_seen（值得退避
        重试），而退避重试的同类条件走 except 分支时都记了 on_failure。若此处
        不记，空返回会成为唯一"既重试又不记账"的路径，凭空吃掉 failure_threshold
        名额却让熔断器看不见。
        """
        fo = self._fresh_fo(monkeypatch)

        async def _resp(model):
            return ""

        c = self._client(monkeypatch, fo, responder=_resp)
        with pytest.raises(RuntimeError):
            await c.ask("hi", use_cache=False)

        cb = fo.breaker_for("unresolved:m1")
        assert cb.failures > 0, "空返回应记熔断失败"
        assert cb.state != "CLOSED" or cb.failures > 0

    def test_core_does_not_read_private_breakers(self):
        """静态守卫：core.py 不得跨模块直读 ProviderFailover 私有 `_breakers`。

        用 **AST** 而非纯文本：文本匹配会把解释该缺陷的**注释/docstring** 一并
        命中（本次初版就误报了 `_breaker_group` docstring 里引用 `_breakers` 的
        那一行）。AST 只看真实属性访问，判定精确。

        为何要守：私有成员跨模块访问是契约破坏——重命名 `_breakers` 会静默炸掉
        core.py；而 `if breaker:` 式的 None 静默跳过，正是"siliconflow 失败不
        记账"能长期潜伏的直接原因。
        """
        import ast
        import inspect

        from vulnclaw.ai.core import LLMClient

        tree = ast.parse(inspect.getsource(LLMClient))
        offenders = [
            n.lineno for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and n.attr == "_breakers"
        ]
        assert not offenders, (
            f"core.py 不得访问 ProviderFailover 私有 _breakers（行 {offenders}）"
        )

    def test_core_uses_public_breaker_for(self):
        """正向守卫：core.py 确实经由公共方法 breaker_for() 记账/查状态。"""
        import inspect

        from vulnclaw.ai.core import LLMClient
        from vulnclaw.ai.provider_failover import ProviderFailover

        assert hasattr(ProviderFailover, "breaker_for"), "公共方法缺失"
        src = inspect.getsource(LLMClient)
        assert ".breaker_for(" in src, "core.py 应调用 breaker_for() 而非私有字典"

    def test_breaker_for_creates_on_demand_for_unlisted_provider(self):
        """breaker_for 对不在 priority 里的 provider **按需创建**熔断器。

        回归 2026-10-05 实测缺陷：siliconflow（deepseek 系模型的归属）不在默认
        PROVIDER_PRIORITY=['zhipu','aliyun'] ⇒ 旧代码 `_breakers.get(...)` 恒 None
        ⇒ `if breaker:` 静默跳过 ⇒ 这些模型的失败永远不记入任何熔断器。
        """
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=["zhipu", "aliyun"])
        assert "siliconflow" not in fo.get_status(), "前置：siliconflow 不在 priority"

        cb = fo.breaker_for("siliconflow")
        assert cb is not None, "未登记的 provider 也必须拿到熔断器，否则失败无处记账"
        assert "siliconflow" in fo.get_status(), "按需创建后应出现在状态快照里"

    @pytest.mark.asyncio
    async def test_deepseek_failure_accounted_not_silently_dropped(self, monkeypatch):
        """siliconflow（deepseek 系）的失败必须**真的进熔断器**。

        回归 2026-10-05 实测缺陷的端到端证据：修复前 deepseek-chat 的异常走
        `_breakers.get('siliconflow')` ⇒ None ⇒ `if breaker:` 静默跳过 ⇒ 记 0 次。
        """
        fo = self._fresh_fo(monkeypatch, priority=("zhipu", "aliyun"))

        async def _boom(model):
            raise RuntimeError("API error 500: upstream")

        c = self._client(monkeypatch, fo, models=("deepseek-chat",), responder=_boom)
        with pytest.raises(RuntimeError):
            await c.ask("hi", use_cache=False, retries=0)

        cb = fo.breaker_for("siliconflow")
        assert cb.failures > 0, "siliconflow 的失败被静默丢弃（熔断器不可见）"

    @pytest.mark.asyncio
    async def test_unknown_model_failure_does_not_pollute_zhipu(self, monkeypatch):
        """未知模型名（gpt-4o/ moonshot / OpenRouter xxx/yyy:free）的失败
        **不得**累加到 zhipu 熔断器上。

        回归 2026-10-05 实测缺陷：旧 `_get_model_provider` 默认分支把这些模型
        一律归 zhipu ⇒ 攒够 3 次把**健康的智谱**熔断 ⇒ 真智谱模型被误跳过，
        `ask` 直接抛"所有模型均被熔断跳过"。
        """
        from vulnclaw.ai.core import LLMClient

        fo = self._fresh_fo(monkeypatch, priority=("zhipu", "aliyun"))
        monkeypatch.setattr(LLMClient, "_blocked_models", set())

        async def _boom(model):
            raise RuntimeError("API error 500: upstream")

        c = self._client(monkeypatch, fo, models=("moonshot-v1",), responder=_boom)
        with pytest.raises(RuntimeError):
            await c.ask("hi", use_cache=False, retries=0)

        assert fo.breaker_for("zhipu").failures == 0, (
            "非智谱模型的失败污染了智谱熔断器 —— 攒够 3 次会误杀健康智谱 provider"
        )
        # 但失败本身仍要可见（隔离到自己的分组，而非丢失）
        assert fo.breaker_for("unresolved:moonshot-v1").failures > 0, (
            "未知模型的失败应有独立分组承载，不该既污染 zhipu 又凭空消失"
        )

    def test_ask_with_failover_semantics_unchanged(self):
        """边界：ask_with_failover 保持"按 priority 切换"语义，未被本次改动影响。

        它与 core.py 需要的"按模型列表跳过"语义不同，故 core.py 不改用它；
        此用例把该差异钉住，防止有人日后误把 ask() 切到 ask_with_failover。
        """
        from vulnclaw.ai.provider_failover import ProviderFailover

        seen = []

        async def _never_called(provider, prompt, **kwargs):
            seen.append(provider)
            raise AssertionError("熔断中的 provider 不应被调用")

        fo = ProviderFailover(priority=["zhipu", "aliyun"])
        loop = asyncio.new_event_loop()
        loop.run_until_complete(fo.breaker_for("zhipu").on_failure())
        loop.run_until_complete(fo.breaker_for("zhipu").on_failure())
        loop.run_until_complete(fo.breaker_for("zhipu").on_failure())
        assert fo.breaker_for("zhipu").state == "OPEN"

        # zhipu 熔断 → ask_with_failover 切到 aliyun
        async def _ok(provider, prompt, **kwargs):
            return "from " + provider

        out = loop.run_until_complete(fo.ask_with_failover("p", _ok))
        assert out == "from aliyun", "熔断时应切换到下一个 provider"
        assert seen == []
        loop.close()


class TestBreakerConfig:
    """熔断阈值/超时的配置可配性（2026-10-05）。

    背景：`provider_failover.py` 曾用
        getattr(settings, f"{p}_failure_threshold", 3)
    动态拼名读配置，但 `Settings` 从未声明这些字段，且 `extra="ignore"`
    ⇒ 用户在 .env 配 `ZHIPU_FAILURE_THRESHOLD=5` 永远读不到，恒为兜底 3（假旋钮）。
    修复按项目范式"正式声明 + 默认值与原兜底逐一相同（行为零变化）"处置。

    ⚠️ 声明必须落在 `src/vulnclaw/config/settings.py`（AGENTS.md 铁律：
    "新增配置必须同时在本文件声明"），而该文件本次不允许改动
    （有其他 AI 并行编辑）。因此下面用 monkeypatch 注入**已声明字段**来验证
    读取链路本身是通的——一旦 settings.py 补上声明，这些用例即完整生效。

    注入手法：Settings 是 pydantic 模型，`setattr` 一个未声明字段会直接抛
    `ValueError: "Settings" object has no field`（这正是本项目 no_passive 事故的
    成因），故只能写 `settings.__dict__` 绕过 pydantic 的 __setattr__；
    `monkeypatch.setitem` 负责用例结束后自动还原。
    """

    def test_threshold_and_timeout_read_from_settings(self, monkeypatch):
        """阈值/超时真的能传进 CircuitBreaker（而不是恒为 3/60 兜底）。

        2026-10-05 更新：配置通道已从「动态拼名 `<provider>_failure_threshold`」
        改为**字典字段** `settings.provider_circuit_breaker`。
        改字典的原因：`provider_priority` 可被用户配成任意 provider 名，
        固定字段/拼名必然漏 ⇒ 又变成新的假旋钮（拼名形态还逃过了 TestSettingsNoGhost）。
        """
        from vulnclaw.ai.provider_failover import ProviderFailover, settings as pf_settings

        monkeypatch.setattr(
            pf_settings, "provider_circuit_breaker",
            {"zhipu": {"failure_threshold": 5, "timeout_seconds": 11}}, raising=False)

        fo = ProviderFailover(priority=["zhipu"])
        cb = fo.breaker_for("zhipu")
        assert cb.failure_threshold == 5, "provider_circuit_breaker.threshold 未传入熔断器"
        assert cb.timeout_seconds == 11, "provider_circuit_breaker.timeout 未传入熔断器"

    def test_defaults_unchanged_when_undeclared(self, monkeypatch):
        """未声明时保持 3/60 —— 与修复前兜底逐一相同 ⇒ 行为零变化。"""
        from vulnclaw.ai.provider_failover import (
            DEFAULT_FAILURE_THRESHOLD,
            DEFAULT_TIMEOUT_SECONDS,
            ProviderFailover,
            settings as pf_settings,
        )

        # 显式清掉可能存在的声明，模拟"未声明"状态
        monkeypatch.delitem(pf_settings.__dict__, "zhipu_failure_threshold", raising=False)
        monkeypatch.delitem(pf_settings.__dict__, "zhipu_timeout_seconds", raising=False)

        fo = ProviderFailover(priority=["zhipu"])
        cb = fo.breaker_for("zhipu")
        assert cb.failure_threshold == DEFAULT_FAILURE_THRESHOLD == 3
        assert cb.timeout_seconds == DEFAULT_TIMEOUT_SECONDS == 60

    def test_configurable_threshold_actually_opens_breaker(self):
        """有检测力：把阈值配成 1，1 次失败即 OPEN（阈值真的生效，非摆设）。"""
        from vulnclaw.ai.provider_failover import ProviderFailover

        fo = ProviderFailover(priority=["zhipu"])
        cb = fo.breaker_for("zhipu")
        # 直接改实例属性模拟"配 1"（绕开 settings 未声明的限制，验证消费端语义）
        cb.failure_threshold = 1
        loop = asyncio.new_event_loop()
        loop.run_until_complete(cb.on_failure())
        assert cb.state == "OPEN", "阈值=1 时一次失败就该熔断"
        loop.close()

    def test_settings_has_no_ghost_threshold_fields(self):
        """记录当前事实：Settings 尚未声明这两个字段（假旋钮的根因）。

        这条断言是**如实记录现状**，不是期望：一旦有人补了声明，本用例会红，
        提醒同步删除/改写它（避免"死守卫"）。补声明的规范见 settings.py
        "幽灵配置收口"段落。
        """
        from vulnclaw.config.settings import Settings

        fields = set(getattr(Settings, "model_fields", {}) or {})
        missing = {"zhipu_failure_threshold", "zhipu_timeout_seconds"} - fields
        assert missing, (
            "Settings 已声明 provider 熔断阈值/超时字段 —— "
            "provider_failover 的动态拼名读取现已有真实配置源；"
            "请同步改写 tests/test_sprint1.py::TestBreakerConfig 的相关用例"
        )


class TestPluginMarket:
    """验收用例 PM-01 / PM-02 / PM-03。"""

    def test_list_installed_empty(self):
        """PM-02: 无插件时返回空列表。"""
        from vulnclaw.core.plugin_market import list_installed_plugins
        # TODO: 使用 tmp_path 隔离 manifest
        plugins = list_installed_plugins()
        # 原断言只查类型：`assert isinstance(plugins, list)` 对
        # "返回了脏数据/非空" 一样成立，与用例名承诺的"**空**列表"不符。
        # 空列表本身就是 list，故 isinstance 恒真 ⇒ 纯装饰性断言。
        assert isinstance(plugins, list)
        assert plugins == [], f"PM-02 要求无插件时返回空列表，实得 {plugins!r}"

    @pytest.mark.integration
    def test_plugin_install_slack_notifier(self):
        """PM-01: 安装 slack_notifier → 文件存在 + manifest 更新。

        需 mock GitHub Releases API，当前**未实现**⇒ 打 `integration` 标记，
        使其在默认闸门里显式呈现为"未覆盖"，不再冒充已通过的验收项。
        """
        pytest.skip("需要 mock GitHub Releases API")

    def test_plugin_checksum_mismatch(self, tmp_path):
        """PM-03: SHA256 不匹配 → 校验失败。

        原断言 `assert ChecksumMismatchError is not None` **恒真**：紧跟在
        `from ... import ChecksumMismatchError` 之后，只要 import 成功就必然成立，
        而 import 失败本身会让用例报错 ⇒ 该断言零信息量，PM-03 实为未覆盖。

        改为直接验证 `install_plugin` 据以抛 `ChecksumMismatchError` 的那个
        判定函数 `_verify_sha256`（纯本地、无需网络/GitHub）：
          期望值一致 → True；被篡改 → False；期望值为空 → 跳过校验返回 True。
        """
        import hashlib

        from vulnclaw.core.plugin_market import ChecksumMismatchError, _verify_sha256

        blob = tmp_path / "plugin.zip"
        blob.write_bytes(b"PK\x03\x04fake-plugin-bytes")
        digest = hashlib.sha256(blob.read_bytes()).hexdigest()

        assert _verify_sha256(str(blob), digest) is True, "期望值一致时应校验通过"
        # 这才是 PM-03 的核心：摘要不符必须判否（install_plugin 据此抛错）
        assert _verify_sha256(str(blob), "0" * 64) is False, (
            "SHA256 不匹配必须校验失败——否则篡改的插件包会被安装"
        )
        assert _verify_sha256(str(blob), "") is True, "无期望值时应跳过校验（保持既有语义）"
        assert issubclass(ChecksumMismatchError, RuntimeError)


class TestMultiTargetContext:
    """验收用例 MTC-01 / MTC-02 / MTC-03。"""

    def test_memory_fallback(self):
        """MTC-02: redis_url=None → 降级内存模式。"""
        from vulnclaw.dag.multi_target_context import MultiTargetContext

        ctx = MultiTargetContext(redis_url=None, prefix="t1")
        assert ctx.is_redis_mode is False

        loop = asyncio.new_event_loop()
        loop.run_until_complete(ctx.set("key1", "value1"))
        val = loop.run_until_complete(ctx.get("key1"))
        assert val == "value1"
        loop.close()

    def test_prefix_isolation(self):
        """MTC-03: 两个 prefix 写同 key，互不影响。"""
        from vulnclaw.dag.multi_target_context import MultiTargetContext

        ctx1 = MultiTargetContext(redis_url=None, prefix="t1")
        ctx2 = MultiTargetContext(redis_url=None, prefix="t2")

        loop = asyncio.new_event_loop()
        loop.run_until_complete(ctx1.set("a", 1))
        loop.run_until_complete(ctx2.set("a", 2))
        assert loop.run_until_complete(ctx1.get("a")) == 1
        assert loop.run_until_complete(ctx2.get("a")) == 2
        loop.close()

    @pytest.mark.integration
    def test_redis_mode(self):
        """MTC-01: Redis 可用时正常读写（需要 redis 服务）。

        函数体**只有一个 skip** ⇒ MTC-01 从未被真正验证过，但用例仍以
        "未失败"计入总数与覆盖率。打 `integration` 标记，让它在默认闸门中
        显式呈现为未覆盖，而不是冒充已通过的验收项。
        （`tests/conftest.py` 强制 `REDIS_URL=""`，进程内无法进入 Redis 模式。）
        """
        pytest.skip("需要 Redis 服务")


class TestAdaptiveConcurrency:
    """验收用例 AC-01 / AC-02 / AC-03。"""

    def test_fast_target_increases_concurrency(self):
        """AC-01: 200ms 响应 → 并发增加。"""
        from vulnclaw.core.adaptive_concurrency import AdaptiveConcurrency

        ac = AdaptiveConcurrency(initial=4, min_val=1, max_val=20)
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            ac.adjust({"avg_rt": 0.2, "error_rate": 0.0})
        )
        assert result >= 4
        loop.close()

    def test_slow_target_decreases_concurrency(self):
        """AC-02: 8s 响应 → 并发减少。"""
        from vulnclaw.core.adaptive_concurrency import AdaptiveConcurrency

        ac = AdaptiveConcurrency(initial=4, min_val=1, max_val=20)
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            ac.adjust({"avg_rt": 8.0, "error_rate": 0.0})
        )
        assert result <= 3
        loop.close()

    def test_high_error_rate_min_concurrency(self):
        """AC-03: 50% 超时 → 返回 min=1。"""
        from vulnclaw.core.adaptive_concurrency import AdaptiveConcurrency

        ac = AdaptiveConcurrency(initial=4, min_val=1, max_val=20)
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            ac.adjust({"avg_rt": 5.0, "error_rate": 0.5})
        )
        assert result == 1
        loop.close()


# ============================================================
# 熔断器阈值/超时配置（2026-10-05；假旋钮修复的守卫）
# ============================================================
class TestProviderCircuitBreakerConfig:
    """`settings.provider_circuit_breaker` 必须**真能**配置熔断器阈值/超时。

    背景：此前 `ai/provider_failover.py` 用 `getattr(settings, f"{p}_failure_threshold", 3)`
    **动态拼名**读取，而 `Settings` 从未声明这些名字 ⇒ `extra="ignore"` 下恒取兜底 3/60，
    用户在 .env 配 `ZHIPU_FAILURE_THRESHOLD=5` **不生效**（已实测确认）。
    修复：`settings.py` 补声明 `provider_circuit_breaker: Dict[str, Dict[str, int]]`。
    选字典而非固定字段：provider 名来自可配的 `PROVIDER_PRIORITY`，固定字段必然漏。
    """

    def test_config_declared_in_settings(self):
        """字段必须在 Settings 正式声明（否则 extra=ignore 下 env 配了也不生效）。"""
        from vulnclaw.config.settings import Settings
        assert "provider_circuit_breaker" in Settings.model_fields, (
            "provider_circuit_breaker 未在 Settings 声明 ⇒ PROVIDER_CIRCUIT_BREAKER "
            "env 配了会被 extra=ignore 静默丢弃（假旋钮）")

    def test_no_dynamic_fstring_settings_lookup_remains(self):
        """不得残留 `<provider>_failure_threshold` 式动态拼名读取。

        纯文本断言：拼名 getattr 匹配不到 `TestSettingsNoGhost` 守卫（它只认字面量），
        属已知盲区，故此处补一条显式反向守卫，防止有人改回旧写法。
        """
        from pathlib import Path
        src = (Path(__file__).resolve().parents[1]
               / "src/vulnclaw/ai/provider_failover.py").read_text(encoding="utf-8")
        for pat in ('f"{provider}_failure_threshold"',
                    'f"{provider}_timeout_seconds"'):
            assert pat not in src, (
                f"provider_failover.py 残留动态拼名 settings 读取（{pat}）—— "
                "该形态在 extra=ignore 下恒取兜底值，用户配置不生效")

    def test_config_reaches_breaker(self, monkeypatch):
        """配置值必须真的传到 CircuitBreaker（不是被读出来就丢）。"""
        from vulnclaw.ai import provider_failover as pf
        from vulnclaw.config.settings import settings as st

        monkeypatch.setattr(st, "provider_circuit_breaker",
                            {"zhipu": {"failure_threshold": 9, "timeout_seconds": 11}},
                            raising=False)
        b = pf._new_breaker("zhipu")
        assert b.failure_threshold == 9
        assert b.timeout_seconds == 11

    def test_missing_provider_falls_back_to_defaults(self, monkeypatch):
        """未在配置里出现的 provider 必须回落到默认 3/60（不得 KeyError）。"""
        from vulnclaw.ai import provider_failover as pf
        from vulnclaw.config.settings import settings as st

        monkeypatch.setattr(st, "provider_circuit_breaker",
                            {"other": {"failure_threshold": 9}}, raising=False)
        b = pf._new_breaker("zhipu")
        assert b.failure_threshold == pf.DEFAULT_FAILURE_THRESHOLD
        assert b.timeout_seconds == pf.DEFAULT_TIMEOUT_SECONDS

    def test_malformed_config_falls_back_not_crash(self, monkeypatch):
        """配置值非法（非数字）时回落默认，**不得抛异常中断扫描**。"""
        from vulnclaw.ai import provider_failover as pf
        from vulnclaw.config.settings import settings as st

        monkeypatch.setattr(st, "provider_circuit_breaker",
                            {"zhipu": {"failure_threshold": "abc", "timeout_seconds": None}},
                            raising=False)
        b = pf._new_breaker("zhipu")   # 不应抛
        assert b.failure_threshold == pf.DEFAULT_FAILURE_THRESHOLD
        assert b.timeout_seconds == pf.DEFAULT_TIMEOUT_SECONDS

    def test_defaults_unchanged_from_legacy_getattr(self):
        """默认值必须与原 getattr 兜底值一致（3/60）⇒ 行为零变化。"""
        from vulnclaw.ai import provider_failover as pf
        assert pf.DEFAULT_FAILURE_THRESHOLD == 3
        assert pf.DEFAULT_TIMEOUT_SECONDS == 60



if __name__ == "__main__":
    pytest.main([__file__, "-v"])
