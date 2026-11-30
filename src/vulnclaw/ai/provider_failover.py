# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 1 模块 1：Provider 故障转移 + 熔断器。

在 ProviderBalancer 之上增加一层故障转移逻辑：当主 Provider 连续失败时
自动切换到备用 Provider，并支持熔断恢复（CLOSED → OPEN → HALF_OPEN）。

集成点：ai/core.py 的 LLMClient.ask() 通过**公共方法** `breaker_for()` 逐模型
查询/记账本模块的熔断器（不走 `ask_with_failover`：那方法的语义是"在 priority
列表里切换 provider"，而 ask() 的语义是"在给定模型列表里跳过熔断的模型"，
两者不可互换）。配置项：core/settings.py 增加 PROVIDER_PRIORITY。
"""
import asyncio
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# Fallback threshold/circuit break timeout **fallback value**.
# Reason for choosing dictionary instead of fixed fields: provider name comes from configurable `PROVIDER_PRIORITY`,
# ⚠️ Legacy **guard blind spot**: `TestSettingsNoGhost` only matches literal `getattr(settings,"***",…)`,
# f-string name shape still does not match ⇒ This class's "dynamic ghost" guard level is not covered yet (recorded in handover document).
DEFAULT_FAILURE_THRESHOLD = 3
DEFAULT_TIMEOUT_SECONDS = 60


def _new_breaker(provider: str) -> "CircuitBreaker":
    """按 provider 名新建熔断器（阈值/超时来自 `settings.provider_circuit_breaker`）。

    配置格式：`{"zhipu": {"failure_threshold": 5, "timeout_seconds": 30}}`。
    缺项或配置异常一律回落到 `DEFAULT_FAILURE_THRESHOLD` / `DEFAULT_TIMEOUT_SECONDS`
    （3 / 60，与原 getattr 兜底值逐一相同 ⇒ 行为零变化）。
    """
    failure_threshold = DEFAULT_FAILURE_THRESHOLD
    timeout_seconds = DEFAULT_TIMEOUT_SECONDS
    try:
        # Inline default values are dead code, using `getattr` is actually `TestNoNewGetattrSettingsFallback`
        # Ratchet guard intercepts (this guard explicitly written: new configuration reading must go through explicit properties).
        # Outer try still retained: circuit breaker is a **protective component**, configuration read failure should not interrupt scanning.
        conf = (settings.provider_circuit_breaker or {}).get(provider) or {}
        # ⚠️ `int(...)` may throw (configured with non-numeric/boolean string) ⇒ Independent try for each, fallback to default value instead of crashing scanning
        try:
            failure_threshold = int(conf.get("failure_threshold", failure_threshold))
        except (TypeError, ValueError):
            logger.warning(
                f"[Failover] {provider}.failure_threshold 配置非法，回落 {DEFAULT_FAILURE_THRESHOLD}")
        try:
            timeout_seconds = int(conf.get("timeout_seconds", timeout_seconds))
        except (TypeError, ValueError):
            logger.warning(
                f"[Failover] {provider}.timeout_seconds 配置非法，回落 {DEFAULT_TIMEOUT_SECONDS}")
    except Exception as exc:  # noqa: BLE001 - 熔断配置读取失败须回落默认阈值（保护组件不得阻断扫描）
        # Circuit breaker is a "protective component", its configuration read failure should not interrupt scanning ⇒ fallback to default
        logger.warning(f"[Failover] 读取 provider_circuit_breaker 失败，用默认阈值: {exc}")
    return CircuitBreaker(
        failure_threshold=failure_threshold,
        timeout_seconds=timeout_seconds,
    )


class CircuitBreakerOpenError(RuntimeError):
    """熔断器处于 OPEN 状态，请求被直接拒绝。"""


class AllProvidersFailedError(RuntimeError):
    """所有 Provider 均失败。"""


class CircuitBreaker:
    """单 Provider 熔断器。

    状态机：CLOSED（正常）→ OPEN（熔断）→ HALF_OPEN（试探）→ CLOSED/OPEN。
    - CLOSED：连续失败达 failure_threshold → 切换 OPEN
    - OPEN：直接拒绝请求；timeout_seconds 后 → HALF_OPEN
    - HALF_OPEN：允许一次试探调用，成功 → CLOSED，失败 → OPEN
    """

    def __init__(self, failure_threshold: int = 3, timeout_seconds: int = 60):
        self.failure_threshold = failure_threshold
        self.timeout_seconds = timeout_seconds
        self._state = "CLOSED"
        self._failures = 0
        self._last_fail_time: Optional[float] = None
        self._lock = asyncio.Lock()

    @property
    def state(self) -> str:
        """当前熔断状态（含 OPEN→HALF_OPEN 自动转换判定）。"""
        if self._state == "OPEN" and self._last_fail_time is not None:
            if time.time() - self._last_fail_time >= self.timeout_seconds:
                self._state = "HALF_OPEN"
                logger.info("   [CircuitBreaker] OPEN → HALF_OPEN（试探）")
        return self._state

    @property
    def failures(self) -> int:
        return self._failures

    @property
    def last_fail(self) -> Optional[float]:
        return self._last_fail_time

    async def on_success(self) -> None:
        async with self._lock:
            self._failures = 0
            self._state = "CLOSED"

    async def on_failure(self) -> None:
        async with self._lock:
            self._failures += 1
            self._last_fail_time = time.time()
            if self._failures >= self.failure_threshold:
                self._state = "OPEN"
                logger.warning(
                    f"   [CircuitBreaker] CLOSED → OPEN（连续失败 {self._failures} 次）"
                )
            elif self._state == "HALF_OPEN":
                self._state = "OPEN"

    def to_dict(self) -> Dict:
        return {
            "state": self._state,
            "failures": self._failures,
            "last_fail": self._last_fail_time,
        }


class ProviderFailover:
    """Provider 故障转移管理器。

    按 priority 顺序尝试各 Provider，每个 Provider 由独立 CircuitBreaker 保护。
    全部失败 → 抛出 AllProvidersFailedError。
    """

    def __init__(self, priority: Optional[List[str]] = None):
        self.priority = priority or settings.provider_priority
        self._breakers: Dict[str, CircuitBreaker] = {
            p: _new_breaker(p) for p in self.priority
        }
        self._current_provider: Optional[str] = None
        logger.info(f"🔌 ProviderFailover 初始化: {self.priority}")

    @property
    def current_provider(self) -> Optional[str]:
        return self._current_provider

    def breaker_for(self, provider: str) -> CircuitBreaker:
        """取指定 provider 的熔断器（**不存在则按需创建**并记账）。

        供 ai/core.py 的 LLMClient.ask() 使用，取代此前跨模块直读私有
        `self._failover._breakers.get(provider)`。语义与 `ask_with_failover`
        **不同**，不可互换：

        - `ask_with_failover`：**按 priority 顺序切换 provider**，把"调哪个
          provider"这件事交给本模块，失败自动换下一个，全败抛
          AllProvidersFailedError。
        - `breaker_for`：**不发起任何调用**，只把"某个 provider 的熔断状态 /
          记账入口"交给调用方，让调用方按**自己给定的模型列表**决定跳过与切换。

        按需创建的原因：熔断表原先只含 `provider_priority` 里的 provider，而
        core.py 的 `_get_model_provider` 会把 deepseek 映射成 `siliconflow`——
        它不在默认 PROVIDER_PRIORITY=['zhipu','aliyun'] 里 ⇒ `.get()` 恒为 None
        ⇒ `if breaker:` 静默跳过 ⇒ **siliconflow 系模型的失败永远不记入任何
        熔断器**（熔断器只对 zhipu/aliyun 可见）。改为按需创建后，任何被路由到的
        provider 都自带熔断器，失败不再静默丢失。

        Args:
            provider: provider 名（来自 core.py 的模型名映射）。

        Returns:
            该 provider 的 CircuitBreaker（永不返回 None）。
        """
        breaker = self._breakers.get(provider)
        if breaker is None:
            breaker = _new_breaker(provider)
            self._breakers[provider] = breaker
            logger.info(f"   [Failover] provider {provider} 不在 priority {self.priority}，按需创建熔断器")
        return breaker

    def get_status(self) -> Dict[str, Dict]:
        """返回各 Provider 的熔断状态快照。"""
        return {p: cb.to_dict() for p, cb in self._breakers.items()}

    async def ask_with_failover(
        self,
        prompt: str,
        ask_fn: Callable[[str, str], Awaitable[str]],
        **kwargs: Any,
    ) -> str:
        """按优先级顺序尝试 Provider，失败自动切换。

        Args:
            prompt: 发送给 LLM 的提示词。
            ask_fn: 接受 (provider, prompt) 的异步函数，返回模型响应文本。
            **kwargs: 透传给 ask_fn 的额外参数。

        Returns:
            模型响应文本。

        Raises:
            AllProvidersFailedError: 所有 Provider 均失败。
        """
        last_error: Optional[Exception] = None
        for provider in self.priority:
            breaker = self._breakers[provider]
            state = breaker.state
            if state == "OPEN":
                logger.info(f"   [Failover] {provider} 熔断中，跳过")
                continue
            try:
                result = await ask_fn(provider, prompt, **kwargs)
                await breaker.on_success()
                self._current_provider = provider
                logger.debug(f"   [Failover] {provider} 调用成功")
                return result
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                await breaker.on_failure()
                last_error = exc
                logger.warning(
                    f"   [Failover] {provider} 失败({breaker.failures}/{breaker.failure_threshold}): {exc}"
                )
                continue
        raise AllProvidersFailedError(
            f"所有 Provider 均失败，最后错误: {last_error}"
        )


_failover: Optional[ProviderFailover] = None


def get_provider_failover() -> ProviderFailover:
    """获取全局 ProviderFailover 单例。"""
    global _failover
    if _failover is None:
        _failover = ProviderFailover()
    return _failover
