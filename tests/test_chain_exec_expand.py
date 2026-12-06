# -*- coding: utf-8 -*-
"""P1-7 补全守卫：chain 执行器扩容 4→6（2026-12-01，lead 亲办）。

登记表/冻结断言/新执行器三面锁定；redis 执行器只读语义（禁写命令）为危险红线。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from tests.lab import LOOPBACK_BASE  # noqa: E402  回环基址单一事实源（P1-5 教义）

_PROJECT = Path(__file__).resolve().parent.parent
_SRC = _PROJECT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from vulnclaw.ai.orchestration.phases.phases_executor import (  # noqa: E402
    _CHAIN_EXECUTORS,
    _chain_cross_role,
    _chain_redis_unauth,
)


def test_registry_has_six_entries():
    """登记表 6 条（原 4 + 本轮 2）。"""
    assert len(_CHAIN_EXECUTORS) == 6, sorted(_CHAIN_EXECUTORS)
    assert "chain:redis_unauth_exec" in _CHAIN_EXECUTORS
    assert "chain:cross_role_exec" in _CHAIN_EXECUTORS


def test_new_executors_callable():
    """两个新执行器可调用（协程函数）。"""
    import inspect
    assert inspect.iscoroutinefunction(_chain_redis_unauth)
    assert inspect.iscoroutinefunction(_chain_cross_role)


def test_redis_executor_readonly_semantics():
    """危险红线：redis 执行器源码不得含写命令（SET/DEL/FLUSHALL/CONFIG）。"""
    import inspect
    src = inspect.getsource(_chain_redis_unauth)
    # 只断言「实际发送字节」只含 PING/INFO（docstring 说明性文字不参与）
    sent = re.search(r"_writer.write\((.+?)\)", src)
    assert sent, "未找到写探测字节的代码"
    assert "PING" in sent.group(1) and "INFO" in sent.group(1)
    for bad in ("DEL ", "FLUSHALL", "CONFIG SET", "SETRANGE"):
        assert bad not in sent.group(1), f"写命令进入发送字节: {bad}"


@pytest.mark.asyncio
async def test_redis_executor_unreachable_returns_zero():
    """目标不可达 → fail-safe 返回 0（不抛异常）。"""
    finding = {"url": "http://127.0.0.1:63999/?x=1", "parameter": "p"}

    class _FakeEngine:
        def _add_finding(self, f):
            raise AssertionError("不可达时不应产出 finding")

    r = await _chain_redis_unauth(_FakeEngine(), finding)
    assert r == 0


@pytest.mark.asyncio
async def test_cross_role_no_legs_returns_zero():
    """缺四腿观测 → 返回 0（如实记前提不足）。"""
    finding = {"url": LOOPBACK_BASE + "/x", "parameter": "p"}

    class _FakeEngine:
        def _add_finding(self, f):
            raise AssertionError("缺腿时不应产出 finding")

    r = await _chain_cross_role(_FakeEngine(), finding)
    assert r == 0

