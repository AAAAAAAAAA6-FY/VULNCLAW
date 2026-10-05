# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SP20 分布式模块测试：DistributedWorker 专项测试（A 线，全 mock Redis）。

覆盖（全部离线，不连真实 Redis，patch redis.asyncio.from_url 返回 fake client）：
- a) pull_task：XREADGROUP 拉到任务 -> 返回 task、assigned key 被 set、
     任务被打上 assigned_to / assigned_at / status=running；
- b) pull_task：TTL 过期任务被丢弃（返回 None）且 xack 被调用；
- c) pull_task：空队列返回 None；
- d) execute_task：真实执行 NODE_EXECUTORS 中纯逻辑的 SUBGRAPH 执行器
     （RECON 执行器需联网扫描 + LLM，离线单测不可用，改用同为真实执行器的
     execute_subgraph_node，覆盖 NodeType 解析 -> 执行器查找 -> DAGNode 构造 -> 执行）；
- e) execute_task：未知 type -> status=failed 且不抛错；
- f) report_result：写 result key、删 assigned、XACK stream、RPUSH results 队列；
- g) get_stats：基础字段齐全。
- h) stop()：有界排空 —— 只**等待** in-flight 收尾，**绝不代任务 ACK**；受上限约束、可被取消中断
    （2026-09-30 新增：审计项「Worker 缺优雅停机」的正确修法，见文末）。
- i) start()：子循环异常时**连带回收兄弟任务** —— gather 默认不取消其余任务，
    而 `_heartbeat_loop` 无任何兜底 ⇒ 心跳一挂，任务循环会变无主孤儿继续消费
    Master 派发的任务（2026-10-04 新增：全仓 asyncio 正确性审计）。
"""
import asyncio
import json
import time
from unittest.mock import AsyncMock

import pytest

from vulnclaw.distributed.worker import DistributedWorker

_PREFIX = "vulnclaw"
_STREAM_KEY = f"{_PREFIX}:tasks"
_GROUP_NAME = f"{_PREFIX}:workers"


class _FakeRedis:
    """纯 mock Redis 客户端：全部方法为 AsyncMock，不连接真实 Redis。"""

    def __init__(self):
        self.ping = AsyncMock(return_value=True)
        self.set = AsyncMock()
        # P0-10：结果上报改为 SETNX 抢占（幂等），claim 成功 = True
        self.setnx = AsyncMock(return_value=True)
        self.get = AsyncMock()
        self.hset = AsyncMock()
        self.setex = AsyncMock()
        self.xgroup_create = AsyncMock()
        self.xreadgroup = AsyncMock()
        self.xack = AsyncMock()
        self.delete = AsyncMock()
        self.rpush = AsyncMock()
        self.close = AsyncMock()


@pytest.fixture
def fake_redis(monkeypatch):
    """patch redis.asyncio.from_url，返回 fake client（worker._connect 内部 ping 走 fake）。"""
    fake = _FakeRedis()
    monkeypatch.setattr("redis.asyncio.from_url", lambda *a, **k: fake)
    return fake


async def _connected_worker(fake):
    """构造 DistributedWorker 并完成 _connect，断言 ping 确实走了 fake。"""
    w = DistributedWorker(redis_url="redis://localhost:6379/0", prefix=_PREFIX)
    await w._connect()
    assert fake.ping.await_count == 1
    return w


# ---------------------------------------------------------------------------
# a) pull_task：正常拉到任务并标记分配
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_a_pull_task_assigns_and_marks_running(fake_redis):
    w = await _connected_worker(fake_redis)
    payload = {"task_id": "t-001", "type": "subgraph", "target": "", "params": {}}
    fake_redis.xreadgroup.return_value = [
        [_STREAM_KEY, [("msg-1", {"task": json.dumps(payload)})]]
    ]

    task = await w.pull_task(timeout=0)

    assert task is not None
    assert task["task_id"] == "t-001"
    assert task["assigned_to"] == w._worker_id
    assert "assigned_at" in task
    assert task["status"] == "running"
    assert w._current_msg_id == "msg-1"
    assert w._current_task == task
    fake_redis.set.assert_awaited_once()
    assert fake_redis.set.await_args.args[0] == f"{_PREFIX}:assigned:{w._worker_id}:t-001"


# ---------------------------------------------------------------------------
# b) pull_task：TTL 过期任务丢弃并 ACK
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_b_pull_task_drops_expired_ttl(fake_redis):
    w = await _connected_worker(fake_redis)
    expired = {"task_id": "t-002", "type": "subgraph", "ttl": 30, "submitted_at": time.time() - 100}
    fake_redis.xreadgroup.return_value = [
        [_STREAM_KEY, [("msg-2", {"task": json.dumps(expired)})]]
    ]

    task = await w.pull_task(timeout=0)

    assert task is None
    fake_redis.xack.assert_awaited_once_with(_STREAM_KEY, _GROUP_NAME, "msg-2")
    fake_redis.set.assert_not_awaited()


# ---------------------------------------------------------------------------
# c) pull_task：空队列返回 None
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_c_pull_task_empty_queue_returns_none(fake_redis):
    w = await _connected_worker(fake_redis)
    fake_redis.xreadgroup.return_value = []

    task = await w.pull_task(timeout=0)

    assert task is None
    fake_redis.xack.assert_not_awaited()
    fake_redis.set.assert_not_awaited()


# ---------------------------------------------------------------------------
# d) execute_task：真实执行（SUBGRAPH 纯逻辑执行器，全链路）
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_d_execute_task_real_executor_success(fake_redis):
    """真实执行 NODE_EXECUTORS。

    RECON 执行器（execute_recon_node）会启动 V100Orchestrator 做真实扫描
    （联网 + LLM），离线单测不可用；SUBGRAPH（execute_subgraph_node）为
    NODE_EXECUTORS 中的纯逻辑真实执行器，完整覆盖 _execute_node 的
    NodeType 解析 -> 执行器查找 -> DAGNode 构造 -> 执行 链路。
    """
    w = await _connected_worker(fake_redis)
    task = {"task_id": "t-003", "type": "subgraph", "target": "", "params": {}}

    result = await w.execute_task(task)

    assert result["task_id"] == "t-003"
    assert result["status"] == "success"
    assert result["worker_id"] == w._worker_id
    assert result["subgraph_id"] == "t-003"
    assert result["completed_at"] > 0
    assert w._tasks_completed == 1
    assert w._tasks_failed == 0


# ---------------------------------------------------------------------------
# e) execute_task：未知 type -> failed 且不抛错
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_e_execute_task_unknown_type_fails_gracefully(fake_redis):
    w = await _connected_worker(fake_redis)
    task = {"task_id": "t-004", "type": "no_such_type"}

    result = await w.execute_task(task)

    assert result["task_id"] == "t-004"
    assert result["status"] == "failed"
    assert "error" in result
    assert result["worker_id"] == w._worker_id
    assert w._tasks_failed == 1
    assert w._tasks_completed == 0


# ---------------------------------------------------------------------------
# f) report_result：ACK + 结果 key + results 队列
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_f_report_result_acks_and_queues(fake_redis):
    w = await _connected_worker(fake_redis)
    w._current_msg_id = "msg-1"
    result = {"status": "success", "task_id": "t-005"}

    await w.report_result("t-005", result)

    fake_redis.xack.assert_awaited_once_with(_STREAM_KEY, _GROUP_NAME, "msg-1")
    assert w._current_msg_id is None
    fake_redis.setnx.assert_awaited_once_with(f"{_PREFIX}:result:t-005", json.dumps(result, default=str))
    fake_redis.delete.assert_awaited_once_with(f"{_PREFIX}:assigned:{w._worker_id}:t-005")
    fake_redis.rpush.assert_awaited_once()
    queued = json.loads(fake_redis.rpush.await_args.args[1])
    assert queued["task_id"] == "t-005"
    assert queued["worker_id"] == w._worker_id
    assert queued["result"]["status"] == "success"


# ---------------------------------------------------------------------------
# g) get_stats：基础字段
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_g_get_stats_basic_fields(fake_redis):
    w = await _connected_worker(fake_redis)
    w._tasks_completed = 3
    w._tasks_failed = 1
    w._current_task = {"task_id": "t-006"}

    stats = w.get_stats()

    assert stats["worker_id"] == w._worker_id
    assert stats["capabilities"] == w._capabilities
    assert stats["completed"] == 3
    assert stats["failed"] == 1
    assert stats["running"] is False
    assert stats["current_task"] == "t-006"

    w._current_task = None
    assert w.get_stats()["current_task"] is None


# ---------------------------------------------------------------------------
# h) stop()：有界排空（只等不 ACK）
#
# 背景：审计称「Worker 缺优雅停机」。正确修法**不是**在 stop() 里补 ACK ——
# ACK 的归属是 report_result()（任务真正完成后才 ACK）。若在 stop 里裸 ACK，
# 消息会从消费组删除、Master 不再重分配 ⇒ **静默丢任务**，比"不排空"更糟。
# 所以这里锁死的不变量是：**任何情况下 stop() 都不调用 xack**。
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_h1_stop_without_inflight_closes_redis(fake_redis):
    w = await _connected_worker(fake_redis)
    await w.stop()
    fake_redis.close.assert_awaited_once()
    fake_redis.xack.assert_not_awaited()


@pytest.mark.asyncio
async def test_h2_stop_waits_inflight_without_acking(fake_redis, monkeypatch):
    """in-flight 任务在窗口内收尾 ⇒ stop() 等到它结束，但**绝不代它 ACK**。"""
    monkeypatch.setattr(DistributedWorker, "STOP_DRAIN_TIMEOUT", 5.0)
    monkeypatch.setattr(DistributedWorker, "STOP_DRAIN_POLL", 0.05)
    w = await _connected_worker(fake_redis)
    w._current_task = {"task_id": "t-100"}
    w._current_msg_id = "msg-100"

    async def _finish_soon():
        await asyncio.sleep(0.2)
        w._current_task = None  # 模拟 report_result 走完后清空

    bg = asyncio.create_task(_finish_soon())
    await w.stop()
    await bg

    assert w._current_task is None                  # 排空成功
    fake_redis.close.assert_awaited_once()
    fake_redis.xack.assert_not_awaited()            # 关键：不代 ACK
    assert w._current_msg_id == "msg-100"           # 未 ACK ⇒ 由 report_result 负责


@pytest.mark.asyncio
async def test_h3_stop_drain_is_bounded_and_leaves_unacked(fake_redis, monkeypatch):
    """in-flight 永不结束 ⇒ stop() 必须在上限内退出，且保持未 ACK（不静默丢任务）。"""
    monkeypatch.setattr(DistributedWorker, "STOP_DRAIN_TIMEOUT", 0.3)
    monkeypatch.setattr(DistributedWorker, "STOP_DRAIN_POLL", 0.05)
    w = await _connected_worker(fake_redis)
    w._current_task = {"task_id": "t-101"}
    w._current_msg_id = "msg-101"

    t0 = time.time()
    await w.stop()
    elapsed = time.time() - t0

    assert elapsed < 3.0, f"排空未受上限约束，耗时 {elapsed:.1f}s"
    assert w._current_task is None
    fake_redis.close.assert_awaited_once()
    fake_redis.xack.assert_not_awaited()            # 超时也不 ACK ⇒ Master 会重分配
    assert w._current_msg_id == "msg-101"


@pytest.mark.asyncio
async def test_h4_stop_drain_interrupted_by_cancel_still_closes_redis(fake_redis, monkeypatch):
    """排空途中被取消（二次 Ctrl+C）⇒ 立即退出，且仍要关 Redis、不 ACK。"""
    monkeypatch.setattr(DistributedWorker, "STOP_DRAIN_TIMEOUT", 10.0)
    monkeypatch.setattr(DistributedWorker, "STOP_DRAIN_POLL", 0.05)
    w = await _connected_worker(fake_redis)
    w._current_task = {"task_id": "t-102"}

    stop_task = asyncio.create_task(w.stop())
    await asyncio.sleep(0.2)
    stop_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stop_task

    fake_redis.close.assert_awaited_once()          # finally 保证连接不泄漏
    fake_redis.xack.assert_not_awaited()


# ---------------------------------------------------------------------------
# i) start()：子循环异常必须连带回收兄弟任务（2026-10-04 新增）
#
# 事故：`asyncio.gather` 默认 `return_exceptions=False` ⇒ 任一子任务抛错就**立即上抛
# 且不取消其余任务**。而这里两侧不对称：`_task_loop` 自带 `except Exception` 兜底，
# `_heartbeat_loop` **完全没有**兜底 ⇒ 心跳侧一次 Redis 断连就让 `start()` 抛出去，
# `task_task` 变成无主孤儿：继续 pull_task / 执行任务，而 `stop()` 只等 `_current_task`
# 收尾、根本够不到那个循环 ⇒ 一个"已经死了"的 worker 仍在悄悄消费 Master 派发的任务
# 且永不上报结果。
#
# 为什么用**行为断言**而不是静态扫 `gather` 写法：全仓 46 处 gather 里绝大多数是正确
# 的（子协程自带 try/except、或配 return_exceptions=True、或显式 cancel 回收 ——
# 见 phases_executor.py:1361、mcp_server.py:2322-2326、phases_executor.py:1796-1803）。
# 静态特征匹配必然误报，而会误报的守卫必然被加白名单绕过，最终养成"又误报"的忽略
# 习惯，连真缺陷一起忽略。宁可退化成一条零误报的行为断言。
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_i1_start_cancels_task_loop_when_heartbeat_loop_raises(fake_redis, monkeypatch):
    """心跳循环抛错 ⇒ start() 上抛，且任务循环**必须**收到取消（不得变成无主孤儿）。"""
    w = await _connected_worker(fake_redis)
    monkeypatch.setattr(DistributedWorker, "register", AsyncMock())  # start() 开头会 register

    task_loop_cancelled = False

    async def _boom():
        # 心跳侧真实故障的替身：_heartbeat_loop 本身没有任何 except 兜底
        raise RuntimeError("redis down")

    async def _forever():
        nonlocal task_loop_cancelled
        try:
            await asyncio.sleep(3600)  # 模拟"永不结束的任务循环"
        except asyncio.CancelledError:
            task_loop_cancelled = True
            raise

    monkeypatch.setattr(w, "_heartbeat_loop", _boom)
    monkeypatch.setattr(w, "_task_loop", _forever)

    with pytest.raises(RuntimeError, match="redis down"):
        await w.start()

    assert task_loop_cancelled is True, (
        "gather 抛错后任务循环未被取消 ⇒ 它会继续 pull_task/执行任务，"
        "而 start() 已退出、stop() 也够不到它（孤儿 worker 静默消费 Master 任务）"
    )
