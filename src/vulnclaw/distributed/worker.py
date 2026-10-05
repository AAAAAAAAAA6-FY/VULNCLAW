# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 4 模块 4：分布式 Worker 节点。

职责：
1. 向 Master 注册能力
2. 从任务队列拉取任务
3. 执行 DAG 节点
4. 上报结果 + 心跳

工作循环：
  register → (pull_task → execute → report_result → heartbeat) loop → shutdown
"""
import asyncio
import json
import time
import uuid
from typing import Dict, List, Optional

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.distributed import (
    PROTOCOL_VERSION,
    envelope_fatal_errors,
    task_scope_violations,
    verify_task_signature,
    warn_unsigned_transport,
)

# 任务 type 别名表（P3-3）：投递端用业务语义命名，NodeType 用枚举值，两边需要一张映射。
# 提取为模块级函数，供"信封致命校验"与"真正执行"共用，避免两处各写一份而漂移。
_TASK_TYPE_ALIASES = {
    "recon_sub": "RECON_SUB",
    "recon_alive": "RECON_ALIVE",
    "alive": "RECON_ALIVE",
    "attack_engine": "ATTACK",
    "attack": "ATTACK",
    "verify": "VERIFY",
    "exploit": "EXPLOIT",
    "report": "REPORT",
    "recon": "RECON",
    "deserialization": "DESERIALIZATION",
}


def resolve_node_type(task_type: str):
    """把 ``task["type"]`` 解析成 :class:`NodeType`；解析不出返回 ``None``。

    顺序：别名表 → 枚举值 → 枚举名（大小写不敏感）。
    """
    from vulnclaw.dag.graph import NodeType

    raw = str(task_type or "")
    alias = _TASK_TYPE_ALIASES.get(raw.lower())
    if alias:
        return NodeType[alias]
    try:
        return NodeType(raw)
    except ValueError:
        pass
    for nt in NodeType:
        if nt.name.lower() == raw.lower() or nt.value == raw.lower():
            return nt
    return None


def node_executor_available(node_type) -> bool:
    """该 NodeType 是否有真实执行器（无执行器 ⇒ 消费它必然失败，属致命信封问题）。"""
    from vulnclaw.dag.executor import NODE_EXECUTORS

    return node_type in NODE_EXECUTORS


class DistributedWorker:
    """分布式 Worker 节点。

    从 Redis 任务队列拉取任务，执行 DAG 节点，上报结果。
    """

    HEARTBEAT_INTERVAL = settings.worker_heartbeat_interval_s  # 心跳间隔（秒），需 < Master.HEARTBEAT_TIMEOUT
    TASK_POLL_INTERVAL = settings.worker_task_poll_interval_s   # 任务轮询间隔
    TASK_TIMEOUT = 600       # 单任务超时
    STOP_DRAIN_TIMEOUT = 30.0  # 停机排空上限（秒）：等 in-flight 任务收尾；超时则保持**未 ACK**，交 Master 重分配
    STOP_DRAIN_POLL = 0.5    # 停机排空轮询间隔（秒）

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379/0",
        prefix: str = "vulnclaw",
        capabilities: List[str] = None,
    ):
        """初始化 Worker。

        Args:
            redis_url: Redis 连接 URL。
            prefix: Key 前缀（与 Master 一致）。
            capabilities: 支持的节点类型列表（如 ["recon", "attack", "verify"]）。
        """
        self._redis_url = redis_url
        self._prefix = prefix
        self._capabilities = capabilities or ["recon", "attack", "verify", "report", "deserialization"]
        self._worker_id = f"worker_{uuid.uuid4().hex[:8]}"
        self._redis = None
        self._running = False
        self._current_task: Optional[Dict] = None
        self._current_msg_id = None  # P3-3: 当前 Stream 消息 ID（完成后 ACK）
        self._tasks_completed = 0
        self._tasks_failed = 0

        # 2026-10-03：未配置任务签名 key 时**显著告警**（不阻断单机默认用法）。
        warn_unsigned_transport("worker")

        logger.info(
            f"👷 [Worker] 初始化: id={self._worker_id} "
            f"caps={self._capabilities}"
        )

    async def _connect(self):
        """连接 Redis。"""
        if self._redis is not None:
            return self._redis

        try:
            import redis.asyncio as aioredis
            self._redis = aioredis.from_url(
                self._redis_url,
                decode_responses=True,
                socket_timeout=5,
            )
            await self._redis.ping()
            logger.info(f"✅ [Worker:{self._worker_id}] Redis 连接成功")
        except Exception as exc:
            logger.error(f"❌ [Worker:{self._worker_id}] Redis 连接失败: {exc}")
            raise

        return self._redis

    async def register(self) -> bool:
        """向 Master 注册。"""
        await self._connect()

        from vulnclaw.distributed.master import DistributedMaster

        master = DistributedMaster(redis_url=self._redis_url, prefix=self._prefix)
        await master.register_worker(self._worker_id, self._capabilities)

        # 初始心跳
        await self._send_heartbeat("idle")

        logger.info(f"✅ [Worker:{self._worker_id}] 注册成功")
        return True

    async def _send_heartbeat(self, status: str = "idle") -> None:
        """发送心跳。"""
        await self._connect()

        now = time.time()
        heartbeat_key = f"{self._prefix}:heartbeat:{self._worker_id}"

        await self._redis.setex(heartbeat_key, 30, str(now))
        await self._redis.hset(
            f"{self._prefix}:worker:{self._worker_id}",
            mapping={"last_heartbeat": str(now), "status": status},
        )

    STREAM_KEY_PREFIX = "tasks"      # Stream key: {prefix}:tasks
    GROUP_NAME_PREFIX = "workers"    # 消费组: {prefix}:workers

    async def _ensure_group(self) -> None:
        """P3-3: 确保任务 Stream 消费组存在（多 worker 共享同一组）。"""
        stream_key = f"{self._prefix}:{self.STREAM_KEY_PREFIX}"
        group_name = f"{self._prefix}:{self.GROUP_NAME_PREFIX}"
        try:
            await self._redis.xgroup_create(
                stream_key, group_name, id="0", mkstream=True
            )
        except Exception:  # noqa: BLE001 - 组已存在
            audit_suppressed()

    async def _reject_message(
        self,
        stream_key: str,
        group_name: str,
        msg_id,
        task: Optional[Dict],
        errors: List[str],
    ) -> None:
        """丢弃一条不合规消息：**ACK（不再重复投递）+ 记 error 台账**。

        为什么不留 PENDING 让 Master 重分配：这类消息**再投一百次也还是不合规**
        （结构不合法 / 目标越界 / 无执行器的节点类型 / 签名不对），会变成无限重投的毒丸消息。
        同时把拒绝原因写进 ``{prefix}:result:{task_id}``，Master 的 ``get_result``
        立刻拿到 rejected 而不是空等超时（分布式提交端默认等 1800s）。

        刻意**不** rpush 到 ``{prefix}:results``：那个队列的语义是"已执行完的结果"，
        把被拒任务计进去会让集群状态的 completed 虚高。
        """
        self._tasks_failed += 1
        task_id = task.get("task_id") if isinstance(task, dict) else None
        detail = "; ".join(str(e) for e in errors)
        logger.error(
            f"❌ [Worker:{self._worker_id}] 任务信封不合规，**丢弃该消息**"
            f"（task_id={task_id or '?'} msg={msg_id}）: {detail}"
        )
        try:
            await self._redis.xack(stream_key, group_name, msg_id)
        except Exception:  # noqa: BLE001
            audit_suppressed()
        if not task_id:
            return
        payload = {
            "task_id": task_id,
            "status": "rejected",
            "error": detail,
            "worker_id": self._worker_id,
            "rejected_at": time.time(),
        }
        try:
            await self._redis.setnx(
                f"{self._prefix}:result:{task_id}", json.dumps(payload, default=str)
            )
        except Exception:  # noqa: BLE001
            audit_suppressed()

    def _task_fatal_errors(self, task) -> List[str]:
        """任务信封的**致命**违规清单（空 = 可执行）。任一命中即拒绝执行。

        2026-10-03：原实现是"只告警不阻断"（源码注释原文："任务信封不合规（仍执行）"），
        等于把消费侧的最后一道闸门敞开。致命项：

        1. **结构/版本不合规**（``missing:`` / ``version_mismatch:`` / 非 dict）；
        2. **目标越界**（不在 ``allowed_scope`` 内）——配合 ``dag/executor`` 的节点级
           scope 闸门构成双保险（这里是消费侧，那里有执行侧）；
        3. **能力声明与实现不一致**：``type`` 能解析成 NodeType 但**没有执行器**
           （典型：``deserialization`` 在默认 capabilities 里声明着，却没有实现）
           ⇒ 消费它必然失败，早拒 + 留痕，别浪费一次执行和一次失败上报；
        4. **签名不匹配/缺失**（仅在配置了 ``DISTRIBUTED_TASK_HMAC_KEY`` 时生效）。

        前向兼容的 ``unknown:`` 字段告警**不**计入致命。

        ⚠️ 刻意**不**把"``type`` 解析不出 NodeType"列为致命：协议层把 ``type`` 当不透明
        字符串（``tests/test_sp20_master.py`` 的 T14 压测就用 ``"scan"`` 这类合成 type
        验证分发/ACK/去重），而它并不是安全边界——执行时 ``_execute_node`` 会抛
        ValueError → ``execute_task`` 收敛成 ``status=failed`` → **照样 ACK + 写失败结果**，
        不会重投空转。把它当致命会让"协议层压测"与"投递方自定义 type"全部被误杀。
        """
        version = (task.get("protocol_version", PROTOCOL_VERSION)
                   if isinstance(task, dict) else PROTOCOL_VERSION)
        errors = envelope_fatal_errors("task", task, version)
        errors += task_scope_violations(task)
        node_type = resolve_node_type(task.get("type")) if isinstance(task, dict) else None
        if node_type is not None and not node_executor_available(node_type):
            errors.append(f"no_executor_for_node_type:{node_type.value}")
        if not verify_task_signature(task):
            errors.append("signature_invalid_or_missing")
        return errors

    async def pull_task(self, timeout: int = 5) -> Optional[Dict]:
        """P3-3: 从 Redis Stream 消费组拉取任务。

        多 worker 同时 XREADGROUP ">" 同一队列，Redis 消费组自动公平分发；
        worker 崩溃未 ACK 的消息进入 PENDING，由 Master 重分配。

        信封处理是 **fail-closed**（2026-10-03）：结构不合法 / 目标越界 / 无执行器的节点类型 /
        签名不对 ⇒ **丢弃 + ACK + 记 error**（见 :meth:`_reject_message`），不再"仍执行"。
        （``type`` 只是解析不出来的**命名问题**不算致命，见 :meth:`_task_fatal_errors` 说明。）

        Args:
            timeout: 阻塞等待超时（秒），0 表示非阻塞。

        Returns:
            任务字典，或 None（队列为空 / 消息被拒 / 任务过期）。
        """
        await self._connect()
        await self._ensure_group()

        stream_key = f"{self._prefix}:{self.STREAM_KEY_PREFIX}"
        group_name = f"{self._prefix}:{self.GROUP_NAME_PREFIX}"

        try:
            entries = await self._redis.xreadgroup(
                groupname=group_name,
                consumername=self._worker_id,
                streams={stream_key: ">"},
                count=1,
                block=(timeout * 1000) if timeout and timeout > 0 else 1,
            )
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"⚠️ [Worker:{self._worker_id}] 拉取任务失败: {exc}")
            return None

        if not entries:
            return None
        messages = entries[0][1] if len(entries[0]) > 1 else []
        if not messages:
            return None

        msg_id, fields = messages[0]
        task_data = fields.get("task", "") if isinstance(fields, dict) else ""
        if not task_data:
            await self._redis.xack(stream_key, group_name, msg_id)
            return None
        # 非法 JSON 同样按"结构不合法"处理：此前直接抛出去，消息**永不 ACK**
        # ⇒ 每轮轮询都重新投递同一条毒消息（worker 空转 + 日志洪水）。
        try:
            task = json.loads(task_data)
        except Exception as exc:  # noqa: BLE001
            await self._reject_message(
                stream_key, group_name, msg_id, None, [f"malformed_json:{exc}"])
            return None

        # P2-19 编排端口协议 + 2026-10-03 安全加固：校验信封，**致命即阻断**。
        fatal = self._task_fatal_errors(task)
        if fatal:
            await self._reject_message(stream_key, group_name, msg_id, task, fatal)
            return None

        # 非致命但要可见：type 解析不出 NodeType（协议层允许不透明 type；执行时会
        # 收敛成 status=failed 并正常 ACK，不是安全边界，但值得留痕）。
        if resolve_node_type(task.get("type")) is None:
            logger.warning(
                f"⚠️ [Worker:{self._worker_id}] 未知节点类型 {task.get('type')!r}"
                f"（task_id={task.get('task_id')}）：执行时将收敛为 status=failed"
            )

        # P3-3: 任务 TTL 检查（过期直接丢弃并 ACK）
        ttl = task.get("ttl") or 0
        submitted_at = task.get("submitted_at") or time.time()
        if ttl and time.time() - submitted_at > ttl:
            await self._redis.xack(stream_key, group_name, msg_id)
            logger.info(
                f"⏰ [Worker:{self._worker_id}] 丢弃过期任务: {task.get('task_id')}"
            )
            return None

        # 记录任务分配
        task["assigned_to"] = self._worker_id
        task["assigned_at"] = time.time()
        task["status"] = "running"
        self._current_msg_id = msg_id

        assigned_key = f"{self._prefix}:assigned:{self._worker_id}:{task['task_id']}"
        await self._redis.set(assigned_key, json.dumps(task, default=str))

        self._current_task = task
        logger.info(f"📋 [Worker:{self._worker_id}] 拉取任务: {task['task_id']} type={task.get('type', '?')}")
        return task

    async def execute_task(self, task: Dict) -> Dict:
        """执行单个任务。

        根据 task.type 调用对应的 DAG 节点执行器。

        Args:
            task: 任务字典。

        Returns:
            执行结果字典。
        """
        task_type = task.get("type", "")

        logger.info(f"🔧 [Worker:{self._worker_id}] 执行: {task_type}")

        try:
            result = await asyncio.wait_for(
                self._execute_node(task),
                timeout=self.TASK_TIMEOUT,
            )

            result["task_id"] = task["task_id"]
            result["worker_id"] = self._worker_id
            result["status"] = "success"
            result["completed_at"] = time.time()

            self._tasks_completed += 1
            return result

        except asyncio.TimeoutError:
            logger.error(f"❌ [Worker:{self._worker_id}] 任务超时: {task_type}")
            self._tasks_failed += 1
            return {
                "task_id": task["task_id"],
                "status": "timeout",
                "error": f"Task timeout ({self.TASK_TIMEOUT}s)",
                "worker_id": self._worker_id,
            }
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"❌ [Worker:{self._worker_id}] 任务失败: {exc}")
            self._tasks_failed += 1
            return {
                "task_id": task["task_id"],
                "status": "failed",
                "error": str(exc),
                "worker_id": self._worker_id,
            }

    async def _execute_node(self, task: Dict) -> Dict:
        """执行 DAG 节点（由 execute_task 调用）。

        根据 task.type 查找 dag.executor.NODE_EXECUTORS 并调用：
        1. 解析 NodeType（复用模块级 resolve_node_type，与信封校验同一口径）；
        2. 按 NODE_EXECUTORS 取执行器，构造 DAGNode + 本地 DAGContext 后执行
           （NODE_EXECUTORS 已统一包了 fail-closed 的 scope 闸门）。
        """
        from vulnclaw.dag.executor import NODE_EXECUTORS
        from vulnclaw.dag.graph import DAGNode
        from vulnclaw.dag.context import DAGContext

        task_type = task.get("type", "")

        # 1. 解析 NodeType（与 _task_fatal_errors 共用同一张别名表）
        node_type = resolve_node_type(task_type)
        if node_type is None:
            raise ValueError(f"未知节点类型: {task_type}")

        # 2. 查找执行器
        executor = NODE_EXECUTORS.get(node_type)
        if executor is None:
            raise ValueError(f"节点类型 {task_type} 无对应执行器")

        # 3. 构造 DAGNode 并执行
        node = DAGNode(
            node_id=task.get("task_id", f"task_{task_type}"),
            node_type=node_type,
            name=task.get("name", task_type),
            target=task.get("target", ""),
            params=task.get("params", {}),
        )
        context = DAGContext()
        # P3-3: 携带提交端共享数据（如 recon_sub 的子域名 → recon_alive 使用）
        seed = task.get("context") or {}
        if isinstance(seed, dict):
            for _k, _v in seed.items():
                try:
                    await context.set(_k, _v)
                except Exception:  # noqa: BLE001
                    audit_suppressed()
        result = await executor(node, context)

        if not isinstance(result, dict):
            return {"result": result}
        return result

    async def report_result(self, task_id: str, result: Dict) -> None:
        """上报任务结果（P0-10：**幂等提交**）。

        故障转移窗口内同一任务可能被二次投递；这里用 `SETNX` 抢占结果槽——
        抢占失败说明结果已由（本任务的前一次投递或另一 worker）提交，
        本次执行只做 no-op，避免结果覆盖/重复 finding。
        """
        await self._connect()

        result_key = f"{self._prefix}:result:{task_id}"
        payload = json.dumps(result, default=str)
        claimed = await self._redis.setnx(result_key, payload)
        if not claimed:
            logger.warning(
                f"⚠️ [Worker:{self._worker_id}] 任务 {task_id} 结果已存在，"
                f"本次为重复投递 → 放弃写入（幂等 no-op）"
            )

        # 删除任务分配记录
        assigned_key = f"{self._prefix}:assigned:{self._worker_id}:{task_id}"
        await self._redis.delete(assigned_key)

        # P3-3: ACK Stream 消息（任务完成，从消费组移除，避免重复投递）
        stream_key = f"{self._prefix}:{self.STREAM_KEY_PREFIX}"
        group_name = f"{self._prefix}:{self.GROUP_NAME_PREFIX}"
        msg_id = getattr(self, "_current_msg_id", None)
        if msg_id:
            try:
                await self._redis.xack(stream_key, group_name, msg_id)
            except Exception:  # noqa: BLE001
                audit_suppressed()
            self._current_msg_id = None

        # 推入结果队列
        await self._redis.rpush(f"{self._prefix}:results", json.dumps({
            "task_id": task_id,
            "worker_id": self._worker_id,
            "result": result,
            "reported_at": time.time(),
        }))

        self._current_task = None
        logger.info(f"📤 [Worker:{self._worker_id}] 结果上报: {task_id} status={result.get('status', '?')}")

    async def _heartbeat_loop(self) -> None:
        """心跳循环。"""
        while self._running:
            status = "busy" if self._current_task else "idle"
            await self._send_heartbeat(status)
            await asyncio.sleep(self.HEARTBEAT_INTERVAL)

    async def _task_loop(self) -> None:
        """任务拉取+执行循环。"""
        while self._running:
            try:
                task = await self.pull_task(timeout=5)
                if task is None:
                    continue

                # 发送忙碌心跳
                await self._send_heartbeat("busy")

                # 执行任务
                result = await self.execute_task(task)

                # 上报结果
                await self.report_result(task["task_id"], result)

                # 恢复空闲心跳
                await self._send_heartbeat("idle")

            except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.error(f"❌ [Worker:{self._worker_id}] 任务循环异常: {exc}")
                await asyncio.sleep(self.TASK_POLL_INTERVAL)

    async def start(self) -> None:
        """启动 Worker。"""
        await self.register()
        self._running = True

        # 并行运行心跳和任务循环
        heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        task_task = asyncio.create_task(self._task_loop())

        logger.info(f"🚀 [Worker:{self._worker_id}] 启动完成")

        try:
            await asyncio.gather(heartbeat_task, task_task)
        except asyncio.CancelledError:
            audit_suppressed()
        except BaseException:  # noqa: BLE001 — 下方原样重抛，只做旁路清理
            # 2026-10-04：显式回收兄弟任务。gather 默认 return_exceptions=False，
            # 任一子任务抛错就**立即上抛且不取消其余任务**。此处两侧不对称：
            # `_task_loop` 自带 `except Exception` 兜底（:519），而 `_heartbeat_loop`
            # **完全没有**兜底 ⇒ 心跳侧一次 Redis 断连就会让 `start()` 抛出去，
            # `task_task` 变成无主孤儿：继续 pull_task/执行任务，而 stop() 已够不到它
            # （stop 只等 `_current_task` 收尾，不会去 cancel 那个循环）
            # ⇒ 一个"已死"的 worker 仍在悄悄消费 Master 派发的任务且永不上报。
            # 处置：双向 cancel + 回收后再把原异常抛出去（静默吞掉会让停机无从察觉）。
            for _t in (heartbeat_task, task_task):
                if not _t.done():
                    _t.cancel()
            await asyncio.gather(heartbeat_task, task_task, return_exceptions=True)
            raise

    async def stop(self) -> None:
        """停止 Worker：置停止位 → **有界排空** in-flight 任务 → 关闭 Redis。

        设计要点（2026-09-30，审计项「Worker 缺优雅停机」的正确修法）：
        · **只等待，不在这里 ACK**：ACK 的归属是 `report_result()`（任务真正完成后才 ACK）。
          若在 stop 里裸 ACK，消息会从消费组删除、Master 不再重分配 ⇒ **静默丢任务**，
          那比"不排空"更糟，所以明确不做。
        · **有界**：最多等 `STOP_DRAIN_TIMEOUT` 秒；超时即放弃并告警。
          此时消息保持未 ACK ⇒ Master 会重新分配，任务**不丢**。
        · **可中断**：等待期间再收到取消（二次 Ctrl+C）立即退出，不拖长停机。
        """
        self._running = False

        try:
            task_id = self._current_task.get("task_id") if self._current_task else None
            if task_id is not None:
                logger.info(
                    f"⏳ [Worker:{self._worker_id}] 停机排空中：等待任务 {task_id} 收尾"
                    f"（上限 {self.STOP_DRAIN_TIMEOUT:.0f}s，超时则留给 Master 重分配）…"
                )
                deadline = time.time() + self.STOP_DRAIN_TIMEOUT
                try:
                    while self._current_task is not None and time.time() < deadline:
                        await asyncio.sleep(self.STOP_DRAIN_POLL)
                except asyncio.CancelledError:
                    logger.warning(
                        f"⚠️ [Worker:{self._worker_id}] 停机排空被中断：任务 {task_id} 未完成，"
                        f"保持未 ACK ⇒ Master 会重新分配"
                    )
                    raise
                if self._current_task is not None:
                    logger.warning(
                        f"⚠️ [Worker:{self._worker_id}] 停机排空超时"
                        f"（{self.STOP_DRAIN_TIMEOUT:.0f}s）：任务 {task_id} 仍在运行，"
                        f"保持未 ACK ⇒ Master 会重新分配"
                    )
                    self._current_task = None
        finally:
            if self._redis:
                await self._redis.close()
            logger.info(
                f"🛑 [Worker:{self._worker_id}] 已停止 "
                f"(completed={self._tasks_completed}, failed={self._tasks_failed})"
            )

    def get_stats(self) -> Dict:
        """返回 Worker 统计。"""
        return {
            "worker_id": self._worker_id,
            "capabilities": self._capabilities,
            "completed": self._tasks_completed,
            "failed": self._tasks_failed,
            "running": self._running,
            "current_task": self._current_task.get("task_id") if self._current_task else None,
        }
