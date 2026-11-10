# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/v100/smart_queue.py
"""
智能任务队列 - 按价值排序，优先处理高价值任务
修复：异步锁改用 async with
"""

import asyncio
import heapq
import os
import time
from dataclasses import dataclass, field

from vulnclaw.ai.v100.bandit import ContextualBandit, key_from_task  # SP16.1
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.task_ledger import ledger_emit  # L1 账本：六边界逐事件对账（emit 永不 raise）
from typing import Any, Dict, List, Optional, Tuple  # 2026-10-26 补 Any（体检报告 F821：budget_snapshot 的返回注解用了它）


# ============================================================
# 瓶颈3（任务分发阶段）：多协程并发消费者模型需要"统一退出信号"。
# DONE_SENTINEL 为"队列已封闭，所有消费者请退出"的占位对象；
# 当 orchestrator 确认生产阶段已完成（所有计划任务入队）且不再产生重试新入队后，
# 会调用 mark_production_done() 向消费者广播 N 份 sentinel。
# ============================================================
DONE_SENTINEL_TASK_ID = "__SMART_TASK_QUEUE_DONE__"

# SP21.2 动态补测任务保护：param_mining 回灌 / live_intake 实时任务在 attack
# 预算耗尽时不随普通任务一起被误杀，给宽限窗口执行完（真扫观察项收口）。
_PROTECTED_SOURCE_PREFIXES = ("param_mining", "live:")

# ============================================================
# 2026-10-21 反饥饿（anti-starvation）老化：
# PrioritizedTask.__lt__ = "self.priority > other.priority"（数值大者先出队），
# 只要上游持续产出更高优先级的任务（动态补测 / param_mining 回灌），低档任务就
# 永远排在队尾 —— 这正是 R13/R14 实测 21 个尾部引擎 ran=0 的根因形态。
# 抬 priority 只能救一批任务，治不了「持续补货」这一类饥饿。
#
# 方案：老化加成（aging boost）。每有一个更高优先级的任务抢占出队名额（即本
# 任务被跳过一次），boost += _STARVATION_AGING_STEP，直到 _STARVATION_AGING_CAP。
# 排序键 = priority + boost，不改 priority 本身（业务口径零污染：任务生成分类、
# 报告与调度分析仍读原始 priority）。
#
# 为什么是「计数老化」而不是重排/配额/墙钟老化：
#   · 重排/配额要动 _queue 结构，与既有 _heap_wrap 局部堆修复冲突；
#   · 墙钟老化（按 created_at）在 attack 阶段常被 deadline 截断，且大量任务在
#     同一秒内入队 ⇒ 分辨率为 0，退化成纯 priority 排序；
#   · 计数老化对执行节奏免疫：不管 1 秒还是 1 小时，跳过 N 次必到自己。
# ============================================================
# 每次被更高优先级任务跳过时的加成步长。
_STARVATION_AGING_STEP = 1
# 加成硬上限：必须 >= (最高业务档 10 - 最低业务档 1) = 9，
# 否则最低档任务永远追不上最高档任务，仍然饿死。
_STARVATION_AGING_CAP = 10


def is_protected_task(task_data) -> bool:
    """动态补测/实时任务识别：source 命中受保护前缀。"""
    if not isinstance(task_data, dict):
        return False
    src = task_data.get("source") or ""
    return any(str(src).startswith(p) for p in _PROTECTED_SOURCE_PREFIXES)


def _is_sentinel(task_data) -> bool:
    return isinstance(task_data, dict) and task_data.get("__done_sentinel__") is True


# ============================================================
# P2-9 回放留痕（2026-10-25）：**只记录，不改排序**。
#
# 先纠一个前提错误：设计文档把本项写成「去随机性」，但本文件 `random|shuffle|seed`
# 零命中（grep 退出码 1）—— 队列自身没有随机源，tie-break 也没问题
# （`__lt__` 是 rank → priority → created_at 的全序，同输入顺序完全确定）。
#
# 真正的不可复现源在**可选挂件** bandit.adjust() 的 `random.betavariate`
# （stdlib 全局 random，无独立实例/无 seed）——实测同一候选集跑三次，出队序列
# 三次两两不一致（首个差异 pos=27）。所以本项做「留痕以便回放比对」，
# 而不是按文档去动排序：**没有 demonstrated impact 就不该改 tie-break**。
#
# 打点策略：入队时只做**内存累加**（一次 list.append，零 IO），
# 在 `mark_production_done()`（生产端封板 = 候选集已定）时**一次性**落记录。
# 不在每次 add_task 落盘的原因：一次真实扫描 3000+ 次入队，逐条落盘是纯噪声。
# ============================================================

#: 一台队列实例最多留痕多少条候选明细（指纹永远算全量，这里只限制"留在内存里的"）。
_REPLAY_MAX_CANDIDATES = 20000


def _replay_candidate(task_data):
    """把一条任务压成"可稳定指纹化"的候选条目（缺失记 None，不编造）。

    只取**决定这个候选是什么**的字段；priority 属于排序输入、不属于候选身份，
    单独放在 `priority` 键里（指纹会把它算进去 —— 优先级变了就是不同输入，
    这一点必须能被回放比对出来）。
    """
    if not isinstance(task_data, dict):
        return {"raw_type": type(task_data).__name__}
    return {
        "engine": task_data.get("engine"),
        "engines": task_data.get("engines"),
        "url": task_data.get("url") or task_data.get("target"),
        "param": task_data.get("param"),
        "source": task_data.get("source") or "taskgen",
    }


def _bandit_strategy_snapshot(bandit):
    """bandit 策略快照（只读；任何异常都降级为 None ⇒ 留痕不阻断）。"""
    if bandit is None:
        return {"kind": "none"}
    snap = {"kind": "bandit"}
    try:
        snap["enabled"] = bool(getattr(bandit, "enabled", None))
        snap["influence"] = getattr(bandit, "_influence", None)
        snap["state_path"] = getattr(bandit, "_state_path", None) or None
        _stats = getattr(bandit, "_stats", None)
        snap["samples"] = len(_stats) if isinstance(_stats, dict) else None
        _pol = getattr(bandit, "_policy_combos", None)
        snap["policy_combos"] = len(_pol) if isinstance(_pol, dict) else None
        # 策略内容指纹：state 变了但样本数没变（同 key 反复 hit）也必须能分辨。
        from vulnclaw.core.replay_record import fingerprint as _fp
        if isinstance(_stats, dict):
            snap["state_fingerprint"] = _fp(
                [{"k": k, "hits": (v or {}).get("hits"), "fails": (v or {}).get("fails")}
                 for k, v in _stats.items()]
            )
        if isinstance(_pol, dict) and _pol:
            snap["policy_fingerprint"] = _fp([{"k": k, "action": v} for k, v in _pol.items()])
    except Exception:  # noqa: BLE001 - 策略快照失败不得影响调度
        audit_suppressed()
    return snap


def _ledger_task_fields(task_data, priority_tier):
    """L1 账本：各边界事件公共字段构造（缺失记 None，绝不编造）。

    只做只读取值、不抛异常（task_data 非 dict 时字段全 None）；
    ledger_emit 自身永不 raise ⇒ 调用点零控制流影响。
    """
    if not isinstance(task_data, dict):
        return {
            "engine": None,
            "target": None,
            "param": None,
            "source": None,
            "priority_tier": priority_tier,
        }
    return {
        "engine": task_data.get("engine"),
        "target": task_data.get("url") or task_data.get("target"),
        "param": task_data.get("param"),
        "source": task_data.get("source") or "taskgen",
        "priority_tier": priority_tier,
    }


# ============================================================
# L1 账本：队列实例身份（R33「入队后从未派发」诊断修法）。
#
# 账本是**进程级共享的追加文件**（task_ledger.LEDGER_DIR 相对 CWD），而本仓
# SmartTaskQueue 有多个实例：orchestrator.run 一个（orchestrator.py:2808）、
# DAG attack 装配一个（dag/executor.py:412）、pytest 夹具各一个（tests 里 11 处
# SmartTaskQueue() 真跑 taskgen）。没有实例标识时，「A 队列 enqueued、B 队列
# dispatched」在账本里与「任务凭空消失」**逐字相同** —— R33 的 186 条正是这种形态。
#
# 序号保证跨实例唯一（id() 会被 GC 复用：pytest 夹具反复建/毁队列，单用 id 会把
# 两个不同实例读成同一个）；十六进制 id 保留「同实例可肉眼关联」的能力。
# 只进 detail，不改任何业务字段与本文件既有控制流。
# ============================================================
_QUEUE_INSTANCE_SEQ = 0


def _next_queue_uid(owner) -> str:
    """生成跨进程唯一的队列实例标识（形如 p39724_q3_1f4a2b0）。

    **必须带 pid**：账本文件路径是相对 CWD 的固定路径，同一仓库下并发的
    pytest 进程、DAG 子进程、真实扫描进程会**写同一个 jsonl**。少了 pid，
    「另一个进程的队列」与「本进程的队列」在账本里就无法区分 —— 而这正是
    R33「入队后从未派发」的成因本体。
    """
    global _QUEUE_INSTANCE_SEQ
    _QUEUE_INSTANCE_SEQ += 1
    try:
        _pid = os.getpid()
    except Exception:  # noqa: BLE001 - 极端环境取不到 pid 时退化为纯序号
        _pid = 0
    return "p%d_q%d_%x" % (_pid, _QUEUE_INSTANCE_SEQ, id(owner))


@dataclass
class PrioritizedTask:
    """带优先级的任务

    priority: 1-10，数值越大优先级越高、越先被弹出执行。
    注意：heapq 是最小堆（默认数值小者先出队），与"10 最高"语义相反，
    曾导致 priority=6 的全局任务先于 priority=8-10 的 crawl 端点任务执行，
    高价值 XSS/SQLi 端点任务在 attack 预算内未被执行而漏检。
    修复：自定义 __lt__ 反转比较，使堆按 priority 降序出队。
    """
    priority: int
    created_at: float = field(compare=False)
    task_id: str = field(compare=False)
    task_data: Dict = field(compare=False)
    retry_count: int = field(compare=False, default=0)
    max_retries: int = field(compare=False, default=3)
    # 老化加成（anti-starvation）：只作用于排序键，**不**改写 priority 业务口径。
    # 默认 0 ⇒ 无 boost 时 __lt__ 与旧实现逐字等价（零回归）。
    boost: int = field(compare=False, default=0)

    @property
    def rank(self) -> int:
        """真实出队排序键 = 业务优先级 + 老化加成（数值大者先出队）。"""
        return self.priority + self.boost

    def _bump(self, step: int = _STARVATION_AGING_STEP) -> None:
        """被更高优先级任务跳过一次 ⇒ 加成 +step（有上限，防排序键无限通胀）。"""
        if step <= 0:
            return
        self.boost = min(self.boost + step, _STARVATION_AGING_CAP)

    def __lt__(self, other: "PrioritizedTask") -> bool:
        # heapq 弹出的"最小"对象 → rank 数值大者判为更小 → 先出队
        self_rank = self.rank
        other_rank = other.rank
        if self_rank != other_rank:
            return self_rank > other_rank
        # 同 rank 且 priority 不同 ⇒ 优先派发老化的那个（靠 boost 才追平、
        # 业务档更低的那个）。顺序反过来会让计数老化失效：追平后仍每次输给
        # 新来的高价值任务 ⇒ rank 相等时永久原地踏步 ⇒ 死循环式饥饿。
        if self.priority != other.priority:
            return self.priority < other.priority
        # 完全同档 ⇒ 先入队者先出队（FIFO）
        return self.created_at < other.created_at


class SmartTaskQueue:
    """
    智能任务队列
    - 按优先级排序
    - 动态调整优先级
    - 支持任务重试
    - 支持限流感知
    """

    def __init__(self, max_size: int = 10000, bandit: ContextualBandit | None = None,
                 budget_reserve: Optional[float] = None):
        # SP16.1 RL 决策层：可选注入上下文老虎机（默认 None，零行为回归）
        self._bandit = bandit
        # 2026-10-25 P1-7 原子预算预留（默认 None = 关闭 ⇒ 既有行为零变化）。
        # 病灶：预算是「事后看剩余」，多个执行器并发时互相踩 ⇒ 任务被掐时说不清
        # 是谁超支的。修法：**入队时原子扣减**，四本账恒等式
        #     Σreserved == Σsettled + Σreleased
        # 每笔预留按 task_id 记账（reserved[task_id] = 金额），
        # 完成时从 reserved 转入 settled，未执行完则释放回 released。
        self._budget_total: Optional[float] = (None if budget_reserve is None else float(budget_reserve))
        self._budget_reserved: Dict[str, float] = {}   # task_id -> **当前仍预留**的金额
        self._budget_reserved_ever: float = 0.0         # **累计**预留过（历史总额）
        self._budget_settled: float = 0.0               # 已结算（任务已用掉的）
        self._budget_released: float = 0.0               # 已释放（没跑完就退回的）
        self._queue: List[PrioritizedTask] = []
        self._max_size = max_size
        self._lock = asyncio.Lock()
        self._task_counter = 0
        self._pending_tasks: Dict[str, PrioritizedTask] = {}
        # 审计I2: 保序 dict（插入序=c完成序）——set 无序切片裁剪会裁掉任意元素，
        # 导致"刚完成的任务 id 被裁、重试漏拦重复执行"；dict 成员测试仍 O(1)。
        self._completed_tasks: Dict[str, float] = {}
        self._failed_tasks: Dict[str, int] = {}
        self._drained = False
        self._reopened = False
        self._production_done = False  # 瓶颈3：多消费者模型标记"生产端已封板"
        # 反饥饿：派发是否已开始（有任务被真正取出过）。只有派发开始**之后**
        # 新入队的高优先级任务才算"插队"，才触发老化（详见 _age_outranked_by）。
        self._dispatch_started = False

        self._stats = {
            "total_added": 0,
            "total_processed": 0,
            "total_success": 0,
            "total_failed": 0,
            "total_retried": 0
        }
        # 审计G: 长驻复用的审计集合/映射有界上限，超限裁剪防无限膨胀
        self._completed_cap = 200_000
        self._completed_keep = 100_000

        # 参数-任务关联（用于提升相关任务优先级）
        self._param_task_map: Dict[str, List[str]] = {}

        # 2026-09-22：入队去重——同 (target,param,engine) 已在队/待执行 ⇒ 不再入队。
        # 背景：taskgen 有 15 处 add_task（参数级/api/js/crawled/覆盖兜底/子域…），
        # 多来源常产出同一组合（实测同一端点被打 36 次 ⇒ 白烧目标请求 + 必重复 finding）。
        # 开关 QUEUE_DEDUP_ENABLE（默认开）；受保护任务（param_mining/live:*）不去重。
        self._dedup_enable = True
        try:
            from vulnclaw.config.settings import settings as _st
            self._dedup_enable = bool(int(getattr(_st, "queue_dedup_enable", 1) or 0))
        except Exception:  # noqa: BLE001
            pass
        self._enqueued_keys: Dict[str, str] = {}   # 去重键 -> 持有该键的 task_id
        self._dedup_keys_cap = 200_000
        self._stats["total_deduped"] = 0
        # 2026-09-22：参数名卫生闸（最后一道）——任务记忆注入/动态回灌仍可能带历史垃圾
        # 参数名（实证：5 处源头闸门后仍有 99 个 `<%- month.getName() %>` 任务入队）。
        self._stats["total_param_rejected"] = 0

        # L1 账本：本实例身份。所有 enqueued/dispatched/dropped 的 detail.queue_id
        # 都带它 ⇒ 对账器能区分「同一队列内丢失」与「enqueue 到 A、消费走 B」。
        # 纯只读附加字段，不参与任何调度判定。
        self._queue_uid = _next_queue_uid(self)

        # P2-9 回放留痕：候选集内存累加器 + 是否已落记录（避免重复落盘）。
        # 只 append，不做任何计算/IO ⇒ 对入队路径的额外开销可忽略。
        self._replay_candidates: List[Dict] = []
        self._replay_flushed = False
        self._replay_dropped = 0   # 超出 _REPLAY_MAX_CANDIDATES 未留痕的条数（要可见）

        logger.info("📋 智能任务队列已创建")

    @property
    def queue_uid(self) -> str:
        """队列实例标识（进程内唯一，只用于账本关联与诊断）。"""
        return self._queue_uid

    @staticmethod
    def _heap_wrap(queue, pos: int) -> None:
        """就地修复堆上被覆盖的 pos 位置（删除处留下空位再放入新元素后调用）。

        heapq 是"最小元素在堆顶"（__lt__ 反转后即最高优先级），
        覆盖后按父节点/子节点比较做上下浮，维持堆不变量，O(log n)。
        """
        item = queue[pos]
        n = len(queue)
        if pos > 0:
            parent_pos = (pos - 1) >> 1
            if item < queue[parent_pos]:
                while pos > 0:
                    parent_pos = (pos - 1) >> 1
                    parent = queue[parent_pos]
                    if item < parent:
                        queue[pos] = parent
                        pos = parent_pos
                    else:
                        break
                queue[pos] = item
                return
        while True:
            child_pos = 2 * pos + 1
            if child_pos >= n:
                queue[pos] = item
                return
            right_pos = child_pos + 1
            if right_pos < n and queue[right_pos] < queue[child_pos]:
                child_pos = right_pos
            if queue[child_pos] < item:
                queue[pos] = queue[child_pos]
                pos = child_pos
            else:
                queue[pos] = item
                return

    def _record_dedup_key(self, key: str, task_id: str) -> None:
        """登记入队键（有界，防长驻复用下无限膨胀）。

        只保留"仍在 pending"的键；仍超限时整体清空⇒去重退化为不去重（只损优化，不丢任务）。
        """
        if not key:
            return
        self._enqueued_keys[key] = task_id
        if len(self._enqueued_keys) <= self._dedup_keys_cap:
            return
        self._enqueued_keys = {
            k: v for k, v in self._enqueued_keys.items() if v in self._pending_tasks
        }
        if len(self._enqueued_keys) > self._dedup_keys_cap:
            self._enqueued_keys.clear()

    def _ledger_queue_detail(self, **extra) -> Dict:
        """L1 账本：队列侧公共 detail。

        每一项都只读本实例状态、绝不抛异常（ledger_emit 自身吞异常 ⇒ 零控制流影响）：
          queue_id      —— 实例身份，对账器据此判定「enqueue 到 A / 消费走 B」的分裂；
          queue_depth   —— 堆内条数（含 sentinel）；
          queue_pending —— pending 表条数（含执行中，比堆深更能反映真实在办量）；
          sealed        —— 生产端是否已封板。封板后入队 = 消费者已收到 sentinel 退出，
                           该任务只有 enqueued 没有 dispatched，是本文件唯一无法自救的
                           「幽灵入队」形态（投递方是 taskgen/live_intake，不在本文件），
                           打上标记让对账器一眼区分「幽灵」与「真丢失」。
        """
        d: Dict = {}
        try:
            d["queue_id"] = self._queue_uid
            d["queue_depth"] = len(self._queue)
            d["queue_pending"] = len(self._pending_tasks)
            d["sealed"] = bool(self._production_done)
        except Exception:  # noqa: BLE001 - 诊断字段缺失不得影响入队/派发
            audit_suppressed()
        d.update(extra)
        return d

    def _replay_note_candidate(self, task_data, priority: int) -> None:
        """P2-9：把一条候选记进内存（**零 IO、永不 raise、不改控制流**）。

        刻意放在 `add_task` 的成功入队分支之后：只留痕"真的进了队"的候选，
        被拒收/去重/预算挡下的不算本次扫描的输入集（它们的去向由 L1 账本记录）。
        """
        try:
            if len(self._replay_candidates) >= _REPLAY_MAX_CANDIDATES:
                self._replay_dropped += 1
                return
            item = _replay_candidate(task_data)
            item["priority"] = priority
            self._replay_candidates.append(item)
        except Exception:  # noqa: BLE001 - 留痕故障不得影响入队
            audit_suppressed()

    def flush_replay_record(self, *, reason: str = "explicit",
                            config: Optional[Dict] = None) -> Optional[Dict]:
        """P2-9：把本实例的候选集落成一条可回放的上下文记录（幂等）。

        幂等的原因：`mark_production_done` 与调用方的收尾路径都可能触发，
        重复落盘会在账本里造出"同一 run 两条记录"，反而让比对变模糊。
        返回落盘的那条记录（未落盘时返回 None）。**永不 raise**。
        """
        if self._replay_flushed:
            return None
        self._replay_flushed = True
        try:
            from vulnclaw.core.replay_record import record_scan_context
            bases = []
            for c in self._replay_candidates:
                if isinstance(c, dict):
                    bases.append({k: v for k, v in c.items() if k != "priority"})
            return record_scan_context(
                self._replay_candidates,
                strategy=_bandit_strategy_snapshot(self._bandit),
                config=config if config is not None else self._queue_config_snapshot(),
                run_id=self._queue_uid,
                reason=reason,
                queue_uid=self._queue_uid,
                candidate_count=len(self._replay_candidates),
                total_added=self._stats.get("total_added"),
                distinct_candidates=len(
                    {repr(sorted(b.items(), key=lambda kv: kv[0])) for b in bases}
                ) if bases else 0,
                replay_dropped=self._replay_dropped,
                stats=dict(self._stats),
            )
        except Exception:  # noqa: BLE001 - 留痕故障不得影响调度收尾
            audit_suppressed()
            return None

    def _queue_config_snapshot(self) -> Dict:
        """本队列影响候选集/排序的配置快照（只读、失败降级为空 dict）。"""
        snap: Dict = {}
        try:
            snap["max_size"] = self._max_size
            snap["dedup_enable"] = bool(self._dedup_enable)
            snap["budget_enabled"] = self._budget_total is not None
            snap["budget_total"] = self._budget_total
        except Exception:  # noqa: BLE001
            audit_suppressed()
        return snap

    def _ledger_queue_reject(self, task_id: str, reason: str, **extra) -> None:
        """L1 账本：add_task 在**入队之前**拒收时留痕（否则该 task_id 在账本里完全不存在）。

        为什么 task_id 传 None（而不是刚生成的 task_id）：该任务从未进入 _queue，
        对账恒等式 I1 的起点是 enqueued，给它一条无 enqueued 的 dropped 会把
        dropped(派发前) 记到不存在的入队上 ⇒ I1 变负数。按铁律3 的「缺 id 显式传
        None + kind 标签」协议（对账器 I5 把带 kind 的 NO_TASK_ID 视为设计协议），
        真实 task_id 放在 detail 里保留可追溯性：既让拒收可见，又不污染 I1。
        """
        try:
            ledger_emit(
                "dropped",
                task_id=None,
                kind="queue_reject",
                engine=extra.pop("engine", None),
                target=extra.pop("target", None),
                detail=self._ledger_queue_detail(
                    reason=reason, task_id_issued=task_id, **extra
                ),
            )
        except Exception:  # noqa: BLE001 - 账本故障不得影响入队
            audit_suppressed()


    # ===== 原子预算预留（P1-7，2026-10-25） =====

    @property
    def budget_enabled(self) -> bool:
        """是否启用了预算预留（默认关闭 ⇒ 既有行为零变化）。"""
        return self._budget_total is not None


    def budget_available(self) -> float:
        """当前可用预算 = 总预算 - 已预留 - 已结算。"""
        if self._budget_total is None:
            return float("inf")
        return self._budget_total - sum(self._budget_reserved.values()) - self._budget_settled


    def budget_snapshot(self) -> Dict[str, Any]:
        """四本账快照（供报告与对账器消费）。"""
        reserved_now = sum(self._budget_reserved.values())
        return {
            "enabled": self._budget_total is not None,
            "total": self._budget_total,
            # reserved_now：当前仍被占用的（未结算的）
            # reserved_ever：累计预留过的总额
            "reserved": reserved_now,
            "reserved_ever": self._budget_reserved_ever,
            "settled": self._budget_settled,
            "released": self._budget_released,
            "available": (None if self._budget_total is None
                          else self._budget_total - reserved_now - self._budget_settled),
            # 恒等式（每一笔预留的钱只有三个可能状态：仍在占用 / 已结算 / 已释放）：
            #     累计预留 == 仍在占用 + 已结算 + 已释放
            # 用「当前 reserved」直接比是错的 —— 那是**尚未**结账的部分，语义不同。
            "identity_ok": abs(self._budget_reserved_ever
                               - (reserved_now
                                  + self._budget_settled
                                  + self._budget_released)) < 1e-6,
            "entries": len(self._budget_reserved),
        }


    async def budget_reserve(self, task_id: str, amount: float) -> bool:
        """入队时**原子**预留预算。

        返回 True = 预留成功；False = 预算不足（调用方应把任务标 skipped(budget_insufficient)）。
        预留失败时**不扣任何账** —— 半扣是最难查的账务 bug。
        """
        if self._budget_total is None:
            return True
        try:
            amt = float(amount or 0.0)
        except Exception:  # noqa: BLE001
            amt = 0.0
        if amt <= 0:
            amt = 0.0
        async with self._lock:
            if amt > 0 and self.budget_available() + 1e-9 < amt:
                return False
            self._budget_reserved[task_id] = amt
            self._budget_reserved_ever += amt
        return True


    async def budget_settle(self, task_id: str, spent: Optional[float] = None) -> None:
        """任务完成：把该 task 的预留转入已结算。

        spent 为实际消耗；None = 按预留全额结算。
        多退（spent < reserved）⇒ 差额进 released；少付（spent > reserved）⇒ 记为超支，
        但**不把 available 变成负数**（超支要看得见，但不能让后续任务全部饿死）。
        """
        if self._budget_total is None:
            return
        async with self._lock:
            res = self._budget_reserved.pop(task_id, None)
            if res is None:
                return
            use = res if spent is None else float(spent)
            if use < res:
                self._budget_released += (res - use)
            self._budget_settled += use


    async def budget_release(self, task_id: str) -> None:
        """任务没跑完（被取消/跳过）：把该 task 的预留全额退回 released。"""
        if self._budget_total is None:
            return
        async with self._lock:
            res = self._budget_reserved.pop(task_id, None)
            if res is not None:
                self._budget_released += res

    async def budget_release_all(self) -> float:
        """把所有未结算的预留全部释放（队列收尾/取消清扫时用）。返回释放总额。"""
        if self._budget_total is None:
            return 0.0
        async with self._lock:
            total = sum(self._budget_reserved.values())
            self._budget_released += total
            self._budget_reserved.clear()
            return total

    async def add_task(self, task_data: Dict, priority: int = 5) -> str:
        """
        添加任务
        priority: 1-10, 10最高
        返回: task_id
        """
        self._task_counter += 1
        # 2026-10-24 账本修缺陷（跨实例 task_id 碰撞，P1 实测）：
        # 原格式 task_{counter}_{ts} 的 counter 是**实例内独立计数** ⇒ 两个队列在同一秒
        # 各入队第一条时 task_id 逐字相同。实测真账本里 task_1_1792822561 一个 id 挂了
        # 6 个不同 target（36 个 id 有多个 target）。只按 task_id 聚合时，
        # 「A 队列入队 + B 队列派发」与「任务凭空消失」在账本里逐字相同 ——
        # 这正是 R33 那 310 条「只有 enqueued」的成因（它们是 pytest 夹具的队列）。
        # 修法：task_id 带队列实例标识。仍以 task_ 开头（既有 startswith 断言不变），
        # 但中段插入 queue_uid，保证跨实例唯一。
        task_id = f"task_{self._queue_uid}_{self._task_counter}_{int(time.time())}"

        # 2026-10-25 P1-7：**入队时原子预留预算**。
        # 预留失败（预算不足）⇒ 任务不入队，标 skipped(budget_insufficient) 后返回空串。
        # 之所以在入队点做：事后看剩余的"预算"在并发下会互相踩，
        # 说不清是谁超支、谁被无端掐掉。
        if self._budget_total is not None:
            _amt = 0.0
            for _k in ("estimated_cost", "cost", "budget", "estimated_max_cost"):
                _v = task_data.get(_k) if isinstance(task_data, dict) else None
                if isinstance(_v, (int, float)) and _v > 0:
                    _amt = float(_v)
                    break
            if _amt > 0:
                _ok = await self.budget_reserve(task_id, _amt)
                if not _ok:
                    self._ledger_queue_reject(
                        task_id, "budget_insufficient",
                        estimated_cost=_amt, available=self.budget_available())
                    logger.warning(
                        f"   [budget] 预算不足，任务不入队: {task_id} 需要={_amt:.1f} "
                        f"可用={self.budget_available():.1f}")
                    return ""

        async with self._lock:
            _final_priority = priority
            # 审计J1: bandit 是可选 RL 挂件，采样/调权异常绝不可阻断任务入队
            #（否则 taskgen 批量 add_task 一处抛异常 → 当期全部任务丢失=部分漏检）
            if self._bandit is not None:
                try:
                    _bk = key_from_task(task_data)
                    if _bk and self._bandit.has_sample(_bk):
                        _final_priority = self._bandit.adjust(priority, _bk)
                except Exception as _be:  # noqa: BLE001
                    logger.debug(f"[bandit] 调权失败，按原始优先级入队: {_be}")

            # 2026-09-22：参数名卫生闸（最后一道收口，任务记忆注入/动态回灌仍可能带
            # 历史垃圾参数名）。`amp;` 实体就地修复后保留任务；模板片段/非法名丢弃
            #（不占队列位、不烧 90s 超时、不污染 finding）。
            try:
                _p_raw = task_data.get("param") if isinstance(task_data, dict) else None
                if _p_raw:
                    from vulnclaw.core.utils import normalize_param_name as _npn
                    _p_clean = _npn(str(_p_raw))
                    if not _p_clean:
                        self._stats["total_param_rejected"] += 1
                        logger.debug("[queue] 拒收垃圾参数任务: %s/%s", task_data.get("engine"), _p_raw)
                        # L1 账本：拒收也是去向（原先完全静默 ⇒ 对账器只看到 task_id 凭空少一个）
                        self._ledger_queue_reject(
                            task_id, "param_rejected",
                            engine=task_data.get("engine"),
                            target=task_data.get("url") or task_data.get("target"),
                            source="taskgen",
                            param=str(_p_raw)[:120],
                        )
                        return task_id
                    if _p_clean != str(_p_raw):
                        task_data = dict(task_data)
                        task_data["param"] = _p_clean
            except Exception as _pe:  # noqa: BLE001 - 闸门异常不得阻断入队
                logger.debug(f"[queue] 参数闸门跳过: {_pe}")

            # 2026-09-22：入队去重——同 (target,param,engine) 已在队/待执行 ⇒ 丢弃本次。
            # 判据用 _pending_tasks：任务被 complete/fail/淘汰后键自动失效 ⇒ 不影响重试
            #（重试走 retry_task 直接 heappush，本不经过 add_task）与增量扫描。
            _dk = ""
            if self._dedup_enable and not is_protected_task(task_data):
                try:
                    _dk = key_from_task(task_data) or ""
                except Exception as _de:  # noqa: BLE001
                    logger.debug(f"[queue] 去重键计算失败，按不去重处理: {_de}")
                    _dk = ""
                if _dk:
                    _prev = self._enqueued_keys.get(_dk)
                    if _prev and _prev in self._pending_tasks:
                        self._stats["total_deduped"] += 1
                        logger.debug(
                            "[queue] 去重丢弃重复任务 %s（已在队: %s）", _dk, _prev
                        )
                        # L1 账本：去重丢弃留痕（detail 带被撞的 key 与持有者，便于复核）
                        self._ledger_queue_reject(
                            task_id, "dedup_key",
                            engine=task_data.get("engine"),
                            target=task_data.get("url") or task_data.get("target"),
                            param=task_data.get("param"),
                            source=task_data.get("source") or "taskgen",
                            dedup_key=_dk, held_by=_prev,
                        )
                        return task_id

            # 检查队列大小
            if len(self._queue) >= self._max_size:
                # 移除最低优先级的任务（priority 数值最小者）
                lowest_pos, lowest = min(
                    enumerate(self._queue), key=lambda it: it[1].priority
                )
                if _final_priority <= lowest.priority:
                    # 调度审计D: 队列满且新任务优先级不占优 → 拒绝添加，
                    # 必须打警告，避免静默丢弃导致漏检误判为已入队
                    logger.warning(
                        "⚠️ [queue] 队列已满(%s)，新任务优先级 %s <= 最低 %s，丢弃: %s",
                        len(self._queue), _final_priority, lowest.priority,
                        task_data.get("param") or task_data.get("engine") or task_data.get("type"),
                    )
                    # L1 账本：队列满拒收留痕（新旧优先级一并记录，便于判断是容量问题还是排序问题）
                    self._ledger_queue_reject(
                        task_id, "queue_full",
                        engine=task_data.get("engine"),
                        target=task_data.get("url") or task_data.get("target"),
                        param=task_data.get("param"),
                        source=task_data.get("source") or "taskgen",
                        new_priority=_final_priority,
                        lowest_priority=lowest.priority,
                        max_size=self._max_size,
                    )
                    return task_id
                # 审计F: 覆盖最低优先级槽位 + 局部堆修复（O(log n)），
                # 替代原 remove+heapify 的 O(n) 淘汰，队列满时显著降 CPU
                self._pending_tasks.pop(lowest.task_id, None)
                # 审计I1: 覆盖入队统计守恒——被淘汰任务扣回(-1)，新任务入账(+1)，
                # 口径与常规入队一致（净入队数 = processed + 在队 + 待执行）
                self._stats["total_added"] -= 1
                self._stats["total_added"] += 1
                # 审计I5: 被淘汰任务的参数关联索引同步清理
                try:
                    _p0 = str(lowest.task_data.get("param", ""))
                    if _p0 and lowest.task_id in self._param_task_map.get(_p0, []):
                        self._param_task_map[_p0] = [
                            t for t in self._param_task_map[_p0] if t != lowest.task_id
                        ]
                        if not self._param_task_map[_p0]:
                            self._param_task_map.pop(_p0, None)
                except Exception:  # noqa: BLE001
                    audit_suppressed()
                task = PrioritizedTask(
                    _final_priority, time.time(), task_id, task_data, 0, 3
                )
                self._queue[lowest_pos] = task
                self._heap_wrap(self._queue, lowest_pos)
                self._pending_tasks[task_id] = task
                self._age_outranked_by(task)
                self._record_dedup_key(_dk, task_id)

                # 记录参数关联
                param = task_data.get("param", "")
                if param:
                    if param not in self._param_task_map:
                        self._param_task_map[param] = []
                    self._param_task_map[param].append(task_id)

                # L1 账本：入队边界（队列满时抢占最低优先级槽位，同样算成功入队）
                # 顺序核对（R33 任务书第 3 条）：本行**本来就在** `self._queue[lowest_pos] = task`
                # + `_heap_wrap` + `_pending_tasks[...] = task` 之后 ⇒ 打点即事实，无需搬移。
                ledger_emit(
                    "enqueued",
                    task_id=task_id,
                    **_ledger_task_fields(task_data, _final_priority),
                    detail=self._ledger_queue_detail(evicted=lowest.task_id),
                )
                # P2-9 回放留痕：候选集内存累加（零 IO，不改排序）
                self._replay_note_candidate(task_data, _final_priority)

                return task_id

            task = PrioritizedTask(_final_priority, time.time(), task_id, task_data, 0, 3)
            heapq.heappush(self._queue, task)
            self._pending_tasks[task_id] = task
            self._age_outranked_by(task)
            self._stats["total_added"] += 1
            self._record_dedup_key(_dk, task_id)

            # 记录参数关联
            param = task_data.get("param", "")
            if param:
                if param not in self._param_task_map:
                    self._param_task_map[param] = []
                self._param_task_map[param].append(task_id)

            # L1 账本：入队边界（常规 heappush 入队成功）
            # 顺序核对（R33 任务书第 3 条）：本行在 heapq.heappush / _pending_tasks /
            # _record_dedup_key **之后** ⇒ 不存在「先打点、后 heappush 失败」的假入队。
            ledger_emit(
                "enqueued",
                task_id=task_id,
                **_ledger_task_fields(task_data, _final_priority),
                detail=self._ledger_queue_detail(),
            )
            # P2-9 回放留痕：候选集内存累加（零 IO，不改排序）
            self._replay_note_candidate(task_data, _final_priority)

            return task_id

    async def get_next(self) -> Optional[Dict]:
        """获取下一个最高优先级任务

        旧接口返回 task_data dict / None；保留以兼容调用方。
        注意：多消费者模式下，若队列空且 production 未结束时会返回 None，
        调用方必须配合 is_drained() / mark_production_done() + 等待重试耗尽来判断是否真正结束。
        """
        full = await self.get_next_full()
        if full is None:
            return None
        _, task_data = full
        return task_data

    def pending_count(self) -> int:
        """待完成任务数（**队列中排队 + 已被取走仍在执行**）。用于 attack 阶段预算自适应。

        2026-11-09（D9）：原实现 `return len(self._queue)` 只数堆内排队任务，
        正在执行的 M 个任务不在分母里 ⇒ `budget / pending × 3` 的分母偏小 ⇒
        单任务上限被放大，整段 attack 预算提前被吃光（后面排队的任务全被判
        deadline_exhausted）。分母必须反映「真还剩多少活」，否则自适应分配
        是在用一个漏算的量做除法。

        `_pending_tasks` 是入队即登记、complete/fail/淘汰即移除的活账簿，
        故 outstanding = 其中非 sentinel 的条目数；堆里可能残留已被完成但
        尚未弹出的条目（get_next_full 会静默丢弃），所以两者取 max 才是上界。
        """
        _outstanding = len([
            _tid for _tid in self._pending_tasks if _tid != DONE_SENTINEL_TASK_ID
        ])
        return max(len(self._queue), _outstanding)

    async def get_next_full(self) -> Optional[Tuple[str, Dict]]:
        """获取下一个 (task_id, task_data)。瓶颈3多消费者需要真实 task_id：
        旧版 orchestrator 在调用 get_next 后用 getattr(task, 'task_id') 或
        time.time() 造一个假 id → 与 retry_task / complete_task 键不一致，
        导致重试/统计都对不上真实 pending 记录。
        """
        async with self._lock:
            while self._queue:
                task = heapq.heappop(self._queue)

                # 多消费者退出信号
                if task.task_id == DONE_SENTINEL_TASK_ID:
                    # 返回 sentinel：调用方识别后 worker 退出
                    return DONE_SENTINEL_TASK_ID, {"__done_sentinel__": True}

                # 检查是否已被完成
                if task.task_id in self._completed_tasks:
                    # L1 账本（R33 修法）：原实现在这里**静默 continue** ——
                    # 任务的 enqueued 已在账本里，却既没有 dispatched 也没有
                    # dropped/skipped ⇒ 对账器看到的是「凭空消失」，与 R33
                    # 的「186 条只有 enqueued」形态逐字相同。补一条 dropped，
                    # 让真实去向可对账（控制流不变：仍然 continue）。
                    ledger_emit(
                        "dropped",
                        task_id=task.task_id,
                        **_ledger_task_fields(task.task_data, task.priority),
                        detail=self._ledger_queue_detail(reason="already_completed"),
                    )
                    continue

                # 检查是否达到最大重试次数
                if task.retry_count >= task.max_retries:
                    self._stats["total_failed"] += 1
                    self._failed_tasks[task.task_id] = task.retry_count
                    # 修复死锁：超限任务必须同步从 pending 移除，否则
                    # is_drained() 永远为 False → sentinel 永不广播 →
                    # worker 空转轮询 → attack 节点无限挂起
                    self._pending_tasks.pop(task.task_id, None)
                    # L1 账本（R33 修法）：重试耗尽也是「入队后未派发」的真实去向，
                    # 原实现只加统计不落事件 ⇒ 账本上同样表现为凭空消失。
                    ledger_emit(
                        "dropped",
                        task_id=task.task_id,
                        **_ledger_task_fields(task.task_data, task.priority),
                        detail=self._ledger_queue_detail(
                            reason="retry_exhausted",
                            retry_count=task.retry_count,
                        ),
                    )
                    continue

                # 返回任务
                self._dispatch_started = True
                self._stats["total_processed"] += 1
                # L1 账本：派发边界（真正被消费者取走；queue_depth 为取走后堆内剩余）
                ledger_emit(
                    "dispatched",
                    task_id=task.task_id,
                    **_ledger_task_fields(task.task_data, task.priority),
                    # detail.queue_id ⇒ 对账器可按实例分组：同一 queue_id 内
                    # 「有 enqueued 无 dispatched」才是真丢失；跨 queue_id 则是
                    # 「enqueue 到 A、消费走 B」的分裂（R33 的成因）。
                    detail=self._ledger_queue_detail(),
                )
                # 2026-10-24 账本修缺陷：把 task_id 注入 task_data。
                # 背景：task_id 此前**只是队列键**，task dict 里没有它 ⇒ phases_executor
                # 里所有 _tid(task) 取不到 id，skipped/finished 事件全记成 NO_TASK_ID
                # （实测 R33：52 条 skipped + 36 条 finished 丢 id），I5 只能靠
                # 「带 kind 标签」豁免才没报警，等于掩盖了接线缺陷。
                # 注入后：账本可按 task_id 把执行期事件与派发期事件连起来，
                # 也让 I1/I2/I3 的任务级口径真正生效。
                try:
                    if isinstance(task.task_data, dict):
                        task.task_data.setdefault("task_id", task.task_id)
                except Exception:  # noqa: BLE001 - 注入失败不得影响派发
                    pass
                # 2026-11-07 修（anti-starvation boost 不复位）：
                # `boost` 只由 `_bump()` 单调累加（上限 _STARVATION_AGING_CAP），
                # 全类**没有任何复位点**。后果：任务一旦被老化顶到 cap(10)，
                # 若之后被 `retry_task` 复入队（走 heapq.heappush 直入，复用同一
                # PrioritizedTask 对象），它会带着 rank=priority+10 回来 ⇒
                # 永久压过同档新任务。饥饿从"老任务"转移到"新任务"，问题只是换了
                # 一个受者，没有消失。
                # 老化加成的**使命只在排队期**（防止被后来者一次次插队），
                # 派发成功即已兑现 ⇒ 此处复位。放在 return 之前、ledger 之后，
                # 不影响 dispatched 记账（记账用的是 task.priority，不是 rank）。
                try:
                    task.boost = 0
                except Exception:  # noqa: BLE001 - 复位失败不得影响派发
                    audit_suppressed()
                return task.task_id, task.task_data

            return None

    def _age_outranked_by(self, new_task: "PrioritizedTask") -> int:
        """新任务插到老任务前面 ⇒ 被它挤掉的老任务各 +STEP（anti-starvation 老化）。

        只在**派发已开始之后**才生效（self._dispatch_started）——这个时机判据是
        整套修复的零回归关键：
          · 静态排空（一次性灌 N 个任务，再逐个 get_next 抽干）是「按优先级有序
            消费」，不是饥饿，不许老化。否则会冲垮 taskgen 刻意设计的
            GT直连(12) > 覆盖兜底(11) > 参数级(<=10) > 目标级(6) 阶梯，也会破坏
            「出队序列恒为降序」的堆不变量回归测试。
          · 真实饥饿是「派发中上游仍在补货」（param_mining 回灌 / live_intake /
            动态补测）：新来的高优先级任务一次次插到老任务前面 ⇒ 老任务永不命中
            ⇒ 21 个尾部引擎 ran=0（R13/R14 实测形态）。

        复杂度 O(n)，有老化时额外一次 O(n) heapify；n ≤ max_size(2000)，且只在
        「派发中入队」时发生，相对单次 ~90s 的引擎执行可忽略。
        """
        if not self._dispatch_started:
            return 0
        rank = new_task.rank
        bumped = 0
        try:
            for _t in self._queue:
                if _t is new_task or _t.task_id == DONE_SENTINEL_TASK_ID:
                    continue
                if _t.rank < rank:
                    _t._bump()
                    bumped += 1
            if bumped:
                # 就地改 boost 会破坏堆不变量（真最大值可能被埋在较小的父节点之下，
                # heappop 会返回错的那个）⇒ 必须重建堆。
                heapq.heapify(self._queue)
        except Exception:  # noqa: BLE001 - 老化是可用性兜底，绝不阻断入队
            audit_suppressed()
        return bumped

    async def mark_production_done(self, num_consumers: int = 1) -> None:
        """瓶颈3：通知 num_consumers 个并发消费者"生产端封板"。

        具体做法：向堆内塞入 N 个 sentinel（调用方守护者已确认队列 drained），
        消费者各收到一个 → 全部退出 while 循环。

        注意 priority=0 的语义：`PrioritizedTask.__lt__` 已反转为「数值大者先出队」，
        故 priority=0 实为**最低**优先级（旧措辞「sentinel 会立即被弹出」是反转前的
        口径）。功能上无害 —— 本方法只在 is_drained() 为真（队列已空）时才调用，
        堆内除 sentinel 外无其它任务；且即便有任务残留，「先执行任务、后弹 sentinel」
        也是期望行为。get_next_full 按 task_id 识别 sentinel，priority 只影响顺序
        ⇒ 不要为了「sentinel 抢先」去改 priority 值。

        num_consumers 必须和实际 worker 数一致，否则会"剩一个 worker 一直等"或
        "sentinel 多塞了被 get_next 当成 None 丢"。
        """
        async with self._lock:
            self._production_done = True
            # P2-9：生产端封板 ⇒ 候选集已定，落一条可回放记录（幂等 + 永不 raise）。
            # 放在锁内是为了与 _replay_note_candidate 的追加串行化（避免落盘时
            # 还有并发入队追加到一半）；落盘本身不阻塞调度——它发生在收尾路径上。
            self.flush_replay_record(reason="production_done")
            for _ in range(max(1, int(num_consumers))):
                sentinel = PrioritizedTask(
                    priority=0,
                    created_at=time.time(),
                    task_id=DONE_SENTINEL_TASK_ID,
                    task_data={"__done_sentinel__": True},
                    retry_count=0,
                    max_retries=0,
                )
                heapq.heappush(self._queue, sentinel)

    async def is_drained(self) -> bool:
        """瓶颈3：判断是否"真正已结束（无队列+无pending）"，供 orchestrator 的
        "生产端封板 → 等待所有重试被消费完毕 → 再发 sentinel" 逻辑使用。
        """
        async with self._lock:
            if len(self._queue) > 0:
                return False
            # pending 中有非 sentinel 记录 → 仍有任务在执行/重试
            return len([tid for tid in self._pending_tasks.keys() if tid != DONE_SENTINEL_TASK_ID]) == 0

    async def complete_task(self, task_id: str, success: bool = True):
        """标记任务完成"""
        # 2026-10-25 P1-7：完成即结算 —— 预留从 reserved 转入 settled。
        # 失败的任务同样消耗了预算（引擎跑过了），所以 success=False 也走 settle，
        # 只有「压根没跑」的路径才该 release（见 budget_release 的调用点）。
        await self.budget_settle(task_id)
        async with self._lock:
            task = self._pending_tasks.get(task_id)
            self._completed_tasks[task_id] = time.time()
            # 审计I2: 保序裁剪——逐出最早完成者（插入序=完成序），保留最近 keep 个；
            # set 无序切片会误裁"刚完成的任务"，重试漏拦导致重复执行。
            if len(self._completed_tasks) > self._completed_cap:
                _n_drop = len(self._completed_tasks) - self._completed_keep
                for _ in range(_n_drop):
                    self._completed_tasks.pop(next(iter(self._completed_tasks)), None)
            if len(self._failed_tasks) > self._completed_cap:
                self._failed_tasks = dict(tuple(self._failed_tasks.items())[-self._completed_keep:])
            self._pending_tasks.pop(task_id, None)
            # 审计I5: 同步清理该任务的参数关联索引，防长驻复用下映射膨胀
            if task is not None:
                try:
                    _p = str(task.task_data.get("param", ""))
                    if _p and task_id in self._param_task_map.get(_p, []):
                        self._param_task_map[_p] = [
                            t for t in self._param_task_map[_p] if t != task_id
                        ]
                        if not self._param_task_map[_p]:
                            self._param_task_map.pop(_p, None)
                except Exception:  # noqa: BLE001
                    audit_suppressed()
            if success:
                self._stats["total_success"] += 1
            else:
                self._stats["total_failed"] += 1
            # L1 账本：执行边界收口（finished=成功 / failed=失败；任务未知时字段记 None）
            _ltask = task.task_data if task is not None else None
            _lprio = task.priority if task is not None else None
            ledger_emit(
                "finished" if success else "failed",
                task_id=task_id,
                **_ledger_task_fields(_ltask, _lprio),
                detail=self._ledger_queue_detail(success=bool(success)),
            )
            # SP16.1 回注：执行失败 → bandit 负样本
            # 保守策略：成功但无产出不降权（避免误伤慢热组合），仅失败落地
            # 审计J1: 回注失败不得阻塞 complete_task（否则 worker 收尾路径中断）
            if self._bandit is not None and not success and task is not None:
                try:
                    _bk = key_from_task(task.task_data)
                    if _bk:
                        self._bandit.record(_bk, hit=False)
                except Exception as _br:  # noqa: BLE001
                    logger.debug(f"[bandit] 负样本回注失败（忽略）: {_br}")

    async def fail_all_pending(self, reason: str = "deadline", protect: bool = False) -> int:
        """attack 预算截止：把所有未完成任务直接判失败并清空队列。

        使 is_drained() 能尽快变 True → sentinel 正常广播，worker 有序退出。
        仅清未执行任务；worker 正在执行的任务由调用方的生命周期超时兜底。
        protect=True（SP21.2）：保留动态补测任务（param_mining / live:*），
        由调用方宽限窗口内续跑或再清，避免固定墙钟误杀阶段中后期入队的补测任务；
        无受保护任务时行为与旧版完全一致（零回归）。
        """
        async with self._lock:
            n = 0
            kept: List[PrioritizedTask] = []
            # L1 账本：清场前的真孤儿快照（堆里有、pending 里没有 ⇒ 永远不会被
            # get_next_full 之外的路径回收，重建时会静默消失）。
            _orphan_before_clear = [
                t for t in self._queue
                if t.task_id != DONE_SENTINEL_TASK_ID
                and t.task_id not in self._pending_tasks
            ]
            for tid in list(self._pending_tasks.keys()):
                if tid == DONE_SENTINEL_TASK_ID:
                    continue
                task = self._pending_tasks[tid]
                if protect and is_protected_task(task.task_data):
                    kept.append(task)
                    continue
                self._failed_tasks[tid] = -1
                self._pending_tasks.pop(tid, None)
                self._stats["total_failed"] += 1
                n += 1
                # L1 账本：清场边界（每个被 deadline/预算清掉的任务各一行）
                ledger_emit(
                    "dropped",
                    task_id=tid,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(reason=reason),
                )
            # L1 账本（R33 修法）：重建 _queue 时，凡是「还在堆里但已不在
            # _pending_tasks」的条目会被**无声丢弃**（原实现只留 sentinel 与 kept）。
            # 这类条目在账本上表现为「有 enqueued、无 dispatched、无 dropped」，
            # 与 R33 的 186 条同形。补一条 dropped 让去向可见；**不改重建逻辑本身**
            #（返回计数 n 的口径也不变，仍是 _pending_tasks 的条数）。
            #
            # ⚠️ 孤儿必须在**清场前**取样（_orphan_before_clear）：上面第一循环刚判
            # 失败的任务此刻仍在堆里，若在清场后按「不在 pending」判定，会把它们
            # 二次计为 dropped ⇒ I1 变负。取差集得到的是「入队即与 pending 失联」的真孤儿。
            for _t in _orphan_before_clear:
                ledger_emit(
                    "dropped",
                    task_id=_t.task_id,
                    **_ledger_task_fields(_t.task_data, _t.priority),
                    detail=self._ledger_queue_detail(
                        reason="queue_rebuild_orphan", clear_reason=reason
                    ),
                )
            self._queue = [t for t in self._queue if t.task_id == DONE_SENTINEL_TASK_ID]
            self._queue.extend(kept)
            heapq.heapify(self._queue)
            if n:
                logger.warning(f"📋 [{reason}]: {n} 个未执行任务判失败出队")
            return n

    async def protected_pending_count(self) -> int:
        """统计 pending 中受保护动态补测任务数（SP21.2 宽限窗口判定用）。"""
        async with self._lock:
            return sum(
                1
                for tid, task in self._pending_tasks.items()
                if tid != DONE_SENTINEL_TASK_ID and is_protected_task(task.task_data)
            )

    async def retry_task(self, task_id: str) -> bool:
        """重试任务"""
        async with self._lock:
            if task_id not in self._pending_tasks:
                return False

            task = self._pending_tasks[task_id]
            if task.retry_count >= task.max_retries:
                return False

            # 增加重试次数
            task.retry_count += 1
            task.priority = max(1, task.priority - 1)  # 降低优先级
            self._stats["total_retried"] += 1

            # 重新入队
            heapq.heappush(self._queue, task)
            # L1 账本：重试回队也是一次入队（detail.retry=True 供对账器区分首入/重试）
            ledger_emit(
                "enqueued",
                task_id=task_id,
                **_ledger_task_fields(task.task_data, task.priority),
                detail=self._ledger_queue_detail(
                    retry=True, retry_count=task.retry_count
                ),
            )
            return True

    async def update_priority(self, param: str, new_priority: int):
        """
        更新参数关联任务的优先级
        用于: 发现相关漏洞后提升关联任务优先级
        """
        async with self._lock:
            if param not in self._param_task_map:
                return

            updated = 0
            for task_id in self._param_task_map[param]:
                if task_id in self._pending_tasks:
                    task = self._pending_tasks[task_id]
                    if task.priority < new_priority:
                        task.priority = new_priority
                        updated += 1

            # 重新堆化
            heapq.heapify(self._queue)

            if updated > 0:
                logger.debug(f"📈 提升优先级: {param} 相关 {updated} 个任务")

    def get_stats(self) -> Dict:
        """获取统计信息"""
        return {
            "queue_size": len(self._queue),
            "pending": len(self._pending_tasks),
            **self._stats,
            "success_rate": f"{self._stats['total_success'] / max(1, self._stats['total_processed']) * 100:.1f}%"
        }

    def get_pending_count(self) -> int:
        return len(self._pending_tasks)

    def is_empty(self) -> bool:
        return len(self._queue) == 0 and len(self._pending_tasks) == 0

    def reopen_for_dynamic(self) -> None:
        """允许在 drain 后继续添加任务（用于动态子图展开）"""
        self._drained = False
        self._reopened = True

    def finalize(self) -> None:
        """标记任务生产完成（与 reopen_for_dynamic 配对使用）。

        注意：这是同步"快速写入"版本，只适合在外部已经拿到锁/不需要并发
        安全的调用方。orchestrator 的 workers 路径统一使用 async 的
        mark_production_done / is_drained 版本，不要走这里。

        另：下面 sentinel 的 priority=0 在 __lt__ 反转后是**最低**优先级（详见
        mark_production_done 的说明）；「立即被弹出」的旧措辞已过时，功能上无害，
        不要改动 priority 值。
        """
        self._drained = True
        self._production_done = True
        sentinel = PrioritizedTask(
            priority=0,
            created_at=time.time(),
            task_id=DONE_SENTINEL_TASK_ID,
            task_data={"__done_sentinel__": True},
            retry_count=0,
            max_retries=0,
        )
        heapq.heappush(self._queue, sentinel)


__all__ = ['DONE_SENTINEL_TASK_ID', 'SmartTaskQueue', '_is_sentinel', 'is_protected_task']