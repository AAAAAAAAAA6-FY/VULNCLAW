# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/smart_queue.py
"""
智能任务队列 - 按价值排序，优先处理高价值任务
修复：异步锁改用 async with
"""

import asyncio
import heapq
import os
import time
from dataclasses import dataclass, field

from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task  # SP16.1
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.task_ledger import ledger_emit
from typing import Any, Callable, Dict, List, Optional, Tuple


# ============================================================
# ============================================================
DONE_SENTINEL_TASK_ID = "__SMART_TASK_QUEUE_DONE__"

_PROTECTED_SOURCE_PREFIXES = ("param_mining", "live:", "param_engine_bundle")

# ============================================================
#
#
# ============================================================
_STARVATION_AGING_STEP = 1
# Bonus hard cap: must be >= (highest business tier 10 - lowest business tier 1) = 9,
# Otherwise, the lowest tier task will never catch up with the highest tier task, still starve.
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
#
# Correct a preliminary error first: the design document writes this item as 'remove randomness', but this file `random|shuffle|seed`
# (`__lt__` is rank → priority → created_at full order, completely determined by input order).
#
#
# Not in the disk write of each `add_task` due to the reason: a real scan queues over 3000+ times, writing each one is pure noise.
# ============================================================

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
        # Strategy content fingerprint: even if the state changes but the sample count does not change (same key hits repeatedly), it must be distinguishable.
        from vulnclaw.core.replay_record import fingerprint as _fp
        if isinstance(_stats, dict):
            snap["state_fingerprint"] = _fp(
                [{"k": k, "hits": (v or {}).get("hits"), "fails": (v or {}).get("fails")}
                 for k, v in _stats.items()]
            )
        if isinstance(_pol, dict) and _pol:
            snap["policy_fingerprint"] = _fp([{"k": k, "action": v} for k, v in _pol.items()])
    except Exception:  # # noqa: BLE001 - Strategy snapshot failure must not affect scheduling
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
#
#
# Two different instances read as the same one); hexadecimal id retains the ability to visually associate with the same instance.
# ============================================================
_QUEUE_INSTANCE_SEQ = 0




def waf_degraded_exempt(task_data) -> bool:
    """Round65: WAF 降级态失败回注豁免（单一事实源）。

    拦截≠引擎无用——哨兵 degraded 态下的失败是 WAF 403 拦截样本，
    回注会把好引擎推向 dormant 误裁。complete_task 失败回注与
    phases_executor bundle 子引擎回注（Round59）共用本判定。
    查询异常保守返回 False（照记）。
    """
    try:
        _u = str((task_data or {}).get("url") or (task_data or {}).get("target") or "")
        if not _u:
            return False
        from urllib.parse import urlparse as _urlparse
        _h = (_urlparse(_u).hostname or "").lower()
        if not _h:
            return False
        from vulnclaw.core.waf_sentinel import host_status as _hs
        return ((_hs(_h) or {}).get("state") == "degraded")
    except Exception:  # noqa: BLE001 - 哨兵查询失败不豁免，保守照记
        return False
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
    except Exception:  # noqa: BLE001 - Degraded to pure sequence number if pid cannot be retrieved in extreme environments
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
    # Default 0 ⇒ __lt__ is equivalent to the old implementation character by character when there is no boost (zero regression).
    boost: int = field(compare=False, default=0)
    # R17c：熔断挂起专用重试预算（≤ max_retries），不挤占瞬态重试的 retry_count。
    breaker_retries: int = field(compare=False, default=0)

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
        self_rank = self.rank
        other_rank = other.rank
        if self_rank != other_rank:
            return self_rank > other_rank
        # The lower business tier). Reversing the order will make counting aging invalid: after catching up, it still loses every time
        if self.priority != other.priority:
            return self.priority < other.priority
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
                 budget_reserve: Optional[float] = None,
                 tech_provider: Optional[Callable[[], list]] = None):
        # SP16.1 RL decision layer: Optional context-based slot machine (default None, zero-action regression)
        self._bandit = bandit
        # 2026-12-07 Round16：v2 键 tech 维度供给（惰性 callable，recon brief 后到也安全）。
        self._tech_provider = tech_provider
        #     Σreserved == Σsettled + Σreleased
        self._budget_total: Optional[float] = (None if budget_reserve is None else float(budget_reserve))
        self._budget_reserved: Dict[str, float] = {}
        self._budget_reserved_ever: float = 0.0         # **Cumulative** reserved over (historical total)
        self._budget_settled: float = 0.0
        self._budget_released: float = 0.0
        self._queue: List[PrioritizedTask] = []
        self._max_size = max_size
        self._lock = asyncio.Lock()
        self._task_counter = 0
        self._pending_tasks: Dict[str, PrioritizedTask] = {}
        self._completed_tasks: Dict[str, float] = {}
        self._failed_tasks: Dict[str, int] = {}
        self._drained = False
        self._reopened = False
        self._production_done = False
        self._dispatch_started = False
        # 2026-11-19：收尾窗口准入闸门（见 close_admission 的实测依据）。
        # None = 闸门未关（默认，逐位保持旧行为）。
        self._admission_min_priority = None
        self._admission_close_reason = ""
        self._admission_closed_at = 0.0

        self._stats = {
            "total_added": 0,
            "total_processed": 0,
            "total_success": 0,
            "total_failed": 0,
            "total_retried": 0
        }
        self._completed_cap = 200_000
        self._completed_keep = 100_000

        self._param_task_map: Dict[str, List[str]] = {}

        self._dedup_enable = True
        try:
            from vulnclaw.config.settings import settings as _st
            self._dedup_enable = bool(int(getattr(_st, "queue_dedup_enable", 1) or 0))
        except Exception:  # noqa: BLE001 - 去重开关读配置失败时按默认开启（fail-open），不阻塞队列构造
            pass
        self._enqueued_keys: Dict[str, str] = {}
        self._dedup_keys_cap = 200_000
        self._stats["total_deduped"] = 0
        # 2026-09-22: Parameter name hygiene gate (last line) — Task memory injection/dynamic refilling may still carry historical garbage
        self._stats["total_param_rejected"] = 0

        self._queue_uid = _next_queue_uid(self)

        self._replay_candidates: List[Dict] = []
        self._replay_flushed = False
        self._replay_dropped = 0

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
        except Exception:  # noqa: BLE001 - Missing diagnostic fields should not affect queuing/distribution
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
        except Exception:  # noqa: BLE001 - Trace fault should not affect queuing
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
        except Exception:  # noqa: BLE001 - Trace fault should not affect scheduling completion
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
        except Exception:  # noqa: BLE001 - 快照是诊断辅助，单字段失败不掩盖其余快照字段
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
        except Exception:  # noqa: BLE001 - Account fault should not affect queuing
            audit_suppressed()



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
            "reserved": reserved_now,
            "reserved_ever": self._budget_reserved_ever,
            "settled": self._budget_settled,
            "released": self._budget_released,
            "available": (None if self._budget_total is None
                          else self._budget_total - reserved_now - self._budget_settled),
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
        except Exception:  # noqa: BLE001 - 预算扣减量非法（非数值）按 0 处理，预算守卫不可因脏输入抛异常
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

    # ------------------------------------------------------------
    # 收尾窗口准入控制（2026-11-19）
    # ------------------------------------------------------------
    def close_admission(self, reason: str, min_priority: int = 99) -> None:
        """关闭/收紧动态入队闸门。**只允许收紧**，幂等。

        为什么需要这道闸门（实测数据，非推测）：
          testasp 2400s 墙钟、完整性模式 drain：scan 阶段 812s 内 pending 从 48
          **涨到** 99 —— 联邦入队 / 实时补测 / 链式跟进在生产的同时不断续命队列，
          drain 永远追不上生产 ⇒ verify 只分到几十秒 ⇒ 召回 0/1。
          而同一目标在预算充足时是 100%。所以问题不是"队列太慢"，是
          "临近收尾还在无限接新活"。

        语义：
          · min_priority 是**放行门槛**：priority >= 门槛 的新任务仍可入队；
          · 哨兵任务（__done_sentinel__）与受保护任务（is_protected_task）恒放行，
            否则收尾信号与动态补测会被一起掐死；
          · 两次调用取**更严**的门槛（软关 7 ⇒ 硬关 99），不会因为重复调用放宽；
          · 被拒任务一律走 _ledger_queue_reject 留痕，不静默丢弃。
        """
        _p = max(0, min(100, int(min_priority)))
        if self._admission_min_priority is None or _p > int(self._admission_min_priority):
            self._admission_min_priority = _p
            self._admission_close_reason = str(reason or "tail")
            self._admission_closed_at = time.time()
            logger.info(
                "🚧 [准入闸门] 已关闭动态入队（原因=%s，放行门槛 priority>=%s）"
                " ⇒ 队列只出不进，保证收尾阶段（verify/report）拿到时间",
                self._admission_close_reason, _p,
            )

    def open_admission(self) -> None:
        """重新打开闸门（仅供测试/多轮复用；生产路径不会调用）。"""
        self._admission_min_priority = None
        self._admission_close_reason = ""
        self._admission_closed_at = 0.0

    def admission_state(self) -> Dict[str, Any]:
        """闸门状态快照（诊断/报告用，不参与调度决策）。"""
        return {
            "closed": self._admission_min_priority is not None,
            "min_priority": self._admission_min_priority,
            "reason": self._admission_close_reason,
            "closed_at": self._admission_closed_at,
            "rejected": int(self._stats.get("admission_rejected", 0) or 0),
        }

    async def add_task(self, task_data: Dict, priority: int = 5) -> str:
        """
        添加任务
        priority: 1-10, 10最高
        返回: task_id
        """
        self._task_counter += 1
        task_id = f"task_{self._queue_uid}_{self._task_counter}_{int(time.time())}"

        # Round16：v2 bandit 键的 tech 段供给——任务无 tech/tech_stack 字段时
        # 从 provider（recon brief tech_stack）惰性取首项 setdefault。fail-soft：
        # provider 缺失/异常不阻塞入队，键退化为全局经验（tech 段空串）。
        if isinstance(task_data, dict) and not task_data.get("tech") and not task_data.get("tech_stack"):
            try:
                _techs = (self._tech_provider() if callable(self._tech_provider) else None) or []
                if _techs:
                    task_data["tech"] = str(_techs[0])
            except Exception as _te:  # noqa: BLE001 - tech 供给失败按无栈入队（fail-soft），技术画像缺一维不致命
                logger.debug(f"[queue] tech 供给失败（忽略）: {_te}")

        # Reserve failure (budget insufficient) ⇒ Task does not queue, marked skipped(budget_insufficient) and returns empty string.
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

        # 收尾窗口准入闸门：闸门关了就只放行 >= 门槛 的任务，其余留痕拒收。
        _adm_min = self._admission_min_priority
        if (_adm_min is not None
                and not _is_sentinel(task_data)
                and not is_protected_task(task_data)
                and int(priority) < int(_adm_min)):
            self._stats["admission_rejected"] = int(self._stats.get("admission_rejected", 0) or 0) + 1
            _n = self._stats["admission_rejected"]
            self._ledger_queue_reject(
                task_id,
                f"admission_closed:{self._admission_close_reason or 'tail'}",
                engine=task_data.get("engine") if isinstance(task_data, dict) else None,
                target=(task_data.get("url") or task_data.get("target")) if isinstance(task_data, dict) else None,
                priority=int(priority),
                min_priority=int(_adm_min),
            )
            if _n in (1, 10) or _n % 50 == 0:
                logger.info(
                    "   🚧 [准入闸门] 拒收第 %s 条动态任务（priority=%s < 门槛 %s，原因=%s）"
                    "：队列已进入收尾，不再续命",
                    _n, priority, _adm_min, self._admission_close_reason or "tail",
                )
            return ""

        async with self._lock:
            _final_priority = priority
            # Otherwise, taskgen batch add_task throws an exception → All current tasks lost = some missed detection
            if self._bandit is not None:
                try:
                    _bk = key_from_task(task_data, v2=True)
                    # Round25：family 感知调权——空 family 键聚合同前缀细分键样本，
                    # 命中侧（family 分类键）经验回流优先级，不再被 fail 键孤立降权。
                    if _bk:
                        _final_priority = self._bandit.adjust_family_aware(priority, _bk)
                        # Round39：零样本引擎探索保底——聚合零样本引擎 +1 提权（每引擎一次性，
                        # 首个样本回注后 Thompson 自然接管，治偏科自我强化）
                        _final_priority = min(10, _final_priority + self._bandit.exploration_boost(_bk))
                except Exception as _be:  # noqa: BLE001 - bandit 调权失败按原始优先级入队，调度不可因学习回路故障中断
                    logger.debug(f"[bandit] 调权失败，按原始优先级入队: {_be}")

            # Historical garbage parameter names). Retain task after `&` entity in-place repair; discard template fragments/illegal names
            # (Does not occupy queue position, does not burn 90s timeout, does not pollute finding).
            try:
                _p_raw = task_data.get("param") if isinstance(task_data, dict) else None
                if _p_raw:
                    from vulnclaw.core.utils import normalize_param_name as _npn
                    _p_clean = _npn(str(_p_raw))
                    if not _p_clean:
                        self._stats["total_param_rejected"] += 1
                        logger.debug("[queue] 拒收垃圾参数任务: %s/%s", task_data.get("engine"), _p_raw)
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
            except Exception as _pe:  # noqa: BLE001 - Gate exception should not block queuing
                logger.debug(f"[queue] 参数闸门跳过: {_pe}")

            _dk = ""
            if self._dedup_enable and not is_protected_task(task_data):
                try:
                    _dk = key_from_task(task_data) or ""
                except Exception as _de:  # noqa: BLE001 - 去重键计算失败按不去重处理（宁多跑不漏跑）
                    logger.debug(f"[queue] 去重键计算失败，按不去重处理: {_de}")
                    _dk = ""
                if _dk:
                    _prev = self._enqueued_keys.get(_dk)
                    if _prev and _prev in self._pending_tasks:
                        self._stats["total_deduped"] += 1
                        logger.debug(
                            "[queue] 去重丢弃重复任务 %s（已在队: %s）", _dk, _prev
                        )
                        self._ledger_queue_reject(
                            task_id, "dedup_key",
                            engine=task_data.get("engine"),
                            target=task_data.get("url") or task_data.get("target"),
                            param=task_data.get("param"),
                            source=task_data.get("source") or "taskgen",
                            dedup_key=_dk, held_by=_prev,
                        )
                        return task_id

            if len(self._queue) >= self._max_size:
                lowest_pos, lowest = min(
                    enumerate(self._queue), key=lambda it: it[1].priority
                )
                if _final_priority <= lowest.priority:
                    # Must issue a warning to avoid silent discard leading to missed detection misjudged as queued
                    logger.warning(
                        "⚠️ [queue] 队列已满(%s)，新任务优先级 %s <= 最低 %s，丢弃: %s",
                        len(self._queue), _final_priority, lowest.priority,
                        task_data.get("param") or task_data.get("engine") or task_data.get("type"),
                    )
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
                self._pending_tasks.pop(lowest.task_id, None)
                self._stats["total_added"] -= 1
                self._stats["total_added"] += 1
                try:
                    _p0 = str(lowest.task_data.get("param", ""))
                    if _p0 and lowest.task_id in self._param_task_map.get(_p0, []):
                        self._param_task_map[_p0] = [
                            t for t in self._param_task_map[_p0] if t != lowest.task_id
                        ]
                        if not self._param_task_map[_p0]:
                            self._param_task_map.pop(_p0, None)
                except Exception:  # noqa: BLE001 - param 索引清理失败只影响内存回收，入队主流程继续
                    audit_suppressed()
                task = PrioritizedTask(
                    _final_priority, time.time(), task_id, task_data, 0, 3
                )
                self._queue[lowest_pos] = task
                self._heap_wrap(self._queue, lowest_pos)
                self._pending_tasks[task_id] = task
                self._age_outranked_by(task)
                self._record_dedup_key(_dk, task_id)

                param = task_data.get("param", "")
                if param:
                    if param not in self._param_task_map:
                        self._param_task_map[param] = []
                    self._param_task_map[param].append(task_id)

                # Sequential verification (R33 Task Book Article 3): This line **is already** `self._queue[lowest_pos] = task`
                ledger_emit(
                    "enqueued",
                    task_id=task_id,
                    **_ledger_task_fields(task_data, _final_priority),
                    detail=self._ledger_queue_detail(evicted=lowest.task_id),
                )
                self._replay_note_candidate(task_data, _final_priority)

                return task_id

            task = PrioritizedTask(_final_priority, time.time(), task_id, task_data, 0, 3)
            heapq.heappush(self._queue, task)
            self._pending_tasks[task_id] = task
            self._age_outranked_by(task)
            self._stats["total_added"] += 1
            self._record_dedup_key(_dk, task_id)

            param = task_data.get("param", "")
            if param:
                if param not in self._param_task_map:
                    self._param_task_map[param] = []
                self._param_task_map[param].append(task_id)

            # Sequential verification (R33 Task Book Article 3): This line in heapq.heappush / _pending_tasks /
            # _record_dedup_key **after** ⇒ No 'first mark, then heappush fails' false queuing.
            ledger_emit(
                "enqueued",
                task_id=task_id,
                **_ledger_task_fields(task_data, _final_priority),
                detail=self._ledger_queue_detail(),
            )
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
        # 2026-11-18 实扫（ginandjuice.shop 跑了 2220s 不结束）：mark_production_done 会塞
        # N 个 sentinel，worker 各取一个后退出；若 N 比实际 worker 多，堆里会剩 sentinel，
        # 而 len(self._queue) 把它当"还有 1 个任务" ⇒ pending_count 恒 1、is_drained 恒 False
        # ⇒ 完整性模式"队列 drain 到空"永远等不到，扫描挂到墙钟（实测 queue=1 pending=0
        # workers_alive=0 stale=300s:__SMART_TASK_QUEUE_DONE__ 连续 10 分钟）。
        # sentinel 不是活，任何"还剩多少活"的口径都必须把它排除。
        _queued = len([t for t in self._queue
                       if getattr(t, "task_id", None) != DONE_SENTINEL_TASK_ID])
        return max(_queued, _outstanding)

    async def get_next_full(self) -> Optional[Tuple[str, Dict]]:
        """获取下一个 (task_id, task_data)。瓶颈3多消费者需要真实 task_id：
        旧版 orchestrator 在调用 get_next 后用 getattr(task, 'task_id') 或
        time.time() 造一个假 id → 与 retry_task / complete_task 键不一致，
        导致重试/统计都对不上真实 pending 记录。
        """
        async with self._lock:
            while self._queue:
                task = heapq.heappop(self._queue)

                if task.task_id == DONE_SENTINEL_TASK_ID:
                    return DONE_SENTINEL_TASK_ID, {"__done_sentinel__": True}

                if task.task_id in self._completed_tasks:
                    ledger_emit(
                        "dropped",
                        task_id=task.task_id,
                        **_ledger_task_fields(task.task_data, task.priority),
                        detail=self._ledger_queue_detail(reason="already_completed"),
                    )
                    continue

                if task.retry_count >= task.max_retries:
                    self._stats["total_failed"] += 1
                    self._failed_tasks[task.task_id] = task.retry_count
                    # Fix deadlock: Tasks exceeding limits must be synchronously removed from pending, otherwise
                    self._pending_tasks.pop(task.task_id, None)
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

                self._dispatch_started = True
                self._stats["total_processed"] += 1
                ledger_emit(
                    "dispatched",
                    task_id=task.task_id,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(),
                )
                try:
                    if isinstance(task.task_data, dict):
                        task.task_data.setdefault("task_id", task.task_id)
                except Exception:  # noqa: BLE001 - Injection failure should not affect distribution
                    pass
                try:
                    task.boost = 0
                except Exception:  # noqa: BLE001 - Reset failure should not affect distribution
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
                # In-place modification of boost will destroy heap invariance (the true maximum may be buried under smaller parent nodes)
                # Must rebuild the heap if heappop returns an error.
                heapq.heapify(self._queue)
        except Exception:  # noqa: BLE001 - Aging is a fallback for availability, never blocks queuing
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
            # 2026-11-18: sentinel 残留在堆里（见 pending_count 的实测记录）时，这里若只看
            # len(self._queue) 就会永远 False ⇒ 攻击阶段 drain 等不到 ⇒ 扫描不结束。
            _real_queued = [t for t in self._queue
                            if getattr(t, "task_id", None) != DONE_SENTINEL_TASK_ID]
            if _real_queued:
                return False
            return len([tid for tid in self._pending_tasks.keys() if tid != DONE_SENTINEL_TASK_ID]) == 0

    async def complete_task(self, task_id: str, success: bool = True,
                            transient: bool = False):
        """标记任务完成。

        2026-11-19：新增 `transient` —— 只有**瞬态失败**（超时/限流/供应商 5xx）才重新入队。
        以前失败一律终态：这类可恢复的失败被当永久丢弃，等价于「网络抖一下就当没测」。
        引擎自身 bug 不给 transient ⇒ 保持终态（重试只是把同一行代码再炸三遍，
        且真缺陷由 coverage 账本记录）。重试上限沿用 `task.max_retries`。
        """
        # Failed tasks also consume the budget (engine runs over), so even if success=False, proceed with settle.
        await self.budget_settle(task_id)
        async with self._lock:
            task = self._pending_tasks.get(task_id)
            # 收尾硬关后不再接受重试：闸门的语义是「停止接新活」，重试也是新活。
            # 否则「瞬态重试」会在墙钟尾巴上把 drain 又续命一轮（正是闸门要治的病）。
            _adm_hard = (self._admission_min_priority is not None
                         and int(self._admission_min_priority) >= 99)
            if (not success and transient and not _adm_hard and task is not None
                    and task.retry_count < task.max_retries):
                task.retry_count += 1
                task.priority = max(1, task.priority - 1)
                self._stats["total_retried"] = int(
                    self._stats.get("total_retried", 0) or 0) + 1
                heapq.heappush(self._queue, task)
                ledger_emit(
                    "enqueued",
                    task_id=task_id,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(
                        retry=True, retry_count=task.retry_count,
                        retry_reason="transient"),
                )
                logger.info(
                    "   ♻️ [重试] 瞬态失败重新入队 %s（第 %s 次，上限 %s）",
                    task_id, task.retry_count, task.max_retries)
                return
            self._completed_tasks[task_id] = time.time()
            # Audit I2: Order-preserving truncation—evict the earliest completer (insertion order = completion order), keep the most recent 'keep' ones.
            if len(self._completed_tasks) > self._completed_cap:
                _n_drop = len(self._completed_tasks) - self._completed_keep
                for _ in range(_n_drop):
                    self._completed_tasks.pop(next(iter(self._completed_tasks)), None)
            if len(self._failed_tasks) > self._completed_cap:
                self._failed_tasks = dict(tuple(self._failed_tasks.items())[-self._completed_keep:])
            self._pending_tasks.pop(task_id, None)
            if task is not None:
                try:
                    _p = str(task.task_data.get("param", ""))
                    if _p and task_id in self._param_task_map.get(_p, []):
                        self._param_task_map[_p] = [
                            t for t in self._param_task_map[_p] if t != task_id
                        ]
                        if not self._param_task_map[_p]:
                            self._param_task_map.pop(_p, None)
                except Exception:  # noqa: BLE001 - param 索引清理失败只影响内存回收，完成流程继续
                    audit_suppressed()
            if success:
                self._stats["total_success"] += 1
            else:
                self._stats["total_failed"] += 1
            # L1 ledger: Execute boundary sealing (finished=success / failed=failure; for unknown tasks, the field is set to None).
            _ltask = task.task_data if task is not None else None
            _lprio = task.priority if task is not None else None
            ledger_emit(
                "finished" if success else "failed",
                task_id=task_id,
                **_ledger_task_fields(_ltask, _lprio),
                detail=self._ledger_queue_detail(success=bool(success)),
            )
            # SP16.1 Backfill: Execution failure → bandit negative sample.
            # Conservative strategy: Do not demote if successful but no output (to avoid mistakenly affecting slow-heating combinations), only demote on failure.
            # Audit J1: Backfill failure must not block complete_task (otherwise, the worker's cleanup path is interrupted).
            if self._bandit is not None and not success and task is not None:
                try:
                    _bk = key_from_task(task.task_data, v2=True)
                    if _bk:
                        # Round63: WAF 降级豁免——拦截≠引擎无用。哨兵 degraded 态下的失败
                        # 是 WAF 403 拦截样本，不是引擎能力问题；回注会把好引擎推向 dormant 误裁。
                        if waf_degraded_exempt(task.task_data):
                            logger.debug(f"[bandit] WAF 降级态失败豁免负样本回注: {_bk}")
                        else:
                            self._bandit.record(_bk, hit=False)
                except Exception as _br:  # noqa: BLE001 - 负样本回注失败只损失一次学习样本，任务收尾不受影响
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
                ledger_emit(
                    "dropped",
                    task_id=tid,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(reason=reason),
                )
            #
            # ⚠️ Orphans must be sampled **before clearing** (_orphan_before_clear): The first loop just judged above.
            # Failed tasks are still in the heap at this moment; if they are judged as 'not pending' after clearing, they will be considered.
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

    async def cull_by_engine(self, engines: set, reason: str = "engine_plan_midwave") -> int:
        """中途换阵（2026-12-06）：把 pending 中引擎 ∈ engines 的任务批量出队入账。

        与 fail_all_pending 同构（锁内遍历 _pending_tasks + 清堆 + ledger_emit），
        但按引擎裁决而非全清：受保护任务（is_protected_task）跳过不清；
        P0 引擎由调用方过滤，此处不做二次白名单（语义上调用方持有决策权）。
        返回实际出队任务数。任何异常向上抛（调用方 try/except 兜底）。
        """
        if not engines:
            return 0
        async with self._lock:
            n = 0
            _orphan_before_clear = [
                t for t in self._queue
                if t.task_id != DONE_SENTINEL_TASK_ID
                and t.task_id not in self._pending_tasks
            ]
            for tid in list(self._pending_tasks.keys()):
                if tid == DONE_SENTINEL_TASK_ID:
                    continue
                task = self._pending_tasks[tid]
                _eng = str((task.task_data or {}).get("engine", "") or "")
                if _eng not in engines or is_protected_task(task.task_data):
                    continue
                self._failed_tasks[tid] = -1
                self._pending_tasks.pop(tid, None)
                self._stats["total_failed"] += 1
                n += 1
                ledger_emit(
                    "dropped",
                    task_id=tid,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(reason=reason, culled_engine=_eng),
                )
            for _t in _orphan_before_clear:
                ledger_emit(
                    "dropped",
                    task_id=_t.task_id,
                    **_ledger_task_fields(_t.task_data, _t.priority),
                    detail=self._ledger_queue_detail(
                        reason="queue_rebuild_orphan", clear_reason=reason
                    ),
                )
            if n:
                self._queue = [
                    t for t in self._queue
                    if t.task_id == DONE_SENTINEL_TASK_ID
                    or str((t.task_data or {}).get("engine", "") or "") not in engines
                    or is_protected_task(t.task_data)
                    or t.task_id in self._pending_tasks
                ]
                heapq.heapify(self._queue)
                logger.warning(
                    f"📋 [中途换阵] 按引擎批量出队: {sorted(engines)} → {n} 个任务按 {reason} 出队"
                )
            return n
    async def protected_pending_count(self) -> int:
        """统计 pending 中受保护动态补测任务数（SP21.2 宽限窗口判定用）。"""
        async with self._lock:
            return sum(
                1
                for tid, task in self._pending_tasks.items()
                if tid != DONE_SENTINEL_TASK_ID and is_protected_task(task.task_data)
            )

    async def retry_task(self, task_id: str, reason: str = "") -> bool:
        """重试任务。

        2026-11-19：新增 `reason` 分类 —— **引擎自身 bug 不得重试**。
        理由：TypeError/AttributeError 这类缺陷重试三次只是把同一行代码再炸三遍，
        白烧配额，还会把"引擎写错了"伪装成"目标不稳"。
        瞬态（超时/限流/供应商 5xx）才值得重试，且每次都要在账本里写明原因。
        """
        async with self._lock:
            if task_id not in self._pending_tasks:
                return False

            task = self._pending_tasks[task_id]
            if str(reason or "") == "engine_bug":
                self._stats["retry_refused"] = int(self._stats.get("retry_refused", 0) or 0) + 1
                ledger_emit(
                    "dropped",
                    task_id=task_id,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(
                        reason="retry_refused_engine_bug", retry_count=task.retry_count),
                )
                return False
            _reason = str(reason or "transient")
            if _reason == "http_breaker":
                # R17c：熔断挂起预算独立于 retry_count（否则 3 次挂起后任务会先被
                # get_next_full 以 retry_exhausted 丢弃，永远走不到 coverage=skipped 记账）。
                if task.breaker_retries >= task.max_retries:
                    self._stats["breaker_retry_refused"] = int(
                        self._stats.get("breaker_retry_refused", 0) or 0) + 1
                    return False
                task.breaker_retries += 1
                self._stats["total_retried"] += 1
                heapq.heappush(self._queue, task)
                ledger_emit(
                    "enqueued",
                    task_id=task_id,
                    **_ledger_task_fields(task.task_data, task.priority),
                    detail=self._ledger_queue_detail(
                        retry=True, retry_count=task.retry_count,
                        breaker_retries=task.breaker_retries,
                        retry_reason="http_breaker",
                    ),
                )
                return True
            if task.retry_count >= task.max_retries:
                return False

            task.retry_count += 1
            task.priority = max(1, task.priority - 1)
            self._stats["total_retried"] += 1

            heapq.heappush(self._queue, task)
            ledger_emit(
                "enqueued",
                task_id=task_id,
                **_ledger_task_fields(task.task_data, task.priority),
                detail=self._ledger_queue_detail(
                    retry=True, retry_count=task.retry_count,
                    retry_reason=_reason,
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