# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""影子判据（Shadow Predicate）——扫描期观察判据变更的影响，不改任何生产判定。

## 存在理由

2026-11-03 的复盘结论是：本仓的判据改动长期只有两种落地方式，两种都危险。

1. **直接改 `src/` 再重扫**。问题是扫描已经跑起来了：AI 改代码那一刻，
   后半程的 finding 就不再来自同一套判据，整份报告的分母变了——分不清某条
   finding 是"新判据抓到的"还是"旧判据留下的"。``scripts/predicate_mutation.py``
   本身就是这个模式的受害者（它靠 ``finally`` 恢复源码，进程被 SIGKILL 时
   ``finally`` 没有执行窗口，源码就留下未回滚的变异，见
   ``docs/records/incidents/2026-11-03-negative-control-live-run-left-mutation-residue.md``）。
2. **改完只跑 benchmark 看总数**。问题是 benchmark 只给"368/25/0/189/1"一个
   合计数：TP 涨了 1、TN 掉了 1 会互相抵消，看不出**哪一条 finding 翻转了、为什么**。

本模块给第三种方式：**扫描期并行跑新旧两套判据，只记录不生效**。

## 三层结构（本模块负责 L1 + L2，L3 是离线的事）

* **L1 归因**：``attribute()`` 产出一条结构化记录（判据 id、输入摘要、两套判据的
  结论、分歧类型）。落 ``_runtime_cache/attribution/predicate_attribution.jsonl``
  （append-only，best-effort）。
* **L2 影子判据**：``run_shadow()`` 真跑候选判据，把"如果换成它会怎样"变成实测
  数据，而不是估计。**生产值原样返回**（见下节红线）。
* **L3 落地**：扫描结束后离线聚合归因 → 候选补丁 → benchmark 差分 + 定向 fixture
  → Δ0 才写回源码。L3 不在本模块职责内，本模块只保证它拿得到可信数据。

## 红线（不满足就不是影子，是偷偷上线）

1. **``run_shadow()`` 绝不改变生产值**。返回结构里 ``primary`` 是原判据结论，
   调用方必须原样使用；``shadow`` 只是观察结果。调用点用
   ``assert`` 之外的方式保证（``tests/test_shadow_predicate.py`` 用 AST + 实跑双证）。
2. **绝不抛异常**。候选判据写错、磁盘满、编码错、目录不可写——全部降级成
   ``degraded_reason``，生产的判定流程一秒钟都不能被观察代码拖住。
3. **绝不写 `src/`**。这是与 mutator 的分界线：观察者不修改被观察对象。
4. **归因记录必须能重建判断**。只写结论不写输入的归因是废纸——记录里必须带
   判据 id + 输入摘要（长度 + 哈希 + 少量上下文），让离线聚合能定位到具体样本。

## 已知边界（诚实披露）

* 归因只在**进程内**去重/限流；多进程并发写同一个 jsonl 时行可能交错，
  但每行是独立的完整 JSON（单次 ``write`` + ``flush``），不会产生半个对象。
* 采样不等于全量：``DEFAULT_SUMMARY_EVERY`` 次观察才写一条汇总行。要看全量
  分歧请把 ``sampling`` 设为 ``RECORD_ALL``（会显著变慢）。
* 影子判据**不评估**候选判据的性能。一个慢十倍的候选判据在 L2 里看起来"更准"，
  上线后可能把扫描拖垮——那是 L3 的 benchmark 差分要拦的事。
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Optional

try:
    import fcntl
except ImportError:  # pragma: no cover - Not available on Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - Not available on POSIX
    msvcrt = None  # type: ignore[assignment]

__all__ = [
    "ShadowResult",
    "PredicateAttribution",
    "run_shadow",
    "attribute",
    "ledger_path",
    "shadow_enabled",
    "summarize_records",
    "RECORD_ALL",
    "RECORD_DIVERGENCE",
    "RECORD_SUMMARY",
]

# ---------------------------------------------------------------------------
# Environment switch (default on: unobservable mechanisms are considered non-existent, but write failure does not affect the main process)
# ---------------------------------------------------------------------------
ENV_ENABLED = "SHADOW_PREDICATE_ENABLED"
ENV_DIR = "SHADOW_PREDICATE_DIR"

DEFAULT_SUMMARY_EVERY = 200

RECORD_ALL = "all"
RECORD_DIVERGENCE = "divergence"
RECORD_SUMMARY = "summary"

_CONTEXT_CHARS = 160


def shadow_enabled() -> bool:
    """影子判据是否启用。默认启用——关掉它必须是一次显式决定。"""
    raw = os.environ.get(ENV_ENABLED, "1").strip().lower()
    return raw not in ("0", "false", "no", "off")


def ledger_path() -> Path:
    """归因落盘路径（``SHADOW_PREDICATE_DIR`` 可覆盖，测试靠它隔离）。"""
    override = os.environ.get(ENV_DIR, "").strip()
    if override:
        return Path(override) / "predicate_attribution.jsonl"
    from vulnclaw.paths import RUNTIME_DIR

    return RUNTIME_DIR / "attribution" / "predicate_attribution.jsonl"


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ShadowResult:
    """一次影子观察的结果。

    ``primary`` 是**必须原样使用**的生产结论；``shadow`` 仅为观察值。
    ``shadow is None`` 表示候选判据没有给出结论（异常/被跳过），此时
    ``degraded_reason`` 非空，``divergence`` 必为 ``False``——"没观察到"
    不能算成"没分歧"。
    """

    primary: bool
    shadow: Optional[bool]
    divergence: bool
    degraded_reason: str = ""
    predicate: str = ""
    elapsed_us: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "primary": self.primary,
            "shadow": self.shadow,
            "divergence": self.divergence,
            "degraded_reason": self.degraded_reason,
            "predicate": self.predicate,
            "elapsed_us": self.elapsed_us,
        }


@dataclass(frozen=True)
class PredicateAttribution:
    """L1 归因记录：一条「如果换了判据，这条判定会怎样」的可复算事实。"""

    predicate: str
    input_digest: str
    input_chars: int
    primary: bool
    shadow: Optional[bool]
    divergence: bool
    reason: str = ""
    context: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "ts": round(time.time(), 3),
            "predicate": self.predicate,
            "input_digest": self.input_digest,
            "input_chars": self.input_chars,
            "primary": self.primary,
            "shadow": self.shadow,
            "divergence": self.divergence,
            "reason": self.reason,
            "context": self.context,
        }
        if self.extra:
            payload["extra"] = self.extra
        return payload


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def _digest(text: str) -> str:
    """输入摘要：前 12 位 sha256。只用于把同一输入的多条记录关联起来。"""
    try:
        return hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:12]
    except Exception:  # noqa: BLE001 - Summary failure must not affect the judgment
        return "digest_error"


def _clip(text: str) -> str:
    """截取用于重建判断的上下文片段（单行化 + 截断）。"""
    s = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    if len(s) <= _CONTEXT_CHARS:
        return s
    return s[:_CONTEXT_CHARS] + "…"


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def run_shadow(
    predicate_id: str,
    primary_value: bool,
    candidate: Callable[[], Any],
    *,
    as_bool: Optional[Callable[[Any], bool]] = None,
) -> ShadowResult:
    """**绝不抛异常**地跑一次候选判据，返回观察结果。

    参数
    ----
    predicate_id
        判据标识（``"web_xss._is_xss_reflected.layer3"`` 这种可定位到函数的形状）。
    primary_value
        生产判据已经算出的结论。本函数**原样**放进 ``ShadowResult.primary``。
    candidate
        零参可调用对象，返回值即候选判据的结论。用闭包把参数绑进去，
        而不是传 ``*args``——这样候选判据改了签名只会红在调用点，不会红在这里。
    as_bool
        把候选返回值规约成 bool。默认 ``bool(x)``；候选返回 ``(ok, reason)``
        这类元组时用它取第一个元素。

    为什么是零参闭包：影子机制最容易犯的错是"评测框架自己的参数适配 bug"
    把候选判据喂错数据，然后得出"候选更准"的结论。闭包把参数绑定留在调用点，
    让调用点的代码可读、可 review。
    """
    started = time.perf_counter()
    try:
        raw = candidate()
        shadow: Optional[bool] = bool(raw) if as_bool is None else bool(as_bool(raw))
        degraded = ""
    except Exception as exc:  # noqa: BLE001 - Observers must not affect the observed
        shadow = None
        degraded = f"{type(exc).__name__}: {str(exc)[:200]}"
    elapsed_us = int((time.perf_counter() - started) * 1_000_000)
    # 'Not observed' does not equal 'disagreement': divergence must be False when shadow is None,
    # Otherwise, degraded candidate criteria will be counted as 'disagreement found', and offline aggregation will be contaminated as a whole.
    divergence = shadow is not None and shadow != bool(primary_value)
    return ShadowResult(
        primary=bool(primary_value),
        shadow=shadow,
        divergence=divergence,
        degraded_reason=degraded,
        predicate=predicate_id,
        elapsed_us=elapsed_us,
    )


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def attribute(
    result: ShadowResult,
    *,
    inputs: Any,
    reason: str = "",
    extra: Optional[Dict[str, Any]] = None,
    sampling: str = RECORD_SUMMARY,
    summary_every: int = DEFAULT_SUMMARY_EVERY,
    counter: Optional[Dict[str, int]] = None,
) -> Optional[PredicateAttribution]:
    """把一次影子观察变成归因记录并尝试落盘；**绝不抛异常**。

    ``counter`` 是调用方持有的一份可变计数器（``{"seen": n}``）。传进来时
    由本函数递增并据此决定是否采样——调用方持有状态的好处是：采样节奏跨调用
    稳定，而不是每次从 0 开始（那样等于全量记录）。

    ``sampling``：
    * ``RECORD_ALL`` —— 每次都写（离线复盘用，会变慢）。
    * ``RECORD_DIVERGENCE`` —— 只写分歧与降级。
    * ``RECORD_SUMMARY``（默认）—— 写分歧/降级 + 每 ``summary_every`` 次一条汇总。
    """
    try:
        blob = inputs if isinstance(inputs, str) else json.dumps(
            inputs, ensure_ascii=False, default=str
        )
    except Exception:  # noqa: BLE001
        blob = repr(inputs)

    #
    # Why must it be swallowed instead of throwing red: once an observer can throw, the caller must wrap it in try,
    # A separate rule: passing garbage in must return None and not throw (not silent dirty write).
    try:
        record = PredicateAttribution(
            predicate=result.predicate,
            input_digest=_digest(blob),
            input_chars=len(blob),
            primary=result.primary,
            shadow=result.shadow,
            divergence=result.divergence,
            reason=reason or result.degraded_reason,
            context=_clip(blob),
            extra=dict(extra or {}),
        )
    except Exception:  # noqa: BLE001 - Attribution failure must not affect the judgment
        return None

    try:
        if counter is not None:
            counter["seen"] = int(counter.get("seen", 0)) + 1
            seen = counter["seen"]
        else:
            seen = 0
        if sampling == RECORD_DIVERGENCE:
            wanted = record.divergence or record.shadow is None
        elif sampling == RECORD_ALL:
            wanted = True
        else:
            wanted = (
                record.divergence
                or record.shadow is None
                or (summary_every > 0 and seen % summary_every == 0)
            )
        if wanted:
            _append_jsonl(record.as_dict())
    except Exception:  # noqa: BLE001 - Attribution failure must not affect the judgment
        return record
    return record


_APPEND_LOCK = threading.Lock()
_LOCK_SUFFIX = ".lock"
_LOCK_TIMEOUT_S = 5.0


def _lock_fd(fd: int) -> None:
    """非阻塞地抢占 fd 上的独占锁；抢不到抛 OSError 由调用方重试。"""
    if os.name == "nt":
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fd(fd: int) -> None:
    try:
        if os.name == "nt":
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


def _append_jsonl(payload: Dict[str, Any]) -> None:
    """append-only 写一行；**并发下不丢行、不撕裂**，失败静默放弃观察。

    为什么必须加锁（2026-11-04 四象限实测，不是推测）
    --------------------------------------------------
    最初这里是裸的 ``open(path, "a")`` + 一次 ``write``，注释写的是「单次 write
    完整行，减小多进程交错撕裂的概率」。这句话在 Windows 上是错的：
    CPython 把 ``"a"`` 翻成 CRT 的 ``O_APPEND``，而 CRT 对 ``O_APPEND`` 的实现是
    **先 lseek 到文件末尾、再 write**，两步之间没有互斥。两个句柄同时 seek 到
    同一偏移，后写的就覆盖先写的。原来那份实现丢了 10~35% 的行，还撕裂出半截
    JSON —— 而且没有任何异常，因为 ``except`` 把一切都吞了。归因账本丢行的后果
    是**离线聚合得出「分歧率很低」的假结论**，比直接报错危险得多。

    两道锁各自负责什么（拆开来实测，别把两件事混成一句「都要」）
    ------------------------------------------------------------
    =========== ==================== ====================
    配置         同进程 8x800 行       跨进程 6x400 行
    =========== ==================== ====================
    两道都在     6400/6400 撕裂 0      2400/2400 撕裂 0
    只拆线程锁   6400/6400 撕裂 0      2400/2400 撕裂 0
    只拆文件锁   6400/6400 撕裂 0      1545/2400 撕裂 3
    两道都拆     4192/6400 撕裂 1      1551/2400 撕裂 0
    =========== ==================== ====================

    * **正确性靠文件锁**：Windows 的 ``LockFile`` 是**按句柄**生效的，同进程里
      两个不同句柄也会互相阻塞，所以文件锁顺带把同进程的线程也串起来了。
      这解释了「只留文件锁时线程也一行不丢」。
    * **线程锁不是正确性，是成本**：只拆线程锁时行为测试抓不到任何问题，
      因为每个线程都要在自己的句柄上抢文件锁、抢不到就 2ms 一轮地等。
      所以它的失效由 ``test_append_takes_both_locks`` 这条**结构**守卫兜着，
      而不是伪装成行为用例 —— 判据措辞必须和它真正能证明的东西对齐。

    锁的形状
    --------
    * 同进程多任务（asyncio 里多个协程）：``threading.Lock``，避免自己跟自己抢文件锁。
    * 跨进程（并发扫描、mutator 起的子进程）：账本旁边的 ``.lock`` 文件 +
      ``msvcrt.locking`` / ``fcntl.flock``，非阻塞轮询到 ``_LOCK_TIMEOUT_S``。
    * **拿到锁之后才 open 数据文件**。先 open 再抢锁等于没抢——偏移在 open 时
      就定了。

    为什么不改成「一条记录一个文件」：账本是 append-only 的事件流，
    改成目录会让离线聚合从「读一个文件」变成「扫一个目录 + 排序」，
    而排序键（ts）本身在多进程下也不单调。加锁只多两次系统调用。
    """
    if not shadow_enabled():
        return
    path = ledger_path()
    lock_path = path.with_name(path.name + _LOCK_SUFFIX)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(payload, ensure_ascii=False, default=str) + "\n").encode("utf-8")
        deadline = time.monotonic() + _LOCK_TIMEOUT_S
        with _APPEND_LOCK:
            lock_fh = open(lock_path, "a+b")
            try:
                lock_fh.seek(0)
                while True:
                    try:
                        _lock_fd(lock_fh.fileno())
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.002)
                with open(path, "ab") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                try:
                    _unlock_fd(lock_fh.fileno())
                finally:
                    lock_fh.close()
    except Exception:  # noqa: BLE001 - Disk full/read-only disk/permission/lock acquisition timeout: silently give up observation
        return


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
def summarize_records(records: Any) -> Dict[str, Any]:
    """把归因记录聚合成「候选判据换成它会怎样」的统计。

    只统计**有结论**的记录：``shadow is None``（候选判据报了异常）单独计数，
    不混进分歧率——否则一个坏掉的候选判据会因为"分歧很多"看起来很有价值。
    """
    seen = 0
    degraded = 0
    divergent = 0
    primary_true = 0
    shadow_true = 0
    by_predicate: Dict[str, Dict[str, int]] = {}
    digest_samples: list[str] = []

    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        seen += 1
        pid = str(rec.get("predicate") or "")
        bucket = by_predicate.setdefault(
            pid, {"seen": 0, "divergent": 0, "degraded": 0}
        )
        bucket["seen"] += 1
        if rec.get("primary"):
            primary_true += 1
        shadow = rec.get("shadow")
        if shadow is None:
            degraded += 1
            bucket["degraded"] += 1
            continue
        if shadow:
            shadow_true += 1
        if bool(rec.get("divergence")):
            divergent += 1
            bucket["divergent"] += 1
            digest = str(rec.get("input_digest") or "")
            if digest and len(digest_samples) < 20 and digest not in digest_samples:
                digest_samples.append(digest)

    concluded = seen - degraded
    return {
        "seen": seen,
        "concluded": concluded,
        "degraded": degraded,
        "divergent": divergent,
        "divergence_rate": (divergent / concluded) if concluded else 0.0,
        "primary_true": primary_true,
        "shadow_true": shadow_true,
        "flips_primary_true_to_shadow_false": divergent
        if primary_true > shadow_true
        else 0,
        "by_predicate": by_predicate,
        "sample_digests": digest_samples,
    }
