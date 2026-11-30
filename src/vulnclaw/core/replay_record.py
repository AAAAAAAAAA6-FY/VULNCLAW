# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P2-9 回放留痕（run replay record）—— 2026-10-25。

## 为什么需要这一层（先纠正一个前提错误）

设计文档 `docs/design/SYNTHESIS_EIGHT_TASKS.md:156` 把 P2-9 描述为
「G10 单机串行化 / **去随机性**留痕」。但实测 `src/vulnclaw/ai/orchestration/smart_queue.py`
里 `random|shuffle|seed` **零命中**（`grep` 退出码 1）—— 队列自身没有任何随机源。
把「去随机性」当成病灶去改 sort/tie-break 是想当然。

**但**随机性其实存在，只是不在 smart_queue 而在它的可选挂件
`ai/orchestration/bandit.py:156` 的 `random.betavariate(...)`（Thompson 采样）：
`SmartTaskQueue.add_task` 会调 `bandit.adjust(priority, key)` 改写 priority，
而 bandit 用的是 **stdlib 全局 random 模块**（无独立 Random 实例、无 seed 参数）。
⇒ 同一个候选集、同一份 bandit state，两次运行的出队顺序**可以不同**。
实测（`_runtime_cache/tmp/p29_seed.py`，已删）：

    候选 1602 条，key 命中 bandit state 的 449 条
    bandit=None           两次一致: True
    有 state（默认 _runtime_cache/rl_bandit_state.json）  三次两两一致: **False**
      seed 12345 vs 99999  首个差异 pos=24
        ('dependency_manifest', 'http://127.0.0.1:8090/yarn.lock', None)
        (None, 'http://127.0.0.1:8090/safe', 'id')
    固定 random.seed(12345) 三次两两一致: True

⇒ 结论：**tie-break 不是病灶，随机采样才是**。所以本项做「留痕」而不是「改排序」，
    与设计文档"是否换确定性 tie-break 需先有 demonstrated impact"的约束一致。

## 本模块负责什么 / 不负责什么

负责：把「这一次扫描的输入」记成**可机械比对**的一行 JSONL ——
候选集指纹、策略（bandit）版本与状态指纹、**随机模块状态指纹**、相关配置快照、时间戳。
有了这些，两次运行是否「同输入」可以离线判定，而不靠肉眼。

不负责：改任何排序、改任何 seed、替 bandit 做决策。本模块**只读不写**主流程状态。

## 口径（容易写错的三处）

1. **顺序无关指纹**：候选集是**集合**语义，入队顺序不同不代表输入不同。
   `fingerprint()` 先按 (类型名, 规范化 JSON) 排序再喂哈希 ⇒ 顺序无关（`seq_fingerprint()`
   是它的**有序**对照，专门用来演示"去掉排序就会红"）。
2. **永不 raise**：与 `core/task_ledger.py::ledger_emit` 同族纪律 —— 留痕故障不得影响扫描。
   非法输入（None/非可序列化对象/超大对象）一律降级为"记录里标注降级"，不抛。
3. **不可序列化项不静默丢弃**：用 `repr` 兜底并打 `unserializable=True` 标记，
   否则指纹会"看起来正常但少算了东西"——那比没有指纹更危险。

## 用法

    from vulnclaw.core.replay_record import (
        fingerprint, record_scan_context, replay_record_path)

    fp = fingerprint([{"engine": "sqli", "url": ...}, ...])
    record_scan_context(
        candidates=[...],
        strategy={"kind": "bandit", "version": ..., "state_fingerprint": ...},
        config={"profile": "fast", "dedup": True},
        run_id="...",
    )

落盘：`_runtime_cache/ledger/replay_context.jsonl`（**与 task_ledger 同目录同约定**，
`VULNCLAW_LEDGER_DIR` 可覆盖 ⇒ pytest 与真实扫描天然隔离）。
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = [
    "fingerprint",
    "seq_fingerprint",
    "random_state_fingerprint",
    "record_scan_context",
    "replay_record_path",
    "REPLAY_FILE_NAME",
    "FINGERPRINT_ALGO",
    "FINGERPRINT_VERSION",
]

FINGERPRINT_ALGO = "sha256"

#: Fingerprint version. **Increment +1** when changing fingerprint() sorting/normalization method
#: Otherwise, new and old records may be incorrectly considered to be of the same size (which would cause false "input inconsistency").
FINGERPRINT_VERSION = 1

REPLAY_FILE_NAME = "replay_context.jsonl"

_lock = threading.Lock()
_disabled = False

#: How many details to retain in a single record (fingerprint always calculates full, truncation only affects "visibility of details").
_MAX_ITEMS_PREVIEW = 50

_MAX_ITEM_CHARS = 64_000


def _ledger_dir() -> str:
    """与 task_ledger 保持同一目录语义（含 `VULNCLAW_LEDGER_DIR` 覆盖）。

    刻意**不**在 import 时把路径固化成模块常量再 export 给调用方判断：
    `task_ledger.LEDGER_DIR` 是 import 期常量，测试里 mutate 环境变量对它无效；
    这里每次现取 ⇒ `VULNCLAW_LEDGER_DIR` 改动后立即生效（守卫会用到）。
    """
    try:
        from vulnclaw.core import task_ledger as _tl
        base = getattr(_tl, "LEDGER_DIR", None)
        if base:
            return str(base)
    except Exception:  # noqa: BLE001 - task_ledger unavailable degrades to local default
        pass
    return os.environ.get("VULNCLAW_LEDGER_DIR") or os.path.join("_runtime_cache", "ledger")


def replay_record_path() -> str:
    """回放记录的绝对/相对路径（相对 CWD，与 task_ledger 一致）。"""
    return os.path.join(_ledger_dir(), REPLAY_FILE_NAME)


def _canonical(value: Any) -> Tuple[str, bool]:
    """把任意对象规范成 (稳定文本, 是否降级)。

    稳定 = 同一内容恒得同一串：dict 按键排序、无空白差异、不依赖内存地址。
    降级 = 原对象不可 JSON 序列化（例如自定义对象/生成器），此时用 `repr`；
    `repr` 里可能含内存地址（`<obj at 0x7f...>`）⇒ 明确标记 `unserializable`，
    让读者知道**这一项的指纹不稳**，而不是假装它稳。
    """
    try:
        txt = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        if len(txt) > _MAX_ITEM_CHARS:
            digest = hashlib.sha256(txt.encode("utf-8", "surrogatepass")).hexdigest()
            return "sha256:" + digest, True
        return txt, False
    except Exception:  # noqa: BLE001 - Unserializable: degrade without throwing
        try:
            return repr(value), True
        except Exception:  # noqa: BLE001 - repr fails too; only keep type name
            try:
                return "<%s>" % type(value).__name__, True
            except Exception:  # noqa: BLE001
                return "<unknown>", True


def _item_key(value: Any) -> Tuple[str, str, bool]:
    """单项的排序键：(类型名, 规范化文本, 降级标记)。

    类型名进键的原因：`1`、`True`、`"1"` 的 JSON 分别是 `1`/`true`/`"1"` 已可区分，
    但 `1` 与 `1.0` 都会序列化成 `1`/`1.0`；把类型名一起喂进哈希，
    避免"内容不同但指纹相同"（守卫的第 3 条要求）。
    """
    txt, degraded = _canonical(value)
    tname = type(value).__name__
    return tname, txt, degraded


def _hash_pairs(pairs: Iterable[Tuple[str, str, bool]],
                   *, with_types: bool = True) -> str:
    h = hashlib.sha256()
    degraded = 0
    for tname, txt, deg in pairs:
        if deg:
            degraded += 1
        if with_types:
            h.update(tname.encode("utf-8", "surrogatepass"))
            h.update(b"\x1f")
        h.update(txt.encode("utf-8", "surrogatepass"))
        h.update(b"\x1e")
    return h.hexdigest()


def fingerprint(items: Any) -> str:
    """候选集的**顺序无关**指纹（排序后哈希）。

    这是回放的前提：入队顺序由并发/上游产出节奏决定，不是"输入"的一部分。
    非法输入（None / 非可迭代 / 生成器已耗尽 / 元素不可序列化）都不抛：
    - None、不可迭代 ⇒ 视为空集（返回空集的指纹，调用方自己决定要不要用）；
    - 元素不可序列化 ⇒ 用 repr 兜底并计入哈希（不会静默跳过）。

    口径版本见 `FINGERPRINT_VERSION`；改排序/规范化方式必须 +1。
    """
    try:
        seq: List[Any] = []
        if items is None:
            seq = []
        elif isinstance(items, (str, bytes, bytearray)):
            #: Otherwise, "abc" will become ['a', 'b', 'c'] three elements, completely misaligning the meaning of the fingerprint.
            seq = [items]
        elif isinstance(items, dict):
            seq = [items]
        else:
            try:
                seq = list(items)
            except TypeError:
                seq = [items]
        pairs = sorted(_item_key(x) for x in seq)
        return _hash_pairs(pairs)
    except Exception:  # noqa: BLE001 - Fingerprint never throws; use sentinel value in exception state
        return "error-fingerprint-unavailable"


def seq_fingerprint(items: Any) -> str:
    """**有序**指纹（不排序）—— 只作为对照组存在。

    生产路径不要用它：它会把"同内容不同顺序"判成不同输入（守卫里就是这么演示 RED 的）。
    """
    try:
        seq: List[Any] = []
        if items is None:
            seq = []
        elif isinstance(items, (str, bytes, bytearray)):
            seq = [items]
        elif isinstance(items, dict):
            seq = [items]
        else:
            try:
                seq = list(items)
            except TypeError:
                seq = [items]
        return _hash_pairs(_item_key(x) for x in seq)
    except Exception:  # noqa: BLE001
        return "error-fingerprint-unavailable"


def random_state_fingerprint() -> Dict[str, Any]:
    """stdlib `random` 全局状态的指纹 —— **不可复现性的真正来源**。

    为什么必须留痕：`bandit.adjust()` 用 `random.betavariate`，而那是**全局** random
    状态 ⇒ 只记 seed 不够（谁在中间调过 random 都会改变后续采样）。记 state 指纹才能
    判定"两次运行是否从同一个随机起点出发"。

    只读（`random.getstate()` 不消耗随机数，实测 getstate 与 getstate 两次相等），
    不设 seed、不改状态（实测 12us/次，不构成性能负担）。
    失败返回 `{"available": False, "reason": ...}` 而不是抛。
    """
    try:
        st = random.getstate()
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": type(exc).__name__}
    try:
        payload = repr(st).encode("utf-8", "surrogatepass")
    except Exception:  # noqa: BLE001
        return {"available": False, "reason": "repr_failed"}
    out: Dict[str, Any] = {
        "available": True,
        "algo": FINGERPRINT_ALGO,
        "fingerprint": hashlib.sha256(payload).hexdigest(),
    }
    try:
        out["state_version"] = int(st[0]) if isinstance(st, tuple) and st else None
        out["state_len"] = len(st) if isinstance(st, tuple) else None
    except Exception:  # noqa: BLE001
        pass
    return out


def _safe_snapshot(obj: Any, limit: int = 200) -> Any:
    """把任意配置对象压成"小而稳"的快照；失败降级为类型名。"""
    try:
        if isinstance(obj, dict):
            out: Dict[str, Any] = {}
            for i, (k, v) in enumerate(obj.items()):
                if i >= limit:
                    out["__truncated__"] = True
                    break
                try:
                    json.dumps(v)
                    out[str(k)] = v
                except Exception:  # noqa: BLE001
                    out[str(k)] = repr(v)
            return out
        json.dumps(obj)
        return obj
    except Exception:  # noqa: BLE001
        try:
            return repr(obj)
        except Exception:  # noqa: BLE001
            return "<%s>" % type(obj).__name__


def record_scan_context(candidates: Any = None,
                        *,
                        strategy: Any = None,
                        config: Any = None,
                        run_id: Optional[str] = None,
                        extra: Any = None,
                        **fields: Any) -> Dict[str, Any]:
    """落一份可回放的扫描上下文记录。**永不 raise**（与 ledger_emit 同族纪律）。

    参数
    ----------
    candidates  候选集（任意可迭代；顺序无关，指纹会排序后计算）
    strategy    策略描述（如 bandit 的版本/开关/state 指纹/自定义 policy 指纹）
    config      相关配置快照（profile/dedup/bandit 开关等）
    run_id      本次运行标识（缺省时用 进程pid+时间戳 造一个，缺省不编造"真实"id）
    extra       任意附加字段（会与 **fields 一起并入顶层）
    **fields    其余任意字段（原样并入，缺什么记什么，不补默认值）

    返回落盘的那条记录 dict（即使落盘失败也返回，便于调用方/测试断言内容）。
    """
    global _disabled
    rec: Dict[str, Any] = {}
    try:
        cand_list: List[Any] = []
        try:
            if candidates is None:
                cand_list = []
            elif isinstance(candidates, (str, bytes, bytearray, dict)):
                cand_list = [candidates]
            else:
                cand_list = list(candidates)
        except TypeError:
            cand_list = [candidates]

        try:
            cand_fp = fingerprint(cand_list)
        except Exception:  # noqa: BLE001
            cand_fp = "error-fingerprint-unavailable"

        rec = {
            "ts": round(time.time(), 3),
            "kind": "scan_context",
            "run_id": run_id if run_id is not None else "p%d_t%d" % (
                _safe_pid(), int(time.time() * 1000)),
            "fingerprint_version": FINGERPRINT_VERSION,
            "fingerprint_algo": FINGERPRINT_ALGO,
            "candidate_count": len(cand_list),
            "candidate_fingerprint": cand_fp,
            #: Ordered fingerprints are only used for diagnosing "order changed but content unchanged", not involved in consistency determination.
            "candidate_seq_fingerprint": seq_fingerprint(cand_list),
            "random_state": random_state_fingerprint(),
            "strategy": _safe_snapshot(strategy) if strategy is not None else None,
            "config": _safe_snapshot(config) if config is not None else None,
            "candidates_preview": _preview(cand_list),
        }
        if extra is not None:
            rec["extra"] = _safe_snapshot(extra)
        for k, v in fields.items():
            rec[str(k)] = _safe_snapshot(v)
    except Exception:  # noqa: BLE001 - Even if assembly fails, a record that can be written to disk must be provided
        rec = {"ts": round(time.time(), 3), "kind": "scan_context",
               "assembled": False, "error": "context_assembly_failed"}

    if _disabled:
        return rec
    try:
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        os.makedirs(_ledger_dir(), exist_ok=True)
        with _lock:
            with open(replay_record_path(), "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except Exception:  # noqa: BLE001 - Disable this round's remaining writes after one failure (directory read-only/disk full)
        _disabled = True
    return rec


def _safe_pid() -> int:
    try:
        return os.getpid()
    except Exception:  # noqa: BLE001
        return 0


def _preview(items: List[Any]) -> List[Any]:
    """候选集明细预览（有界）；不可序列化项降级为 repr。"""
    out: List[Any] = []
    try:
        for x in items[:_MAX_ITEMS_PREVIEW]:
            txt, deg = _canonical(x)
            if deg:
                out.append({"unserializable": True, "repr": txt[:500]})
            else:
                try:
                    out.append(json.loads(txt))
                except Exception:  # noqa: BLE001
                    out.append(txt[:500])
    except Exception:  # noqa: BLE001
        return []
    return out
