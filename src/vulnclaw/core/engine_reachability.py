# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""引擎可达性四态采集器（engine reachability）—— 阶段2 P1-4 方案 A（2026-10-25）。

## 要解决的问题（为什么需要它）

任务生成阶段此前只有一个**布尔式**的输出：某引擎要么产出了任务、要么没有。
"没有"背后的原因被**压成同一件事**，而它们的运维含义完全相反：

| 状态 | 含义 | 该不该报错 |
|---|---|---|
| `unregistered` | 调度池/注册表**声明了**这个引擎，但注册表里查不到实现 | ✅ 只有这一类是**缺陷**：声明了却没有 |
| `expected_disabled` | 被 profile 白名单 / 业务开关**正常关掉** | ❌ 这是配置意图，不是缺陷 |
| `execution_error` | 引擎注册了、也开着，但生成/派发任务时**抛异常** | ⚠️ 是缺陷，但性质不同（有实现、跑挂了） |
| `no_applicable_endpoint` | 注册了、开着、没报错，目标上**没有它适用的端点/参数** | ❌ 这是目标形态，不是缺陷 |

把四者混在一起，唯一的处理办法就是"全都报 → 全是噪音"，于是真正的 `unregistered`
（该有却没有）被淹没 —— 这正是本仓库反复出现的「注册 ≠ 接线」缺陷族的观测面缺口。

## 语义核心：只有 unregistered 阻断

`blocking_engines()` **只**返回 `unregistered`。这条是本模块存在的理由：

- 把 `expected_disabled` 算进阻断清单 ⇒ 每次跑 `--profile fast` 都会"阻断"几十个
  引擎，阻断清单立刻退化成噪音，人就不看了（狼来了）；
- 把 `no_applicable_endpoint` 算进阻断 ⇒ 每个没有某类端点的目标都会被判"故障"；
- 把 `execution_error` 算进阻断也**不对**：它是"有实现但跑挂了"，处置路径是看栈，
  不是补注册。二者混在一起会让两条完全不同的修法（补登记 vs 修异常）指向同一个清单。

⇒ 阻断清单承载的是「**本该存在却不存在**」这一个判断，其余三态是**观测**，不是判决。

## 设计约束（与 core/task_ledger.py::ledger_emit 同族纪律）

1. **永不 raise**：采集是旁路观测，任何失败（非法状态、非法引擎名、并发、内存）
   都不得影响任务生成主流程。CT-4 教训：观测面自己炸掉，比没有观测面更糟。
2. **追加式**：`record()` 只追加，不改写；同一引擎同一次扫描内可多次记录不同状态
   （例如先 `expected_disabled`、之后被 AI 战术评估重新启用后 `no_applicable_endpoint`），
   `snapshot()` 保留完整序列，`counts` 是记录条数而非引擎数 —— 两者不可混读。
3. **进程级共享 + 可复位**：一次扫描一个 snapshot；`reset()` 供新扫描/测试隔离。
   与 task_ledger 的 `VULNCLAW_LEDGER_DIR` 不同，本模块**不落盘**：它是运行期诊断
   视图（人读 + 报告段），落盘的责任在 task_ledger（它已有稳定 schema 与对账器）。
   刻意不新增第二个 jsonl 口径 —— 那会造出「两套账」。
4. **非法状态不静默吞掉**：归入独立的 `invalid_state` 桶并打一次 warning，
   但**绝不**并入 `unregistered`（否则打错字就能凭空造出一个"阻断"，反之亦然）。

用法：
    from vulnclaw.core.engine_reachability import (
        record, snapshot, blocking_engines, reset, STATE_UNREGISTERED,
    )
    record("sqli", STATE_UNREGISTERED, reason="调度池声明但注册表无实现")
    snap = snapshot()               # {'counts': {...}, 'by_state': {...}, ...}
    blocking = blocking_engines()   # ['sqli'] —— 只含 unregistered
"""
from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional

__all__ = [
    "STATE_UNREGISTERED",
    "STATE_EXPECTED_DISABLED",
    "STATE_EXECUTION_ERROR",
    "STATE_NO_APPLICABLE_ENDPOINT",
    "STATE_INVALID",
    "STATES",
    "BLOCKING_STATES",
    "record",
    "snapshot",
    "blocking_engines",
    "reset",
    "stats",
]

STATE_UNREGISTERED = "unregistered"
STATE_EXPECTED_DISABLED = "expected_disabled"
STATE_EXECUTION_ERROR = "execution_error"
# Registered, running, no errors reported, but no applicable endpoint/parameter on the target (target form, not a defect).
STATE_NO_APPLICABLE_ENDPOINT = "no_applicable_endpoint"
STATE_INVALID = "invalid_state"

# Four **business** states (fixed order: the order of keys in reports/snapshots, convenient for line-by-line diff)
STATES = (
    STATE_UNREGISTERED,
    STATE_EXPECTED_DISABLED,
    STATE_EXECUTION_ERROR,
    STATE_NO_APPLICABLE_ENDPOINT,
)

#: Modify here equals to modify 'what is a defect' — any new member must be explainable by 'should have but not'.
BLOCKING_STATES = frozenset({STATE_UNREGISTERED})

_MAX_RECORDS = 5000
_LOCK = threading.Lock()
_RECORDS: List[Dict[str, Any]] = []
_WARNED_INVALID: set = set()
_TRUNCATED = 0

__all__ += ["_reset_for_tests"]  # For test isolation (equivalent to reset, same semantics, alias retained).


def _coerce_text(value: Any, limit: int = 200) -> str:
    """把任意输入安全地转成有界字符串。**永不做 repr 求值**（避免带出敏感对象）。"""
    try:
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")[:limit]
        text = str(value)
    except Exception:  # noqa: BLE001 - __str__ failure does not propagate
        return "<unstringifiable>"
    return text[:limit]


def _normalize_state(state: Any) -> str:
    """归一到合法状态名；未定义的输入落到 `invalid_state`（**不**并入任何业务态）。"""
    try:
        text = _coerce_text(state, 64).strip().lower()
    except Exception:  # noqa: BLE001
        return STATE_INVALID
    return text if text in STATES else STATE_INVALID


def record(engine: Any, state: Any, reason: Any = "", **extra: Any) -> Dict[str, Any]:
    """追加一条引擎可达性记录。**任何输入都不抛异常**。

    参数：
        engine  引擎名（任意类型；内部转有界字符串，空串记为 `<unknown>`）
        state   四态之一（`STATE_*` 常量）；其它值归 `invalid_state` 并 warning 一次
        reason  人读原因（有界字符串；报告直接引用它，所以请写"为什么"而非"不适用"）
        **extra 结构化附加信息（profile 名 / 异常类型 / 参数名 / 计数 …），
                值一律经 `_coerce_text` 转字符串，避免把活对象留在快照里。

    返回：实际入库的记录（调用方一般不用；测试用它断言归一结果）。
    记录被上限截断时返回的字典带 `truncated: True`，且**不**入 memory。
    """
    global _TRUNCATED
    try:
        eng = _coerce_text(engine, 200).strip() or "<unknown>"
        raw_state = _coerce_text(state, 64)
        st = _normalize_state(state)
        detail = {}
        for key, value in (extra or {}).items():
            detail[_coerce_text(key, 64)] = _coerce_text(value, 400)
        rec = {
            "engine": eng,
            "state": st,
            "reason": _coerce_text(reason, 400),
            "detail": detail,
        }
        if st == STATE_INVALID:
            rec["raw_state"] = _coerce_text(raw_state, 64)
            with _LOCK:
                first = raw_state not in _WARNED_INVALID
                _WARNED_INVALID.add(raw_state)
                _TRUNCATED += 0
            if first:
                try:
                    from vulnclaw.core.logger import logger
                    logger.warning(
                        f"[reachability] 未定义的引擎状态 {raw_state!r}（engine={eng}）"
                        f" → 记入 {STATE_INVALID} 桶；合法值: {', '.join(STATES)}"
                    )
                except Exception:  # noqa: BLE001 - Log failure must not affect collection.
                    pass
        with _LOCK:
            if len(_RECORDS) >= _MAX_RECORDS:
                _TRUNCATED += 1
                out = dict(rec)
                out["truncated"] = True
                return out
            _RECORDS.append(rec)
        return rec
    except Exception:  # noqa: BLE001 - Collection never raises (see module docstring constraint 1)
        return {"engine": "<unknown>", "state": STATE_INVALID, "reason": "", "detail": {}}


def snapshot() -> Dict[str, Any]:
    """返回当前四态快照（**永不 raise**，最坏情况返回空壳）。

    结构（键顺序固定，便于与历史快照逐行 diff）::

        {
          "counts":   {<state>: <记录条数>, ...},         # 含 invalid_state
          "engines":  {<state>: [去重排序的引擎名]},        # 供报告直接引用
          "by_state": {<state>: [{engine, reason, detail}, ...]},   # 完整序列
          "total":    <记录总条数>,
          "truncated": <被上限丢弃的条数>,
        }

    ⚠️ `counts` 是**记录条数**，`engines` 是**引擎集合**：同一引擎可被记多次
    （状态会随流程演进），不要拿 counts 当"多少引擎处于该状态"。
    """
    empty = {
        "counts": {st: 0 for st in STATES + (STATE_INVALID,)},
        "engines": {st: [] for st in STATES + (STATE_INVALID,)},
        "by_state": {st: [] for st in STATES + (STATE_INVALID,)},
        "total": 0,
        "truncated": 0,
    }
    try:
        with _LOCK:
            records = list(_RECORDS)
            truncated = _TRUNCATED
        out = {
            "counts": {st: 0 for st in STATES + (STATE_INVALID,)},
            "engines": {st: [] for st in STATES + (STATE_INVALID,)},
            "by_state": {st: [] for st in STATES + (STATE_INVALID,)},
            "total": len(records),
            "truncated": truncated,
        }
        seen = {st: set() for st in STATES + (STATE_INVALID,)}
        for rec in records:
            st = rec.get("state") if rec.get("state") in out["counts"] else STATE_INVALID
            out["counts"][st] += 1
            out["by_state"][st].append(dict(rec))
            seen[st].add(rec.get("engine") or "<unknown>")
        for st in out["engines"]:
            out["engines"][st] = sorted(seen[st])
        return out
    except Exception:  # noqa: BLE001
        return empty


def blocking_engines() -> List[str]:
    """**只**返回 `unregistered` 的引擎名（排序、去重）。永不 raise。

    这是本模块的核心语义（见模块 docstring）："该有却没有"才阻断。
    `expected_disabled` / `execution_error` / `no_applicable_endpoint` 一律**不**进来。
    """
    try:
        snap = snapshot()
        return sorted(
            {name for st in BLOCKING_STATES for name in snap["engines"].get(st, [])}
        )
    except Exception:  # noqa: BLE001 - If the blocking list itself is not available, return empty (prefer missing report over explosion)
        return []


def stats() -> Dict[str, int]:
    """四态计数（报告/日志一行展示用；**不含** by_state 负载）。永不 raise。"""
    try:
        return dict(snapshot()["counts"])
    except Exception:  # noqa: BLE001
        return {st: 0 for st in STATES + (STATE_INVALID,)}


def reset() -> None:
    """清空记录（新扫描开始 / 测试隔离）。永不 raise。"""
    global _TRUNCATED
    try:
        with _LOCK:
            _RECORDS.clear()
            _WARNED_INVALID.clear()
            _TRUNCATED = 0
    except Exception:  # noqa: BLE001
        pass


_reset_for_tests = reset


def _reason_of(engine: str, state: Optional[str] = None) -> str:
    """取某引擎最近一条记录的 reason（诊断辅助；取不到返回 ""）。永不 raise。

    只读辅助函数，不参与任何判决逻辑 —— 因此不进 `__all__` 之外的语义承诺。
    """
    try:
        with _LOCK:
            for rec in reversed(_RECORDS):
                if rec.get("engine") != engine:
                    continue
                if state is not None and rec.get("state") != state:
                    continue
                return str(rec.get("reason") or "")
    except Exception:  # noqa: BLE001
        pass
    return ""
