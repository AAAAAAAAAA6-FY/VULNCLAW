"""任务账本（task ledger）—— 阶段1 P0（2026-10-24）。

按 task_id 对「生成 → 派发 → 执行 → 校验 → 落地 → 报告」六个边界逐事件落盘，
使「丢了多少、丢在哪」可机械对账。设计约束：

1. **emit 永不 raise**：账本故障不得影响扫描主流程（CT-4 教训：失败被降级为"空"）。
2. 事件行是**追加式 JSONL**：`_runtime_cache/ledger/task_events.jsonl`，每行一个事件。
3. 事件 schema：
   {"ts": <unix_s float>, "event": <name>, "task_id": ..., "engine": ..., "target": ...,
    "param": ..., "source": ..., "priority_tier": ..., "engine_version": ..., "detail": {...}}
   必填：ts / event / task_id。其余字段允许 None（缺失比编造好）。
4. 事件名（对账恒等式的基元）：
   enqueued / dispatched / started / finished / failed / skipped / dropped /
   verify_entered / verify_passed / verify_pending / landed / report_included / report_pending
5. 配套对账器：scripts/ledger_reconcile.py 读 jsonl 算恒等式，输出 PASS/FAIL 逐条。

用法（不新增 subprocess，不依赖任何第三方库）：
    from vulnclaw.core.task_ledger import ledger_emit
    ledger_emit("enqueued", task_id=tid, engine="sqli", target=url, param=param,
                source="taskgen", priority_tier=3)
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Dict

__all__ = ["ledger_emit", "ledger_path", "ledger_tool_degraded",
           "LEDGER_DIR", "LEDGER_PATH"]

# Test data will completely pollute the true scan's identity equation when not isolated —— after running regression tests, the ledger increased from 1757.
# Agreement: `VULNCLAW_LEDGER_DIR` is an overridable directory (used for temporary verification with temporary directory isolation).
LEDGER_DIR = os.environ.get("VULNCLAW_LEDGER_DIR") or os.path.join("_runtime_cache", "ledger")
LEDGER_PATH = os.path.join(LEDGER_DIR, "task_events.jsonl")

_lock = threading.Lock()
_disabled = False


def ledger_path() -> str:
    return LEDGER_PATH


def ledger_emit(event: str, task_id: Any, **fields: Any) -> None:
    """追加一条账本事件。**任何异常都被吞掉**（账本不得拖垮扫描）。

    event 必须是预定义事件名之一（见模块 docstring）；未知事件名也接受
    （对账器会把未知名列入 UNKNOWN_EVENTS 报警），这样调用点接入时不会因为
    打错字而静默丢事件。
    """
    global _disabled
    if _disabled:
        return
    try:
        rec: Dict[str, Any] = {
            "ts": round(time.time(), 3),
            "event": str(event),
            "task_id": task_id if task_id is not None else "NO_TASK_ID",
        }
        for k, v in fields.items():
            rec[k] = v
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        os.makedirs(LEDGER_DIR, exist_ok=True)
        with _lock:
            with open(LEDGER_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except Exception:  # noqa: BLE001 - Ledger module contract: never raise on marking (directory read-only/disk full, silently skip).
        # Disable remaining emit in this round after one failure (directory read-only/disk full scenarios), and swallow exceptions.
        _disabled = True


def ledger_tool_degraded(tool: str, capability: str, fallback: str,
                         reason: str = "", **fields: Any) -> None:
    """记录「外部工具不可用 → 本能力显式降级」的结构化事件（2026-10-25 清单4）。

    为什么必须是一个独立入口而不是各调用点各写一遍：
    "skipped" 是任务级恒等式（I1/I2）的基元，**裸 ledger_emit("skipped", ...)
    会让对账器把一次工具降级算成「一个任务被跳过」**（scripts/ledger_reconcile.py
    的 I2 右端 = started + dropped(派发后)），从而凭空造出 FAIL。这里固定三件事：

    1. 事件名 "skipped" + detail.kind="tool_degraded"：
       与既有 kind="bundle"（引擎子步骤）同族的**子步骤**语义，不进任务级
       恒等式；
    2. 顶层带 capability / tool / fallback：报告与治理视图可直接读出
       「哪个能力降级到了哪条路径」，而不是只剩一句 warning 日志；
    3. 永不 raise（内部只调 ledger_emit，本身已吞异常）。

    参数：
        tool       缺失/失败的外部工具名（如 "ffuf" / "nuclei"）
        capability 工具所属能力（与 tool_directory.yaml 的 capabilities 键一致）
        fallback   实际降级到的**可执行**路径（写清"降到了什么"，不是"降级了"）
        reason     触发降级的原因（工具缺失 / 返回失败 / 抛异常 ...）
        其余 kwargs 原样并入事件顶层（target / engine / 调用点等）。
    """
    try:
        detail: Dict[str, Any] = {
            "kind": "tool_degraded",
            "tool": str(tool or ""),
            "capability": str(capability or ""),
            "fallback": str(fallback or ""),
            "reason": str(reason or ""),
        }
        ledger_emit("skipped", task_id=fields.pop("task_id", None),
                    tool=str(tool or ""), capability=str(capability or ""),
                    fallback=str(fallback or ""), **fields,
                    detail=detail)
    except Exception:  # noqa: BLE001 - [best_effort] Never raise on ledger marking (module contract).
        pass
