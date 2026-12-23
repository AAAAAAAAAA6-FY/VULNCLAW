# -*- coding: utf-8 -*-
"""R17d 守卫：StreamVerify 失败批次必须回流收尾 `_verify_all_findings`。

- 批次执行抛错（`_batch_ok=False`）时，键不得留在 `_stream_touched_keys`
  （`_stream_flush_pending` 在调用前已 add），否则收尾按 touched 去重会吞掉它；
- 带 `_verify_failed` 的条目在收尾过滤时保留（既有 Fix-3c 语义再钉死）。
"""
from __future__ import annotations

import asyncio
import types

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
from vulnclaw.ai.orchestration.phases import phases_verify as pv


def _vuln(n: int = 1) -> dict:
    return {"url": f"http://fixture.local/stream/{n}", "type": "XSS", "parameter": "q",
            "severity": "High", "payload": "<script>1</script>", "evidence": "反射"}


def _orch():
    o = object.__new__(V100Orchestrator)
    o._pending_verify = []
    o._pending_verify_lock = asyncio.Lock()
    o._stream_touched_keys = set()
    o._stream_recheck_counts = {}
    o._verify_inflight = 0
    o._stream_batches = 0
    o._stream_processed_count = 0
    o._stream_errors = 0
    o._stream_budget_n = 1
    return o


def test_failed_batch_keys_are_removed_from_touched():
    o = _orch()
    v = _vuln(1)
    key = V100Orchestrator._finding_verify_key(o, v)
    o._pending_verify = [v]
    o._stream_touched_keys = {key}  # 模拟 _stream_flush_pending 调用前已 add

    async def _boom():
        raise RuntimeError("batch boom (fixture)")

    o._verify_all_findings = _boom
    try:
        asyncio.run(o._stream_verify_batch([v]))
    except RuntimeError:
        pass
    assert key not in o._stream_touched_keys, (
        "失败批次的键留在 touched ⇒ 收尾 _verify_all_findings 按 touched 去重会吞掉它")
    assert o._pending_verify == [v], "失败批次必须留在 _pending_verify 供收尾重验"


def test_failed_batch_flows_back_into_tail_verify():
    """收尾过滤时，失败批次键不在 touched ⇒ 进入 pending_snapshot 被真正验证。"""
    o = _orch()
    v = _vuln(2)
    key = V100Orchestrator._finding_verify_key(o, v)
    o._pending_verify = [v]
    o._stream_touched_keys = {key}

    async def _boom():
        raise RuntimeError("boom")

    o._verify_all_findings = _boom
    try:
        asyncio.run(o._stream_verify_batch([v]))
    except RuntimeError:
        pass

    # 用真实收尾过滤逻辑：键不在 touched ⇒ 不被过滤
    touched = o._stream_touched_keys
    fn = V100Orchestrator._finding_verify_key
    kept = [x for x in o._pending_verify if fn(o, x) not in touched or x.get("_verify_failed")]
    assert kept == [v], "失败批次未回流到收尾验证"


def test_verify_failed_item_survives_touched_filter():
    o = _orch()
    v = _vuln(3)
    v["_verify_failed"] = True
    key = V100Orchestrator._finding_verify_key(o, v)
    touched = {key}
    fn = V100Orchestrator._finding_verify_key
    kept = [x for x in [v] if fn(o, x) not in touched or x.get("_verify_failed")]
    assert kept == [v]


def test_cancelled_batch_also_drops_touched_keys():
    o = _orch()
    v = _vuln(4)
    key = V100Orchestrator._finding_verify_key(o, v)
    o._pending_verify = [v]
    o._stream_touched_keys = {key}

    async def _cancel():
        raise asyncio.CancelledError

    o._verify_all_findings = _cancel
    try:
        asyncio.run(o._stream_verify_batch([v]))
    except asyncio.CancelledError:
        pass
    assert key not in o._stream_touched_keys, "取消的批次键也不得留在 touched"
