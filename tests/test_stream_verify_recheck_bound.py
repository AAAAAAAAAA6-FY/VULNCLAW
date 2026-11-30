# -*- coding: utf-8 -*-
"""P0：verify 阶段「无限重验」死循环的有界性守卫（2026-10-20 R12 实测）。

生产事故（lead 实测日志 _runtime_cache/tmp/r12_standard.log）：standard 档全量扫描里
StreamVerify 空转 36 分钟 —— 增量批次 95 个，其中 #93/#94/#95 连续三批都是**同样 64 条**、
间隔 10s；verify 去重后只有 **5 个唯一 finding**，却被反复验证 **817 次**。同一时段智谱
LLM 连续失败 781 次（冷却 60s）。

根因闭环（Fix-3a 引入，见 src/vulnclaw/ai/orchestration/orchestrator.py）：
  1. _stream_flush_pending 收集批次时把 key 加进 _stream_touched_keys；
  2. _stream_verify_batch 验证前把 batch_keys 摘掉，验证后按 _batch_ok and not
     _recheck_needed **决定要不要回写**；
  3. _ai_degraded 由 phases_verify.py 在「无回显证据」时置位 —— LLM 不可用时这批
     finding **恒**命中降级 ⇒ touched 永不回写 ⇒ 下一轮 flush 又捞出同一批 ⇒ 闭环。

Fix-3a 本身修的是真缺陷（AI 未表态导致 finding 永远不再重验、静默空转），**不能删**。
本文件钉死它必须**有界**：同一 key 重验到上限后强制回写 touched，并在熔断时把被放弃的
key 与次数**明写日志**（不静默）。
"""
from __future__ import annotations

import asyncio


# ---------------------------------------------------------------------------
# 最小 orchestrator 替身：不跑真实 V100Orchestrator.__init__（会建引擎/会话/端口），
# 只提供被测方法真正读到的状态；_verify_all_findings 被替换成「给这批打上降级标记」。
# ---------------------------------------------------------------------------
def _make_orch():
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator

    class _Stub:
        # 被 _stream_flush_pending / _stream_verify_batch / _stream_budget 读到的状态
        def __init__(self):
            self._pending_verify = []
            self._pending_verify_lock = asyncio.Lock()
            self._stream_touched_keys = set()
            self._stream_recheck_counts = {}
            self._stream_budget_n = 5
            self._stream_timeout_s = 0.01
            self._stream_started = True
            self._stream_stopped = False
            self._stream_event = asyncio.Event()
            self._stream_task = None
            self._stream_batches = 0
            self._stream_processed_count = 0
            self._stream_errors = 0
            self.rate_limiter = None
            self._verify_inflight = 0

        # 绑定被测的真实方法（与 bind_phase_methods 同口径：模块级函数当方法用）
        _finding_verify_key = V100Orchestrator._finding_verify_key
        _stream_budget = V100Orchestrator._stream_budget
        _stream_flush_pending = V100Orchestrator._stream_flush_pending
        _stream_verify_batch = V100Orchestrator._stream_verify_batch
        # Fix-3b 有界重验的三个真实方法（必须一起绑定，否则测的是替身而不是实现）
        _stream_max_recheck = staticmethod(V100Orchestrator._stream_max_recheck)
        _stream_reset_recheck_counts = V100Orchestrator._stream_reset_recheck_counts
        _stream_apply_recheck_bound = V100Orchestrator._stream_apply_recheck_bound

        # 假 verify：只把「AI 降级」打到 batch 条目上，不发请求、不调 LLM
        async def _verify_all_findings(self):
            for item in list(self._pending_verify):
                item["_ai_degraded"] = True  # 恒降级 ⇒ Fix-3a 永不回写 touched
                item["_verify_calls"] = item.get("_verify_calls", 0) + 1

        def _verify_calls(self):
            return sum(int(v.get("_verify_calls", 0)) for v in self._pending_verify)

    return _Stub()


_DEGRADED = {
    "url": "http://127.0.0.1:9/product/detail",
    "parameter": "id",
    "type": "sqli",
    "method": "GET",
    "source": "sqlmap",
    "evidence": "AND 1=1",
    "_ai_degraded": True,
}


def _set_max_recheck(monkeypatch, n):
    """设置重验上限；配置项尚未声明时静默跳过（让红测暴露真正的缺陷而非 pydantic 报错）。"""
    from vulnclaw.ai.orchestration import orchestrator as orch_mod

    try:
        monkeypatch.setattr(orch_mod.settings, "stream_verify_max_recheck", n, raising=False)
    except (ValueError, AttributeError):
        pass


def _drive(orch, rounds):
    """跑 rounds 轮 force_all flush，返回每轮新增的验证条数。"""
    per_round = []
    for _ in range(rounds):
        before = orch._verify_calls()
        asyncio.run(orch._stream_flush_pending(force_all=True, final_flush=False))
        per_round.append(orch._verify_calls() - before)
    return per_round


# ---------------------------------------------------------------------------
# 红测：Fix-3a 未加界 ⇒ 同一批 finding 被无限次重验（本组用例当前必红）
# ---------------------------------------------------------------------------
def test_recheck_is_bounded_when_ai_always_degrades(monkeypatch):
    """LLM 恒不可用（_ai_degraded 恒 True）时，同一条 finding 重验次数必须有上界。"""
    _set_max_recheck(monkeypatch, 3)
    orch = _make_orch()

    orch._pending_verify = [dict(_DEGRADED)]
    calls = _drive(orch, rounds=12)

    total = sum(calls)
    assert total <= 3, (
        "重验无界：12 轮里验证了 %d 次（每轮 %s）—— 复现 R12 的 817 次空转" % (total, calls)
    )
    assert calls[-1] == 0, "达到上界后仍在重验：calls=%s" % (calls,)


def test_touched_keys_are_written_back_at_bound(monkeypatch):
    """到上界后必须强制回写 touched —— 否则收尾阶段仍会捞出这批（静默空转复发）。"""
    _set_max_recheck(monkeypatch, 2)
    orch = _make_orch()

    orch._pending_verify = [dict(_DEGRADED)]
    key = orch._finding_verify_key(orch._pending_verify[0])

    asyncio.run(orch._stream_flush_pending(force_all=True, final_flush=False))
    assert key not in orch._stream_touched_keys, "第一次降级不该回写 touched（Fix-3a 语义）"

    asyncio.run(orch._stream_flush_pending(force_all=True, final_flush=False))
    assert key in orch._stream_touched_keys, (
        "达到重验上界后必须强制回写 touched，否则永远捞不出队列（Fix-3a 静默空转复发）"
    )


def test_circuit_break_logs_abandoned_keys_and_counts(caplog, monkeypatch):
    """熔断时必须 logger.warning 明说哪些 key 被放弃重验、重验了几次（不静默）。"""
    _set_max_recheck(monkeypatch, 2)
    orch = _make_orch()

    orch._pending_verify = [dict(_DEGRADED)]
    with caplog.at_level("WARNING"):
        for _ in range(4):
            asyncio.run(orch._stream_flush_pending(force_all=True, final_flush=False))

    warns = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    hit = [m for m in warns if ("重验" in m or "放弃" in m or "熔断" in m)]
    assert hit, "熔断没有留任何 WARNING（不静默）：captured=%s" % (warns,)
    msg = "\n".join(hit)
    assert "2" in msg, "熔断日志必须写明重验次数（实际 2 次）：%s" % msg


def test_happy_path_still_writes_touched_immediately(monkeypatch):
    """正常批次（无降级）必须仍然**首次**就回写 touched —— 不得因加界而拖慢正常路径。"""
    _set_max_recheck(monkeypatch, 3)
    orch = _make_orch()

    async def _clean_verify():
        return None

    orch._verify_all_findings = _clean_verify  # 不打降级标记 ⇒ _batch_ok 且无 _recheck_needed
    orch._pending_verify = [dict(_DEGRADED)]
    orch._pending_verify[0].pop("_ai_degraded", None)  # 正常批次：不带降级标记
    key = orch._finding_verify_key(orch._pending_verify[0])

    asyncio.run(orch._stream_flush_pending(force_all=True, final_flush=False))
    assert key in orch._stream_touched_keys, "无降级批次必须首次即回写 touched（既有语义不得退化）"


def test_finding_without_degrade_marker_is_not_rechecked(monkeypatch):
    """_ai_degraded 缺席时不得被当作降级 —— 计数器不能误伤正常 finding。"""
    _set_max_recheck(monkeypatch, 3)
    orch = _make_orch()

    calls = {"n": 0}

    async def _noop_verify():
        calls["n"] += 1

    orch._verify_all_findings = _noop_verify
    orch._pending_verify = [dict(_DEGRADED)]
    orch._pending_verify[0].pop("_ai_degraded", None)

    asyncio.run(orch._stream_flush_pending(force_all=True, final_flush=False))
    assert calls["n"] == 1
    assert orch._pending_verify[0].get("_ai_degraded") is None
