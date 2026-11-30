# -*- coding: utf-8 -*-
"""tests/test_bundle_budget_invariants.py —— 预算不变量与调度薄记守卫（2026-11-09）

本文件只补 tests/test_sqli_deadline_budget.py **没有覆盖的空位**，不重复该文件已有的
六条公式/钳制/注入用例（那些钉住的是「外层 >= 内层 + 余量」这一条主不变量）。

补的空位与对应事故
------------------
1. engine_inner_budget_s 必须为引擎兜底 wait_for 预留 _ENGINE_FALLBACK_GRACE_S，
   且**严格小于** bundle 内层 wait_for（否则引擎兜底顶穿 bundle 内层，引擎已跑出的
   结果被 bundle 侧取消 —— 与 _BUNDLE_OUTER_MARGIN_S 记录的「内层永不可达」同型）。
2. 三条外层分支（有预算 / 预算耗尽 grace / 无全局截止）都必须把最终外层墙钟注入
   task['_bundle_outer_timeout_s']，且注入值真的让内层落回它之内。
3. 该宽限常量只能有**一处定义**（历史上有 '+ 8.0' 与 '_engine_budget + 5.0' 两份散落
   魔数，第二份公式一漂移，不变量就静默失效）。
4. D8：预算类超时不得写粘滞墓碑（否则「预算不足」被固化成「引擎不可用」= 系统性漏检）。
5. D9：pending_count() 必须计入「已被取走仍在执行」的任务（分母偏小 ⇒ 单任务上限被
   放大 ⇒ 整段 attack 预算提前吃光，后续任务全判 deadline_exhausted）。
6. 2026-11-11 超时根治：min_executable_bundle_outer_s() 是最小可运行外层墙钟的
   唯一计算点；外层 < 它时 clamp 下限击穿「外层 >= 内层 + 余量」且引擎兜底
   (9s) 顶穿内层 wait_for ⇒ 必然反复超时。唯一注入门 + 唯一出口 + 全区间
   不变量 + 源码级单定义守卫把这个区间彻底关死。
"""

import asyncio
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import vulnclaw.ai.orchestration.phases.phases_executor as pe
from vulnclaw.ai.orchestration.smart_queue import (
    DONE_SENTINEL_TASK_ID,
    SmartTaskQueue,
)
from vulnclaw.core.settings import settings

TARGET = "http://example.com/sqli?id=1"
PARAM = "id"

#: 三种**真实发生过的外层墙钟取值**（与 test_sqli_deadline_budget 同源口径，
#: 但本文件关心的是「引擎兜底 vs bundle 内层」这一对，不是「内层 vs 外层」）。
REAL_OUTER_TIMEOUTS = (240.0, 270.0, 60.0)

#: 最小可运行值 = margin + floor。运行时探针（_budget_invariant_probe）全区间
#: 扫描 1.0→600.0 步长 0.5 实证：outer >= 20 全部满足两条不变量，
#: outer < 20 共 74 组「引擎兜底顶穿内层」+ 40 组「内层倒挂外层」。
_MIN_OUTER = pe.min_executable_bundle_outer_s()

_SRC = Path(pe.__file__)


class _BundleOrch:
    """最小 orchestrator 桩：只提供 _run_one_task / _execute_engine_bundle 用到的字段。"""

    def __init__(self, budget_s=600.0):
        self.target = TARGET
        self._attack_deadline_ts = time.time() + budget_s
        self._ai_engine_blacklist = set()
        self._task_pick_ts = {}
        self.task_queue = SimpleNamespace(
            pending_count=lambda: 10,
            complete_task=lambda *a, **k: asyncio.sleep(0),
        )

        class _RL:
            async def acquire(self, *a, **k):
                return True

        self.rate_limiter = _RL()

    async def _get_next_model(self):
        return "glm-x"


# ---------------------------------------------------------------------------
# 1. 引擎兜底预算：预留宽限 + 严格小于 bundle 内层
# ---------------------------------------------------------------------------

def test_engine_inner_budget_reserves_fallback_grace():
    """引擎预算 = clamp(单引擎预算, 外层) - _ENGINE_FALLBACK_GRACE_S（不得等于 clamp 值）。

    为什么必须预留：引擎侧 wait_for 的上限是「deadline 剩余 + grace」，
    deadline 本身只到 '预算 - kill_margin'。若引擎预算与 bundle 内层相等，
    引擎兜底上限 = 内层 + grace > 内层 ⇒ bundle 先到点取消协程，引擎已确认的
    finding 全部丢弃（R19 实测 9 次 bundle 子超时即此形态）。
    """
    base = float(settings.engine_task_timeout_s or 90)
    grace = pe._ENGINE_FALLBACK_GRACE_S
    for outer in REAL_OUTER_TIMEOUTS:
        clamped = pe.clamp_bundle_inner_budget(
            pe.bundle_inner_budget_s(["sqli"]), outer)
        got = pe.engine_inner_budget_s("sqli", base_s=base, outer_s=outer)
        assert got == pytest.approx(max(1.0, clamped - grace)), (
            f"外层 {outer}s：引擎预算应为 clamp({clamped})s - 宽限({grace})s，实测 {got}s")


@pytest.mark.parametrize("outer", REAL_OUTER_TIMEOUTS)
def test_engine_budget_strictly_below_bundle_inner(outer):
    """引擎预算必须**严格小于** bundle 内层 wait_for（等号同样会顶穿）。"""
    bundle_inner = pe.clamp_bundle_inner_budget(
        pe.bundle_inner_budget_s(["sqli"]), outer)
    # 2026-11-11：使用侧第二道 min 已删（clamp 是内层预算唯一出口）。
    engine_budget = pe.engine_inner_budget_s("sqli", outer_s=outer)
    assert engine_budget < bundle_inner, (
        f"外层 {outer}s：引擎预算 {engine_budget}s 必须严格小于 bundle 内层 "
        f"{bundle_inner}s，否则引擎兜底会顶穿内层 wait_for")


def test_engine_inner_budget_without_outer_keeps_base():
    """无 bundle 外层（直接调 engine_check）⇒ 引擎预算保持 base，不被宽限扣减。"""
    base = float(settings.engine_task_timeout_s or 90)
    assert pe.engine_inner_budget_s("sqli", base_s=base, outer_s=None) == base
    assert pe.engine_inner_budget_s("sqli", base_s=base, outer_s=0) == base
    assert pe.engine_inner_budget_s("sqli", base_s=base, outer_s="x") == base


def test_fallback_grace_has_single_definition_and_single_use():
    """宽限常量只能在一处定义，引擎兜底表达式必须复用它（禁止第二份魔数）。

    历史形态：兜底写 '+ 8.0'、日志写 '_engine_budget + 5.0' —— 三个数字互不相干，
    改一个不影响另一个，不变量在无人察觉的情况下失真。
    """
    src = _SRC.read_text(encoding="utf-8", errors="replace")
    assert len(re.findall(r"^_ENGINE_FALLBACK_GRACE_S\s*=\s*8\.0", src, re.M)) == 1, (
        "宽限常量必须恰好定义一次（模块级）")
    # 兜底 wait_for 那一行必须用常量，不得写死数字
    fallback_lines = [
        ln for ln in src.splitlines()
        if 'kwargs["deadline"] - time.monotonic()' in ln
    ]
    assert fallback_lines, "找不到引擎兜底 wait_for 表达式"
    for ln in fallback_lines:
        assert "_ENGINE_FALLBACK_GRACE_S" in ln, (
            f"引擎兜底上限必须复用 _ENGINE_FALLBACK_GRACE_S，实测行：{ln.strip()}")
        assert not re.search(r"\+\s*\d+(\.\d+)?\s*$", ln.strip()), (
            f"兜底上限不得在常量之外再叠加魔数，实测行：{ln.strip()}")


# ---------------------------------------------------------------------------
# 2. 三条外层分支都必须注入 _bundle_outer_timeout_s，且内层真的落回其内
# ---------------------------------------------------------------------------

async def _inject_outer(monkeypatch, orch, task, *, protected=False):
    """跑一次 _run_one_task，返回它注入给 bundle 的外层墙钟（未注入则 None）。"""
    captured = {}

    async def _fake_safe(t):
        captured.update(t)
        return None

    monkeypatch.setattr(orch, "_safe_execute_task", _fake_safe, raising=False)
    monkeypatch.setattr(pe, "is_protected_task", lambda _t: bool(protected))

    async def _fake_wait_for(aw, timeout=None):
        return await aw

    monkeypatch.setattr(pe.asyncio, "wait_for", _fake_wait_for)
    await pe._run_one_task(orch, task, "task_outer", asyncio.Semaphore(1))
    return captured.get("_bundle_outer_timeout_s")


async def _measure_bundle_inner(monkeypatch, orch, outer):
    """用给定外层跑一次 _execute_engine_bundle，返回内层 wait_for 的 timeout 值。"""
    waits = []
    orig = pe.asyncio.wait_for

    async def _fake_wait_for(aw, timeout=None):
        waits.append(timeout)
        return await aw

    async def _fake_check(self, sub):
        return {"evidence": "stub"}

    monkeypatch.setattr(pe.asyncio, "wait_for", _fake_wait_for)
    monkeypatch.setattr(pe, "_execute_engine_check", _fake_check, raising=False)
    try:
        task = {"engines": ["sqli"], "target": TARGET, "param": PARAM}
        if outer is not None:
            task["_bundle_outer_timeout_s"] = float(outer)
        await pe._execute_engine_bundle(orch, task)
    finally:
        pe.asyncio.wait_for = orig
    assert waits, "内层必须走 wait_for 包裹（否则等锁阻塞会吃掉预算）"
    return max(waits)


@pytest.mark.asyncio
async def test_budget_branch_outer_holds_inner(monkeypatch):
    """有预算分支：注入的外层必须容得下内层 + 余量。"""
    orch = _BundleOrch(budget_s=600.0)
    orch._bundle_engine_semaphore = None
    outer = await _inject_outer(
        monkeypatch, orch, {"type": "engine_bundle", "engines": ["sqli"], "target": TARGET})
    assert outer is not None, "有预算分支必须注入 _bundle_outer_timeout_s"
    inner = await _measure_bundle_inner(monkeypatch, orch, outer)
    assert float(outer) >= inner + pe._BUNDLE_OUTER_MARGIN_S - 1e-9


@pytest.mark.asyncio
async def test_grace_branch_outer_holds_inner(monkeypatch):
    """预算耗尽 grace 分支：注入的外层同样必须容得下内层 + 余量。

    grace 分支是 sqli 内层 270s 相对外层 60s 倒挂 4.5 倍的原始现场。
    """
    orch = _BundleOrch(budget_s=-1.0)   # deadline 已过 ⇒ budget < 0
    orch._bundle_engine_semaphore = None
    outer = await _inject_outer(
        monkeypatch, orch, {"type": "engine_bundle", "engines": ["sqli"], "target": TARGET},
        protected=True)
    assert outer is not None, "grace 分支必须注入 _bundle_outer_timeout_s"
    inner = await _measure_bundle_inner(monkeypatch, orch, outer)
    assert float(outer) >= inner + pe._BUNDLE_OUTER_MARGIN_S - 1e-9


@pytest.mark.asyncio
async def test_no_deadline_branch_outer_holds_inner(monkeypatch):
    """无全局截止分支（D3）：此前不注入 ⇒ 内层 270s 对 240s 外层倒挂重演。"""
    orch = _BundleOrch()
    orch._attack_deadline_ts = None
    orch._bundle_engine_semaphore = None
    outer = await _inject_outer(
        monkeypatch, orch, {"type": "engine_bundle", "engines": ["sqli"], "target": TARGET})
    assert outer is not None, "无截止分支必须注入 _bundle_outer_timeout_s"
    inner = await _measure_bundle_inner(monkeypatch, orch, outer)
    assert float(outer) >= inner + pe._BUNDLE_OUTER_MARGIN_S - 1e-9


# ---------------------------------------------------------------------------
# 3. D8：预算类超时不得写粘滞墓碑
# ---------------------------------------------------------------------------

class _StickySelf:
    """_sticky_mark_failed 只需要 target 与三个计数器（不触碰队列）。"""

    def __init__(self):
        self.target = "https://example.com/"


def test_budget_timeout_does_not_write_tombstone():
    """连续 3 次预算类超时：只进观测计数，绝不进黑名单、不污染引擎失败计数。"""
    obj = _StickySelf()
    task = {"engine": "sqli", "target": "https://example.com/x", "param": "id"}
    key = ("sqli", "https://example.com/x", "id")
    for _ in range(3):
        pe._sticky_mark_failed(obj, task, reason="task_timeout")
    assert obj._sticky_blacklist == set(), "预算类超时不得写墓碑（否则预算不足被固化成引擎不可用）"
    assert obj._sticky_fail_counter.get(key, 0) == 0, "预算类超时不得计入引擎失败次数"
    assert obj._sticky_budget_counter[key] == 3


def test_bundle_inner_timeout_is_also_budget_class():
    """bundle 内层子超时同属预算类（同一份 _STICKY_BUDGET_REASONS）。"""
    obj = _StickySelf()
    task = {"engine": "sqli", "target": "https://example.com/x", "param": "id"}
    for _ in range(3):
        pe._sticky_mark_failed(obj, task, reason="bundle_inner_timeout")
    assert obj._sticky_blacklist == set()
    assert obj._sticky_budget_counter[("sqli", "https://example.com/x", "id")] == 3


def test_engine_error_still_writes_tombstone():
    """异常路径（默认 reason）必须仍然写墓碑 —— 修 D8 不许把真引擎故障一起放过。"""
    obj = _StickySelf()
    task = {"engine": "xss", "target": "https://example.com/x", "param": "p"}
    pe._sticky_mark_failed(obj, task)
    assert not obj._sticky_blacklist
    pe._sticky_mark_failed(obj, task)
    assert obj._sticky_blacklist == {("xss", "https://example.com/x", "p")}


# ---------------------------------------------------------------------------
# 4. D9：pending_count 必须计入「已被取走仍在执行」的任务
# ---------------------------------------------------------------------------

def _q_task(param):
    return {"type": "engine_bundle", "engines": ["sqli"],
            "target": f"http://t/x?{param}=1", "param": param, "priority": 8}


@pytest.mark.asyncio
async def test_pending_count_includes_dispatched_tasks():
    """取走全部任务但尚未 complete ⇒ pending_count 仍为 N（旧实现会给 0）。

    这是唯一能区分新旧实现的断言：旧实现只数堆内队列，取空即为 0；
    而 attack 预算自适应用的是「还剩多少活」，取走≠做完。
    """
    q = SmartTaskQueue()
    for p in ("a", "b", "c"):
        assert await q.add_task(_q_task(p)) != ""
    assert q.pending_count() == 3

    got = []
    for _ in range(3):
        item = await q.get_next_full()
        assert item is not None
        got.append(item[0])
    assert len(set(got)) == 3
    assert q.pending_count() == 3, (
        "任务被取走但未完成时仍属「待完成」，分母不得归零（否则单任务上限被放大）")

    # 完成一个 ⇒ 只剩两个
    await q.complete_task(got[0], success=True)
    assert q.pending_count() == 2


@pytest.mark.asyncio
async def test_pending_count_ignores_done_sentinel():
    """sentinel 不是任务，不得计入分母；但真正在跑的普通任务要计入。"""
    q = SmartTaskQueue()
    await q.add_task(_q_task("a"))
    await q.mark_production_done(num_consumers=1)
    # 取走普通任务 → 再取 sentinel
    first = await q.get_next_full()
    assert first is not None and first[0] != DONE_SENTINEL_TASK_ID
    second = await q.get_next_full()
    assert second is not None and second[0] == DONE_SENTINEL_TASK_ID
    assert q.pending_count() == 1, "sentinel 不计入，仍在执行的普通任务必须计入"

# ---------------------------------------------------------------------------
# 5. 2026-11-11 超时根治：唯一注入门 / 唯一出口 / 最小可运行值
# ---------------------------------------------------------------------------

def test_min_executable_bundle_outer_is_single_source():
    """最小可运行值 = margin + floor，且模块里不得出现第二份相加公式。

    事故：三条外层分支各写一份 _outer_floor = margin + floor，使用侧又写一份 min，
    「唯一计算点」名不副实；任一处漂移就放 outer<20 进生产 ⇒ 必然反复超时。
    """
    assert _MIN_OUTER == pytest.approx(pe._BUNDLE_OUTER_MARGIN_S + pe._BUNDLE_INNER_FLOOR_S)
    src = _SRC.read_text(encoding="utf-8", errors="replace")
    assert len(re.findall(r"^def min_executable_bundle_outer_s", src, re.M)) == 1
    adds = [ln for ln in src.splitlines()
            if re.search(r"_BUNDLE_OUTER_MARGIN_S\s*\+\s*_BUNDLE_INNER_FLOOR_S", ln)
            and not ln.strip().startswith("#")]
    assert len(adds) == 1, f"margin+floor 只能在唯一计算点出现一次，实测 {len(adds)} 处"


@pytest.mark.parametrize("outer", [20.0, 20.5, 30.0, 60.0, 240.0, 270.0, 320.0])
def test_full_range_invariants_hold_above_min_outer(outer):
    """outer >= 最小可运行值：两条不变量在全区间必须成立（零例外）。

    ① 外层 >= clamp 内层 + margin；② 引擎兜底 wait_for 严格小于内层 wait_for。
    """
    assert outer >= _MIN_OUTER
    inner = pe.clamp_bundle_inner_budget(pe.bundle_inner_budget_s(["sqli"]), outer)
    assert outer >= inner + pe._BUNDLE_OUTER_MARGIN_S - 1e-9
    eng = pe.engine_inner_budget_s("sqli", outer_s=outer)
    kill = max(4.0, min(20.0, eng * 0.15))
    eng_wait = max(1.0, eng - kill) + pe._ENGINE_FALLBACK_GRACE_S
    assert eng_wait < inner, (
        f"外层 {outer}s：引擎兜底 {eng_wait}s 必须严格小于内层 {inner}s")


def test_below_min_outer_is_rejected_by_clamp_contract():
    """outer < 最小可运行值：clamp 下限语义被既有守卫钉死（返回 floor），
    直接跑必然倒挂 ⇒ 只能由唯一注入门 / 使用侧 fail-closed 拦在跑之前。
    """
    for outer in (1.0, 10.0, 15.0, 19.5):
        inner = pe.clamp_bundle_inner_budget(pe.bundle_inner_budget_s(["sqli"]), outer)
        assert inner == pe._BUNDLE_INNER_FLOOR_S  # 下限语义不变
        assert outer < inner + pe._BUNDLE_OUTER_MARGIN_S  # 必然倒挂 ⇒ 不得硬跑


def test_single_injection_point_and_single_exit():
    """_bundle_outer_timeout_s 只在一处注入；内层预算只有 clamp 一个出口。"""
    src = _SRC.read_text(encoding="utf-8", errors="replace")
    injects = [ln for ln in src.splitlines()
              if '_bundle_outer_timeout_s"] = float(timeout)' in ln]
    assert len(injects) == 1, f"外层注入必须收口到唯一注入门，实测 {len(injects)} 处"
    second_min = [ln for ln in src.splitlines()
                  if re.search(r"min\(\s*_per_engine", ln)]
    assert not second_min, "clamp 之后不得再有第二道内层 min（唯一出口）"
    assert "min_executable_bundle_outer_s()" in src


@pytest.mark.asyncio
async def test_three_branches_never_emit_below_min_outer(monkeypatch):
    """三条外层分支算出的 timeout < 20 时：普通任务判败（无 started、注入 None），
    动态补测任务抬到 20 保必跑；绝不把 <20 的值灌给 bundle。
    """
    cases = [
        (5.0, False, None, "有预算但不足 20"),
        (5.0, True, 20.0, "动态补测抬到最小值"),
        (-1.0, False, None, "预算耗尽普通任务"),
    ]
    for budget_s, protected, expected, why in cases:
        orch = _BundleOrch(budget_s=budget_s)
        orch._bundle_engine_semaphore = None
        outer = await _inject_outer(
            monkeypatch, orch,
            {"type": "engine_bundle", "engines": ["sqli"], "target": TARGET},
            protected=protected)
        if expected is None:
            assert outer is None, f"{why}：必须直接判败、不得注入外层"
        else:
            assert outer is not None and float(outer) == expected, (
                f"{why}：注入值应为 {expected}，实测 {outer}")
            assert float(outer) >= _MIN_OUTER


@pytest.mark.asyncio
async def test_bundle_direct_call_below_min_outer_fails_closed(monkeypatch):
    """绕过调度器直调 _execute_engine_bundle 且 outer<20 ⇒ fail-closed 返回 None。"""
    orch = _BundleOrch()
    orch._bundle_engine_semaphore = None
    emitted = []
    monkeypatch.setattr(pe, "ledger_emit", lambda *a, **k: emitted.append((a, k)))
    task = {"engines": ["sqli"], "target": TARGET, "param": PARAM,
            "_bundle_outer_timeout_s": 10.0, "type": "engine_bundle"}
    result = await pe._execute_engine_bundle(orch, task)
    assert result is None, "低于最小可运行值必须判败，不得硬跑"
    assert any(k.get("detail", {}).get("reason") == "deadline_exhausted"
               for _, k in emitted), "fail-closed 必须落 skipped(deadline_exhausted) 账本"
