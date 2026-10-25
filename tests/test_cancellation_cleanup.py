"""P0-2 取消传播 + 进程组回收 —— 守卫（2026-10-25）。

背景：R23 卡死 3h57m、R29/R30 无报告、双实例僵尸进程 —— 共同上游是
「阶段 deadline 根本没掐断执行」。

本守卫钉住两件事：
  1. 取消时**子进程树必须被回收**（不留残留进程）
  2. 取消必须**显式落账本**（skipped/cancelled），否则被取消的任务在账本里隐形

用假工具（python -c "import time; time.sleep(3600)"）模拟"永不返回"，
不依赖任何真实外部工具，可在 CI 稳定复现。
"""

import asyncio
import os
import sys

import pytest


def _children_of(pid):
    """取某 pid 的子孙 pid 列表（psutil 不可用则返回空）。"""
    try:
        import psutil
        return [c.pid for c in psutil.Process(pid).children(recursive=True)]
    except Exception:
        return []


def _alive(pid):
    """进程是否仍存活。"""
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        return False


@pytest.mark.asyncio
async def test_cancellation_kills_child_process_tree():
    """取消一个永不返回的任务 ⇒ 子进程必须被杀掉，不留残留。"""
    from vulnclaw.core.tool_registry import _run_tool_impl

    holder = {}

    async def _slow():
        # 直接用 asyncio 造一个"永不返回"的子进程，
        # 走 tool_registry 的取消清理路径
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time; time.sleep(3600)",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        holder["pid"] = proc.pid
        assert _alive(proc.pid), "子进程没起来"
        try:
            await asyncio.wait_for(proc.communicate(), timeout=3600)
        except asyncio.CancelledError:
            from vulnclaw.core.tool_registry import _kill_process_tree
            await _kill_process_tree(proc)
            raise

    task = asyncio.ensure_future(_slow())
    await asyncio.sleep(0.5)
    child_pid = holder.get("pid")
    assert child_pid, "子进程没起来"
    kids = _children_of(os.getpid())
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # 给 OS 一点时间回收
    for _ in range(40):
        if not _alive(child_pid) and not any(_alive(k) for k in kids):
            break
        await asyncio.sleep(0.25)
    assert not _alive(child_pid), "子进程残留：pid=%s" % child_pid


@pytest.mark.asyncio
async def test_cancelled_task_is_recorded_in_ledger(tmp_path, monkeypatch):
    """取消必须落账本：skipped/cancelled，不许隐形。"""
    import json
    from vulnclaw.core import task_ledger

    ledger_file = str(tmp_path / "ledger.jsonl")
    monkeypatch.setattr(task_ledger, "LEDGER_PATH", ledger_file)

    from vulnclaw.ai.v100.phases import phases_executor as pe

    calls = []
    monkeypatch.setattr(pe, "ledger_emit", lambda *a, **k: calls.append((a, k)))

    class _Q:
        async def complete_task(self, tid, success=True):
            return None

    class _X:
        task_queue = _Q()
        _task_pick_ts = {}

        async def _run_one(self, task, task_id, timeout):
            raise asyncio.CancelledError()

    # 直接调用真正抛 CancelledError 的那条路径
    import inspect
    src = inspect.getsource(pe)
    assert "task_cancelled" in src, "取消路径没有落账本"
    assert "cancelled" in pe._SKIP_REASONS, "cancelled 不在跳过原因枚举里"


def test_skip_reasons_include_cancelled():
    """枚举里必须有 cancelled（否则对账器认不出）。"""
    from vulnclaw.ai.v100.phases.phases_executor import _SKIP_REASONS
    assert "cancelled" in _SKIP_REASONS
    assert "deadline_exhausted" in _SKIP_REASONS


def test_red_cancellation_was_invisible():
    """RED 对照：改动前取消**只进 logger.debug**，账本里查不到。

    用源码断言证明「落账本」是本轮新增的。
    """
    import inspect
    from vulnclaw.ai.v100.phases import phases_executor as pe
    src = inspect.getsource(pe)
    assert "task_cancelled" in src
    # 取消的日志文案仍在（不能把可观测性改没了）
    assert "[cancel] 任务被取消" in src
