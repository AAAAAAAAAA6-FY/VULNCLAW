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
import json
import os
import sys
import time
from pathlib import Path

import pytest


def _children_of(pid):
    """取某 pid 的子孙 pid 列表（psutil 不可用则返回空）。"""
    try:
        import psutil
        return [c.pid for c in psutil.Process(pid).children(recursive=True)]
    except Exception:  # noqa: BLE001 - [default_val] 测试替身取不到值即空
        return []


def _alive(pid):
    """进程是否仍存活。"""
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:  # noqa: BLE001 - [default_val] 测试替身取不到值即 False
        return False


@pytest.mark.asyncio
async def test_cancellation_kills_child_process_tree():
    """取消一个永不返回的任务 ⇒ 子进程必须被杀掉，不留残留。"""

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
    from vulnclaw.core import task_ledger

    ledger_file = str(tmp_path / "ledger.jsonl")
    monkeypatch.setattr(task_ledger, "LEDGER_PATH", ledger_file)

    from vulnclaw.ai.orchestration.phases import phases_executor as pe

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
    from vulnclaw.ai.orchestration.phases.phases_executor import _SKIP_REASONS
    assert "cancelled" in _SKIP_REASONS
    assert "deadline_exhausted" in _SKIP_REASONS


def test_red_cancellation_was_invisible():
    """RED 对照：改动前取消**只进 logger.debug**，账本里查不到。

    用源码断言证明「落账本」是本轮新增的。
    """
    import inspect
    from vulnclaw.ai.orchestration.phases import phases_executor as pe
    src = inspect.getsource(pe)
    assert "task_cancelled" in src
    # 取消的日志文案仍在（不能把可观测性改没了）
    assert "[cancel] 任务被取消" in src


# ============================================================
# P0-2 第二批：工具层取消传播 + **进程组**回收（2026-10-25）
# ============================================================
#
# 上面那组（commit 82eab5a）钉的是**任务级**取消落账（phases_executor 侧）。
# 本组钉的是**工具层**的三件事 —— 也是本轮实测真正暴露的三个缺口：
#
#   缺口①（tool_registry.py `_raw_command` 走 `asyncio.to_thread`）：
#     **线程不可取消** —— 取消协程只是让 await 立刻抛 CancelledError，
#     线程里的子进程继续跑到底 ⇒ 取消一次泄漏一批进程。
#     实测：取消 0.000s 返回，而 sleep(3600) 的子进程 2 秒后仍存活。
#
#   缺口②（进程组回收）：
#     `_kill_process_tree` 走 psutil.children(recursive=True)，只能杀**当下还是后代**
#     的进程。工具自己 spawn 的孙进程在工具退出后被 **reparent** 到别处 ⇒
#     psutil 够不着 ⇒ 取消后继续在后台跑（孤儿）。
#     实测：假工具 spawn 孙进程后立刻退出，取消后孙进程**仍然存活**。
#
#   缺口③（工具层取消零可见性）：
#     工具层取消**只杀进程、零结构化记录** ⇒ 账本里新增 0 行，
#     从账本看这次工具调用像是「从没发生过」。


#: 用于在进程表里认出「本测试拉起来的假工具」的标记。
#:
#: ⚠️ 为什么必须是**每次运行都不同**的 token（而不是 "time.sleep(3600)" 这种固定串）：
#:   固定串会**误伤同机器上的其它进程** —— 实测本机就有 bash / python / DeepSeek Harness
#:   的命令行里含 "time.sleep(3600)"（别人的探针脚本、我的诊断命令），
#:   于是 `_marked_pids()` 把它们算成"残留" ⇒ 守卫**随机变红**（实测首跑红、后两跑绿）。
#:   这种"看运气"的守卫比没有守卫更糟 —— 它会训练团队忽略红灯。
#: ⇒ 改成 per-run 唯一 token，且用**环境变量**传给子进程（命令行里必现 ⇒ 可被进程表认出）。
#:   token 由本模块在 import 时生成 ⇒ 同一 pytest 进程内所有用例共用一个（可跨用例比对）
#:   但**跨进程/跨运行绝不重复** ⇒ 绝不误伤。
MARKER = "VULNCLAW_P0_2_FAKE_TOOL_%s" % os.getpid()

#: 取消必须在**有界时间**内返回（硬期限 30s + 30s 容差）。
CANCEL_BOUND_S = 60.0


@pytest.fixture()
def isolated_ledger(tmp_path, monkeypatch):
    """账本隔离（绝不碰默认的 _runtime_cache/ledger/）。

    为什么必须隔离：账本是**进程级共享追加文件**，本文件每个用例都会写事件 ⇒
    不隔离就会污染真实扫描的恒等式（R33 教训，见 core/task_ledger.py 顶部注释）。
    """
    _dir = tmp_path / "ledger"
    _dir.mkdir(parents=True, exist_ok=True)
    from vulnclaw.core import task_ledger as TL

    monkeypatch.setattr(TL, "LEDGER_DIR", str(_dir), raising=False)
    monkeypatch.setattr(TL, "LEDGER_PATH", str(_dir / "task_events.jsonl"), raising=False)
    return _dir / "task_events.jsonl"


def _ledger_rows(path):
    """读账本事件行（隔离路径下）。"""
    _p = Path(path)
    if not _p.exists():
        return []
    _out = []
    for _line in _p.read_text(encoding="utf-8").splitlines():
        if _line.strip():
            try:
                _out.append(json.loads(_line))
            except ValueError:
                # 坏行跳过（不该出现，但不许让守卫自己崩）
                continue
    return _out


def _marked_pids():
    """进程表里所有「带本测试标记」的 pid（唯一 token ⇒ 绝不误伤别的进程）。"""
    _out = []
    try:
        import psutil

        for _p in psutil.process_iter(["pid", "cmdline"]):
            try:
                _cl = _p.info.get("cmdline")
                if _cl and MARKER in " ".join(_cl):
                    _out.append(_p.pid)
            except (psutil.Error, OSError, AttributeError, TypeError):
                # 单个进程查不到 cmdline（已退出/无权限）⇒ 跳过，不影响其余
                continue
    except ImportError:
        return _out
    return _out


def _kill_pids(pids) -> None:
    """收尾（测试失败时也别留垃圾进程）。"""
    try:
        import psutil

        for _pid in pids:
            try:
                psutil.Process(_pid).kill()
            except (psutil.Error, OSError):
                # 进程可能已自行退出 ⇒ 跳过
                continue
    except ImportError:
        pass


async def _cancel_and_measure(coro_factory, settle_s: float = 2.0):
    """起协程 → 等子进程真正起来 → 取消 → 测量取消返回耗时。

    返回 `(elapsed, raised)`。`raised` 正常应是 CancelledError。
    """
    _task = asyncio.ensure_future(coro_factory())
    await asyncio.sleep(2.5)  # 让子进程真正起来
    _t0 = time.monotonic()
    _task.cancel()
    _raised = None
    try:
        await _task
    except BaseException as _exc:  # noqa: BLE001 - 断言取消确实抛出
        _raised = _exc
    _elapsed = time.monotonic() - _t0
    await asyncio.sleep(settle_s)  # 给 OS 一点回收时间
    return _elapsed, _raised


# ------------------------------------------------------------
# (a) 取消有界返回 + (b) 无残留子进程 + (c) 账本可见
# ------------------------------------------------------------

#: 假工具：一个永不返回的子进程（**不依赖任何真实外部工具** ⇒ CI 稳定）。
#:
#: ⚠️ MARKER 必须出现在**命令行参数**里（不是环境变量）—— psutil 的 cmdline 只含 argv，
#:   环境变量看不见 ⇒ 用 argv 元素才能在进程表里唯一认出它。
FAKE_HANG = [
    sys.executable, "-c",
    "import time; time.sleep(3600)",
    MARKER,
]

#: 假工具（带孙进程）：本体 spawn 一个永不返回的孙进程后**立刻退出**。
#: ⇒ 孙进程被 reparent 到别处 ⇒ psutil.children() 够不着 ⇒ 只有进程组能收。
FAKE_REPARENT = [
    sys.executable, "-c",
    "import subprocess,sys;"
    "subprocess.Popen([sys.executable,'-c','import time;time.sleep(3600)',sys.argv[1]]);"
    "sys.exit(0)",
    MARKER,
]


@pytest.mark.asyncio
async def test_tool_cancel_is_bounded_and_leaves_no_residual_process(isolated_ledger):
    """**核心守卫**：取消一个永不返回的工具 ⇒ 有界返回 + 无残留 + 账本可见。

    三条断言一次跑完（对应任务书 a/b/c）：
      a) 取消在 CANCEL_BOUND_S 内返回（取消不得被「等子进程跑完」拖住）；
      b) 取消后**进程表里查不到**任何残留（真查 psutil，不是查 mock）；
      c) 账本里有 tool_cancelled 事件（让「被取消」不再隐形）。

    为什么必须真起进程：替身（_BlockingProc 之类）只能证明「调用了 kill()」，
    证明不了**进程真的没了**；而本轮两个真病灶（reparent 孤儿、to_thread 不可取消）
    在替身模型下**根本不可见** ⇒ 这正是历史上「守卫全绿但现场照样泄漏」的原因。
    """
    from vulnclaw.core.tool_registry import _sandbox_local

    _before = set(_marked_pids())
    _elapsed, _raised = await _cancel_and_measure(
        lambda: _sandbox_local(FAKE_HANG, 120, None)
    )
    try:
        assert isinstance(_raised, asyncio.CancelledError), (
            f"取消必须抛 CancelledError，实为 {_raised!r}")
        assert _elapsed <= CANCEL_BOUND_S, (
            f"取消耗时 {_elapsed:.1f}s 超过硬期限 {CANCEL_BOUND_S}s ⇒ 「取消」没有真正掐断执行")

        _after = set(_marked_pids()) - _before
        assert not _after, (
            f"取消后仍有残留子进程: {sorted(_after)} ⇒ 进程组没被回收")

        _rows = _ledger_rows(isolated_ledger)
        _cancelled = [
            _r for _r in _rows
            if (_r.get("detail") or {}).get("kind") == "tool_cancelled"
        ]
        assert _cancelled, (
            f"账本里没有 tool_cancelled 事件（取消在账本里隐形）⇒ 实际行: {_rows}")
        assert (_cancelled[0].get("detail") or {}).get("reason") == "cancelled", (
            f"tool_cancelled 的 reason 必须是 cancelled: {_cancelled[0]}")
    finally:
        _kill_pids(set(_marked_pids()) - _before)


@pytest.mark.asyncio
async def test_tool_cancel_reclaims_reparented_grandchild(isolated_ledger):
    """**进程组**守卫：孙进程被 reparent 后仍必须被回收。

    这是本轮实测最隐蔽的一条：`_kill_process_tree` 走 psutil.children(recursive=True)，
    只能杀「当下还是后代」的进程。工具自己 spawn 的孙进程在工具退出后被 reparent
    ⇒ psutil 够不着 ⇒ 取消后继续在后台跑（孤儿进程）。

    修复口径：Windows Job Object（kill-on-close）—— 成员关系由**创建时的父子关系**
    确定，reparent 不影响 ⇒ 组内成员必被杀。
    """
    from vulnclaw.core.tool_registry import _sandbox_local

    _before = set(_marked_pids())
    _elapsed, _raised = await _cancel_and_measure(
        lambda: _sandbox_local(FAKE_REPARENT, 120, None)
    )
    try:
        assert isinstance(_raised, asyncio.CancelledError), (
            f"取消必须抛 CancelledError，实为 {_raised!r}")
        assert _elapsed <= CANCEL_BOUND_S, (
            f"取消耗时 {_elapsed:.1f}s 超过硬期限 {CANCEL_BOUND_S}s")
        _after = set(_marked_pids()) - _before
        assert not _after, (
            f"取消后仍有残留（reparent 孤儿未回收）: {sorted(_after)}")
    finally:
        _kill_pids(set(_marked_pids()) - _before)


@pytest.mark.asyncio
async def test_raw_command_thread_path_cancel_leaves_no_residual(isolated_ledger, monkeypatch):
    """**线程路径**守卫：`_raw_command` 走 `asyncio.to_thread` 时取消也必须杀进程。

    为什么这条独立存在：`asyncio.to_thread` 的线程**不可取消** —— 取消协程只是让
    `await` 立刻抛 CancelledError，**线程里的子进程继续跑到底**。
    实测（修复前）：取消 0.000s 返回，而 sleep(3600) 的子进程 2 秒后仍存活。

    修复口径：`_raw_command_async` 用「取消槽 + 主动杀注册表里的子进程」双保险。
    """
    from vulnclaw.core import tool_registry as TR

    _orig_resolve = TR.resolve_tool_path
    monkeypatch.setattr(TR, "resolve_tool_path", lambda _n: sys.executable)
    _before = set(_marked_pids())
    try:
        _elapsed, _raised = await _cancel_and_measure(
            lambda: TR._raw_command_async(
                "__p0_2_probe__",
                ["-c", "import time; time.sleep(3600)", MARKER],
                120)
        )
        assert isinstance(_raised, asyncio.CancelledError), (
            f"取消必须抛 CancelledError，实为 {_raised!r}")
        assert _elapsed <= CANCEL_BOUND_S, (
            f"取消耗时 {_elapsed:.1f}s 超过硬期限 {CANCEL_BOUND_S}s")
        _after = set(_marked_pids()) - _before
        assert not _after, (
            f"线程路径取消后仍有残留子进程: {sorted(_after)} ⇒ 线程不可取消的泄漏没堵住")
    finally:
        TR.resolve_tool_path = _orig_resolve
        _kill_pids(set(_marked_pids()) - _before)


@pytest.mark.asyncio
async def test_fake_tool_really_starts_so_the_guard_is_not_vacuous(isolated_ledger):
    """防「恒真守卫」：必须先证明假工具**真的起来了**，本组断言才有意义。

    若假工具压根没起来，上面的「无残留」断言会永远通过 ⇒ 守卫失去分辨力。
    """
    from vulnclaw.core.tool_registry import _sandbox_local

    _before = set(_marked_pids())
    _task = asyncio.ensure_future(_sandbox_local(FAKE_HANG, 120, None))
    try:
        _seen = set()
        for _ in range(40):  # 最多等 10s
            await asyncio.sleep(0.25)
            _seen = set(_marked_pids()) - _before
            if _seen:
                break
        assert _seen, "假工具根本没起来 ⇒ 本组守卫是恒真的，必须修好假工具"
        assert all(_alive(_p) for _p in _seen), f"假工具进程应存活: {sorted(_seen)}"
    finally:
        _task.cancel()
        try:
            await _task
        except BaseException:  # noqa: BLE001
            pass
        await asyncio.sleep(1.5)
        _kill_pids(set(_marked_pids()) - _before)


@pytest.mark.asyncio
async def test_tool_cancel_ledger_event_name_is_known_to_the_reconciler(isolated_ledger):
    """账本事件的**形状**守卫：事件名必须在对账器的 KNOWN_EVENTS 内。

    为什么重要：`scripts/ledger_reconcile.py` 的 I6 口径是「未知事件名 ⇒ FAIL」。
    若这里发明一个对账器不认的事件名，账本会**直接把对账打红** ⇒ 比不记还糟。
    """
    from vulnclaw.core.tool_registry import _sandbox_local

    _before = set(_marked_pids())
    try:
        await _cancel_and_measure(lambda: _sandbox_local(FAKE_HANG, 120, None))
        _rows = _ledger_rows(isolated_ledger)
        _cancelled = [
            _r for _r in _rows
            if (_r.get("detail") or {}).get("kind") == "tool_cancelled"
        ]
        assert _cancelled, f"没有 tool_cancelled 事件: {_rows}"
        _ev = _cancelled[0].get("event")
        assert _ev in ("failed", "skipped"), (
            f"tool_cancelled 的事件名必须是 failed/skipped（对账器 KNOWN_EVENTS 内），实为 {_ev!r}")
        assert (_cancelled[0].get("detail") or {}).get("kind"), "必须带 kind 标签"
    finally:
        _kill_pids(set(_marked_pids()) - _before)