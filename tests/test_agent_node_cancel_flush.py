# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""FIX_1 守卫：副 agent 的发现在「取消」与「合并」两条路径上都不得蒸发。

## 为什么需要这个文件

`AgentNode.run` 原来只在**整轮工具循环跑完之后**把 `findings` 写进共享快照。
而 `agent_coordinator` 的 900s 预算会在循环中途对协程抛 `CancelledError`——
它是 `BaseException`，`except Exception` 抓不到 ⇒ 已收集的发现随协程销毁一起
消失。testasp 实扫实测丢了 10 条 `security_headers`（引擎 23:04:36 就已返回，
23:06:53 才被取消）。

`orchestrator.py:2411-2424` 那段 2026-09-21 的 P0 注释记着同一条路径的**上一次**
复发（44 命中 → 22 报告），当时的修法是把 `bridge_into` 挪进 `finally` —— 可它
桥的是**空快照**，所以并没有修好。这次的修法是把落盘改成增量的：每轮合并后立刻
`_flush()`。

## 这个文件里的判据为什么必须这么写

只断言「取消后快照里有发现」是不够的：把 `_flush()` 整个删掉、只保留收尾那一次
（正常路径仍会落盘），取消场景的断言仍会绿 —— 因为测试自己制造取消的方式决定了
它能不能走到收尾。所以本文件用「**取消发生在第二次工具调用**」这个构造：第一次
调用返回的发现必须在第二次调用抛 `CancelledError` **之前**就已经落盘。老实现做
不到这一点，新实现能做到。

## 另一半：`bridge_into` 必须入队

`bridge_into` 原来只 `_add_finding`（入库），不 append `_pending_verify`（入队），
于是副 agent 的发现永远拿不到交叉验证，`queued_for_verify` 也看不出它来过。主链路
`phases_executor._execute_global_scan`（`:2780-2788`）是「入库 + 入队 + 记账」三件
套，这里必须对齐。

零外网依赖：全部本地协程 + monkeypatch，不启动扫描。
"""

import ast
import asyncio
import inspect
from pathlib import Path

import pytest

import vulnclaw.ai.dispatcher as _disp
from vulnclaw.ai.dispatcher import AgentCoordinator, AgentNode
from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key as _finding_dedup_key

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 夹具：一个能被 bridge_into 直接喂的「编排器替身」
# ---------------------------------------------------------------------------
class _FakeOrch:
    """只实现 bridge_into 会用到的那几个钩子。

    刻意**不**继承真实的 Orchestrator —— 真实那套需要 session / 配置 / 一堆
    初始化，而这些测试要钉的是「入队有没有发生」，不是编排器本身能不能跑。
    """

    def __init__(self, existing=()):
        self.findings = list(existing)
        self._pending_verify = []
        self.bumps = []
        self.blackboard = None
        self.notified = 0

    def _finding_verify_key(self, f):
        return (
            f.get("url"),
            f.get("parameter"),
            f.get("type"),
            f.get("method"),
            f.get("source"),
            (f.get("evidence") or "")[:80],
        )

    def _add_finding(self, f, source=""):
        # 模拟真实编排器的去重语义：正规去重走 `finding_dedup_key`（四元组
        # url/parameter/type/method），不是 `_finding_verify_key`（六元组，含
        # source 与 evidence）。这里**必须**用真源函数 —— 早先手写六元组当去重
        # 判据时，`bridge_into` 刚 setdefault 了 source 就被判成「新发现」，
        # 用例因此假红（测试比生产更严，测的是一个不存在的缺陷）。
        _k = _finding_dedup_key(f)
        if any(_finding_dedup_key(x) == _k for x in self.findings):
            return
        self.findings.append(f)

    def _funnel_bump(self, kind, n=1, reason=""):
        self.bumps.append((kind, n, reason))

    def _stream_notify_pending(self, just_added=1):
        self.notified += 1


def _finding(tag):
    return {
        "url": f"http://t/{tag}",
        "parameter": "id",
        "type": "xss",
        "method": "GET",
        "evidence": f"echo-{tag}",
    }


# ---------------------------------------------------------------------------
# 1) 取消路径：第二次工具调用被取消时，第一次的发现必须已经落盘
# ---------------------------------------------------------------------------
def test_findings_flushed_before_cancellation(monkeypatch):
    """取消发生在第二次工具调用 —— 第一次的发现不得跟着协程一起蒸发。

    这条用例是本文件的**牙齿**：把 `_flush()` 从循环里删掉、只留收尾那一次，
    它会立刻变红（收尾那次永远走不到，因为 `CancelledError` 已经抛出）。
    """
    coord = AgentCoordinator("http://t/", None)
    node = AgentNode(coord, "exploit", "exploit", None)
    node.tools = ["t_ok", "t_cancel"]

    monkeypatch.setitem(_disp.TOOL_REGISTRY, "t_ok", object())
    monkeypatch.setitem(_disp.TOOL_REGISTRY, "t_cancel", object())
    monkeypatch.setattr(_disp, "_tool_capability", lambda _n: (True, False))

    async def fake_call(self, tool_name, *, target, param, session):
        if tool_name == "t_ok":
            return [_finding("first")]
        raise asyncio.CancelledError()  # 模拟 900s 预算在中途取消

    monkeypatch.setattr(AgentNode, "_call", fake_call)

    async def go():
        with pytest.raises(asyncio.CancelledError):
            await node.run("http://t/", None)

    asyncio.run(go())

    urls = [f.get("url") for f in coord.snapshot.findings]
    assert "http://t/first" in urls, (
        f"取消前已收集的发现没有落盘 ⇒ 又回到了「取消即全丢」。实际快照: {urls}"
    )
    # 只该落盘一次（增量语义：不要在收尾再重复一遍）
    assert urls.count("http://t/first") == 1, urls


def test_cancellation_still_propagates(monkeypatch):
    """落盘是为了「少丢东西」，不是为了「把取消吞掉」。

    如果哪天有人为了让它不报错而写成 `except BaseException: pass`，上层编排器
    就会以为自己正常跑完了 —— 那是另一种更坏的谎。这里钉住取消必须继续上抛。
    """
    coord = AgentCoordinator("http://t/", None)
    node = AgentNode(coord, "exploit", "exploit", None)
    node.tools = ["t_cancel"]

    monkeypatch.setitem(_disp.TOOL_REGISTRY, "t_cancel", object())
    monkeypatch.setattr(_disp, "_tool_capability", lambda _n: (True, False))

    async def fake_call(self, tool_name, *, target, param, session):
        raise asyncio.CancelledError()

    monkeypatch.setattr(AgentNode, "_call", fake_call)

    async def go():
        with pytest.raises(asyncio.CancelledError):
            await node.run("http://t/", None)

    asyncio.run(go())
    assert coord.snapshot.findings == []


def test_normal_path_still_flushes(monkeypatch):
    """反向对照：没人取消时，发现照常落盘且只落一次。"""
    coord = AgentCoordinator("http://t/", None)
    node = AgentNode(coord, "exploit", "exploit", None)
    node.tools = ["t_ok"]

    monkeypatch.setitem(_disp.TOOL_REGISTRY, "t_ok", object())
    monkeypatch.setattr(_disp, "_tool_capability", lambda _n: (True, False))

    async def fake_call(self, tool_name, *, target, param, session):
        return [_finding("normal")]

    monkeypatch.setattr(AgentNode, "_call", fake_call)

    out = asyncio.run(node.run("http://t/", None))
    assert [f["url"] for f in out] == ["http://t/normal"]
    assert [f["url"] for f in coord.snapshot.findings] == ["http://t/normal"]
    # 端点只该被 publish 一次（_endpoint_published 语义）
    assert coord.snapshot.blackboard.read("endpoints").count("http://t/") == 1


# ---------------------------------------------------------------------------
# 2) bridge_into：入库 + 入队 + 记账三件套
# ---------------------------------------------------------------------------
def test_bridge_into_enqueues_and_bumps():
    """副 agent 的发现必须同时进 `_pending_verify` 并被记账。

    只入库不入队 = 永远拿不到交叉验证，且漏斗上看不出它来过 —— 这正是
    testasp 那 10 条「引擎命中了、报告里没有」的另一种形态。
    """
    coord = AgentCoordinator("http://t/", None)
    coord.snapshot.findings.append(_finding("agent"))
    orch = _FakeOrch()

    coord.bridge_into(orch)

    assert len(orch.findings) == 1, orch.findings
    assert len(orch._pending_verify) == 1, orch._pending_verify
    assert orch._pending_verify[0]["url"] == "http://t/agent"
    assert ("queued_for_verify", 1, "") in orch.bumps, orch.bumps


def test_bridge_into_skips_already_deduped_finding():
    """被编排器去重挡掉的发现不得占用一次验证预算。

    `_add_finding` 在 `findings` 长度没变时说明「这条已经有了」；此时再 append
    进验证队列，同一漏洞会被验两次 —— 既浪费预算，又让 `queued_for_verify`
    虚高。判据必须绑在「长度真的变了」上，而不是绑在「调用没报错」上。
    """
    coord = AgentCoordinator("http://t/", None)
    coord.snapshot.findings.append(_finding("dup"))
    orch = _FakeOrch(existing=[dict(_finding("dup"))])

    coord.bridge_into(orch)

    assert len(orch._pending_verify) == 0, orch._pending_verify
    assert ("queued_for_verify", 1, "") not in orch.bumps


def test_bridge_into_no_running_loop_does_not_crash():
    """同步上下文（没有事件循环）调用时不得抛 —— `finally` 里调它，炸了就盖住原异常。"""
    coord = AgentCoordinator("http://t/", None)
    coord.snapshot.findings.append(_finding("sync"))
    orch = _FakeOrch()

    coord.bridge_into(orch)  # 不在 asyncio.run 里
    assert len(orch._pending_verify) == 1


def test_bridge_into_schedules_stream_notify():
    """有事件循环时必须真的唤醒流式验证（否则要等收尾才验，时效性全丢）。"""
    coord = AgentCoordinator("http://t/", None)
    coord.snapshot.findings.append(_finding("notify"))
    orch = _FakeOrch()

    async def go():
        coord.bridge_into(orch)
        await asyncio.sleep(0)  # 让 create_task 有机会跑
        await asyncio.sleep(0)

    asyncio.run(go())
    assert orch.notified >= 1, "有 loop 时 _stream_notify_pending 没有被调度"


def test_bridge_into_survives_add_finding_exception():
    """单条 `_add_finding` 抛异常不得中断整批（容错路径的既有契约）。"""
    coord = AgentCoordinator("http://t/", None)
    coord.snapshot.findings.extend([_finding("a"), _finding("b")])
    orch = _FakeOrch()

    calls = {"n": 0}

    def boom(f, source=""):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("synthetic")

    orch._add_finding = boom
    coord.bridge_into(orch)  # 不得抛出
    assert calls["n"] == 1, "异常应中断本批（既有 try/except 语义），但要静默不炸"


# ---------------------------------------------------------------------------
# 3) 静态守卫：`bridge_into` 里出现 append 就必须同时有记账
# ---------------------------------------------------------------------------
def test_bridge_into_appends_with_funnel_bump():
    """扫源码：任何 `pending_list.append(` 所在函数都必须 `_funnel_bump("queued_for_verify"`。

    既有的 `tests/test_budget_exhausted_early_stop.py::test_executor_source_bumps_every_pending_verify_append`
    只扫 `phases_executor.py`，不覆盖 `dispatcher.py` —— 这条补上那个缺口。
    """
    src = (REPO_ROOT / "src" / "vulnclaw" / "ai" / "dispatcher.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    funcs = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs[node.name] = node

    assert "bridge_into" in funcs, "bridge_into 不见了 —— 守卫失效前先确认它还在"
    fn = funcs["bridge_into"]
    fn_src = ast.get_source_segment(src, fn) or ""
    assert "pending_list.append(" in fn_src, (
        "bridge_into 不再入队 ⇒ 副 agent 的发现又回到了「只入库、不验证」"
    )
    assert '_funnel_bump("queued_for_verify"' in fn_src, (
        "入队了却没记账 ⇒ 漏斗上看不出这些发现来过"
    )


def test_bridge_into_is_still_sync():
    """调用点在 `finally` 里（`orchestrator.py:2428`），改成 async 会让它变哑弹。

    如果将来有人把它改成 `async def`，`coord.bridge_into(self)` 会返回协程而
    不是执行它 —— 不 raise、不报错、什么都不做，是典型的静默失效。
    """
    assert not inspect.iscoroutinefunction(AgentCoordinator.bridge_into), (
        "bridge_into 变成了 async ⇒ orchestrator.py:2428 那行调用会静默不执行"
    )
