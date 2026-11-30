# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""方案 A 守卫：消灭「重复引擎通道」（专项 _run_*_scan 与 global 扫描双跑）。

背景
----
``orchestrator.py`` 的 extras 收尾段曾直接 ``await self._run_business_logic_scan()``
等五条**专项通道**；而这五个引擎（business_logic / api_version_diff /
request_smuggling / http2_ws / cache_poison）**同时**在 ``phases_taskgen.py`` 的
``global_engines`` 目标级池里 ⇒ 同一轮扫描会跑两遍、计数加两次；更严重的是
专项通道的 finding 只走 ``_add_finding`` - **从不进** ``_pending_verify`` ⇒
这些 finding 永远没有 AI 裁决、永远停在 ``pending_review``。

正确范式是 ``phases_executor._execute_global_scan``：它同时做
``_add_finding`` + ``_pending_verify.append`` + ``_funnel_bump`` +
``_stream_notify_pending``，并按 ``engine_name`` 维护那五个计数器
（phases_executor.py:2583-2592）。本文件把「删掉专项通道之后能力与计数都不退化」
钉死：

* 用例1（源码级）：orchestrator 里不再直接 ``await self._run_*_scan()``（改前红）。
* 用例2（动态）：五个引擎仍能被 **真实 taskgen** 排进 ``global_scan`` 队列；
  且 ``_execute_global_scan`` 真的调用到引擎、记录引擎指标、finding 入验证队列。
* 用例3（动态）：五个计数器仍由 ``_execute_global_scan`` 各 +1。
"""
import ast
import asyncio
import re
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
_ORCH = _SRC / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
_EX = _SRC / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
_TG = _SRC / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"

#: 五条专项通道方法名（phases_executor.py 保留实现，只是不应再被 orchestrator 直调）
_DODGED_METHODS = (
    "_run_business_logic_scan",
    "_run_api_version_scan",
    "_run_smuggling_scan",
    "_run_http2_ws_scan",
    "_run_cache_poison_scan",
)

#: 引擎名 -> 应由 _execute_global_scan 维护的计数器属性
_ENGINE_COUNTER = {
    "business_logic": "_business_findings",
    "api_version_diff": "_api_version_findings",
    "request_smuggling": "_smuggling_findings",
    "http2_ws": "_http2_ws_findings",
    "cache_poison": "_cache_poison_findings",
}


# ==================================================================
# 用例1：源码级 —— orchestrator 不再直接 await 五条专项通道
# ==================================================================
def _self_run_scan_calls(tree):
    """收集 ``self._run_*_scan`` 形式的属性调用及其行号（AST，非正则）。"""
    hits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        if not isinstance(node.value, ast.Name) or node.value.id != "self":
            continue
        if node.attr in _DODGED_METHODS:
            hits.append((node.attr, getattr(node, "lineno", 0)))
    return hits


class TestNoDirectSpecialChannel:
    def test_source_has_no_special_channel_calls(self):
        tree = ast.parse(_ORCH.read_text(encoding="utf-8"))
        calls = _self_run_scan_calls(tree)
        assert not calls, (
            "orchestrator 仍在直接调用专项通道（与 global 扫描重复入口、"
            "且这些 finding 永不进验证队列）：" + repr(sorted(calls))
        )

    def test_phases_executor_still_owns_the_methods(self):
        """删除的是**调用**，不是实现 —— 实现必须仍留在 phases_executor.py。

        ⚠️ 这五个方法在 phases_executor.py 里是 ``async def``（模块级，供
        ``phases.bind_phase_methods`` 绑定到类上），因此正则必须同时容纳
        ``async `` 前缀与任意缩进 —— 原版只认 ``^def``（无 async）是测试自身缺陷。
        """
        ex_src = _EX.read_text(encoding="utf-8")
        missing = [
            m for m in _DODGED_METHODS
            if not re.search(r"(?:^|\n)\s*(?:async )?def " + m + r"\(", ex_src)
        ]
        assert not missing, "phases_executor.py 丢了这些实现（不该删实现）: " + repr(missing)


# ==================================================================
# 用例2：动态 —— 五个引擎仍能经 global 扫描路径被调用
# ==================================================================
@pytest.fixture(scope="module")
def global_scan_engines():
    """真跑一次 taskgen，返回实际排进 global_scan 队列的引擎名集合。"""
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
    from vulnclaw.ai.orchestration.phases import bind_phase_methods
    from vulnclaw.ai.orchestration.phases import phases_taskgen as tg

    class _StubFilter:
        def should_skip(self, *a, **k):
            return (False, "")

    orch = object.__new__(V100Orchestrator)  # 绕开 __init__（不做环境检查 / 不建会话）
    orch.target = "http://127.0.0.1:9/"
    orch._recon_brief = {
        "status": 200, "tech_stack": ["PHP"], "url_params": ["id", "page"],
        "forms": [], "apis": [], "js_endpoints": [], "crawled_endpoints": [], "intel": {},
    }
    orch.task_queue = SmartTaskQueue()
    orch.local_filter = _StubFilter()
    orch.batch_processor = None
    orch._a32_skipped = 0
    orch._rotation_offset = 0
    orch.session = None
    orch._ai_skipped_engines = []
    bind_phase_methods(orch)

    asyncio.run(tg._generate_tasks(orch))

    names = set()
    for task in orch.task_queue._pending_tasks.values():
        data = getattr(task, "task_data", None) or {}
        if data.get("type") == "global_scan":
            names.add(str(data.get("engine") or ""))
    assert names, "taskgen 未产出任何 global_scan 任务 —— 目标级调度整段失效"
    return names


@pytest.mark.parametrize("engine_name", sorted(_ENGINE_COUNTER))
def test_engine_still_scheduled_as_global_scan(global_scan_engines, engine_name):
    assert engine_name in global_scan_engines, (
        engine_name + " 已不在 global_scan 队列里 —— 删掉专项通道后该能力彻底失效。"
        "actual=" + repr(sorted(global_scan_engines))
    )


def test_channel_switches_gate_global_pool():
    """用例2 补充：``_enable_*`` 开关改成**目标级纳入**控制（不是死配置）。

    taskgen 必须真的读这几个开关来决定是否把对应引擎排进 global 池；
    否则删掉专项通道后这些开关就只剩「赋了没人读」。
    """
    src = _TG.read_text(encoding="utf-8")
    missing = [
        name for name in (
            "_enable_business_logic", "_enable_api_version",
            "_enable_smuggling", "_enable_http2_ws",
        )
        if name not in src
    ]
    assert not missing, "taskgen 未消费这些开关（删 await 后即成死属性）: " + repr(missing)


class _StubOrch:
    """最小替身：只提供 _execute_global_scan 会碰到的成员
    （与 tests/test_check_only_global_fallback.py::_StubOrch 同形）。"""

    def __init__(self, target):
        self.target = target
        self.targets = [target]
        self.session = None
        self._recon_brief = {"status": 200}
        self._incremental_scanned = set()
        self._resume_skip_done = False
        self._checkpoint = None
        self._seen_ut = set()
        self._findings = []
        self._business_findings = 0
        self._api_version_findings = 0
        self._smuggling_findings = 0
        self._http2_ws_findings = 0
        self._cache_poison_findings = 0
        self._total_engine_calls = 0
        self.metrics = []
        self.funnel = []
        self._pending_verify = []
        self._notify_calls = []

    def _dedup_key(self, r):
        return (r.get("url"), r.get("type"))

    def _add_finding(self, r, engine_name=None):
        # 真 _add_finding 会把去重键写回 _seen_ut（orchestrator.py:1630），
        # 桩必须同构，否则"同 finding 两次"的去重行为测不出来。
        self._findings.append((engine_name, r))
        self._seen_ut.add(self._dedup_key(r))

    async def _stream_notify_pending(self, just_added: int = 1) -> None:
        self._notify_calls.append(just_added)

    def _funnel_bump(self, *args, **kwargs):
        self.funnel.append((args, kwargs))

    def _record_engine_metric(self, engine_name, elapsed, hit=False, error=False):
        self.metrics.append((engine_name, bool(hit), bool(error)))


class _FakeLedger:
    def __init__(self):
        self.runs = []

    def record_run(self, target, engine, findings=0, duration=0.0):
        self.runs.append((target, engine, findings))

    def record_failed(self, target, engine, reason):
        pass

    def record_skipped(self, target, engine, reason):
        pass


class _ScanEngine:
    """覆写 scan()、返回一条 finding 的替身引擎（name 可变，用于五个引擎）。"""

    def __init__(self, name, calls):
        self.name = name
        self._calls = calls

    def __getattr__(self, item):  # 实现里读到的其它属性一律给安全默认值
        if item.startswith("__"):
            raise AttributeError(item)
        return False

    async def check(self, **kw):
        return None

    async def scan(self, target, session=None, **kwargs):
        self._calls.append((self.name, str(target)))
        return [{"url": str(target) + "#" + self.name,
                 "type": "probe_" + self.name, "engine": self.name}]


def _drive_global_scan(monkeypatch, engine_name, target="https://dup-channel.example.com/"):
    """用真实的 _execute_global_scan 跑一轮（不打网络）。"""
    from vulnclaw.ai.orchestration.phases import phases_executor as ex

    orch = _StubOrch(target)
    calls = []
    engine = _ScanEngine(engine_name, calls)

    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: engine)

    async def _no_network(*a, **kw):
        raise RuntimeError("test: no network")

    monkeypatch.setattr(ex, "safe_request", _no_network, raising=False)
    monkeypatch.setattr("vulnclaw.core.coverage.get_coverage_ledger",
                        lambda target=None: _FakeLedger())

    asyncio.run(ex._execute_global_scan(orch, {"engine": engine_name, "target": target}))
    return orch, calls


@pytest.mark.parametrize("engine_name", sorted(_ENGINE_COUNTER))
def test_global_scan_path_really_invokes_engine(monkeypatch, engine_name):
    """用例2 下半：能力不丢 —— global 路径真的调到 scan() 并记账。

    注：``_total_engine_calls`` 只在 check() 兜底路径 +1（phases_executor.py:2515/3068），
    scan() 路径按设计不加；scan 路径的可观测记账是 ``_record_engine_metric``。
    """
    orch, calls = _drive_global_scan(monkeypatch, engine_name)
    assert [c[0] for c in calls] == [engine_name], (
        engine_name + " 的 scan() 未被 global 路径调用: calls=" + repr(calls))
    assert [m[0] for m in orch.metrics] == [engine_name], (
        engine_name + " 未记 _record_engine_metric（引擎计数口径丢失）: " + repr(orch.metrics))
    # 且 finding 进了验证队列（专项通道从不做这件事 —— 这正是本方案要修的病灶）
    assert orch._pending_verify, engine_name + " 的 finding 未入验证队列"


# ==================================================================
# 用例3：计数口径 —— 五个计数器仍由 _execute_global_scan 各 +1
# ==================================================================
@pytest.mark.parametrize("engine_name,counter", sorted(_ENGINE_COUNTER.items()))
def test_global_scan_maintains_counter(monkeypatch, engine_name, counter):
    orch, _calls = _drive_global_scan(monkeypatch, engine_name)
    assert getattr(orch, counter) == 1, (
        engine_name + " 的 finding 没有记到 " + counter + "（报告计数口径退化）: "
        "actual=" + repr(getattr(orch, counter)))
    # 其余四个计数器不得被串扰
    for other_name, other_counter in _ENGINE_COUNTER.items():
        if other_counter == counter:
            continue
        assert getattr(orch, other_counter) == 0, (
            "计数串扰：" + engine_name + " 的 finding 记到了 " + other_counter)


def test_dedup_second_hit_does_not_double_count(monkeypatch):
    """同一 (url,type) 二次命中不计入 —— 防「双跑双计数」以另一种形式回来。"""
    from vulnclaw.ai.orchestration.phases import phases_executor as ex

    target = "https://dup-channel.example.com/"
    orch = _StubOrch(target)
    finding = {"url": target, "type": "dup_probe", "engine": "business_logic"}

    class _Twice:
        name = "business_logic"

        def __getattr__(self, item):
            if item.startswith("__"):
                raise AttributeError(item)
            return False

        async def check(self, **kw):
            return None

        async def scan(self, t, session=None, **kwargs):
            return [dict(finding), dict(finding)]

    monkeypatch.setattr(ex, "get_engine_by_name", lambda name: _Twice())

    async def _no_network(*a, **kw):
        raise RuntimeError("test: no network")

    monkeypatch.setattr(ex, "safe_request", _no_network, raising=False)
    monkeypatch.setattr("vulnclaw.core.coverage.get_coverage_ledger",
                        lambda target=None: _FakeLedger())
    asyncio.run(ex._execute_global_scan(orch, {"engine": "business_logic", "target": target}))
    assert orch._business_findings == 1, (
        "重复 finding 被重复计数: " + repr(orch._business_findings))

