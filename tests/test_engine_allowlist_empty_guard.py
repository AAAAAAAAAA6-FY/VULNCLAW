# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""单引擎白名单 ∩ 参数级引擎池 = 空集 时的 fail-soft 守卫（IndexError 回归）。

缺陷链（2026-10-20 实测复现）：
  core/scan_profiles.engine_allowlist_for()（scan_profiles.py:476）在 profile 生效时
  返回 self.engines 的名字集合（已是白名单裁剪后的引擎）；
  phases_taskgen._generate_tasks 用它裁剪硬编码的参数级引擎池（phases_taskgen.py:1448-1450）；
  若白名单非空但与参数级池**无交集**（典型：profile 只含 idor_dual_session / metamorphic /
  sequence_chain 这类端点级引擎），池被裁成 {} ⇒ engine_scores=[] ⇒ top_engines=[] ⇒
  phases_taskgen.py:1559 `top_engines[0][1]` 抛 IndexError: list index out of range，
  整个任务生成阶段中断（规划失败，不只丢一个参数）。

要守住的语义（**不得放宽白名单**）：
  1) 池为空 ⇒ 不抛异常、不下发参数级任务（该端点本轮不做参数级测试）；
  2) 如实记一条缺口（brief['recon_gaps']，step=engine_allowlist），供报告/机器读；
  3) 按 shape 兜底时**只**用白名单内引擎（不得退化成全部引擎都跑）；
  4) 白名单命中 / 未启用白名单两条既有路径行为一字不变。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio
from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.phases import phases_taskgen as m
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

SCAN_TARGET = LAB_BASE + "/"
_PARAMS = ["id", "name"]

# 只含「端点级」引擎的 profile 白名单：不进参数级轮换 ⇒ 与池交集为空（缺陷触发点）
ENDPOINT_ONLY_PROFILE = ["idor_dual_session", "metamorphic"]
# 含参数级引擎的 profile 白名单：正常命中（sqli/xss 都在 engine_priority 里）
PARAM_PROFILE = ["sqli", "xss"]


class _StubFilter:
    """最小 local_filter 桩：永不放行 skip。"""

    def should_skip(self, *_a, **_k):
        return (False, "")


class _FakeSelf:
    """最小 self 桩：只提供 _generate_tasks 真实路径上被读到的属性/方法。"""

    def __init__(self, brief, target=SCAN_TARGET, prof=None, wipe_pool=False):
        self._recon_brief = brief
        self.target = target
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0
        self._wipe_pool = wipe_pool
        if prof is not None:
            # 走真实 engine_allowlist_for(self) 路径（phases_taskgen.py:1447）
            self.scan_profile_applied = True
            self.engines = [SimpleNamespace(name=n) for n in prof]

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        # 模拟「上游把池清空」的另一条同型路径（phases_taskgen.py:1415 处被调用）
        if self._wipe_pool:
            engine_priority.clear()
        return None


def _brief(params=None, tech=None):
    return {
        "status": 200,
        "tech_stack": list(tech or []),
        "url_params": list(_PARAMS if params is None else params),
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        # 固定端点池：避免 _generate_tasks 在空池时触发裸会话补爬（真网络噪音）
        "crawled_endpoints": [
            {"url": SCAN_TARGET + "sqli?id=1", "params": ["id"]},
            {"url": SCAN_TARGET + "xss?s=1", "params": ["s"]},
        ],
        "intel": {},
        "param_mining": [],
    }


def _run(prof=None, wipe_pool=False, params=None):
    """真跑一次 taskgen（非 mock 分支），返回 (桩, 队列里全部 task_data)。"""
    s = _FakeSelf(_brief(params=params), prof=prof, wipe_pool=wipe_pool)
    asyncio.run(m._generate_tasks(s))
    return s, [t.task_data for t in s.task_queue._pending_tasks.values()]


def _param_level_bundles(tasks):
    """参数级 engine_bundle（排除 coverage 兜底组：后者 param 也是 all_params[0]）。"""
    return [
        t for t in tasks
        if t.get("type") == "engine_bundle"
        and t.get("param") in _PARAMS
        and t.get("target") == SCAN_TARGET
        and not t.get("coverage_fallback")
    ]


def _gap_steps(brief):
    return [str(g.get("step")) for g in (brief.get("recon_gaps") or [])]


@pytest.fixture
def offline(monkeypatch):
    """确定性离线：关内容折叠、关增量扫描、抽掉数据飞轮加成（否则优先级不可预期）。"""
    monkeypatch.setattr(m.settings, "content_fold_enable", 0, raising=False)
    monkeypatch.setattr(m.settings, "incremental_scan", 0, raising=False)
    monkeypatch.setattr(m, "_ledger_boosted_engines", lambda _engines: set(), raising=True)


# ---------------------------------------------------------------------------
# 1) 白名单非空但与参数级池无交集 ⇒ fail-soft（不抛、不发参数任务、记缺口）
# ---------------------------------------------------------------------------
def test_empty_intersection_does_not_raise_and_emits_no_param_tasks(offline):
    """缺陷用例：此前这里抛 IndexError（phases_taskgen.py:1559 top_engines[0][1]）。"""
    s, tasks = _run(prof=ENDPOINT_ONLY_PROFILE)  # 抛异常则 asyncio.run 直接失败
    assert _param_level_bundles(tasks) == [], (
        "白名单与参数级池无交集时不得下发参数级任务："
        f"{_param_level_bundles(tasks)}"
    )
    assert "engine_allowlist" in _gap_steps(s._recon_brief), s._recon_brief.get("recon_gaps")


def test_empty_intersection_never_widens_whitelist(offline):
    """不得因缺参数级引擎就退化成「全部引擎都跑」。"""
    _s, tasks = _run(prof=ENDPOINT_ONLY_PROFILE)
    allowed = set(ENDPOINT_ONLY_PROFILE)
    bundles = [t for t in tasks if t.get("type") == "engine_bundle"]
    for t in bundles:
        assert set(t.get("engines") or []) <= allowed, f"越出白名单: {t}"
    for t in tasks:
        if t.get("type") == "engine_check":
            assert t.get("engine") in allowed, f"越出白名单: {t}"


def test_upstream_empty_pool_also_fails_soft(offline):
    """同一守卫的边界：池被上游（AI 战术评估）清空、白名单未启用时同样 fail-soft。"""
    s, tasks = _run(prof=None, wipe_pool=True)
    assert _param_level_bundles(tasks) == []
    assert "engine_allowlist" in _gap_steps(s._recon_brief), s._recon_brief.get("recon_gaps")


# ---------------------------------------------------------------------------
# 2) 白名单正常命中 ⇒ engine_priority / top_engines 行为不变（防回归）
# ---------------------------------------------------------------------------
def test_normal_hit_keeps_priority_and_top_engines(offline):
    """sqli(8)/xss(9) 命中白名单：top_engines 首位仍是 xss(9)，两引擎照常入队。"""
    _s, tasks = _run(prof=PARAM_PROFILE)
    hits = {t["param"]: t for t in _param_level_bundles(tasks)}
    assert set(hits) == set(_PARAMS), f"每个参数都应有参数级 bundle，实际 {sorted(hits)}"
    for param, t in hits.items():
        assert t["engines"] == ["xss", "sqli"], (param, t["engines"])
        assert t["priority"] == 9, (param, t["priority"])
        assert t["target"] == SCAN_TARGET


# ---------------------------------------------------------------------------
# 3) 白名单未启用（None）⇒ 行为不变
# ---------------------------------------------------------------------------
def test_no_profile_keeps_full_pool_behaviour(offline):
    """未启用 profile：硬编码池完整参与，top-3 首位 xss(9)，且至少 3 个引擎。"""
    s, tasks = _run(prof=None)
    hits = {t["param"]: t for t in _param_level_bundles(tasks)}
    assert set(hits) == set(_PARAMS), f"每个参数都应有参数级 bundle，实际 {sorted(hits)}"
    for param, t in hits.items():
        assert t["priority"] == 9, (param, t["priority"])
        assert {"xss", "sqli"} <= set(t["engines"]), (param, t["engines"])
        assert len(t["engines"]) >= 3, (param, t["engines"])
    assert "engine_allowlist" not in _gap_steps(s._recon_brief), "池非空时不该记缺口"
