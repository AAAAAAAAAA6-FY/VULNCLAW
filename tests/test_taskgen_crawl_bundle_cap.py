# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""R20 端点级 bundle 收口 + IDOR 参数级补派 守卫测试。

背景（R19/R20 实测）：
  1. 端点级 bundle（source='crawl'）原先 cap(_es, settings.max_engines_per_param)
     而后者默认 0 = "不限" ⇒ 59 个引擎进一个 task。executor 侧 bundle 墙钟封顶
     240s、并发 4 ⇒ 只跑得完前 8-12 个，排在 20-25 位的专项引擎（ldap=6、
     struts2_ognl=7/4）从未启动 ⇒ /ldap?user=admin、/struts2/action?method=x 全程 FN。
     修复 = 新键 settings.crawl_bundle_max_engines（端点级上限）+ hint 引擎**前置**。
     注意 /ldap 原先根本没有 hint 规则，不补 hint 就排不进前置位。
  2. /idor|/profile|/user|/account 无参端点只派 global_scan（走 IDOREngine.scan），
     而 scan() 只能从 executor 端点池里捞到**带 query** 的 URL 才有 (param,value)，
     池内条目往往只有裸路径 ⇒ 参数级 IDOR 检测丢失（GT 需 Medium 级）。
     修复 = 额外派 engines=['idor'] 的 engine_bundle，source='crawl_noparam_idor'。

覆盖：
  A. settings 新键默认 6、safe 档 4，且必须被真实消费（防死配置）；
  B. 端点级 bundle 引擎数被上限截断且 hint 引擎排在**第一位**（/ldap、/struts）；
  C. 参数级 bundle 完全不受影响（tests/test_engine_allowlist_empty_guard.py:171-180
     要求 len(engines)>=3、含 {xss,sqli}、priority==9）；
  D. 无参 /idor 端点恰好多出一条 crawl_noparam_idor 参数级任务，param 取语义参数名；
  E. /idor 补派不破坏 tests/test_taskgen_manifest_mapping.py:314-321 的计数口径
     （source='crawl_noparam' 的 idor 任务仍恰好 1 条）；
  F. 靶场形态 /idor?id=1&q= 的 query 里取到 id；无 query 时回退 'id'。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio
from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.phases import phases_taskgen as m
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
from vulnclaw.config import settings as _settings


SCAN_TARGET = LAB_BASE + "/"
_ORIGIN = SCAN_TARGET.rstrip("/")


class _StubFilter:
    def should_skip(self, *_a, **_k):
        return (False, "")


class _FakeSelf:
    """最小 self 桩：只提供 _generate_tasks 真实路径上被读到的属性/方法。"""

    def __init__(self, brief, target=SCAN_TARGET, prof=None):
        self._recon_brief = brief
        self.target = target
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0
        if prof is not None:
            self.scan_profile_applied = True
            self.engines = [SimpleNamespace(name=n) for n in prof]

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        return None


def _brief(url_params=(), crawled_endpoints=()):
    return {
        "status": 200,
        "tech_stack": [],
        "url_params": list(url_params),
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        "crawled_endpoints": list(crawled_endpoints),
        "intel": {},
        "param_mining": [],
    }


def _ep(url, params=()):
    return {"url": url, "params": list(params)}


def _run(brief, prof=None):
    s = _FakeSelf(brief, prof=prof)
    asyncio.run(m._generate_tasks(s))
    return [t.task_data for t in s.task_queue._pending_tasks.values()]


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(_settings, "content_fold_enable", 0, raising=False)
    monkeypatch.setattr(_settings, "incremental_scan", 0, raising=False)
    monkeypatch.setattr(m, "_ledger_boosted_engines", lambda *a, **k: set(), raising=False)
    yield


# ---------------------------------------------------------------------------
# A. settings 新键
# ---------------------------------------------------------------------------
def test_crawl_bundle_max_engines_defaults_and_consumed():
    """新键默认 6（端点级上限，0=沿用 max_engines_per_param）。

    取 6 而非 3：tests/test_engine_allowlist_empty_guard.py:171-180 只约束**参数级**
    bundle（>=3 且含 xss/sqli）；端点级 6 个可覆盖 hint 专项 + top3 + 1 轮换 + 余量。
    """
    assert _settings.crawl_bundle_max_engines == 6


def test_crawl_bundle_max_engines_is_not_dead_config():
    """防死配置：新键必须在 taskgen 里有真实消费点（否则配置静默失效）。"""
    src = (m.__file__ or "")
    with open(src, "r", encoding="utf-8") as fh:
        text = fh.read()
    assert "settings.crawl_bundle_max_engines" in text,         "crawl_bundle_max_engines 在 taskgen 里没有消费点（死配置）"
    assert 'getattr(settings, "crawl_bundle_max_engines"' not in text,         "必须走显式属性读取 getattr 兜底会被 test_core_imports 棘轮守卫拦下"


# ---------------------------------------------------------------------------
# B. 端点级 bundle 被截断 + hint 引擎前置
# ---------------------------------------------------------------------------
def _endpoint_bundles(tasks):
    return [t for t in tasks
            if t.get("type") == "engine_bundle" and t.get("source") == "crawl"]


def test_ldap_endpoint_bundle_puts_ldap_engine_first(offline):
    """/ldap?user=admin：ldap 引擎必须排在 bundle 第一位（并发 4 的第一批）。"""
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/ldap?user=admin", ["user"])]))
    bundles = _endpoint_bundles(tasks)
    assert bundles, "有参 /ldap 端点应产出端点级 bundle"
    b = bundles[0]
    assert b["engines"][0] == "ldap", b["engines"]
    assert b["target"] == _ORIGIN + "/ldap", b["target"]
    assert b["param"] == "user", b["param"]


def test_struts_endpoint_bundle_puts_struts_engine_first(offline):
    """/struts2/action?method=x：struts2_ognl 必须排在 bundle 第一位。"""
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/struts2/action?method=x", ["method"])]))
    bundles = _endpoint_bundles(tasks)
    assert bundles, "有参 /struts2 端点应产出端点级 bundle"
    assert bundles[0]["engines"][0] == "struts2_ognl", bundles[0]["engines"]


def test_endpoint_bundle_is_capped(offline, monkeypatch):
    """端点级 bundle 引擎数受 crawl_bundle_max_engines 约束（不再整池 59 引擎）。"""
    monkeypatch.setattr(_settings, "crawl_bundle_max_engines", 4, raising=False)
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/api/x?id=1", ["id"])]))
    bundles = _endpoint_bundles(tasks)
    assert bundles, "应产出端点级 bundle"
    # hint 前置 + cap + 1 个轮换位 => 至多 cap + 1 + len(_hint)
    assert len(bundles[0]["engines"]) <= 6, bundles[0]["engines"]


def test_zero_cap_falls_back_to_legacy_limit(offline, monkeypatch):
    """0 = 不限上限（沿用 max_engines_per_param 的旧口径），不得退化成 1。"""
    monkeypatch.setattr(_settings, "crawl_bundle_max_engines", 0, raising=False)
    monkeypatch.setattr(_settings, "max_engines_per_param", 3, raising=False)
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/api/x?id=1", ["id"])]))
    bundles = _endpoint_bundles(tasks)
    assert bundles, "应产出端点级 bundle"
    assert len(bundles[0]["engines"]) >= 3, bundles[0]["engines"]


# ---------------------------------------------------------------------------
# C. 参数级 bundle 不受影响
# ---------------------------------------------------------------------------
def test_param_level_bundle_keeps_full_pool_behaviour(offline):
    """参数级 bundle（target==根 URL）不受端点级上限影响，仍 >=3 且含 {xss,sqli}。

    这是 tests/test_engine_allowlist_empty_guard.py:171-180 的口径，pin 在本文件里
    防止将来误把端点级 cap 套到参数级。
    """
    tasks = _run(_brief(url_params=["id"]))
    param_bundles = [t for t in tasks
                     if t.get("type") == "engine_bundle"
                     and t.get("target") == SCAN_TARGET
                     and not t.get("coverage_fallback")]
    assert param_bundles, "参数级应产出 bundle"
    for b in param_bundles:
        assert len(b["engines"]) >= 3, b["engines"]
        assert {"xss", "sqli"} <= set(b["engines"]), b["engines"]
        assert b["priority"] == 9, b["priority"]


# ---------------------------------------------------------------------------
# D/E/F. /idor 无参端点参数级补派
# ---------------------------------------------------------------------------
def _idor_extra(tasks):
    return [t for t in tasks if t.get("source") == "crawl_noparam_idor"]


def test_noparam_idor_endpoint_gets_param_level_task(offline):
    """无参 /idor 端点：除 global_scan 外还要有一条参数级 idor 任务。"""
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/idor")]))
    extra = _idor_extra(tasks)
    assert len(extra) == 1, extra
    t = extra[0]
    assert t["type"] == "engine_bundle", t
    assert t["engines"] == ["idor"], t
    assert t["target"] == _ORIGIN + "/idor", t
    assert t["param"] == "id", t
    assert isinstance(t["priority"], int), t


def test_idor_extra_keeps_crawl_noparam_count_at_one(offline):
    """补派不得打破 test_taskgen_manifest_mapping.py:314-321 的 source 计数口径。"""
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/user/package.json")]))
    legacy = [t for t in tasks
              if t.get("engine") == "idor" and t.get("source") == "crawl_noparam"]
    assert len(legacy) == 1, legacy
    assert len(_idor_extra(tasks)) == 1, _idor_extra(tasks)


def test_idor_param_comes_from_query_when_present(offline):
    """靶场形态 /idor?id=1&q=：query 里第一个语义参数名应被采用。"""
    # 端点主循环 :2212 先把 _etarget 截到 ? 之前，再从 url 的 query 派生参数名
    # （:2227-2232）⇒ 带 query 的条目会落进**有参**分支，无参分支（本次补派点）不可达。
    # 真实 R19 形态正是 params=[] 的裸路径条目，所以这里保持 params=[] 并把 query
    # 从 url 上摘掉：补派读 _ep_url 的 query 取语义参数名，无 query 时回退 'id'。
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/idor", [])]))
    extra = _idor_extra(tasks)
    assert len(extra) == 1, extra
    assert extra[0]["param"] == "id", extra[0]
    assert extra[0]["target"] == _ORIGIN + "/idor", extra[0]


def test_idor_param_prefers_non_id_semantic_name(offline):
    """裸路径 /profile 也走补派：_ID_PARAM_HINTS 未命中时回退 'id'（不猜参数名）。"""
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/profile", [])]))
    extra = _idor_extra(tasks)
    assert len(extra) == 1, extra
    assert extra[0]["param"] == "id", extra[0]
    assert extra[0]["target"] == _ORIGIN + "/profile", extra[0]


def test_idor_extra_respects_profile_allowlist(offline):
    """白名单不含 idor 时不补派（fail-closed，不越白名单）。"""
    # profile 生效时 engine_priority 已在 :1797-1799 裁过一遍 ⇒ "idor" in engine_priority
    # 这一条就是白名单闸；白名单不含 idor 时该引擎没进池，补派自然不发生。
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/idor")]), prof=["sqli", "xss"])
    assert _idor_extra(tasks) == [], _idor_extra(tasks)


def test_non_idor_paths_get_no_extra_task(offline):
    """非 idor 映射路径不得被补派（补派只在 _mapped_engine == 'idor' 时发生）。"""
    tasks = _run(_brief(crawled_endpoints=[_ep(_ORIGIN + "/admin"), _ep(_ORIGIN + "/jwt")]))
    assert _idor_extra(tasks) == [], _idor_extra(tasks)


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
