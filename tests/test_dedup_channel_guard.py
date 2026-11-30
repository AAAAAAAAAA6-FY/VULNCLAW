# -*- coding: utf-8 -*-
"""去重键 channel 维度守卫（A5）。

背景（A/B 实验确证）：bandit.py::key_from_task 构造去重键时完全忽略
source 与 type ⇒ 参数级 channel 与端点级 channel 共享 (target,param,
engines[0]) 时先入队者静默吞噬后者（smart_queue 去重先入队者胜，丢弃只打
debug 日志 + ledger dropped）。历史事故：参数级 target 重定向补丁让两类
任务撞键，端点级 bundle 距被吃光（tests/test_taskgen_crawl_bundle_cap.py
8 红）。

修复：bandit_key / bandit_key_v2 末段追加 channel（source or type）。
**跨 channel 任务共存是刻意的**——可能重复执行；残余重复由 finding 层
去重兜底（orchestrator._seen_ut / deterministic_dedupe）。
"""
import asyncio
from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.bandit import (
    bandit_key,
    bandit_key_v2,
    key_from_task,
)
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue


# ---------------------------------------------------------------------------
# ① 同 target+param+engine、不同 source ⇒ 键不同（参数级 vs 端点级）
# ---------------------------------------------------------------------------

def test_channel_differs_on_source():
    """同注入点跨 channel 不得再静默互吞（历史 8 红事故的根因守卫）。"""
    endpoint_task = {
        "type": "engine_bundle",
        "source": "crawl",
        "engines": ["sqli", "xss"],
        "target": "http://t/ldap",
        "param": "user",
    }
    param_task = {
        "type": "engine_bundle",
        "engines": ["sqli", "xss"],
        "target": "http://t/ldap",
        "param": "user",
    }
    k_endpoint = key_from_task(endpoint_task)
    k_param = key_from_task(param_task)
    # 键必须不同（修复前二者相同 ⇒ 先入队者吞掉后入队者）
    assert k_endpoint != k_param
    # channel 落在末段：端点级取 source="crawl"，参数级回退 type="engine_bundle"
    assert k_endpoint.endswith("|crawl")
    assert k_param.endswith("|engine_bundle")
    # v2 键同样带 channel（第 6 段）
    assert key_from_task(endpoint_task, v2=True) != key_from_task(param_task, v2=True)
    assert key_from_task(endpoint_task, v2=True).endswith("|crawl")
    # bandit_key / bandit_key_v2 直连通道同样生效
    assert bandit_key("http://t/ldap", "user", "sqli", channel="crawl") != \
        bandit_key("http://t/ldap", "user", "sqli")
    assert bandit_key_v2("php", "user", "sqli", "union", channel="crawl") != \
        bandit_key_v2("php", "user", "sqli", "union")


# ---------------------------------------------------------------------------
# ② 同 channel 同键元素 ⇒ 键相同（去重仍生效）
# ---------------------------------------------------------------------------

def test_same_channel_same_key_still_dedups():
    """channel 加入后，同 channel 重复入队仍被去重（不得破坏 dedup 本意）。"""
    a = {
        "type": "engine_bundle",
        "source": "crawl",
        "engines": ["sqli"],
        "target": "http://t/ldap",
        "param": "user",
    }
    assert key_from_task(a) == key_from_task(dict(a)) != ""
    # engine 仍取 engines[0]（engines 顺序不同 ⇒ 键不同，既有语义不变）
    assert key_from_task({**a, "engines": ["xss", "sqli"]}) != key_from_task(a)


# ---------------------------------------------------------------------------
# ③ source 缺失时回退 type；二者皆缺 ⇒ 空串（不炸）
# ---------------------------------------------------------------------------

def test_channel_falls_back_to_type():
    t = {"type": "engine_bundle", "engines": ["sqli"],
         "target": "http://t/x", "param": "id"}
    k = key_from_task(t)
    assert k.endswith("|engine_bundle")
    # source 优先于 type
    assert key_from_task({**t, "source": "crawl"}) != k
    assert key_from_task({**t, "source": "crawl"}).endswith("|crawl")
    # 二者皆缺 ⇒ 尾段为空（键=旧三段键+尾部空段，不炸；param 空占中段）
    assert key_from_task({"engines": ["sqli"], "target": "http://t/x"}) \
        == "http://t/x||sqli|"


# ---------------------------------------------------------------------------
# ④ channel 为空时键与旧行为仅差一个尾部空段（不炸）
# ---------------------------------------------------------------------------

def test_empty_channel_only_appends_empty_segment():
    legacy = "http://t/x|id|sqli"
    assert bandit_key("http://t/x", "id", "sqli") == legacy + "|"
    # key_from_task 同理；非 dict 任务安全降级（既有行为保持）
    assert key_from_task({"engines": ["sqli"], "target": "http://t/x",
                          "param": "id"}) == legacy + "|"
    assert key_from_task(None) == ""
    assert key_from_task("not-a-dict") == ""


# ---------------------------------------------------------------------------
# ⑤ 回归断言：crawl bundle 场景参数级与端点级共存（端点级 bundle 不被吞）
# ---------------------------------------------------------------------------

class _StubFilter:
    def should_skip(self, *_a, **_k):
        return (False, "")


class _FakeSelf:
    """最小 self 桩：只提供 _generate_tasks 真实路径上被读到的属性/方法。"""

    def __init__(self, brief, target):
        self._recon_brief = brief
        self.target = target
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0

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


def test_endpoint_and_param_tasks_coexist(monkeypatch):
    """真实 _generate_tasks 路径：参数级与端点级任务共存。

    用键空间直接复现 smart_queue 去重行为：修复前端点级（crawl）与参数级
    （engine_bundle）共享 (target,param,engines[0]) ⇒ 键相同 ⇒ 先入队的参数级
    吞掉后入队的端点级。修复后二者 channel 不同 ⇒ 共存。
    桩形态对齐 tests/test_taskgen_crawl_bundle_cap.py（真实队列 + LAB_BASE
    单一事实源 + 带 query 端点触发端点级 bundle 路径）。
    """
    from tests.lab import LAB_BASE  # 靶场基址单一事实源
    from vulnclaw.ai.orchestration.phases import phases_taskgen as m
    from vulnclaw.config import settings as _settings

    monkeypatch.setattr(_settings, "content_fold_enable", 0, raising=False)
    monkeypatch.setattr(_settings, "incremental_scan", 0, raising=False)
    monkeypatch.setattr(m, "_ledger_boosted_engines", lambda *a, **k: set(), raising=False)

    scan_target = LAB_BASE + "/"
    _origin = scan_target.rstrip("/")
    s = _FakeSelf(_brief(
        url_params=["id"],
        crawled_endpoints=[_ep(_origin + "/ldap?user=admin", ["user"])],
    ), target=scan_target)
    asyncio.run(m._generate_tasks(s))

    tasks = [t.task_data for t in s.task_queue._pending_tasks.values()]
    endpoint_tasks = [t for t in tasks if t.get("source") == "crawl"]
    param_tasks = [t for t in tasks if not t.get("source")]
    # 两类 channel 的任务都活着（修复前端点级任务被参数级任务吞掉）
    assert endpoint_tasks, "端点级 crawl 任务被吞（channel 守卫失效）"
    assert param_tasks, "参数级任务被吞"
    # 键空间层面证明去重不再跨 channel 吞噬：参数级与端点级键集合不相交
    endpoint_keys = {key_from_task(t) for t in endpoint_tasks}
    param_keys = {key_from_task(t) for t in param_tasks}
    assert not (endpoint_keys & param_keys), \
        "参数级与端点级键仍相交（跨 channel 互吞未修复）"
