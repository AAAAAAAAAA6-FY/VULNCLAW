# -*- coding: utf-8 -*-
"""端点级任务参数断链 — 真实 _generate_tasks 链路测试（2026-10-19）。

驱动真 phases_taskgen._generate_tasks：brief 只喂 crawled_endpoints（模拟第五轮
fast 扫描实测态：url_params/forms 全空），断言：
1. 参数级任务 param 集含爬虫端点真实参数名（name/q/cmd/url），不再退化 generic；
2. 端点级任务（source=crawl）对 /ssti?name=hello 生成 param="name"。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import pytest

from vulnclaw.ai.orchestration.phases import phases_taskgen as m
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue


class _StubFilter:
    def should_skip(self, *args, **kwargs):
        return (False, "")


class _FakeSelf:
    def __init__(self, brief):
        self._recon_brief = brief
        self.target = LAB_BASE + "/"
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        return None


def _brief():
    return {
        "status": 200,
        "tech_stack": [],
        "url_params": [],
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        "crawled_endpoints": [
            {"url": LAB_BASE + "/ssti?name=hello", "params": ["name"]},
            {"url": LAB_BASE + "/xss?q=1", "params": ["q"]},
            {"url": LAB_BASE + "/cmdi?cmd=whoami", "params": ["cmd"]},
            {"url": LAB_BASE + "/ssrf?url=x", "params": ["url"]},
        ],
        "intel": {},
        "param_mining": [],
    }


@pytest.mark.asyncio
async def test_param_level_tasks_use_crawled_param_names():
    """all_params 第四源：crawled_endpoints 参数名进参数级循环（红→绿主断言）。"""
    s = _FakeSelf(_brief())
    await m._generate_tasks(s)
    tasks = list(s.task_queue._pending_tasks.values())
    param_level = [t for t in tasks if t.task_data.get("type") == "engine_bundle"
                   and t.task_data.get("target") == LAB_BASE + "/"]
    params = {t.task_data.get("param") for t in param_level}
    assert {"name", "q", "cmd", "url"} <= params, f"爬虫参数名未进参数级循环: {params}"


@pytest.mark.asyncio
async def test_endpoint_task_for_ssti_carries_real_param():
    """端点级任务（source=crawl）：/ssti?name=hello 条目 ⇒ 任务 param=name。"""
    s = _FakeSelf(_brief())
    await m._generate_tasks(s)
    tasks = list(s.task_queue._pending_tasks.values())
    crawl_tasks = [t for t in tasks if t.task_data.get("source") == "crawl"]
    ssti = [t for t in crawl_tasks if "/ssti" in str(t.task_data.get("target", ""))]
    assert ssti, "端点级任务缺 /ssti"
    assert any(t.task_data.get("param") == "name" for t in ssti), \
        f"/ssti 任务 param 未取到 name: {[t.task_data.get('param') for t in ssti]}"


@pytest.mark.asyncio
async def test_endpoint_entry_with_query_but_empty_params_still_gets_param():
    """B段兜底：条目 params 丢失（url 带 query、params=[]）⇒ 仍按 query 键派生 param。"""
    brief = _brief()
    brief["crawled_endpoints"] = [
        {"url": LAB_BASE + "/ssti?name=hello", "params": []},
    ]
    s = _FakeSelf(brief)
    await m._generate_tasks(s)
    tasks = list(s.task_queue._pending_tasks.values())
    ssti = [t for t in tasks if t.task_data.get("source") == "crawl"
            and "/ssti" in str(t.task_data.get("target", ""))]
    assert ssti, "端点级任务缺 /ssti"
    assert any(t.task_data.get("param") == "name" for t in ssti), \
        f"params=[] 条目未按 query 派生 param: {[t.task_data.get('param') for t in ssti]}"
