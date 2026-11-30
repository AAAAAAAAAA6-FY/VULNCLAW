# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SP14.1 (D3.5 消费侧) phases_taskgen 参数挖掘消费 单元测试。

覆盖：recon_brief.param_mining 条目 -> engine_bundle 任务入队；
     总开关关闭不发任务；上限 cap；凭据类参数跳过；静态资源 URL 跳过；
     参数名卫生闸门（模板片段 / HTML 实体残留）。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import logging

import pytest

from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
from vulnclaw.ai.orchestration.phases import phases_taskgen as m


class _StubFilter:
    def should_skip(self, *args, **kwargs):
        return (False, "")


class _FakeSelf:
    def __init__(self, brief):
        self._recon_brief = brief
        self.target = "http://t/"  # 参数池消费按同源过滤：靶场用 http://t/ 对齐条目
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        """测试桩：`4ddb157` 起 `_generate_tasks` 会调用 AI 战术预判（真实现会调 LLM）。

        本测试只关心参数挖掘的任务入队，与 AI 预判无关 → 桩成 no-op：
        既不发真实 LLM 请求，也不改动 engine_priority（避免测试依赖外部服务）。
        """
        return None


def _brief_with_mining(items):
    return {
        "status": 200,
        "tech_stack": [],
        "url_params": [],
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        "crawled_endpoints": [],
        "intel": {},
        "param_mining": items,
    }


def _queued_tasks(s):
    return list(s.task_queue._pending_tasks.values())


async def _run(brief):
    s = _FakeSelf(brief)
    await m._generate_tasks(s)
    tasks = _queued_tasks(s)
    pm = [t for t in tasks if t.task_data.get("source") == "param_mining"]
    return s, pm


@pytest.mark.asyncio
async def test_mining_item_generates_bundle_task():
    brief = _brief_with_mining([{
        "url": "http://t/x?s=1", "param": "hidden_q",
        "base_len": 120, "signal": "status_diff:200->500",
    }])
    s, pm = await _run(brief)
    assert len(pm) == 1
    td = pm[0].task_data
    assert td["param"] == "hidden_q"
    assert td["target"] == "http://t/x"  # query 剥离，由 param 注入
    assert td["source"] == "param_mining"
    assert td["mining_signal"]
    assert td["mining_base_len"] == 120
    assert td["priority"] >= 8


@pytest.mark.asyncio
async def test_switch_off_no_mining_tasks(monkeypatch):
    monkeypatch.setattr(m.settings, "scan_param_mining", False)
    brief = _brief_with_mining([{"url": "http://t/y", "param": "q2"}])
    _, pm = await _run(brief)
    assert pm == []


@pytest.mark.asyncio
async def test_max_param_mining_cap(monkeypatch):
    monkeypatch.setattr(m.settings, "max_param_mining", 1)
    brief = _brief_with_mining([
        {"url": "http://t/a", "param": "p1"},
        {"url": "http://t/b", "param": "p2"},
    ])
    _, pm = await _run(brief)
    assert len(pm) == 1


@pytest.mark.asyncio
async def test_credential_param_skipped():
    brief = _brief_with_mining([{"url": "http://t/x", "param": "api_key"}])
    _, pm = await _run(brief)
    assert pm == []


@pytest.mark.asyncio
async def test_static_resource_url_skipped():
    brief = _brief_with_mining([{"url": "http://t/app.js", "param": "cb"}])
    _, pm = await _run(brief)
    assert pm == []


@pytest.mark.asyncio
async def test_malformed_item_skipped():
    brief = _brief_with_mining([
        {"url": "", "param": "p1"},
        {"url": "http://t/x", "param": ""},
        "not-a-dict",
    ])
    _, pm = await _run(brief)
    assert pm == []


@pytest.mark.asyncio
async def test_crawl_triggers_without_mining():
    # 无 param_mining 时主链路任务照常生成（无回归）
    brief = _brief_with_mining([])
    s, pm = await _run(brief)
    assert pm == []
    assert len(s.task_queue._pending_tasks) > 0  # 仍有默认参数任务入队


@pytest.mark.asyncio
async def test_cross_origin_pool_item_dropped():
    """跨靶场隔离：池里非本次目标（异 host / 同 host 异端口）条目一律不发任务。"""
    brief = _brief_with_mining([
        {"url": "http://t/ok", "param": "p1"},            # 同源 -> 保留
        {"url": "http://other/x", "param": "p2"},         # 异 host -> 丢弃
        {"url": "http://t:99/x", "param": "p3"},          # 同 host 异端口 -> 丢弃
    ])
    _, pm = await _run(brief)
    assert len(pm) == 1
    assert pm[0].task_data["target"] == "http://t/ok"


# ============================================================
# 缺口1：跨来源端点统一去重（js_endpoints vs crawled_endpoints）
# ============================================================
def _brief_with_sources(js_endpoints, crawled_endpoints):
    brief = _brief_with_mining([])
    brief["js_endpoints"] = js_endpoints
    brief["crawled_endpoints"] = crawled_endpoints
    return brief


def _tasks_norm(tasks, norm_key):
    """按归一化端点键筛选任务（去重判定必须与实现同一把尺子）。"""
    return [
        t for t in tasks
        if m._normalize_endpoint_target(str(t.task_data.get("target", ""))) == norm_key
    ]


@pytest.mark.parametrize("raw,expected", [
    ("HTTP://T:80/api/User/?q=1#frag", "http://t/api/User"),  # 大小写/query/fragment/默认端口/尾斜杠
    ("https://T:443/api/", "https://t/api"),                  # 显式 443 也应去掉
    ("http://t:8080/api/", "http://t:8080/api"),              # 非默认端口保留
    ("http://t", "http://t"),
    ("http://t/", "http://t"),
    ("http://t/a?x=1&y=2", "http://t/a"),
    ("/api/x", ""),            # 无 scheme/host -> 不可归一
    ("not-a-url", ""),
    ("", ""),
    (None, ""),
    ("http://t:abc/x", ""),    # 端口非法 -> 不可归一（不得抛异常）
])
def test_normalize_endpoint_target(raw, expected):
    assert m._normalize_endpoint_target(raw) == expected


@pytest.mark.asyncio
async def test_cross_source_same_endpoint_enqueued_once(caplog):
    """同一 URL 同时在 js_endpoints 与 crawled_endpoints -> 只入队一次，保留更宽的 bundle。

    爬虫侧参数为空时，参数须由 JS 侧推得的参数名补全（不能因去重丢参数）。
    """
    caplog.set_level(logging.INFO)
    brief = _brief_with_sources(
        ["http://t/api/user?uid=7"],
        [{"url": "http://t/api/user", "params": []}],
    )
    s, _ = await _run(brief)
    same = _tasks_norm(_queued_tasks(s), "http://t/api/user")
    assert len(same) == 1, [
        (t.task_data.get("type"), t.task_data.get("source"), t.task_data.get("param"))
        for t in same
    ]
    td = same[0].task_data
    assert td["type"] == "engine_bundle"   # 保留爬虫端点级 bundle，而非 JS 窄 api_check
    assert td["source"] == "crawl"
    assert td["param"] == "uid"            # JS 侧参数被并入，未丢失
    assert any("跨来源去重" in r.getMessage() for r in caplog.records)  # 留痕可人工核验


@pytest.mark.asyncio
async def test_cross_source_dedup_uses_normalized_key():
    """去重按归一化键：显式默认端口 / 尾斜杠 / query 差异不得造成重复扫描。"""
    brief = _brief_with_sources(
        ["http://t:80/Api/User?uid=7"],
        [{"url": "http://t/Api/User/?x=1", "params": ["uid"]}],
    )
    s, _ = await _run(brief)
    same = _tasks_norm(_queued_tasks(s), "http://t/Api/User")
    assert len(same) == 1
    assert same[0].task_data["type"] == "engine_bundle"


@pytest.mark.asyncio
async def test_js_only_endpoint_still_enqueued():
    """只有 JS 侧存在的端点不得被过度去重（必须仍发 api_check）。"""
    brief = _brief_with_sources(
        ["http://t/api/only?uid=1"],
        [{"url": "http://t/other", "params": ["q"]}],
    )
    s, _ = await _run(brief)
    js_only = _tasks_norm(_queued_tasks(s), "http://t/api/only")
    assert len(js_only) == 1
    assert js_only[0].task_data["type"] == "api_check"
    assert js_only[0].task_data["param"] == "uid"


@pytest.mark.asyncio
async def test_crawl_side_no_task_does_not_suppress_js_task():
    """爬虫侧同 target 未产出任何任务（参数全为凭据类被跳过）时，JS 任务必须保留。"""
    brief = _brief_with_sources(
        ["http://t/api/orders?uid=1"],
        [{"url": "http://t/api/orders", "params": ["api_key"]}],
    )
    s, _ = await _run(brief)
    tasks = _tasks_norm(_queued_tasks(s), "http://t/api/orders")
    assert [t.task_data.get("type") for t in tasks] == ["api_check"]
    assert tasks[0].task_data["param"] == "uid"


# ============================================================
# 参数名卫生闸门（2026-09-22）
# ============================================================
# 实战：一轮队列里 41/168（约 1/4）的任务参数是 `<%- year %>` 这类 JS 模板片段或
# `amp;flowEntry` 这类 HTML 实体残留（页面/JS 里的 URL 文本被当真实请求参数），
# 每个都要跑满 90s 超时 ⇒ 白烧且必然误报。闸门统一收口在
# `core.utils.normalize_param_name`（返回可直接使用的名字，不合法返回 ""）。
@pytest.mark.parametrize("raw,want", [
    ("id", "id"), ("user_id", "user_id"), ("api_key", "api_key"), ("a", "a"),
    ("amp;flowEntry", "flowEntry"),        # HTML 实体残留 → 修复后使用
    ("amp;o2v", "o2v"),
    ("<%- year %>", ""),                   # EJS 模板片段
    ("{{name}}", ""), ("${x}", ""),        # Handlebars / JS 模板
    ("", ""), ("1abc", ""), ("a b", ""), (";,", ""),
])
def test_normalize_param_name(raw, want):
    from vulnclaw.core.utils import normalize_param_name

    assert normalize_param_name(raw) == want


def test_param_candidates_for_host_filters_other_targets():
    """参数池是全局共享文件 ⇒ 必须按目标域过滤，否则会把其它目标/本地靶场的历史候选回灌进来。

    实测（2026-09-22 一轮）：池里 900 条来自 acunetix / vulnweb / audible / 127.0.0.1:8090
    / pornworld 等多个历史目标，却全被回灌进 pornbox 这一轮 ⇒ 垃圾参数（`q`×38、`31d`、`6d`）
    + 同一参数被反复执行 20~68 次，队列虚高且几乎全是无效请求。
    """
    from vulnclaw.modules.recon import param_candidates_for_host

    pool = [
        {"url": "https://www.pornbox.com/a?id=1", "param": "id", "signal": "reflected"},
        {"url": "https://www.pornbox.com/b?id=2", "param": "uid", "signal": "reflected"},
        {"url": LAB_BASE + "/xss?s=hello", "param": "q", "signal": "reflected"},
        {"url": "https://www.acunetix.com/x?q=1", "param": "q", "signal": "reflected"},
        {"url": "https://rest.vulnweb.com:80/y?q=1", "param": "31d", "signal": "reflected"},
    ]
    kept = param_candidates_for_host(pool, "https://www.pornbox.com/")
    assert len(kept) == 2, kept
    assert all("pornbox.com" in str(c.get("url")) for c in kept), kept

    # 本地靶场自身扫描时仍能拿到自己的候选（不过度过滤）
    lab = param_candidates_for_host(pool, LAB_BASE + "/xss?s=hello")
    assert len(lab) == 1 and "127.0.0.1" in str(lab[0]["url"]), lab

    # 取不到目标域名时 fail-open（保持旧行为）
    assert len(param_candidates_for_host(pool, "")) == len(pool)


def test_params_from_endpoint_query_drops_template_and_fixes_entities():
    """端点 query 派生参数：模板片段丢弃、`amp;x` 修复为 `x`。"""
    got = m._params_from_endpoint_query(
        "http://t/p?a=1&amp;flowEntry=x&tpl=<%- year %>&id=7")
    assert "flowEntry" in got, got
    assert not any("<" in g or "amp;" in g for g in got), got
    assert "id" in got


@pytest.mark.asyncio
async def test_all_params_gate_drops_template_and_fixes_entities():
    """参数来源（url_params / forms）必须过同一道闸门。

    前两处闸门分别落在 `_params_from_endpoint_query` 与 `phases_recon.backfill_param_mining`，
    而 `all_params` 是参数级主循环的直接来源却一直没过闸门 ⇒ 实测队列里仍有约 19%
    的参数是 `<%- id %>` / `amp;xxx`，每个烧满 90s 超时且必然误报。
    """
    brief = _brief_with_mining([])
    brief["url_params"] = ["<%- id %>", "amp;flowEntry", "id", "id"]
    brief["forms"] = ["{{name}}"]
    s, _ = await _run(brief)
    params = {str(t.task_data.get("param") or "") for t in _queued_tasks(s)}
    bad = [p for p in params if p and ("<" in p or "{" in p or "$" in p or "amp;" in p)]
    assert not bad, params                 # 模板片段与实体残留不得进入任务
    assert "flowEntry" in params, params   # 实体残留按修复后的名字使用
    assert "id" in params, params          # 合法参数与去重后保留项不受影响


@pytest.mark.asyncio
async def test_param_mining_consumer_gate_drops_template_params():
    """第四个漏点（消费侧）：参数池是**持久全局文件**，回灌侧闸门只过滤新写入，
    池内历史垃圾条目会经 brief.param_mining 复活进队列 —— 消费侧必须再过同一道闸。
    （实证：修复 all_params 闸门后 attack 队列仍有 `<%- year %>`，且 🧹 日志未触发
    ⇒ 垃圾不走 all_params 路径。）"""
    brief = _brief_with_mining([
        {"url": "http://t/a", "param": "<%- year %>", "signal": "status_diff", "base_len": 100},
        {"url": "http://t/b", "param": "amp;flowEntry", "signal": "reflected", "base_len": 120},
        {"url": "http://t/c", "param": "good_p", "signal": "reflected", "base_len": 130},
    ])
    s, pm = await _run(brief)
    params = {t.task_data.get("param") for t in pm}
    assert params == {"flowEntry", "good_p"}, params


@pytest.mark.asyncio
async def test_crawl_side_params_gate_drops_template_names():
    """第五个漏点：端点池 dict 的 params 名单直接进 source=crawl 任务 ——
    merge_endpoints 只挡模板 URL、不清洗 params 名单 ⇒ 池内历史垃圾参数名复活。"""
    brief = _brief_with_mining([])
    brief["crawled_endpoints"] = [
        {"url": "http://t/x", "params": ["<%- year %>", "amp;o2v", "ok_param"]},
    ]
    s, _ = await _run(brief)
    crawl_tasks = [t for t in _queued_tasks(s) if t.task_data.get("source") == "crawl"]
    params = {t.task_data.get("param") for t in crawl_tasks}
    assert params == {"o2v", "ok_param"}, params

def test_is_framework_state_param_is_exact_and_case_insensitive():
    """State-token detection must be exact (not substring) and case-insensitive."""
    assert m._is_framework_state_param("__VIEWSTATE") is True
    assert m._is_framework_state_param("__eventvalidation") is True
    assert m._is_framework_state_param("__RequestVerificationToken") is True
    assert m._is_framework_state_param("eventTarget") is True
    assert m._is_framework_state_param("") is False
    assert m._is_framework_state_param("viewstate_hint") is False
    assert m._is_framework_state_param("id") is False


@pytest.mark.asyncio
async def test_all_params_gate_drops_framework_state_tokens():
    """Hidden WebForms fields must never reach the generic injection queue."""
    brief = _brief_with_mining([])
    brief["url_params"] = ["__VIEWSTATE", "__EVENTVALIDATION", "id", "q"]
    brief["forms"] = ["__VIEWSTATEGENERATOR"]
    s, _ = await _run(brief)
    params = {str(t.task_data.get("param") or "") for t in _queued_tasks(s)}
    assert not any(p.lower().startswith("__") for p in params), params
    assert "id" in params, params
    assert "q" in params, params


@pytest.mark.asyncio
async def test_all_state_token_pool_falls_back_to_defaults():
    """An all-hidden-field pool must fall back to sane probes, not dispatch none."""
    brief = _brief_with_mining([])
    brief["url_params"] = ["__VIEWSTATE", "__EVENTVALIDATION", "__VIEWSTATEGENERATOR"]
    s, _ = await _run(brief)
    params = {str(t.task_data.get("param") or "") for t in _queued_tasks(s)}
    assert not any(p.lower().startswith("__") for p in params), params
    assert "id" in params, params
    assert "page" in params, params


@pytest.mark.asyncio
async def test_param_mining_consumer_gate_drops_framework_state_tokens():
    """Persisted state tokens revived via brief.param_mining must be dropped."""
    brief = _brief_with_mining([
        {"url": "http://t/a", "param": "__VIEWSTATE", "signal": "reflected", "base_len": 100},
        {"url": "http://t/b", "param": "__EVENTVALIDATION", "signal": "reflected", "base_len": 100},
        {"url": "http://t/c", "param": "good_p", "signal": "reflected", "base_len": 130},
    ])
    s, pm = await _run(brief)
    params = {t.task_data.get("param") for t in pm}
    assert params == {"good_p"}, params


@pytest.mark.asyncio
async def test_crawl_side_gate_drops_framework_state_tokens():
    """Endpoint param lists are a fifth revival path and must use the same gate."""
    brief = _brief_with_mining([])
    brief["crawled_endpoints"] = [
        {"url": "http://t/x", "params": ["__VIEWSTATE", "__EVENTTARGET", "ok_param"]},
    ]
    s, _ = await _run(brief)
    crawl_tasks = [t for t in _queued_tasks(s) if t.task_data.get("source") == "crawl"]
    params = {t.task_data.get("param") for t in crawl_tasks}
    assert params == {"ok_param"}, params


@pytest.mark.asyncio
async def test_framework_state_gate_is_not_vacuous(monkeypatch):
    """Disabling the predicate must make __VIEWSTATE reappear in the queue."""
    monkeypatch.setattr(m, "_is_framework_state_param", lambda _p: False)
    brief = _brief_with_mining([
        {"url": "http://t/a", "param": "__VIEWSTATE", "signal": "reflected", "base_len": 100},
    ])
    s, pm = await _run(brief)
    params = {t.task_data.get("param") for t in pm}
    assert "__VIEWSTATE" in params, params