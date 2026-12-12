# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""覆盖兜底 + 上传降噪 单元测试。

背景（实测数据，2026-09-11）：
  - coverage.json 显示 8766 靶机 81 个引擎只有 14 个 ran、67 个 never_ran，
    根因是引擎按「参数数 × (top3 + 轮换)」分配，参数少时尾部引擎永远轮不到。
  - 最新 8090 全量报告 326 条 vulnerabilities 中约 243 条（75%）是文件上传
    "可访问/可执行" 逐类型条目，把真实高危淹没。

本文件锁定两处修复：
  1. _generate_tasks 末尾为未覆盖引擎补 coverage_fallback 任务；
  2. FileUploadEngine._collapse_access_findings 按上传点聚合上传类条目。
"""
import pytest

from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
from vulnclaw.ai.orchestration.phases import phases_taskgen as m
from vulnclaw.engines.input_engines import FileUploadEngine


class _StubFilter:
    def should_skip(self, *args, **kwargs):
        return (False, "")


class _FakeSelf:
    """最小 orchestrator 替身（与 test_param_mining_taskgen 同构）。"""

    def __init__(self, brief, engines=None):
        self._recon_brief = brief
        self.target = "http://t/"
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0
        # orchestrator 侧 self.engines / self.engine_map = _load_engines()，
        # 缺省为空 → 兜底池退化成"只有 engine_priority 60 个引擎"。
        self.engines = engines or {}

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        """测试桩：`4ddb157` 起 `_generate_tasks` 会调用 AI 战术预判（真实现会调 LLM）。

        本测试只关心兜底/轮换逻辑，与 AI 预判无关 → 桩成 no-op
        （不发真实 LLM 请求、不改 engine_priority）。
        """
        return None


def _brief(url_params):
    return {
        "status": 200,
        "tech_stack": [],
        "url_params": list(url_params),
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        "crawled_endpoints": [],
        "intel": {},
        "param_mining": [],
    }


def _engines_of(task_data):
    if task_data.get("engines"):
        return list(task_data["engines"])
    return [task_data["engine"]] if task_data.get("engine") else []


@pytest.mark.asyncio
async def test_single_param_generates_coverage_fallback_for_tail_engines(monkeypatch):
    """参数只有 1 个时 top3+轮换覆盖不完引擎池，兜底任务必须补齐剩余引擎。"""
    # 本例验证"全量补齐"能力，故显式放开限流（默认 20 见下一条测试）
    monkeypatch.setattr(m.settings, "coverage_fallback_max", 0, raising=False)
    s = _FakeSelf(_brief(["id"]))
    await m._generate_tasks(s)

    tasks = [t.task_data for t in s.task_queue._pending_tasks.values()]
    normal, fallback = set(), set()
    for td in tasks:
        bucket = fallback if td.get("coverage_fallback") else normal
        bucket.update(_engines_of(td))

    assert fallback, "未生成覆盖兜底任务：尾部引擎将永远 never_ran（8766 实测 67/81）"
    # 单参数自身只能覆盖个位数引擎，兜底后应覆盖到引擎池主体
    assert len(normal | fallback) >= 40, (
        f"兜底后覆盖引擎仅 {len(normal | fallback)} 个，缺口未补齐"
    )
    # 兜底按块切分，同一引擎不应出现在两个兜底任务里（重复执行是纯浪费）
    seen, dup = set(), set()
    for td in tasks:
        if not td.get("coverage_fallback"):
            continue
        for e in _engines_of(td):
            if e in seen:
                dup.add(e)
            seen.add(e)
    assert not dup, f"兜底任务间引擎重复: {sorted(dup)}"


@pytest.mark.asyncio
async def test_fallback_task_marks_flag_and_outranks_param_tasks():
    """兜底任务必须打标 coverage_fallback，且优先级**高于**参数级任务。

    2026-10-21：旧断言是 ``t.priority <= 8`` —— 它锁死的正是缺陷本身。
    SmartTaskQueue.PrioritizedTask.__lt__ 是「数值大者先出队」
    (``return self.priority > other.priority``)，把兜底压在 8 以下就意味着
    参数级/目标级任务之后才轮到它；R13 实测 85~114 个任务里兜底恒排队尾，
    21 个引擎 ran=0。现在兜底必须 >= _COVERAGE_FALLBACK_PRIORITY(11)，
    严格高于参数级最高档 10。
    """
    s = _FakeSelf(_brief(["id"]))
    await m._generate_tasks(s)

    tasks = [t for t in s.task_queue._pending_tasks.values()]
    fb = [t for t in tasks if t.task_data.get("coverage_fallback")]
    assert fb, "缺少 coverage_fallback 任务"
    assert all(t.task_data["type"] in ("engine_bundle", "engine_check") for t in fb)
    param_level = [t.priority for t in tasks if not t.task_data.get("coverage_fallback")]
    assert param_level, "对照组（非兜底任务）为空，比较失去意义"
    assert all(t.priority >= m._COVERAGE_FALLBACK_PRIORITY for t in fb), (
        f"兜底任务优先级必须 >= {m._COVERAGE_FALLBACK_PRIORITY}，"
        f"实际 {sorted({t.priority for t in fb})}"
    )
    # 真正让兜底饿死的是「参数级 7~10 + global_scan 抽奖 6」这一族：
    # 它们数量最多，能把兜底挤出 ~27 次派发预算。GT-direct（_GLOBAL_ENGINE_PRIORITY_DIRECT_GT）
    # 是刻意更高的独立档（js_library_cve / info_leak 等直接全局引擎），排在兜底之上是设计意图，
    # 不属于 starvation family。
    starvation = [p for p in param_level if p <= 10]
    assert starvation, "对照组缺少 starvation family(<=10) 任务"
    ceiling = max(starvation)
    assert all(t.priority > ceiling for t in fb), (
        f"兜底必须严格高于 starvation family 最高档 {ceiling}，否则又饿死队尾"
    )


@pytest.mark.asyncio
async def test_fallback_respects_default_and_explicit_cap(monkeypatch):
    """兜底默认上限 = 40，显式调小后严格生效——防小目标请求量翻倍。

    2026-10-21：默认从 20 抬到 40。20 是缺陷的一部分——池外引擎
    （p~w 尾部 9 个）在字母序里位于第 57~88 位，cap=20/40 的
    旧字母序覆盖面都是 0/9；抬到 40 并配裁剪顺序修正后才全覆盖。
    """
    assert m.settings.coverage_fallback_max == 40, (
        f"兜底默认上限应为 40，实际 {m.settings.coverage_fallback_max}"
    )
    monkeypatch.setattr(m.settings, "coverage_fallback_max", 5, raising=False)
    s = _FakeSelf(_brief(["id"]))
    await m._generate_tasks(s)

    tasks = [t.task_data for t in s.task_queue._pending_tasks.values()]
    fb_engines = [e for td in tasks if td.get("coverage_fallback") for e in _engines_of(td)]
    assert fb_engines, "限流后仍应补齐少量最缺的引擎"
    assert len(fb_engines) <= 5, f"限流失效：兜底补了 {len(fb_engines)} 个引擎（上限 5）"


@pytest.mark.asyncio
async def test_fallback_covers_engines_outside_priority_pool(monkeypatch):
    """池外引擎（不在 engine_priority 内）也必须被兜底覆盖。

    实测 8090 目标 66 个 never_ran 主要来自 idor_dual_session / metamorphic /
    sequence_chain 这类不进参数级轮换的引擎，只补 engine_priority 压根降不下来。
    """
    monkeypatch.setattr(m.settings, "coverage_fallback_max", 0, raising=False)
    s = _FakeSelf(_brief(["id"]))

    class _Engine:
        name = "idor_dual_session"

    s.engines = {"idor_dual_session": _Engine()}   # 模拟 orchestrator 全量引擎注册
    await m._generate_tasks(s)

    tasks = [t.task_data for t in s.task_queue._pending_tasks.values()]
    fb = [e for td in tasks if td.get("coverage_fallback") for e in _engines_of(td)]
    assert "idor_dual_session" in fb, "池外引擎未被兜底覆盖，never_ran 降不下来"


# 9 个「只有 global_scan 一条出队路径」的池外引擎：旧字母序裁剪把它们切在第 57~88 位，
# cap=20 与 cap=40 都覆盖不到，是 21 个 ran=0 的主要成分。
_POOL_ONLY_ENGINES = (
    "password_reset",
    "phishing_domain",
    "request_smuggling",
    "sequence_chain",
    "solr_exposure",
    "stored_tracker",
    "subdomain_takeover",
    "tls_security",
    # 2026-12-11 R10.10：weak_credential 移出池外清单——它早已登记
    # PRIORITY_P1（engine_priority 轮转池内），池外提前排序对它不再适用。
)


async def _drain(s):
    """按 SmartTaskQueue 真实出队顺序抽干任务，返回 [(priority, task_data), ...]。"""
    order = []
    while True:
        item = await s.task_queue.get_next_full()
        if item is None:
            break
        order.append(item[1])
    return order


def _taskgen_engine_priority_keys():
    """AST 抽取 `_generate_tasks` 内建的 engine_priority 键集。

    这是真实的参数级轮转池（:1419-1429 的局部字面量）。兜底裁剪顺序的正确性
    完全取决于「谁在池内、谁在池外」，所以必须读真池子而不是手抄一份。
    """
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(m))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name != "_generate_tasks":
            continue
        for stmt in node.body:
            if not (isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict)):
                continue
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "engine_priority":
                    return {
                        k.value
                        for k in stmt.value.keys
                        if isinstance(k, ast.Constant) and isinstance(k.value, str)
                    }
    return set()


@pytest.mark.asyncio
async def test_fallback_bundles_outrank_lottery_family_in_real_drain():
    """端到端：兜底任务必须在 R13 预算内被真正出队，而不是永远排在队尾。

    这是缺陷的直接证据。SmartTaskQueue.PrioritizedTask.__lt__ 是
    ``self.priority > other.priority``（**数值大者先出队**），所以
    参数级 7~10 / CVE 10 / global_scan 6 全部压在兜底前面；
    _prioritize 把兜底压成 3 时它连 global_scan(6) 都排不过，
    85~114 个任务里恒排队尾 = 从不执行。
    这里用真实引擎表跑一遍 taskgen，按真实顺序抽干队列断言。
    """
    from vulnclaw.core.scanner import _load_engines

    engines, _ = _load_engines()
    assert engines, "真实引擎表为空，测试失去意义"
    monkey_max = m.settings.coverage_fallback_max
    try:
        m.settings.coverage_fallback_max = 40
        s = _FakeSelf(_brief(["id"]), engines=engines)
        await m._generate_tasks(s)
        order = await _drain(s)
    finally:
        m.settings.coverage_fallback_max = monkey_max

    fb_i = [i for i, td in enumerate(order) if td.get("coverage_fallback")]
    assert fb_i, "兜底任务一个都没生成"
    # 对照组：global_scan 抽奖族（优先级 6）——缺陷期里兜底输给它
    low_i = [i for i, td in enumerate(order)
             if not td.get("coverage_fallback") and int(td.get("priority", 99)) <= 6]
    assert low_i, "对照组 global_scan 为空，比较失去意义"
    assert max(fb_i) < min(low_i), (
        f"兜底任务仍排在 global_scan 之后：fallback 位置 {fb_i}，"
        f"global_scan(prio<=6) 位置 {low_i[:1]}"
    )
    # R13 每轮大约 27 次出队机会，兜底必须全在里面
    assert max(fb_i) < 27, f"超出实际派发预算，末尾 {len(fb_i)} 个兜底仍不会被派出: {fb_i}"


@pytest.mark.asyncio
async def test_fallback_crop_covers_pool_only_engines():
    """裁剪顺序修正：cap=40 必须覆盖 p~w 尾部的 9 个池外引擎。

    旧实现是 ``sorted(_pool)[:_fb_max]``（纯字母序），这 9 个引擎在第 57~88 位，
    cap=20 与 cap=40 **都覆盖 0/9**；修正后的 key 把「不在 engine_priority 里」
    的池外引擎排到最前，cap=40 全覆盖。assert 同时钉死裁剪 key 本身，
    以防回归成纯字母序。
    """
    from vulnclaw.core.scanner import _load_engines

    engines, _ = _load_engines()
    monkey_max = m.settings.coverage_fallback_max
    try:
        m.settings.coverage_fallback_max = 40
        s = _FakeSelf(_brief(["id"]), engines=engines)
        await m._generate_tasks(s)
        tasks = [t.task_data for t in s.task_queue._pending_tasks.values()]
    finally:
        m.settings.coverage_fallback_max = monkey_max

    fb_engines = {e for td in tasks if td.get("coverage_fallback") for e in _engines_of(td)}
    missing = [e for e in _POOL_ONLY_ENGINES if e not in fb_engines]
    assert not missing, f"以下池外引擎仍未被兜底覆盖（裁剪顺序或上限问题）: {missing}"

    # 直接钉裁剪 key：不在参数轮转池里的引擎必须排在池内引擎之前。
    # engine_priority 是 `_generate_tasks` 内的局部字面量，import 不到；
    # 用 AST 从源码取键集，池子变了测试自动跟随，不会钉死一份会腐烂的硬编码副本。
    prio = _taskgen_engine_priority_keys()
    assert prio, "AST 未取到 _generate_tasks 内的 engine_priority 键集"
    pool = m._coverage_fallback_pool(prio, engines)
    ordered = sorted(pool, key=lambda e: (0 if e not in prio else 1, e))
    head = ordered[:40]
    gap = [e for e in _POOL_ONLY_ENGINES if e not in head]
    assert not gap, f"裁剪顺序修正未把池外引擎提前: {gap}"


def test_upload_access_findings_collapsed_into_one():
    """同一上传点的多条『可访问/可执行(类型)』必须聚合为 1 条，且不吞掉主漏洞条目。"""
    eng = FileUploadEngine()
    base = {
        "url": "http://t/upload",
        "parameter": "file",
        "severity": "Info",
        "evidence": "上传后访问返回 200",
    }
    items = []
    for d in ("PHP文件", "PHTML文件", "ASP文件", "SVG XSS"):
        items.append(dict(base, type=f"文件上传-可访问/可执行({d})", file_type=d))
    # 同类型重复命中（不同绕过路径）应去重，且最高危级要被保留
    items.append(dict(base, type="文件上传-可访问/可执行(PHP文件)",
                      file_type="PHP文件", severity="Critical"))
    items.append(dict(base, type="文件上传漏洞(PHP文件)", severity="High"))

    out = eng._collapse_access_findings(items)

    types = [f["type"] for f in out]
    assert types.count("文件上传-可访问/可执行") == 1, "同上传点未聚合"
    assert "文件上传漏洞(PHP文件)" in types, "主漏洞条目被误合并"

    merged = next(f for f in out if f["type"] == "文件上传-可访问/可执行")
    assert merged["severity"] == "Critical", "聚合后未保留最高危级"
    assert merged["bypass_count"] == 4
    assert set(merged["bypass_types"]) == {"PHP文件", "PHTML文件", "ASP文件", "SVG XSS"}
    assert "4 种绕过方式" in merged["evidence"]


def test_upload_collapse_keeps_distinct_upload_points():
    """不同上传点各自聚合，不跨点合并（否则会丢掉第二个漏洞点）。"""
    eng = FileUploadEngine()
    items = [
        {"url": "http://t/a", "parameter": "file", "severity": "High",
         "type": "文件上传-可访问/可执行(PHP文件)", "file_type": "PHP文件", "evidence": "e"},
        {"url": "http://t/a", "parameter": "file", "severity": "High",
         "type": "文件上传-可访问/可执行(JSP文件)", "file_type": "JSP文件", "evidence": "e"},
        {"url": "http://t/b", "parameter": "file", "severity": "High",
         "type": "文件上传-可访问/可执行(PHP文件)", "file_type": "PHP文件", "evidence": "e"},
        {"url": "http://t/b", "parameter": "file", "severity": "High",
         "type": "文件上传-可访问/可执行(ASP文件)", "file_type": "ASP文件", "evidence": "e"},
    ]
    out = eng._collapse_access_findings(items)
    collapsed = [f for f in out if f["type"] == "文件上传-可访问/可执行"]
    assert len(collapsed) == 2, "不同上传点应各自聚合为 1 条"
    assert {f["url"] for f in collapsed} == {"http://t/a", "http://t/b"}
    assert all(f["bypass_count"] == 2 for f in collapsed)
