"""端点消费链回归：.js / 依赖清单端点从池到引擎的"最后一公里"（2026-10-20 取证修复）。

取证结论（本文件锁死的就是这两条实测缺口）：

  A. src/vulnclaw/ai/orchestration/phases/phases_taskgen.py 的 crawled 主循环原先是
     `for _item in cap(_crawled, settings.max_crawl_endpoints)` + 循环内
     `if not _ep_url or _is_static_resource_url(_ep_url): continue`
     —— **cap 先截断、过滤后发生**。静态资源（.js/图片/css）自己产不出任何
     任务，却白占 60 个预算名额，把后面真正可注入的端点整段挤到 cap 之外。
     实测 161 条端点池：前 60 名里 14 条是 .js（13 条是已知组件库 GT），
     池外还有 32 条既非静态也非清单的隐藏页被纯挤掉。
     修复：预算在**剔除静态资源之后**再截断（`_crawled_budget`）。

  B. src/vulnclaw/engines/logic_leak_engines_2.py::JsLibraryCveEngine.scan
     原先是**先到先得的顺序截断**（遇到第 50 条 .js 就 break），而端点池顺序
     = 各来源到达顺序，recon well-known 主动探测命中的带版本组件库排在后面。
     实测 83 条 .js 里纯顺序前 50 只覆盖 19 条已知组件库 GT 中的 12 条，
     被挤掉的 vue / angular / underscore / serialize-javascript / chart /
     knockout / pdf 共 7 条**恰好都在 vulnspec 权威签名表里，引擎本就能检出**。
     修复：先全量收集去重，再按"basename 能否被签名表/版本号认出"排序后截断
     （`_prioritize_js_candidates`，同 tier 稳定保序）。

两条修复都只动"谁进预算/谁进上限"，不动任何任务类型或 finding 语义，
因此是抬 recall 而不是让测试变绿。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import pytest

from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
from vulnclaw.ai.orchestration.phases import bind_phase_methods
from vulnclaw.ai.orchestration.phases import phases_taskgen as tg
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
from vulnclaw.engines.logic_leak_engines_2 import JsLibraryCveEngine

import vulnclaw.engines.logic_leak_engines_2 as mod

_BASE = LAB_BASE + ""


class _StubFilter:
    def should_skip(self, *a, **k):  # noqa: ANN002, ANN003, ANN201 - 测试桩
        return (False, "")


def _fake_get_factory(seen):
    async def _get(url, **kwargs):  # noqa: ANN001, ANN003, ANN201 - 只需兼容调用形状
        seen.append(url)
        return (200, "", {})

    return _get


async def _run_taskgen(monkeypatch, crawled, crawl_budget=0):
    # 本机 settings.max_crawl_endpoints 的生效值是 0（settings.py:796 Field(0) +
    # 只有 scan_profile=="safe" 才在 :1038 改写成 60），而 cap(limit<=0) 表示
    # **不限制** ⇒ 不自己钉住预算的话，修复前后都看得见全部端点，测不出缺口。
    from vulnclaw.config.settings import settings as _settings
    monkeypatch.setattr(_settings, "max_crawl_endpoints", crawl_budget, raising=False)

    orch = object.__new__(V100Orchestrator)
    orch.target = _BASE + "/"
    orch._recon_brief = {
        "status": 200,
        "tech_stack": ["PHP"],
        "url_params": [],
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        "crawled_endpoints": crawled,
        "intel": {},
    }
    orch.task_queue = SmartTaskQueue()
    orch.local_filter = _StubFilter()
    orch.batch_processor = None
    orch._a32_skipped = 0
    orch._rotation_offset = 0
    orch.session = None
    orch._ai_skipped_engines = []
    bind_phase_methods(orch)

    def _no_llm(*_a, **_k):
        raise RuntimeError("offline test: no LLM")

    for modpath in ("vulnclaw.ai.core.get_llm_client",):
        try:
            monkeypatch.setattr(modpath, _no_llm, raising=False)
        except Exception:  # noqa: BLE001, S110 - 桩替换失败不应中断测试
            pass

    await tg._generate_tasks(orch)
    # 队列里放的是 PrioritizedTask，真正的任务字典在 .task_data
    return [t.task_data for t in orch.task_queue._pending_tasks.values()]


@pytest.mark.asyncio
async def test_static_resources_do_not_consume_crawl_budget(monkeypatch):
    """缺口 A：.js 静态资源不得白占 crawled 预算名额，把可注入端点挤到 cap 外。

    构造一个与实测池同构的场景：前 40 条全是 .js（静态，对任何引擎都不产
    任务），后面跟 70 条依赖清单。预算显式钉成 60（= safe 档实际值）：修复前
    cap(60) 只看得到前 60 条（40 js + 20 清单）；修复后 60 个名额全给清单。
    """
    crawled = [{"url": _BASE + "/static/lib%d-%d.1.0.js" % (i, i), "params": []}
               for i in range(40)]
    crawled += [{"url": _BASE + "/svc/m%d/package.json" % i, "params": []}
                for i in range(70)]

    tasks = await _run_taskgen(monkeypatch, crawled, crawl_budget=60)
    man = {t.get("target") for t in tasks if t.get("engine") == "dependency_manifest"}

    assert len(man) >= 60, (
        "60 个 crawled 预算名额里有 %d 条被静态资源白占（实测端点池 161 条时前 60 名"
        "含 14 条 .js，其中 13 条是已知组件库 GT）；修复后清单类端点应拿满名额，实际只 %d 条"
        % (40, len(man)))


@pytest.mark.asyncio
async def test_js_endpoints_reach_js_library_cve_engine(monkeypatch):
    """缺口 B：池尾的带版本组件库必须挤进 js_library_cve 的 50 个请求上限。"""
    seen = []
    monkeypatch.setattr(mod, "async_get", _fake_get_factory(seen))

    # 60 条"看起来不像库"的通用 bundle 在前；19 条已知组件库 GT（带版本号）在池尾。
    generic = [_BASE + "/static/vendor-bundle-%d.js" % i for i in range(60)]
    gt = [
        "/static/jquery-1.7.1.js", "/static/jquery-3.4.1.min.js",
        "/static/bootstrap-3.3.7.min.js", "/static/bootstrap-4.3.0.min.js",
        "/static/lodash-3.10.1.min.js", "/static/moment-2.18.1.min.js",
        "/static/jquery-ui-1.12.1.min.js", "/static/axios-0.21.1.min.js",
        "/static/handlebars-4.7.6.min.js", "/static/react-16.4.0.min.js",
        "/static/underscore-1.13.0.min.js", "/static/serialize-javascript-3.0.0.js",
        "/static/vue-2.7.15.min.js", "/static/angular-1.7.9.min.js",
        "/static/chart-2.9.3.min.js", "/static/knockout-3.4.0.js",
        "/static/pdf-2.16.105.min.js", "/static/dompurify-2.0.16.min.js",
        "/static/marked-4.0.9.min.js",
    ]
    eps = generic + [_BASE + p for p in gt]

    await JsLibraryCveEngine().scan(_BASE + "/", session=None, endpoints=eps)

    hit = {u.rsplit("/", 1)[-1] for u in seen}
    missing = [p.rsplit("/", 1)[-1] for p in gt if p.rsplit("/", 1)[-1] not in hit]
    assert not missing, (
        "50 个请求上限按池到达顺序截断，把 %d/19 条已知组件库整段挤掉（%s）"
        "—— 它们都在 vulnspec 签名表里，本可检出" % (len(missing), missing))
    assert len(seen) <= 50, "上限语义不得被放宽（实测只请求 %d 条）" % len(seen)


def test_prioritize_keeps_stable_order_within_tier():
    """同 tier 必须保持入参顺序（否则会打乱既有去重/顺序语义）。"""
    cand = [_BASE + "/static/a-1.0.0.js", _BASE + "/static/plain.js",
            _BASE + "/static/b-2.0.0.js", _BASE + "/static/plain2.js"]
    out = JsLibraryCveEngine._prioritize_js_candidates(cand, sigs=[])
    assert out[:2] == [cand[0], cand[2]], "带版本号的必须前置：%r" % (out,)
    assert out[2:] == [cand[1], cand[3]], "同 tier 需保持原序：%r" % (out,)
    assert sorted(out) == sorted(cand), "排序不得丢候选"
    assert JsLibraryCveEngine._prioritize_js_candidates([], sigs=[]) == []
    assert JsLibraryCveEngine._prioritize_js_candidates([cand[0]], sigs=[]) == [cand[0]]
