# ============================================================
# 2026-10-19：参数级 hint 定向补派守卫测试（P0-RECALL 修复）
# ============================================================
# 背景：参数级派发 top-3 硬截断导致 ssti/ssrf/xxe/cors 等专项引擎排不进前 3
# 就永远不派（72 端点 GT 对账 RECALL 6.9%）。hint 补派绕过 top-3：
#   - /ssti 端点参数任务必含 ssti 引擎；
#   - 无 hint 端点不得多派（对比开关关=旧行为）；
#   - 开关关闭回退旧行为；
#   - 预算 hint_extra_engines_per_param 生效。
# 变异验证：摘掉补派分支（hint_directed_dispatch 强制 False）⇒ 用例①必红。
# ============================================================
import asyncio

import pytest

import vulnclaw.ai.orchestration.phases.phases_taskgen as phases_taskgen


class _StubQueue:
    def __init__(self):
        self.tasks = []

    async def add_task(self, task, priority=5):
        self.tasks.append(task)


class _StubLocalFilter:
    def should_skip(self, *a, **k):
        return False, ""


class _StubOrch:
    def __init__(self, crawled_endpoints):
        self.target = "http://t/"
        self._recon_brief = {
            "tech_stack": [],
            "url_params": ["name"],
            "forms": [],
            "apis": [],
            "js_endpoints": [],
            "crawled_endpoints": crawled_endpoints,
            "open_ports": [],
            "subdomains": [],
        }
        self.task_queue = _StubQueue()
        self.local_filter = _StubLocalFilter()
        self.batch_processor = None
        self._rotation_offset = 0
        self._a32_skipped = 0

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, engine_priority):
        return None


def _bundle_for(orch, param):
    for t in orch.task_queue.tasks:
        if t.get("type") == "engine_bundle" and t.get("param") == param:
            return t
    return None


@pytest.fixture()
def _hint_env(monkeypatch):
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "incremental_scan", False)
    monkeypatch.setattr(settings, "hint_directed_dispatch", True)
    monkeypatch.setattr(settings, "hint_extra_engines_per_param", 2)
    # 摘账本飞轮缓存，避免跨用例污染
    monkeypatch.setattr(phases_taskgen, "_LEDGER_BOOSTED_CACHE", set())


def test_ssti_endpoint_param_gets_ssti_engine(monkeypatch, _hint_env):
    """/ssti?name= 的参数任务必须含 ssti 引擎（绕过 top-3 截断）。"""
    orch = _StubOrch([{"url": "http://t/ssti?name=1", "params": []}])
    asyncio.run(phases_taskgen._generate_tasks(orch))
    bundle = _bundle_for(orch, "name")
    assert bundle is not None, "未生成 name 参数任务"
    assert "ssti" in bundle["engines"], (
        f"ssti 引擎未补派进参数任务: {bundle['engines']}"
    )


def test_safe_endpoint_no_extra_engines(monkeypatch, _hint_env):
    """无 hint 的 /safe 端点：补派为空 ⇒ 引擎集与开关关（旧行为）完全一致。"""
    ce = [{"url": "http://t/safe?name=1", "params": []}]
    orch_on = _StubOrch(ce)
    asyncio.run(phases_taskgen._generate_tasks(orch_on))
    orch_off = _StubOrch(ce)
    from vulnclaw.config.settings import settings as _s
    monkeypatch.setattr(_s, "hint_directed_dispatch", False)
    asyncio.run(phases_taskgen._generate_tasks(orch_off))
    b_on = _bundle_for(orch_on, "name")
    b_off = _bundle_for(orch_off, "name")
    assert b_on is not None and b_off is not None
    assert b_on["engines"] == b_off["engines"], (
        f"/safe 无 hint 却多派了: on={b_on['engines']} off={b_off['engines']}"
    )


def test_hint_switch_off_falls_back(monkeypatch, _hint_env):
    """开关关闭：/ssti 端点参数任务不含 ssti（回退旧行为）。"""
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "hint_directed_dispatch", False)
    orch = _StubOrch([{"url": "http://t/ssti?name=1", "params": []}])
    asyncio.run(phases_taskgen._generate_tasks(orch))
    bundle = _bundle_for(orch, "name")
    assert bundle is not None
    assert "ssti" not in bundle["engines"], (
        f"开关已关但 ssti 仍被补派: {bundle['engines']}"
    )


def test_hint_budget_caps_extra_engines(monkeypatch, _hint_env):
    """预算上限：hint_extra_engines_per_param=1 时最多补 1 个。"""
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "hint_extra_engines_per_param", 1)
    orch = _StubOrch([{"url": "http://t/xxe/xmlparse?name=1", "params": []}])
    asyncio.run(phases_taskgen._generate_tasks(orch))
    bundle = _bundle_for(orch, "name")
    assert bundle is not None
    assert "xxe" in bundle["engines"]
    # 命中规则族（xxe 声明序在 ssrf 前？实际 /xxe|/xml 命中 xxe 一族 + 参数名无 hint）
    # 预算=1 ⇒ 补派引擎总数 ≤ top3+轮换 _k + 1
    # 直接验证：与预算=0 的任务相比，多出的引擎数 ≤ 1
    orch0 = _StubOrch([{"url": "http://t/xxe/xmlparse?name=1", "params": []}])
    monkeypatch.setattr(settings, "hint_extra_engines_per_param", 0)
    asyncio.run(phases_taskgen._generate_tasks(orch0))
    b0 = _bundle_for(orch0, "name")
    extra = set(bundle["engines"]) - set(b0["engines"])
    assert len(extra) <= 1, f"预算=1 却补派了 {len(extra)} 个: {extra}"