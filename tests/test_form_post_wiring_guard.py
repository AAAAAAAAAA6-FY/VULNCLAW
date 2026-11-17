# -*- coding: utf-8 -*-
"""Wiring guard for the production POST chain (form_post_probe, 2026-11-16).

Why this guard exists: the chain spans four places that must stay in sync --
taskgen enqueue, executor kwargs forwarding, engine consumption, and the two
static scheduling tables. The first live run proved the failure mode is real
(executor raised NameError on an undefined _engine_budget), and a silent drift
in any of these four places degrades POST coverage to zero without any test
turning red. These assertions are source-level on purpose (same discipline as
tests/test_recon_timeout_wiring.py) plus one runtime fail-closed check.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

EXECUTOR = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
TASKGEN = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"
PROFILES = ROOT / "src" / "vulnclaw" / "core" / "scan_profiles.py"


def test_executor_forwards_form_kwargs_to_generic_scan():
    """The generic global branch must forward form_fields/form_pages/deadline."""
    src = EXECUTOR.read_text(encoding="utf-8", errors="replace")
    # 2026-11-17: defensive read (getattr) is required -- the fake/early
    # orchestrator has no _recon_brief attribute, and a bare attribute access
    # aborted the whole generic global scan (real NameError-class defect).
    assert "form_fields=(getattr(self, \"_recon_brief\", None) or {}).get(\"forms\", [])" in src, (
        "executor 通用 global 分支没有把 recon forms 传进引擎 -> POST 链永远拿不到字段")
    # 2026-11-17: form_pages now leads with recon-observed form ACTIONS, then
    # crawled endpoints (slicing to [target]+3 endpoints starved the comment
    # form page out of the POST chain -- telemetry proved pages=6/findings=0).
    assert "form_pages=([self.target]" in src, (
        "executor 没有传 form_pages -> 引擎 fail-closed 直接返回 []")
    assert "form_actions" in src, (
        "form_pages 未包含 recon 采到的 form action URL（表单页可能不在爬虫池里）")
    # the deadline kwarg must reference an in-scope symbol (the 2026-11-17
    # NameError: _engine_budget lives only in the later per-check path)
    branch = src.split('elif engine_name == "cross_subdomain":')[1].split("if _cp is not None:")[0]
    assert "deadline=time.monotonic()" in branch, "generic 分支缺 deadline"
    assert "_engine_budget" not in branch.split("results = await engine.scan")[1][:600], (
        "generic 分支不得引用 per-check 路径里的 _engine_budget（实弹 NameError 回归）")


def test_taskgen_enqueues_form_post_task_outside_subdomain_gate():
    """The enqueue must not be gated by subdomains (fast-profile targets have none)."""
    src = TASKGEN.read_text(encoding="utf-8", errors="replace")
    assert '\"engine\": \"form_post_probe\"' in src, "taskgen 没有派发 form_post_probe 任务"
    marker = src.index('\"engine\": \"form_post_probe\"')
    head = src[:marker]
    # the nearest preceding gate must be the forms check, not enable_subdomain_taskgen
    nearest_gate = head.rfind("if _fp_fields:")
    subdomain_gate = head.rfind("if settings.enable_subdomain_taskgen:")
    assert nearest_gate > subdomain_gate, (
        "form_post 任务落回了子域门控块内 -> 无子域目标（fast 档常见）永远拿不到 POST 链")


def test_engine_registered_in_both_static_tables():
    """Registry (P1) + global_engines both carry the engine, else static scheduling drops it."""
    prof = PROFILES.read_text(encoding="utf-8", errors="replace")
    assert '"form_post_probe"' in prof, "scan_profiles PRIORITY_P1 缺 form_post_probe"
    tg = TASKGEN.read_text(encoding="utf-8", errors="replace")
    assert '"form_post_probe",' in tg, "taskgen global_engines 缺 form_post_probe"


@pytest.mark.asyncio
async def test_engine_fail_closed_without_network(monkeypatch):
    """No pages/fields -> [] and zero network I/O (fail-closed contract)."""
    from vulnclaw.engines import form_post_engines as fpe

    calls = {"n": 0}

    async def _boom(*a, **k):
        calls["n"] += 1
        raise AssertionError("fail-closed 路径不得发起网络请求")

    monkeypatch.setattr(fpe, "async_get", _boom)
    monkeypatch.setattr(fpe, "async_post", _boom)

    eng = fpe.FormPostEngine()
    # 2026-11-17 contract: pages are the only hard input (each page parses its
    # own fields), so "no network" is guaranteed only when no page is given.
    assert await eng.scan("http://x", None, form_fields=[], form_pages=[]) == []
    assert await eng.scan("http://x", None) == []
    assert calls["n"] == 0
    # fields alone (no pages) must also stay offline
    assert await eng.scan("http://x", None, form_fields=["q"]) == []
    assert calls["n"] == 0
