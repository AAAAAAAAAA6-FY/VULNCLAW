# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""2026-11-22 engine_bundle 工具优先缺口回归（bundle 不经过消费者）。

引擎的工具接入点长在 scan()（_tool_first / _apply_tool_backing），而 engine_bundle
走参数级入口 _execute_engine_check → engine.check，恰好绕过 scan 里的工具判定，
工具命中结论对 bundle 内同名引擎不可见。本文件钉住 bundle 外层下 nacos_exposure
的三态消费（与 sqli/sqlmap 的 sqlmap_verdict 三态同形、与 NacosExposureEngine.scan
的 _tool_first 同口径）：

  · 工具命中 → tool_finding 落库（judged_by=tool:nuclei），引擎不再自研重判；
  · 工具跑过且该通道干净 → 跳过引擎（scan 侧闭嘴口径，防重复报/误报）；
  · 工具没跑过 → 原样走引擎（自研兜底，现状不变）。
"""
import asyncio
from types import SimpleNamespace

import pytest

import vulnclaw.core.coverage as _cov
from vulnclaw.ai.orchestration.phases import phases_executor as pe
from vulnclaw.config.settings import settings
from vulnclaw.core import tool_hit_index


_TARGET = "http://127.0.0.1:9/"
_NACOS_ID = "nacos-authentication-bypass"


class _StubEngine:
    name = "nacos_exposure"
    max_payloads = 5

    def __init__(self, hit: bool = True):
        self.hit = hit
        self.check_calls = 0

    async def check(self, **kwargs):
        self.check_calls += 1
        if not self.hit:
            return None
        return {
            "type": "Nacos未授权(自研)",
            "evidence": "self-built",
            "severity": "high",
            "engine": "nacos_exposure",
        }


class _RL:
    async def record_success(self, *a, **kw):
        pass

    async def record_failure(self, *a, **kw):
        pass


class _Bal:
    async def record_result(self, *a, **kw):
        pass


class _Ledger:
    def __init__(self):
        self.runs, self.skips, self.failed = [], [], []

    def record_run(self, *a, **kw):
        self.runs.append((a, kw))

    def record_skipped(self, *a, **kw):
        self.skips.append((a, kw))

    def record_failed(self, *a, **kw):
        self.failed.append((a, kw))


def _make_orch():
    target = _TARGET
    return SimpleNamespace(
        target=target,
        session=None,
        _collaborator_domain="",
        _processed_params=set(),
        _confirmed_params=set(),
        _confirmed_categories={},
        _incremental_scanned=set(),
        _resume_skip_done=False,
        _pending_verify=[],
        _normal_responses_lock=asyncio.Lock(),
        _normal_responses={target: (200, "", {})},
        _normal_resp_inflight={},
        _model_to_provider={},
        _total_engine_calls=0,
        rate_limiter=_RL(),
        balancer=_Bal(),
        local_filter=SimpleNamespace(quick_rule_check=lambda *a, **kw: None),
        _get_next_model=_next_model,
        _stream_notify_pending=_stream_notify,
        _funnel_bump=lambda *a, **kw: None,
        _record_engine_metric=lambda *a, **kw: None,
    )


async def _stream_notify(*args, **kw):
    return None


async def _next_model(*args, **kw):
    return ""


async def _fake_fetch(self_, target_, force=False):
    return (200, "ok", {})


async def _drive(monkeypatch, tool_hits, engine_hit=True):
    """真调 pe._execute_engine_check（带 bundle 外层标记的 task）。

    tool_hits=None 模拟"工具没跑过"；[] 模拟"跑过且该通道干净"；[hit] 模拟命中。
    SimpleNamespace 桩 orchestrator + _fetch_normal_response，零 HTTP、零等待，
    断言的是真代码路径。
    """
    monkeypatch.setattr(settings, "engine_task_timeout_s", 90, raising=False)
    monkeypatch.setattr(settings, "sticky_fail_threshold", 0, raising=False)
    monkeypatch.setattr(settings, "engine_early_stop_on_confirmed", False, raising=False)
    monkeypatch.setattr(settings, "incremental_scan", False, raising=False)
    monkeypatch.setattr(pe, "_fetch_normal_response", _fake_fetch)

    ledger = _Ledger()
    engine = _StubEngine(hit=engine_hit)
    added = []

    def _add_finding(f, source=""):
        added.append((f, source))

    monkeypatch.setattr(pe, "get_engine_by_name", lambda _n: engine)
    monkeypatch.setattr(_cov, "get_coverage_ledger", lambda *a, **kw: ledger)

    tool_hit_index.reset()
    if tool_hits is not None:
        tool_hit_index.record_hits(
            "nuclei", _TARGET, tool_hits, slices=["http/misconfiguration"])

    orch = _make_orch()
    orch._add_finding = _add_finding
    task = {
        "engine": "nacos_exposure",
        "target": _TARGET,
        "param": "q",
        "payload_limit": 1,
        "_bundle_outer_timeout_s": 300.0,
    }
    result = await pe._execute_engine_check(orch, task)
    return result, engine, added, ledger


class TestBundleToolFirstGap:
    """engine_bundle 内工具优先消费（bundle 外层标记 task）三态钉子。"""

    @pytest.mark.asyncio
    async def test_bundle_tool_hit_lands_finding(self, monkeypatch):
        """工具命中 ⇒ 交出 judged_by=tool:nuclei 的结论，bundle 不再让引擎自研重判。"""
        hit = {
            "template": _NACOS_ID,
            "matched": _TARGET + "nacos/v1/auth/users",
            "info": "Nacos Authentication Bypass",
            "severity": "high",
        }
        result, engine, added, ledger = await _drive(monkeypatch, [hit])
        assert engine.check_calls == 0, (
            "工具命中 ⇒ 不得再调 engine.check 自研重判（scan 侧工具优先同口径）")
        assert result is not None, "工具命中必须产出 finding（None=静默丢失）"
        assert result.get("judged_by") == "tool:nuclei"
        assert result.get("parameter") == "q"
        assert added and added[0][1] == "nuclei", "工具命中必须经 _add_finding 落库"
        assert ledger.runs, "工具命中必须照常写 coverage（ran/1）"
        assert ledger.failed == []

    @pytest.mark.asyncio
    async def test_bundle_tool_clean_skips_engine(self, monkeypatch):
        """工具跑过且该通道干净 ⇒ 与 scan 侧闭嘴口径一致，跳过引擎。"""
        result, engine, added, ledger = await _drive(monkeypatch, [], engine_hit=False)
        assert engine.check_calls == 0, (
            "工具已跑且干净 ⇒ 不走自研（二猜=重复报/误报源头，见 tool_judges 模块说明）")
        assert result is None
        assert added == []
        # record_skipped(str(target), engine_name, "tool_ran_clean") 是位置调用：
        # reason 落在第三个位置参数（_a[2]），不在关键字里。
        assert any(len(_a) >= 3 and _a[2] == "tool_ran_clean" for _a, _kw in ledger.skips), (
            "跳过必须落 coverage（与 sqlmap tool-clean 口径一致）")

    @pytest.mark.asyncio
    async def test_bundle_tool_not_run_falls_back_to_engine(self, monkeypatch):
        """工具没跑过 ⇒ 原样走引擎自研兜底（现状语义，不得把"没跑"当"干净"）。"""
        result, engine, added, ledger = await _drive(monkeypatch, None, engine_hit=True)
        assert engine.check_calls == 1, "工具没跑过 ⇒ 必须退回 engine.check 自研兜底"
        assert result is not None and result.get("engine") == "nacos_exposure"
        assert result.get("judged_by") is None, "自研结论不得伪造工具背书"
        assert added == []
def test_bundle_tool_slice_registry_covers_swagger():
    """bundle 工具通道表要覆盖 swagger_api_doc（与 scan 侧声明逐字一致）。"""
    from vulnclaw.ai.orchestration.phases import phases_executor as pe
    reg = pe._BUNDLE_TOOL_SLICES
    assert "nacos_exposure" in reg and "swagger_api_doc" in reg
    assert reg["swagger_api_doc"]["require_slices"] == ("http/exposures",)
    assert "openapi" in reg["swagger_api_doc"]["template_substrings"]
