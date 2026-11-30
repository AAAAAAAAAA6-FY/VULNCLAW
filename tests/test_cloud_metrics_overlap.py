# -*- coding: utf-8 -*-
"""tests/test_cloud_metrics_overlap.py —— 控制面 /metrics 与通用 Prometheus 引擎的分工。

缺陷：两条线都判 `/metrics`，类型不同 ⇒ 去重键不同 ⇒ 同一 URL 在报告里出现两条 finding，
看起来像两个问题。本测例钉住分工：云引擎只在**确实看到 kube_ 控制面指标**（≥2 条）时出声。
"""

import asyncio

import pytest

from vulnclaw.engines import framework_zero_day_engines_2 as mod


def _run(monkeypatch, body):
    eng = mod.CloudAndContainerExposureEngine()
    out = []

    async def _fake_fetch(url, session=None, **kw):
        return {"status": 200, "text": body, "headers": {}, "sent": {}, "error": ""}

    monkeypatch.setattr(mod, "_fetch_probe", _fake_fetch)
    asyncio.run(eng._probe_metrics("http://t", None, out))
    return out


def test_generic_prometheus_metrics_is_left_to_dedicated_engine(monkeypatch):
    body = "\n".join([
        "# HELP prometheus_http_requests_total ok",
        "# HELP prometheus_tsdb_head_series ok",
        "# HELP process_cpu_seconds ok",
        "prometheus_http_requests_total 12",
    ])
    assert _run(monkeypatch, body) == [], (
        "通用 Prometheus 暴露应由 prometheus_metrics 引擎报，云引擎不得重复出条")


def test_kube_control_plane_metrics_is_reported(monkeypatch):
    body = "\n".join([
        "# HELP kube_pod_info ok",
        "# HELP kube_node_status_ok ok",
        "# HELP kubelet_volume_stats_capacity ok",
        "kube_pod_info{node=\"a\"} 1",
        "kube_node_status_ok 1",
    ])
    out = _run(monkeypatch, body)
    assert len(out) == 1, out
    assert "控制面" in out[0]["type"] or "metrics" in out[0]["type"].lower(), out[0]["type"]