"""OOB 带外去重粒度守卫（2026-10-23 oobdedup）。

背景（R26 实测决定性证据）：
  `_run_oob_scan` 原去重键 = f"{engine_name}:{origin}"，是**主机级**粒度。
  带外回调却是**端点级**证据 ⇒ 同一主机上第一个拿到回连的端点独占实锤，
  后续端点的带外被静默去重返回 None。
  R26 实测：cmdi 引擎在 /redirect 上先拿到本地回环回调 ⇒ key="cmdi:127.0.0.1:8090"
  被占用 ⇒ /cmdi-blind 的带外直接返回 None，coverage 记账 ran/f=0/0.02s，
  而离线单端点探针 budget=76s 时 0.95s 即出 Critical（命令注入(本地回环实锤)）。

被测：src/vulnclaw/engines/framework_zero_day_engines.py::_run_oob_scan_key
"""

import pytest

from vulnclaw.engines import framework_zero_day_engines as fwk


@pytest.fixture(autouse=True)
def _clean_dedup():
    fwk._OOB_ATTEMPTED.clear()
    yield
    fwk._OOB_ATTEMPTED.clear()


def test_same_endpoint_same_engine_same_key():
    u = "http://127.0.0.1:8090/cmdi-blind"
    assert fwk._run_oob_scan_key("cmdi", u) == fwk._run_oob_scan_key("cmdi", u)


def test_distinct_endpoint_same_host_distinct_key():
    """核心守卫：同主机不同端点必须是不同键（R26 漏报 /cmdi-blind 的根因）。"""
    a = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090/redirect")
    b = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090/cmdi-blind")
    assert a != b


def test_query_string_ignored_in_key():
    a = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090/cmdi-blind")
    b = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090/cmdi-blind?cmd=1")
    assert a == b


def test_trailing_slash_normalized():
    a = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090/cmdi-blind")
    b = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090/cmdi-blind/")
    assert a == b


def test_distinct_engine_distinct_key():
    u = "http://127.0.0.1:8090/cmdi-blind"
    assert fwk._run_oob_scan_key("cmdi", u) != fwk._run_oob_scan_key("xxe", u)


def test_empty_url_falls_back_without_raising():
    for bad in ("", None, "not-a-url"):
        k = fwk._run_oob_scan_key("cmdi", bad)
        assert isinstance(k, str) and k


def test_origin_fallback_keeps_nonempty():
    k = fwk._run_oob_scan_key("cmdi", "http://127.0.0.1:8090")
    assert k == "cmdi:http://127.0.0.1:8090"
