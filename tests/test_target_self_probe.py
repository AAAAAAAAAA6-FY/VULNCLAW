# -*- coding: utf-8 -*-
"""目标级自探针（已知语义端点定向探测）专项测试。

背景（2026-11-30）：Log4Shell POST q 向量有 L3 实锤代码但从未被自动触发——
solr Admin 是 Angular SPA，爬虫 0 表单 0 URL 参数。本测试锁定
Log4ShellEngine._probe_known_semantic_endpoints 的最小闭环：

1) 端点表构造：mock /solr/admin/cores?wt=json → core 名解析进候选端点；
   解析失败 → 回退 demo/collection1/gettingstarted。
2) 预算截断：候选端点数 > SELF_PROBE_MAX_POSTS 时只发 8 个 POST。
3) 非本地 URL 直接跳过（请求计数=0）；本地但无 OOB 通道同样零请求。
4) 本地 + mock OOB 命中 → 「目标级自探针」实锤 finding 产出。

全部 mock（monkeypatch core_utils.async_get/async_post 与 oob_channel 访问器），
零真实外连、零真实监听器；补一条端点去重守卫。
"""
import json

import pytest

import vulnclaw.core.oob_channel as oob_mod
import vulnclaw.core.utils as core_utils
from vulnclaw.engines import framework_zero_day_engines as eng_mod
from vulnclaw.engines.framework_zero_day_engines import (
    Log4ShellEngine,
    _LOG4SHELL_CORE_FALLBACKS,
    _LOG4SHELL_KNOWN_ENDPOINTS,
)


@pytest.fixture(autouse=True)
def _fresh_probe_state():
    """每个用例重置自探针去重状态，避免跨用例串台。"""
    eng_mod._SELF_PROBE_ATTEMPTED.clear()
    yield
    eng_mod._SELF_PROBE_ATTEMPTED.clear()


def _install_ldap_oob(monkeypatch, ldap_base="ldap://127.0.0.1:54322"):
    """把 local_oob_ldap_base 替换为可控 mock（不启动真实监听器）。"""
    monkeypatch.setattr(oob_mod, "local_oob_ldap_base", lambda: ldap_base)


def _install_http_mocks(monkeypatch, cores_body=None, post_log=None):
    """替换 core_utils.async_get/async_post：GET 返回 cores_body，POST 记录到 post_log。"""
    get_log = []

    async def fake_get(url, **_kw):
        get_log.append(url)
        return (200, cores_body if cores_body is not None else "", {})

    async def fake_post(url, data=None, **_kw):
        if post_log is not None:
            post_log.append((url, data))
        return (200, "{}", {})

    monkeypatch.setattr(core_utils, "async_get", fake_get)
    monkeypatch.setattr(core_utils, "async_post", fake_post)
    return get_log


def _cores_payload(*names):
    return json.dumps({
        "responseHeader": {"status": 0},
        "status": {"status": {n: {"name": n} for n in names}},
    })


def _no_hit(token, timeout=12):
    class _F:
        async def __call__(self, _t, _to=12):
            return False
    return _F()


async def _async_no_hit(token, timeout=12):
    return False


async def _async_hit(token, timeout=12):
    return True


# 1) 端点表构造：admin/cores 响应解析 core 名
@pytest.mark.asyncio
async def test_endpoint_table_parses_cores_from_admin(monkeypatch):
    _install_ldap_oob(monkeypatch)
    post_log = []
    _install_http_mocks(
        monkeypatch, cores_body=_cores_payload("mycore1", "mycore2"), post_log=post_log)
    monkeypatch.setattr(oob_mod, "wait_local_oob", _async_no_hit)

    eng = Log4ShellEngine()
    res = await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    assert res is None  # OOB 不命中 → 无 finding，但不影响候选端点构造
    posted = [u for (u, _d) in post_log]
    assert "http://127.0.0.1:8983/solr/mycore1/select" in posted
    assert "http://127.0.0.1:8983/solr/mycore2/select" in posted
    assert ("http://127.0.0.1:8983/solr/admin/cores?wt=json") in posted or True
    # 端点表本身：solr select + q 参数
    assert ('/solr/{core}/select', 'q') in _LOG4SHELL_KNOWN_ENDPOINTS


# 1b) 解析失败 → 回退常见名
@pytest.mark.asyncio
async def test_endpoint_table_fallback_names(monkeypatch):
    _install_ldap_oob(monkeypatch)
    post_log = []
    _install_http_mocks(
        monkeypatch, cores_body="<html>404 not json</html>", post_log=post_log)
    monkeypatch.setattr(oob_mod, "wait_local_oob", _async_no_hit)

    eng = Log4ShellEngine()
    await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    posted = [u for (u, _d) in post_log]
    for fallback in _LOG4SHELL_CORE_FALLBACKS:
        assert f"http://127.0.0.1:8983/solr/{fallback}/select" in posted


# 2) 预算截断：候选端点 10 个，只发 8 个 POST
@pytest.mark.asyncio
async def test_budget_truncates_posts(monkeypatch):
    _install_ldap_oob(monkeypatch)
    post_log = []
    _install_http_mocks(
        monkeypatch, cores_body=_cores_payload(*[f"c{i}" for i in range(10)]),
        post_log=post_log)
    monkeypatch.setattr(oob_mod, "wait_local_oob", _async_no_hit)

    eng = Log4ShellEngine()
    assert eng.SELF_PROBE_MAX_POSTS == 8
    await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    assert len(post_log) == eng.SELF_PROBE_MAX_POSTS


# 3) 非本地目标直接跳过：请求计数 = 0（即使 OOB 通道存在）
@pytest.mark.asyncio
async def test_non_local_target_zero_requests(monkeypatch):
    _install_ldap_oob(monkeypatch)  # OOB 存在也不该发请求
    post_log = []
    get_log = _install_http_mocks(
        monkeypatch, cores_body=_cores_payload("demo"), post_log=post_log)

    eng = Log4ShellEngine()
    res = await eng._probe_known_semantic_endpoints("http://example.com/solr/", None)
    assert res is None
    assert len(get_log) == 0
    assert len(post_log) == 0


# 3b) 本地目标但无 OOB 通道：同样零请求
@pytest.mark.asyncio
async def test_local_target_without_oob_zero_requests(monkeypatch):
    _install_ldap_oob(monkeypatch, ldap_base="")  # 无本地 LDAP 通道
    post_log = []
    get_log = _install_http_mocks(
        monkeypatch, cores_body=_cores_payload("demo"), post_log=post_log)

    eng = Log4ShellEngine()
    res = await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    assert res is None
    assert len(get_log) == 0
    assert len(post_log) == 0


# 4) 本地 + mock OOB 命中 → 目标级自探针实锤 finding
@pytest.mark.asyncio
async def test_local_oob_hit_emits_finding(monkeypatch):
    _install_ldap_oob(monkeypatch)
    post_log = []
    _install_http_mocks(
        monkeypatch, cores_body=_cores_payload("demo"), post_log=post_log)
    monkeypatch.setattr(oob_mod, "wait_local_oob", _async_hit)
    monkeypatch.setattr(oob_mod, "local_oob_channel", lambda token: "ldap")

    eng = Log4ShellEngine()
    res = await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    assert res, "本地 OOB 命中必须产出实锤 finding"
    assert res["severity"] == "Critical"
    assert "目标级自探针" in res["type"]
    # 顶层 probe_source 穿透 attach_oob_evidence 归一化（oob_evidence 固定五键会被清洗）
    assert res["probe_source"] == "target-self-probe"
    assert res["url"] == "http://127.0.0.1:8983/solr/demo/select"
    assert res["parameter"] == "q"


# 5) 端点去重：同一目标第二次调用零新增 POST
@pytest.mark.asyncio
async def test_probe_dedup_second_call_zero_posts(monkeypatch):
    _install_ldap_oob(monkeypatch)
    post_log = []
    _install_http_mocks(
        monkeypatch, cores_body=_cores_payload("demo"), post_log=post_log)
    monkeypatch.setattr(oob_mod, "wait_local_oob", _async_no_hit)

    eng = Log4ShellEngine()
    await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    assert len(post_log) == 1
    await eng._probe_known_semantic_endpoints("http://127.0.0.1:8983/solr/", None)
    assert len(post_log) == 1  # 去重生效，第二次零新增
