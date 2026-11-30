# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SP15.2 合流桥接：参数池(param_candidates.jsonl) 回灌 recon_brief[param_mining]。

覆盖（离线，不触网）：默认关零回灌（零行为回归）；池合法候选 -> brief 出现
{url,param,base_len,signal} 完整条目；坏行/缺字段过滤；池文件缺失优雅跳过。
"""
import asyncio
import json
import pytest

from vulnclaw.ai.orchestration.phases import phases_recon as m
from vulnclaw.core.settings import settings


def _write_pool(path, items):
    with open(path, "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it) + "\n")


@pytest.fixture(autouse=True)
def _reset():
    prev = settings.enable_param_mining
    yield
    settings.enable_param_mining = prev


def _mkbrief():
    return {"status": 200, "url_params": [], "crawled_endpoints": []}


def test_off_no_backfill(tmp_path, monkeypatch):
    # SP24 §22.2 后 enable_param_mining 默认开；显式关掉验证零回灌（默认路径由 test_on_... 覆盖）
    settings.enable_param_mining = False
    pool = tmp_path / "param_candidates.jsonl"
    _write_pool(pool, [{"url": "http://t/x", "param": "p1", "base_len": 1, "signal": "diff_len"}])
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))
    brief = _mkbrief()
    m.backfill_param_mining(brief)
    assert "param_mining" not in brief


def test_on_with_pool_backfills_brief(tmp_path, monkeypatch):
    settings.enable_param_mining = True
    pool = tmp_path / "param_candidates.jsonl"
    _write_pool(pool, [
        {"url": "http://t/x?id=1", "param": "hid", "base_len": 120, "signal": "reflected"},
        {"url": "http://t/y", "param": "q2", "base_len": 90, "signal": "diff_len"},
    ])
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))
    brief = _mkbrief()
    m.backfill_param_mining(brief)
    pm = brief.get("param_mining")
    assert pm and len(pm) == 2
    assert {it["param"] for it in pm} == {"hid", "q2"}
    assert all(it["url"] and it["signal"] for it in pm)


def test_bad_lines_filtered(tmp_path, monkeypatch):
    settings.enable_param_mining = True
    pool = tmp_path / "param_candidates.jsonl"
    _write_pool(pool, [
        {"url": "http://t/x", "param": "ok1", "base_len": 10, "signal": "reflected"},
        "not-a-dict",
        {"url": "http://t/y"},                       # 缺 param
        {"param": "p2"},                             # 缺 url
        '{"broken json"',
        {"url": "http://t/z", "param": "ok2", "base_len": 11, "signal": "diff_len"},
    ])
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))
    brief = _mkbrief()
    m.backfill_param_mining(brief)
    pm = brief.get("param_mining") or []
    assert {it["param"] for it in pm} == {"ok1", "ok2"}


def test_missing_pool_graceful(tmp_path, monkeypatch):
    settings.enable_param_mining = True
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path",
                        lambda: str(tmp_path / "no_such.jsonl"))
    brief = _mkbrief()
    m.backfill_param_mining(brief)                  # 不抛
    assert "param_mining" not in brief


# ---------------------------------------------------------------------------
# SP15.2-B 生产侧：_recon 主链对 crawled_endpoints 主动挖参（写池 + 入 brief）。
# 事故背景：mine_hidden_params 原挂在 EndpointCollector.collect() 尾部，而 V100
# 并发组2 的「静态端点收割」有 14s 时间片收口纪律，collect 每次都在外部工具步骤
# 被掐 ⇒ 参数挖掘钩子从未执行 ⇒ 池恒空 ⇒ taskgen 消费侧拿空 brief["param_mining"]
# ⇒ 8791 靶场全漏报（crawled_endpoints 4 个、params 全 []）。修复后挖参独立成
# phases_recon 主链步骤，不再依赖 collect 尾部。
# ---------------------------------------------------------------------------

def _fake_mined():
    return [
        {"url": "http://t/search", "param": "q", "base_len": 48, "signal": "reflected"},
        {"url": "http://t/file", "param": "file", "base_len": 31, "signal": "diff_len"},
    ]


def test_produce_mines_crawled_endpoints_and_pools(tmp_path, monkeypatch):
    """开关开 + crawled_endpoints 有端点 ⇒ 挖参条目入 brief 且写池。"""
    settings.enable_param_mining = True
    pool = tmp_path / "param_candidates.jsonl"
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))

    async def fake_mine(endpoints, session=None, max_endpoints=10):
        assert list(endpoints) == ["http://t/search", "http://t/file"]
        return _fake_mined()

    monkeypatch.setattr("vulnclaw.modules.recon.mine_params_for_endpoints", fake_mine)
    brief = _mkbrief()
    brief["crawled_endpoints"] = [{"url": "http://t/search", "params": []},
                                  {"url": "http://t/file", "params": []}]
    asyncio.run(m.produce_param_mining(brief))
    pm = brief.get("param_mining") or []
    assert {it["param"] for it in pm} == {"q", "file"}
    assert all(it["url"] and it["signal"] for it in pm)
    # 池文件确实落盘（下轮回灌有料）
    assert pool.exists()
    lines = [json.loads(x) for x in pool.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert {it["param"] for it in lines} >= {"q", "file"}


def test_produce_off_switch_no_behavior(tmp_path, monkeypatch):
    """探测侧开关关 ⇒ 零请求零写入零合并。"""
    settings.enable_param_mining = False
    pool = tmp_path / "param_candidates.jsonl"
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))

    async def boom(*a, **kw):
        raise AssertionError("开关关闭时不得发起挖参请求")

    monkeypatch.setattr("vulnclaw.modules.recon.mine_params_for_endpoints", boom)
    brief = _mkbrief()
    brief["crawled_endpoints"] = [{"url": "http://t/search", "params": []}]
    asyncio.run(m.produce_param_mining(brief))
    assert "param_mining" not in brief
    assert not pool.exists()


def test_produce_no_endpoints_no_behavior(tmp_path, monkeypatch):
    """端点池空 ⇒ 不调挖参（省预算），brief 不出现 param_mining。"""
    settings.enable_param_mining = True
    pool = tmp_path / "param_candidates.jsonl"
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))

    async def boom(*a, **kw):
        raise AssertionError("无端点时不得调用挖参")

    monkeypatch.setattr("vulnclaw.modules.recon.mine_params_for_endpoints", boom)
    brief = _mkbrief()
    asyncio.run(m.produce_param_mining(brief))
    assert "param_mining" not in brief


def test_produce_exception_swallowed(tmp_path, monkeypatch):
    """挖参抛异常 ⇒ T15 容错：warning 不中断，brief 保持无 param_mining。"""
    settings.enable_param_mining = True
    pool = tmp_path / "param_candidates.jsonl"
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))

    async def boom(*a, **kw):
        raise RuntimeError("network down")

    monkeypatch.setattr("vulnclaw.modules.recon.mine_params_for_endpoints", boom)
    brief = _mkbrief()
    brief["crawled_endpoints"] = [{"url": "http://t/search", "params": []}]
    asyncio.run(m.produce_param_mining(brief))      # 不抛
    assert "param_mining" not in brief


def test_produce_result_merges_with_backfill_idempotent(tmp_path, monkeypatch):
    """生产侧挖到的条目 + backfill 读池回灌 ⇒ (url,param) 幂等去重，不重复。"""
    settings.enable_param_mining = True
    pool = tmp_path / "param_candidates.jsonl"
    monkeypatch.setattr("vulnclaw.modules.recon.param_pool_path", lambda: str(pool))

    async def fake_mine(endpoints, session=None, max_endpoints=10):
        return _fake_mined()

    monkeypatch.setattr("vulnclaw.modules.recon.mine_params_for_endpoints", fake_mine)
    brief = _mkbrief()
    brief["crawled_endpoints"] = [{"url": "http://t/search", "params": []},
                                  {"url": "http://t/file", "params": []}]
    asyncio.run(m.produce_param_mining(brief))
    m.backfill_param_mining(brief)                  # 同池再回灌一次
    pm = brief.get("param_mining") or []
    keys = [(it["url"], it["param"]) for it in pm]
    assert len(keys) == len(set(keys)) == 2         # 幂等：无重复


def test_produce_resolves_path_shaped_endpoints(tmp_path, monkeypatch):
    """well-known/静态收割以路径形态（{"url": "/x"}）入 crawled_endpoints，
    produce 必须拼 target 成完整 URL 再挖（2026-10-30 8791 漏报根因之一）。"""
    import asyncio
    import vulnclaw.modules.recon as rc
    import vulnclaw.ai.orchestration.phases.phases_recon as pr
    from vulnclaw.config import settings
    prev_pool, prev_on = rc.param_pool_path, settings.enable_param_mining
    monkeypatch.setattr(rc, "param_pool_path", str(tmp_path / "pool.jsonl"))
    monkeypatch.setattr(settings, "enable_param_mining", True)

    async def _fake_mine(endpoints, session=None, max_endpoints=10):
        assert endpoints == ["http://t/.env", "http://t/search"], endpoints
        return [{"url": "http://t/search", "param": "q", "signal": "reflected"}]

    monkeypatch.setattr(rc, "mine_params_for_endpoints", _fake_mine)
    brief = {"target": "http://t/",
             "crawled_endpoints": [{"url": "/.env", "params": []},
                                   {"url": "/search", "params": []}]}
    asyncio.run(pr.produce_param_mining(brief))
    assert brief["param_mining"], "路径形态端点必须被解析并挖参"

def test_recon_mainchain_calls_produce_before_backfill():
    """守卫：_recon 主链必须调用 produce_param_mining，且位于 backfill_param_mining 之前。

    用 AST 而非字符串匹配（docstring/注释不算调用点）。
    """
    import ast
    import inspect

    src = inspect.getsource(m)
    tree = ast.parse(src)
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, (ast.AsyncFunctionDef, ast.FunctionDef))
              and n.name == "_recon")
    calls = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else (
                f.attr if isinstance(f, ast.Attribute) else None)
            calls.append((n.lineno, name))
    calls.sort()  # 按源码行号（ast.walk 是 BFS，不代表源码顺序）
    names = [c[1] for c in calls]
    assert "produce_param_mining" in names, "_recon 主链缺少生产侧参数挖掘调用"
    if "backfill_param_mining" in names:
        assert calls[[i for i, n in enumerate(names)
                      if n == "produce_param_mining"][0]][0] < \
            calls[[i for i, n in enumerate(names)
                   if n == "backfill_param_mining"][0]][0], \
            "生产侧挖参必须在回灌之前执行"
