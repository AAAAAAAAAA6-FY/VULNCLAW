from pathlib import Path
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""守卫：AI 开局规划 engine_plan——路由/兜底/apply 契约。"""
import asyncio
import json

import pytest

from vulnclaw.core.engine_plan import (
    apply_engine_plan,
    build_engine_plan,
    fingerprint_routes,
)
from vulnclaw.core.scan_profiles import PRIORITY_P0


class _FakeEngine:
    def __init__(self, name):
        self.name = name


def _run(coro):
    return asyncio.run(coro)


def test_fingerprint_routes_tech_enable():
    routes = fingerprint_routes({"tech_stack": ["WordPress 6.4", "nginx"]})
    assert "wp_enum" in routes["enable"]
    assert "auth_enumeration" in routes["enable"]
    assert routes["disable"] == []


def test_fingerprint_routes_waf_and_no_form_disable():
    routes = fingerprint_routes({
        "tech_stack": [],
        "waf_detected": "cloudflare",
        "forms": [],
    })
    assert "backup_file_leak" in routes["disable"]
    assert "auth_enumeration" in routes["disable"]


def test_fingerprint_routes_empty_brief_is_empty():
    routes = fingerprint_routes(None)
    assert routes == {"enable": [], "disable": []}


def test_build_engine_plan_p0_never_disabled():
    """2026-12-06 AI 增强默认启动：source 允许 llm+heuristic（AI 层失败回退 heuristic）。"""
    known = ["sqli", "xss", "backup_file_leak", "auth_enumeration"]
    plan = _run(build_engine_plan(
        {"waf_detected": "cloudflare", "forms": []}, known))
    disabled_names = {d["engine"] for d in plan["disable"]}
    assert disabled_names & set(PRIORITY_P0) == set()
    assert plan["source"] in ("heuristic", "llm+heuristic")


def test_build_engine_plan_explicit_off_is_heuristic(monkeypatch):
    """显式 AI_THREE_LAYER=false ⇒ 纯确定性路由（等价旧行为）。"""
    import vulnclaw.ai.orchestration.decision_layers as dl
    monkeypatch.setattr(dl, "three_layer_enabled", lambda: False)
    known = ["sqli", "xss", "backup_file_leak", "auth_enumeration"]
    plan = _run(build_engine_plan(
        {"waf_detected": "cloudflare", "forms": []}, known))
    assert plan["source"] == "heuristic"


def test_build_engine_plan_unknown_engines_filtered():
    plan = _run(build_engine_plan({"tech_stack": ["wordpress"]}, ["sqli"]))
    # 路由建议的引擎不在 known 里 → 全部剔除
    assert plan["enable"] == []
    assert plan["disable"] == []


def test_apply_engine_plan_drops_and_records():
    class _Orch:
        engines = [_FakeEngine("backup_file_leak"), _FakeEngine("sqli")]
        engine_map = {}

    orch = _Orch()
    plan = {"disable": [
        {"engine": "backup_file_leak", "reason": "fingerprint_route"},
        {"engine": "sqli", "reason": "ai_plan"},  # P0 必须被兜底保护
    ]}
    dropped = apply_engine_plan(orch, plan)
    assert dropped == 1
    names = [e.name for e in orch.engines]
    assert "backup_file_leak" not in names
    assert "sqli" in names
    assert set(orch.engine_map) == {"sqli"}


def test_apply_engine_plan_empty_plan_noop():
    class _Orch:
        engines = [_FakeEngine("sqli")]
        engine_map = {}

    orch = _Orch()
    assert apply_engine_plan(orch, None) == 0
    assert apply_engine_plan(orch, {"disable": []}) == 0
    assert len(orch.engines) == 1


def test_apply_engine_plan_never_empties_engines():
    class _Orch:
        engines = [_FakeEngine("backup_file_leak")]
        engine_map = {}

    orch = _Orch()
    # 计划想把唯一引擎也砍掉 → 保守回退不过滤
    assert apply_engine_plan(orch, {"disable": [
        {"engine": "backup_file_leak", "reason": "x"}]}) == 0
    assert len(orch.engines) == 1


# ---------------------------------------------------------------
# 哨兵上行通道（2026-12-06 Round6）：host degraded ⇒ 开局规划裁剪高噪音族
# ---------------------------------------------------------------
def test_engine_plan_waf_sentinel_degraded_trims_noisy_engines():
    from vulnclaw.core.waf_sentinel import note_response, reset
    reset()
    try:
        _host = "sentinel-plan.example"
        for _ in range(3):
            note_response(
                f"http://{_host}/a", 403,
                {"cf-ray": "abc", "server": "cloudflare"},
                "blocked",
            )
        st = __import__(
            "vulnclaw.core.waf_sentinel", fromlist=["host_status"]
        ).host_status(_host)
        assert st["state"] == "degraded"

        plan = _run(build_engine_plan(
            {"domain": _host, "tech_stack": []},
            ["backup_file_leak", "dirsearch", "sqli", "xss"],
        ))
        reasons = {d["engine"]: d["reason"] for d in plan["disable"]}
        assert reasons.get("backup_file_leak") == "waf_sentinel_degraded"
        assert reasons.get("dirsearch") == "waf_sentinel_degraded"
        # P0 兜底仍在：任何来源都不砍 P0
        for d in plan["disable"]:
            assert d["engine"] not in PRIORITY_P0
    finally:
        reset()


def test_engine_plan_waf_sentinel_clean_no_trim():
    from vulnclaw.core.waf_sentinel import reset
    reset()
    plan = _run(build_engine_plan(
        {"domain": "clean-plan.example", "tech_stack": []},
        ["backup_file_leak", "dirsearch", "sqli"],
    ))
    assert all(
        d["reason"] != "waf_sentinel_degraded" for d in plan["disable"]
    )

def test_orchestrator_midwave_wiring_static():
    """drain 补跑轮中途换阵接线守卫（静态）：挂点存在 + 引擎批量出队 + P0 过滤。"""
    src = open("src/vulnclaw/ai/orchestration/orchestrator.py", encoding="utf-8").read()
    assert 'reason="engine_plan_midwave"' in src, "drain 轮中途换阵调用点缺失"
    assert "cull_by_engine" in src, "orchestrator 未调用 cull_by_engine"
    assert "degraded_hosts as _mw_deg" in src, "中途换阵未消费哨兵 degraded_hosts"
    assert "build_midwave_plan" in src, "中途换阵未走 AI 复评计划函数"
    assert "scan drain 回头补跑" in src, "中途换阵未挂在 drain 补跑轮内"


def test_smart_queue_cull_by_engine():
    """cull_by_engine 行为守卫：指定引擎出队、保护任务跳过、空集零操作。"""
    import asyncio
    from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

    async def _run():
        q = SmartTaskQueue()
        for eng, src, tgt in [
            ("dirsearch", "", "http://t/1"),
            ("dirsearch", "live:probe", "http://t/2"),
            ("sqli", "", "http://t/3"),
            ("backup_file_leak", "", "http://t/4"),
        ]:
            d = {"engine": eng, "target": tgt, "param": "p"}
            if src:
                d["source"] = src
            await q.add_task(d, priority=5)
        n = await q.cull_by_engine({"dirsearch", "backup_file_leak"})
        assert n == 2, f"应出队 2（保护任务跳过），实际 {n}"
        assert q.pending_count() == 2, f"剩余应为 2（sqli + 保护），实际 {q.pending_count()}"
        n2 = await q.cull_by_engine(set())
        assert n2 == 0, "空集应零操作"

    asyncio.run(_run())
def test_build_midwave_plan_deterministic_and_p0_safe():
    """中途换阵计划守卫：确定性兜底只砍存在且非 P0 的引擎；AI 关闭回退 heuristic。"""
    from vulnclaw.core.engine_plan import build_midwave_plan
    from vulnclaw.core.scan_profiles import PRIORITY_P0
    import vulnclaw.ai.orchestration.decision_layers as _dl

    # 强制关 AI 层走确定性路径（本机可能有真实 LLM key，测试不依赖网络）
    _orig = _dl.three_layer_enabled
    _dl.three_layer_enabled = lambda: False
    try:
        plan = _run(build_midwave_plan(
            deferred=6,
            sentinel_hosts={"t.example": {"state": "degraded", "ratio": 0.9, "hits": 9}},
            pending_engine_counts={"backup_file_leak": 4, "dirsearch": 3, "sqli": 2},
            engine_names=["backup_file_leak", "dirsearch", "sqli"],
        ))
    finally:
        _dl.three_layer_enabled = _orig
    assert plan["source"] == "heuristic"
    assert "backup_file_leak" in plan["cull"]
    assert "dirsearch" in plan["cull"]
    # P0 永不砍 + 不越权（不在 pending 分布里的引擎不砍）
    assert "sqli" not in plan["cull"]
    for e in plan["cull"]:
        assert e not in PRIORITY_P0
        assert e in ("backup_file_leak", "dirsearch")


def test_build_midwave_plan_extra_filter_cleans_suffix_and_p0(monkeypatch):
    """AI 提名清洗链守卫：剥掉 xN 后缀 + 过滤 P0 + 过滤不在 pending 的提名。"""
    from vulnclaw.core.engine_plan import build_midwave_plan
    from vulnclaw.core.scan_profiles import PRIORITY_P0
    import vulnclaw.ai.orchestration.decision_layers as _dl

    class _FakeClient:
        async def ask(self, *a, **k):
            payload = chr(96) * 3 + 'json' + chr(10) + '{"extra_cull": ["tech_disclosurex12", "sqlix2", "ghost_engine( x3 )", "dirsearch(x3)"]}' + chr(10) + chr(96) * 3
            return payload

    monkeypatch.setattr(_dl, "three_layer_enabled", lambda: True)
    # build_midwave_plan 函数内 from ... import get_llm_client —— patch 源模块属性
    import vulnclaw.ai.core as _aicore

    monkeypatch.setattr(_aicore, "get_llm_client", lambda: _FakeClient())

    plan = _run(build_midwave_plan(
        deferred=5,
        sentinel_hosts={"h.example": {"state": "degraded", "ratio": 1.0, "hits": 3}},
        pending_engine_counts={"tech_disclosure": 12, "sqli": 2, "dirsearch": 3},
        engine_names=["tech_disclosure", "sqli", "dirsearch"],
    ))
    assert plan["source"] == "llm+heuristic"
    # tech_disclosure 提名成功（剥后缀）；sqli P0 拦截；ghost_engine 不在 pending 滤掉；dirsearch 已在 cull 不重复
    assert "tech_disclosure" in plan["cull"]
    assert plan["cull"].count("dirsearch") == 1
    assert "sqli" not in plan["cull"]
    assert "ghost_engine" not in plan["cull"]

def test_build_midwave_plan_never_throws_and_empty_safe():
    """中途换阵计划 fail-safe：全空输入返回空 cull，绝不抛异常。"""
    from vulnclaw.core.engine_plan import build_midwave_plan

    plan = _run(build_midwave_plan(0, {}, {}, []))
    assert plan["cull"] == []

def test_engine_plan_bandit_dormant_trims_and_p0_safe(tmp_path):
    """bandit 空转经验消费守卫：tech 匹配的零命中引擎开局裁剪，P0 不裁、跨栈不迁移。"""
    import json as _json
    from vulnclaw.core.engine_plan import _bandit_dormant_engines
    from vulnclaw.core.settings import settings

    state = tmp_path / "bandit_state.json"
    state.write_text(_json.dumps({
        "ts": 0,
        "stats": {
            "v2|php||ghost_scanner||": {"hits": 0, "fails": 15},
            "v2|php||sqli||": {"hits": 0, "fails": 20},
            "v2|java||java_only||": {"hits": 0, "fails": 30},
            "v2|php||low_sample||": {"hits": 0, "fails": 5},
            "v2|php||productive||": {"hits": 3, "fails": 40},
            "v1|http://t||v1_engine||": {"hits": 0, "fails": 99},
        },
    }, ensure_ascii=False), encoding="utf-8")

    _orig_path = settings.rl_bandit_state_path
    _orig_min = settings.engine_plan_bandit_min_samples
    settings.rl_bandit_state_path = str(state)
    settings.engine_plan_bandit_min_samples = 12
    try:
        out = _bandit_dormant_engines(
            {"tech_stack": ["PHP"]},
            {"ghost_scanner", "sqli", "java_only", "low_sample", "productive", "v1_engine"},
        )
    finally:
        settings.rl_bandit_state_path = _orig_path
        settings.engine_plan_bandit_min_samples = _orig_min

    engs = [d["engine"] for d in out]
    assert "ghost_scanner" in engs
    assert all(d.get("reason") == "bandit_dormant" for d in out)
    # P0 永不提名（漏报防线）；tech 不匹配不迁移；样本不足不裁；有命中不裁；v1 键不参与
    assert "sqli" not in engs
    assert "java_only" not in engs
    assert "low_sample" not in engs
    assert "productive" not in engs
    assert "v1_engine" not in engs


def test_engine_plan_bandit_dormant_empty_and_missing_safe(tmp_path):
    """bandit 经验 fail-safe：状态文件缺失 / stats 空 / bandit 关闭 → 空提名，绝不抛。"""
    from vulnclaw.core.engine_plan import _bandit_dormant_engines
    from vulnclaw.core.settings import settings

    _orig_path = settings.rl_bandit_state_path
    _orig_enabled = settings.rl_bandit_enabled
    known = {"ghost_scanner", "sqli"}
    try:
        # 文件缺失
        settings.rl_bandit_state_path = str(tmp_path / "__missing__.json")
        assert _bandit_dormant_engines({"tech_stack": ["php"]}, known) == []
        # stats 空
        import json as _json
        empty = tmp_path / "empty.json"
        empty.write_text(_json.dumps({"stats": {}}, ensure_ascii=False), encoding="utf-8")
        settings.rl_bandit_state_path = str(empty)
        assert _bandit_dormant_engines({}, known) == []
        # bandit 关闭
        settings.rl_bandit_enabled = False
        assert _bandit_dormant_engines({"tech_stack": ["php"]}, known) == []
    finally:
        settings.rl_bandit_state_path = _orig_path
        settings.rl_bandit_enabled = _orig_enabled


def test_engine_plan_bandit_dormant_enable_wins(tmp_path, monkeypatch):
    """enable 胜出：指纹路由推荐（enable）的引擎即使 bandit 空转也不被裁。"""
    from vulnclaw.core import engine_plan as _ep

    state = tmp_path / "rl.json"
    # php 栈下 ghost_scanner 20 样本零命中 = 典型空转；但它在 enable 集
    state.write_text(json.dumps({"stats": {
        "v2|php||ghost_scanner||": {"hits": 0, "fails": 20},
        "v2|php||dormant_two||": {"hits": 0, "fails": 18},
    }}), encoding="utf-8")
    monkeypatch.setattr(_ep.settings, "rl_bandit_enabled", True)
    monkeypatch.setattr(_ep.settings, "rl_bandit_state_path", str(state))
    monkeypatch.setattr(_ep.settings, "engine_plan_bandit_min_samples", 12)
    brief = {"tech_stack": ["php"], "domain": "x.com"}
    out = _ep._bandit_dormant_engines(brief, {"ghost_scanner", "dormant_two"}, enable_set={"ghost_scanner"})
    names = [d["engine"] for d in out]
    assert "ghost_scanner" not in names   # enable 胜出
    assert "dormant_two" in names         # 不在 enable 集仍裁
    # 无 enable 集时旧行为不变
    out2 = _ep._bandit_dormant_engines(brief, {"ghost_scanner", "dormant_two"})
    assert {d["engine"] for d in out2} == {"ghost_scanner", "dormant_two"}


def test_engine_plan_final_gate_enable_wins(monkeypatch):
    """终局闸门：确定性 disable 提名与最终 enable 相交时 enable 胜出（P0 照拦）。"""
    from vulnclaw.core import engine_plan as _ep

    plan = {
        "enable": ["ai_pick", "sqli"],
        "disable": [
            {"engine": "dormant_scanner", "reason": "bandit_dormant"},
            {"engine": "ai_pick", "reason": "waf_sentinel_degraded"},
            {"engine": "sqli", "reason": "ai_plan"},
        ],
        "source": "heuristic",
    }
    _final_enable = set(plan['enable'])
    plan['disable'] = [d for d in plan['disable']
                       if d['engine'] not in _ep.PRIORITY_P0 and d['engine'] not in _final_enable]
    assert {d['engine'] for d in plan['disable']} == {'dormant_scanner'}


@pytest.mark.asyncio
async def test_engine_plan_bandit_dormant_aggregates_across_params(tmp_path):
    """Round17：v2 键按 param 分裂（同引擎不同参数=不同键），dormant 必须
    按引擎聚合跨 param 统计——否则单参数 12 次失败才触发，实战永不生效。"""
    from vulnclaw.core.settings import settings as _settings
    from vulnclaw.core import engine_plan as _ep
    tmp = tmp_path / 'agg.json'
    stats = {}
    for i in range(12):
        stats[f'v2|php|p{i}|agg_scanner||'] = {'hits': 0, 'fails': 1}
    tmp.write_text(json.dumps({'stats': stats}), encoding='utf-8')
    old_path = _settings.rl_bandit_state_path
    old_min = _settings.engine_plan_bandit_min_samples
    old_enabled = _settings.rl_bandit_enabled
    _settings.rl_bandit_state_path = str(tmp)
    _settings.engine_plan_bandit_min_samples = 10
    _settings.rl_bandit_enabled = True
    try:
        got = _ep._bandit_dormant_engines({'tech_stack': ['php']}, {'agg_scanner', 'sqli'})
    finally:
        _settings.rl_bandit_state_path = old_path
        _settings.engine_plan_bandit_min_samples = old_min
        _settings.rl_bandit_enabled = old_enabled
    assert got == [{'engine': 'agg_scanner', 'reason': 'bandit_dormant'}]


@pytest.mark.asyncio
async def test_engine_plan_ai_prompt_hints_bandit_productive(tmp_path, monkeypatch):
    """Round19：AI 层 prompt 提词 bandit 历史产出——有产出引擎(hits>0)以
    engine(hits=N) 形式进 prompt；零产出/技术栈不匹配引擎不出现。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    stats = {
        'v2|php|p1|sqli||': {'hits': 5, 'fails': 2},
        'v2|php|p2|xss||': {'hits': 1, 'fails': 3},
        'v2|java|p3|sqli||': {'hits': 9, 'fails': 0},  # 跨栈不迁移
    }
    sp.write_text(_json.dumps({'stats': stats}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_ep.settings, 'engine_plan_bandit_min_samples', 12)
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"enable": ["sqli"], "disable": []}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    brief = {'tech_stack': ['php'], 'domain': 'example.com'}
    plan = await _ep.build_engine_plan(brief, ['sqli', 'xss', 'lfi'])
    pr = captured['prompt']
    assert 'sqli(hits=5,fails=2,rate=0.71)' in pr
    assert 'xss(hits=1,fails=3,rate=0.25)' in pr
    # 跨栈经验不迁移：java 栈的 sqli(hits=9) 不应出现（只聚合 php 匹配段 hits=5）
    assert 'sqli(hits=9' not in pr
    assert plan['source'] == 'llm+heuristic'
    assert 'sqli' in plan['enable']


def test_engine_plan_productive_engines_p0_and_empty_safe(tmp_path, monkeypatch):
    """Round19：productive 只提名非 P0；无经验/开关关闭返回空。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    sp = tmp_path / 'state.json'
    stats = {
        'v2|php|p1|sqli||': {'hits': 50, 'fails': 2},   # P0 不提名
        'v2|php|p2|file_upload||': {'hits': 3, 'fails': 1},
        'v2|php|p3|ghost_engine||': {'hits': 7, 'fails': 0},  # 不在 known 不提名
    }
    sp.write_text(_json.dumps({'stats': stats}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    known = {'sqli', 'file_upload'}
    rows = _ep._bandit_productive_engines({'tech_stack': ['php']}, known)
    engines = [r['engine'] for r in rows]
    # 提词不裁剪：P0 引擎（sqli hits=50）保留且排最前；ghost 不在 known 由聚合器滤
    assert engines[0] == 'sqli'
    assert 'file_upload' in engines
    assert 'ghost_engine' not in engines
    # hits 降序
    assert [r['hits'] for r in rows] == sorted([r['hits'] for r in rows], reverse=True)
    # 开关关闭 → 空
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', False)
    assert _ep._bandit_productive_engines({'tech_stack': ['php']}, known) == []
    # 文件缺失 → 空
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(tmp_path / 'missing.json'))
    assert _ep._bandit_productive_engines({'tech_stack': ['php']}, known) == []

@pytest.mark.asyncio
async def test_engine_plan_ai_prompt_warns_bandit_dormant(tmp_path, monkeypatch):
    """Round21：确定性层裁掉的 bandit_dormant 引擎同步进 AI prompt 警示行——
    AI 若仍补提 enable 属知情覆盖，不再是无数据盲提。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    stats = {
        'v2|php|p1|dirsearch||': {'hits': 0, 'fails': 15},
    }
    sp.write_text(_json.dumps({'stats': stats}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_ep.settings, 'engine_plan_bandit_min_samples', 12)
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"enable": [], "disable": []}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    brief = {'tech_stack': ['php'], 'domain': 'example.com'}
    plan = await _ep.build_engine_plan(brief, ['dirsearch', 'sqli'])
    pr = captured['prompt']
    assert 'bandit空转警示' in pr
    assert 'dirsearch' in pr
    # 确定性层 disable 含 bandit_dormant 条目
    reasons = {d.get('reason') for d in plan['disable']}
    assert 'bandit_dormant' in reasons


@pytest.mark.asyncio
async def test_engine_plan_ai_prompt_dormant_warn_absent_when_clean(tmp_path, monkeypatch):
    """Round21：无 dormant 提名时警示行显示「暂无」。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    sp.write_text(_json.dumps({'stats': {}}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"enable": [], "disable": []}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    plan = await _ep.build_engine_plan({'tech_stack': ['php']}, ['sqli'])
    assert '暂无' in captured['prompt']

@pytest.mark.asyncio
async def test_midwave_prompt_warns_bandit_dormant(tmp_path, monkeypatch):
    """Round22：中途换阵 AI prompt 带 bandit 空转上下文——extra_cull 提名有据。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    stats = {'v2|||global_dormant||': {'hits': 0, 'fails': 15}}
    sp.write_text(_json.dumps({'stats': stats}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_ep.settings, 'engine_plan_bandit_min_samples', 12)
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"extra_cull": ["global_dormant"]}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    plan = await _ep.build_midwave_plan(
        deferred=3,
        sentinel_hosts={'h1': {'ratio': 1.0, 'hits': 3, 'state': 'degraded'}},
        pending_engine_counts={'global_dormant': 4, 'sqli': 2},
        engine_names=['global_dormant', 'sqli'],
    )
    pr = captured['prompt']
    assert 'bandit历史空转' in pr
    assert 'global_dormant' in pr
    assert plan['source'] == 'llm+heuristic'


@pytest.mark.asyncio
async def test_midwave_prompt_dormant_absent_clean(tmp_path, monkeypatch):
    """Round22：空 state 时警示行显示「暂无」。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    sp.write_text(_json.dumps({'stats': {}}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"extra_cull": []}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    plan = await _ep.build_midwave_plan(
        deferred=2,
        sentinel_hosts={'h1': {'ratio': 1.0, 'hits': 3, 'state': 'degraded'}},
        pending_engine_counts={'sqli': 2},
        engine_names=['sqli'],
    )
    assert '暂无' in captured['prompt']
    assert plan['source'] == 'heuristic'

@pytest.mark.asyncio
async def test_midwave_prompt_hints_bandit_productive(tmp_path, monkeypatch):
    """Round23：中途换阵 prompt 带产出保护行——AI 提名砍除时对有产出引擎知情。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    stats = {'v2|||good_scanner||': {'hits': 5, 'fails': 2}}
    sp.write_text(_json.dumps({'stats': stats}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"extra_cull": []}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    await _ep.build_midwave_plan(
        deferred=2,
        sentinel_hosts={'h1': {'ratio': 1.0, 'hits': 3, 'state': 'degraded'}},
        pending_engine_counts={'good_scanner': 3},
        engine_names=['good_scanner'],
    )
    pr = captured['prompt']
    assert 'bandit历史产出' in pr
    assert 'good_scanner(hits=5,fails=2,rate=0.71)' in pr


@pytest.mark.asyncio
async def test_midwave_prompt_both_bits_absent_when_no_state(tmp_path, monkeypatch):
    """Round23：无 bandit 状态时空转与产出两行均「暂无」。"""
    import json as _json
    from vulnclaw.core import engine_plan as _ep
    from vulnclaw.ai.orchestration import decision_layers as _dl
    sp = tmp_path / 'state.json'
    sp.write_text(_json.dumps({'stats': {}}), encoding='utf-8')
    monkeypatch.setattr(_ep.settings, 'rl_bandit_enabled', True)
    monkeypatch.setattr(_ep.settings, 'rl_bandit_state_path', str(sp))
    monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
    captured = {}
    class FakeClient:
        async def ask(self, prompt, **kw):
            captured['prompt'] = prompt
            return '{"extra_cull": []}'
    import vulnclaw.ai.core as _aic
    monkeypatch.setattr(_aic, 'get_llm_client', lambda: FakeClient())
    await _ep.build_midwave_plan(
        deferred=1,
        sentinel_hosts={'h1': {'ratio': 1.0, 'hits': 3, 'state': 'degraded'}},
        pending_engine_counts={'sqli': 1},
        engine_names=['sqli'],
    )
    pr = captured['prompt']
    assert pr.count('暂无') >= 2

class TestBanditAggTechCrossMatch:
    """Round32：_bandit_v2_engine_agg 键 tech 段词元交叉匹配（存量 Server 原文键兼容）。"""

    def _write_state(self, path, stats):
        path.write_text(json.dumps({"stats": stats}), encoding="utf-8")

    def test_cross_match_matches_token_inside_noisy_key(self, tmp_path, monkeypatch):
        # brief=python 与存量键 tech 段 'basehttp/0.6 python/3.14.6'（词元含 python）→ 匹配
        from vulnclaw.core import engine_plan as _ep
        self._write_state(tmp_path / "st.json", {
            "v2|basehttp/0.6 python/3.14.6|q|sqli||": {"hits": 0, "fails": 20},
        })
        monkeypatch.setattr(_ep.settings, "rl_bandit_enabled", True)
        monkeypatch.setattr(_ep.settings, "rl_bandit_state_path", str(tmp_path / "st.json"))
        agg = _ep._bandit_v2_engine_agg({"tech_stack": ["python"]}, {"sqli"})
        assert agg.get("sqli") == [0, 20]

    def test_cross_match_excludes_foreign_stack(self, tmp_path, monkeypatch):
        # brief=php 与 python 噪音键词元无交叉 → 排除（不跨栈误判）
        from vulnclaw.core import engine_plan as _ep
        self._write_state(tmp_path / "st.json", {
            "v2|basehttp/0.6 python/3.14.6|q|sqli||": {"hits": 0, "fails": 20},
        })
        monkeypatch.setattr(_ep.settings, "rl_bandit_enabled", True)
        monkeypatch.setattr(_ep.settings, "rl_bandit_state_path", str(tmp_path / "st.json"))
        agg = _ep._bandit_v2_engine_agg({"tech_stack": ["php"]}, {"sqli"})
        assert agg == {}

    def test_clean_exact_key_still_matches(self, tmp_path, monkeypatch):
        # 规范名精确键（新源头）原语义不变
        from vulnclaw.core import engine_plan as _ep
        self._write_state(tmp_path / "st.json", {
            "v2|python|q|sqli||": {"hits": 2, "fails": 1},
        })
        monkeypatch.setattr(_ep.settings, "rl_bandit_enabled", True)
        monkeypatch.setattr(_ep.settings, "rl_bandit_state_path", str(tmp_path / "st.json"))
        agg = _ep._bandit_v2_engine_agg({"tech_stack": ["python"]}, {"sqli"})
        assert agg.get("sqli") == [2, 1]


def test_engine_plan_ai_prompt_shows_hit_rate(tmp_path):
    """Round50: bandit productive rows must carry fails + hit_rate so the AI
    layer sees 302 hits out of 800 (rate 0.38) differently from 44 out of 54
    (rate 0.81) instead of raw hits only.
    """
    import asyncio as _asyncio
    import json as _json
    import vulnclaw.core.engine_plan as _ep
    import vulnclaw.ai.orchestration.decision_layers as _dl
    import vulnclaw.ai.core as _aicore
    st = {'stats': {
        'v2|||js_library_cve||': {'hits': 302, 'fails': 500},
        'v2|||dependency_manifest||': {'hits': 44, 'fails': 10},
    }}
    f = tmp_path / 'state.json'
    f.write_text(_json.dumps(st), encoding='utf-8')
    _orig_state, _orig_en = _ep.settings.rl_bandit_state_path, _ep.settings.rl_bandit_enabled
    _ep.settings.rl_bandit_state_path = str(f)
    _ep.settings.rl_bandit_enabled = True
    captured = {}
    class _Fake:
        async def ask(self, prompt, **kw):
            captured['p'] = prompt
            return '{"enable": ["sqli"], "disable": []}'
    _ot3, _oc = _dl.three_layer_enabled, _aicore.get_llm_client
    _dl.three_layer_enabled = lambda: True
    _aicore.get_llm_client = lambda *a, **k: _Fake()
    try:
        _asyncio.run(_ep.build_engine_plan({'tech_stack': [], 'waf_detected': False},
            ['sqli', 'js_library_cve', 'dependency_manifest', 'xss']))
        p = captured['p']
        assert 'js_library_cve(hits=302,fails=500,rate=0.38)' in p
        assert 'dependency_manifest(hits=44,fails=10,rate=0.81)' in p
    finally:
        _dl.three_layer_enabled = _ot3
        _aicore.get_llm_client = _oc
        _ep.settings.rl_bandit_state_path = _orig_state
        _ep.settings.rl_bandit_enabled = _orig_en


def test_midwave_prompt_shows_hit_rate(tmp_path):
    """Round50: midwave prompt productive line must carry hit_rate too.
    """
    import asyncio as _asyncio
    import json as _json
    import vulnclaw.core.engine_plan as _ep
    import vulnclaw.ai.orchestration.decision_layers as _dl
    import vulnclaw.ai.core as _aicore
    st = {'stats': {'v2|||js_library_cve||': {'hits': 302, 'fails': 500}}}
    f = tmp_path / 'state.json'
    f.write_text(_json.dumps(st), encoding='utf-8')
    _orig_state, _orig_en = _ep.settings.rl_bandit_state_path, _ep.settings.rl_bandit_enabled
    _ep.settings.rl_bandit_state_path = str(f)
    _ep.settings.rl_bandit_enabled = True
    captured = {}
    class _Fake:
        async def ask(self, prompt, **kw):
            captured['p'] = prompt
            return '{"extra_cull": []}'
    _ot3, _oc = _dl.three_layer_enabled, _aicore.get_llm_client
    _dl.three_layer_enabled = lambda: True
    _aicore.get_llm_client = lambda *a, **k: _Fake()
    try:
        _asyncio.run(_ep.build_midwave_plan(3, {'h': {'state': 'degraded', 'ratio': 1.0, 'hits': 3}}, {}, ['sqli', 'js_library_cve']))
        p = captured['p']
        assert 'js_library_cve(hits=302,fails=500,rate=0.38)' in p
    finally:
        _dl.three_layer_enabled = _ot3
        _aicore.get_llm_client = _oc
        _ep.settings.rl_bandit_state_path = _orig_state
        _ep.settings.rl_bandit_enabled = _orig_en
class TestTechProviderLangFirst:
    """Round54：tech_stack[0] 字母序恒吃服务器名（Nginx < PHP），
    bandit v2 键 tech 段语言/框架经验永不入键 → tech_provider 语言优先。"""

    def test_tech_provider_prefers_app_stack_over_server_name(self):
        # 真实导入 orchestrator 的服务器名单 + lambda 语义（不实例化 orchestrator）
        from vulnclaw.ai.orchestration.orchestrator import _SERVER_TECH_TOKENS
        def _provider(ts):
            # 与 orchestrator 真实 lambda 同语义：返回单元素列表（SmartTaskQueue 消费 _techs[0]）
            return (lambda _v: [_v] if _v else [])(
                next((t for t in (ts or []) if str(t) not in _SERVER_TECH_TOKENS),
                    ((ts or []) or [None])[0]))
        assert _provider(['Nginx', 'PHP']) == ['PHP']
        assert _provider(['Apache', 'WordPress', 'PHP']) == ['WordPress']
        # 纯服务器栈回退首项（宁有服务器名勿空）
        assert _provider(['Nginx', 'Caddy']) == ['Nginx']
        # 空栈回 []
        assert _provider([]) == []

    def test_tech_provider_server_list_excludes_app_stacks(self):
        from vulnclaw.ai.orchestration.orchestrator import _SERVER_TECH_TOKENS
        # 应用栈不得进服务器名单（否则语言经验被误杀——首轮值集实现踩过）
        for bad in ('PHP', 'ASP.NET', 'Node.js', 'WordPress', 'Django'):
            assert bad not in _SERVER_TECH_TOKENS
        for srv in ('Nginx', 'Apache', 'IIS', 'Tomcat'):
            assert srv in _SERVER_TECH_TOKENS

    def test_orchestrator_tech_provider_lang_first_static(self):
        src = open(r'C:/Users/39624/Desktop/pentest_platform/src/vulnclaw/ai/orchestration/orchestrator.py', encoding='utf-8').read()
        assert 'next((t for t in (getattr(self, "_recon_brief", {}) or {}).get("tech_stack") or []' in src
        assert '[_v] if _v else []' in src
        assert '_SERVER_TECH_TOKENS = frozenset({' in src

class TestBanditStackProfile:
    """Round61：开局 prompt 栈级喂养深度画像（引擎数/任务数/命中数）。"""

    def test_engine_plan_ai_prompt_shows_stack_profile(self, monkeypatch):
        import vulnclaw.ai.core as _aicore
        import vulnclaw.ai.orchestration.decision_layers as _dl
        import vulnclaw.core.engine_plan as _ep
        from vulnclaw.core.scanner import get_engine_inventory

        captured = {}

        class _FakeClient:
            async def ask(self, prompt, **kw):
                captured['prompt'] = prompt
                return '{"enable": ["sqli"], "disable": []}'

        monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
        monkeypatch.setattr(_aicore, 'get_llm_client', lambda: _FakeClient())
        known = set(get_engine_inventory()['names'])
        plan = _run(build_engine_plan({'domain': 'php', 'tech_stack': ['php']}, known))
        p = captured.get('prompt', '')
        assert 'bandit栈级画像(本栈累计): ' in p
        assert '暂无' not in p.split('bandit栈级画像')[1].split('|')[0]
        # 真实 state：引擎数>0
        import re as _re
        m = _re.search(r'引擎数=(\d+)', p)
        assert m and int(m.group(1)) > 0
        assert plan.get('source') == 'llm+heuristic'

    def test_engine_plan_ai_prompt_profile_absent_when_bandit_off(self, monkeypatch):
        import vulnclaw.ai.core as _aicore
        import vulnclaw.ai.orchestration.decision_layers as _dl
        import vulnclaw.core.engine_plan as _ep
        from vulnclaw.core.settings import settings
        from vulnclaw.core.scanner import get_engine_inventory

        captured = {}

        class _FakeClient:
            async def ask(self, prompt, **kw):
                captured['prompt'] = prompt
                return '{"enable": ["sqli"], "disable": []}'

        monkeypatch.setattr(_dl, 'three_layer_enabled', lambda: True)
        monkeypatch.setattr(_aicore, 'get_llm_client', lambda: _FakeClient())
        monkeypatch.setattr(settings, 'rl_bandit_enabled', False)
        known = set(get_engine_inventory()['names'])
        _run(build_engine_plan({'domain': 'php', 'tech_stack': ['php']}, known))
        p = captured.get('prompt', '')
        assert 'bandit栈级画像(本栈累计): 暂无' in p


class TestAiLayerFailureObservable:
    """Round62: AI 层失败必须 warning 可观测——实战扫描 10:17:57-10:18:13 AI 层静默降级零痕迹。"""

    def test_ai_layer_failure_logs_warning_not_debug(self):
        with open("src/vulnclaw/core/engine_plan.py", "r", encoding="utf-8") as fh:
            src = fh.read()
        assert 'logger.warning(f"[EnginePlan] AI 层失败（回退确定性计划）' in src
        assert 'logger.debug(f"[EnginePlan] AI 层失败' not in src


class TestMidwavePreDeadline:
    """Round64: 中途换阵前置换守卫——deadline 清队抢先吃 pending 导致换阵永不触发的缺口封死。"""

    def test_midwave_helper_exists(self):
        root = Path(__file__).resolve().parents[1]
        orch = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'orchestrator.py').read_text(encoding='utf-8')
        ex = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'phases' / 'phases_executor.py').read_text(encoding='utf-8')
        assert 'async def _midwave_cull' in orch, 'helper 方法缺失'
        assert 'await self._midwave_cull()' in orch, 'drain 补跑轮未消费 helper'
        assert '_midwave_cull()' in ex, 'deadline enforcer 未消费 helper'

    def test_enforcer_calls_midwave_before_deadline_clear(self):
        root = Path(__file__).resolve().parents[1]
        src = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'phases' / 'phases_executor.py').read_text(encoding='utf-8')
        # 正确顺序：换阵 → sleep(attack_budget) → fail_all_pending 清队
        i_mid = src.find('_midwave_cull()')
        i_sleep = src.find('await asyncio.sleep(attack_budget)')
        i_clear = src.find('fail_all_pending(', i_sleep)
        assert i_mid >= 0 and i_sleep > i_mid and i_clear > i_sleep, \
            'enforcer 顺序错误：必须先换阵再睡到预算尽再清队'
        assert 'deadline 前置换阵' in src


class TestAttackBudgetReserveCeiling:
    """Round68: reserve 按比例封顶——默认 reserve=3600 与 max_scan_time=3600 相当时完整性放宽恒死代码。"""

    def test_reserve_capped_by_scan_ratio(self):
        root = Path(__file__).resolve().parents[1]
        src = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'phases' / 'phases_executor.py').read_text(encoding='utf-8')
        assert 'min(float(settings.attack_budget_reserve_s or 3600),' in src, 'reserve 未按比例封顶'
        assert 'max(60.0, _max_scan * 0.35)' in src, '比例下限 60s 缺失'
        # 放宽只增不减：ceiling 大于 adaptive 才生效
        assert 'if _ceiling > attack_budget:' in src, '放宽条件丢失（必须只放宽不收紧）'


class TestDrainCapAttackFloor:
    """Round69: drain+hard_cap 场景 attack 预算下限提升——20s adaptive 配 176 任务必然批量倒挂判败。"""

    def test_drain_cap_budget_floor(self):
        root = Path(__file__).resolve().parents[1]
        src = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'phases' / 'phases_executor.py').read_text(encoding='utf-8')
        assert 'attack_budget = max(attack_budget, _outer * 0.75)' in src, 'drain+cap 下限提升缺失'
        # 条件必须限定 completeness 模式且 hard cap > 0（非 drain 场景不得动预算）
        assert 'float(settings.scan_drain_hard_cap_s or 0) > 0:' in src, 'cap>0 限定缺失'


class TestFingerprintInvisibleVendorProbes:
    """r14f 复扫回归（r14j）：厂商探针引擎豁免——指纹不可见族补 fastjson/shiro。

    根因：fastjson_deserialization / shiro_rememberme 是 POST-only 厂商探针
    （payload 不进首页 HTML/JS），recon 指纹「看不见」⇒ LLM 开局规划
    （source=llm+heuristic）按指纹裁剪必误杀——r14f 实测 fastjson C1→C0、
    shiro H8→H1（bandit hits>0 排除 bandit_dormant 根因）。修复：注册名
    补进 FINGERPRINT_INVISIBLE_ENGINES，豁免 ai_plan 与 bandit_dormant
    两路裁剪（P0 兜底之外的第二层漏报防线）。
    """

    _VENDOR_PROBES = ("fastjson_deserialization", "shiro_rememberme")

    def test_vendor_probes_in_exemption_table(self):
        # 两个厂商探针引擎注册名进豁免表（注册名与引擎注册表逐字一致）
        from vulnclaw.core.engine_plan import FINGERPRINT_INVISIBLE_ENGINES
        for eng in self._VENDOR_PROBES:
            assert eng in FINGERPRINT_INVISIBLE_ENGINES
        # 既有豁免不回归：R151 两 llm 引擎保留
        for legacy in ("llm_injection", "llm_agent_injection"):
            assert legacy in FINGERPRINT_INVISIBLE_ENGINES

    @pytest.mark.asyncio
    async def test_ai_plan_does_not_cull_vendor_probes(self):
        # LLM 开局规划把两探针提进 disable ⇒ 终局闸门豁免生效（不被裁剪）；
        # 普通引擎仍正常裁剪——豁免不是全量不过滤。
        from vulnclaw.core import engine_plan as _ep
        import vulnclaw.ai.orchestration.decision_layers as _dl
        import vulnclaw.ai.core as _aicore

        captured = {}

        class _FakeClient:
            async def ask(self, prompt, **kw):
                captured['prompt'] = prompt
                return ('{"enable": [], "disable": ["fastjson_deserialization",'
                        ' "shiro_rememberme", "backup_file_leak"]}')

        _ot3, _oc = _dl.three_layer_enabled, _aicore.get_llm_client
        _dl.three_layer_enabled = lambda: True
        _aicore.get_llm_client = lambda *a, **k: _FakeClient()
        try:
            plan = await _ep.build_engine_plan(
                {"tech_stack": ["php"]},
                ["fastjson_deserialization", "shiro_rememberme",
                 "backup_file_leak", "sqli"],
            )
        finally:
            _dl.three_layer_enabled = _ot3
            _aicore.get_llm_client = _oc
        assert plan["source"] == "llm+heuristic"
        disabled = {d["engine"] for d in plan["disable"]}
        assert "fastjson_deserialization" not in disabled
        assert "shiro_rememberme" not in disabled
        assert "backup_file_leak" in disabled

    def test_bandit_dormant_does_not_nominate_vendor_probes(self, tmp_path, monkeypatch):
        # bandit_dormant 路同样豁免：零命中统计不再提名两探针引擎；既有 dormant 行为不回归。
        from vulnclaw.core import engine_plan as _ep
        state = tmp_path / "bandit.json"
        state.write_text(json.dumps({"stats": {
            "v2|java|q|fastjson_deserialization||": {"hits": 0, "fails": 20},
            "v2|java|q|shiro_rememberme||": {"hits": 0, "fails": 20},
            "v2|java|q|ghost_scanner||": {"hits": 0, "fails": 20},
        }}), encoding="utf-8")
        monkeypatch.setattr(_ep.settings, "rl_bandit_enabled", True)
        monkeypatch.setattr(_ep.settings, "rl_bandit_state_path", str(state))
        monkeypatch.setattr(_ep.settings, "engine_plan_bandit_min_samples", 12)
        out = _ep._bandit_dormant_engines(
            {"tech_stack": ["java"]},
            {"fastjson_deserialization", "shiro_rememberme", "ghost_scanner"},
        )
        names = [d["engine"] for d in out]
        assert "fastjson_deserialization" not in names
        assert "shiro_rememberme" not in names
        assert "ghost_scanner" in names

    @pytest.mark.asyncio
    async def test_heuristic_path_keeps_exemption(self):
        # AI 关闭（纯确定性路由）时终局闸门豁免仍生效——豁免是闸门属性而非 AI 层属性。
        from vulnclaw.core import engine_plan as _ep
        import vulnclaw.ai.orchestration.decision_layers as _dl
        _ot3 = _dl.three_layer_enabled
        _dl.three_layer_enabled = lambda: False
        try:
            plan = await _ep.build_engine_plan(
                {"waf_detected": "cloudflare", "forms": []},
                ["fastjson_deserialization", "shiro_rememberme", "backup_file_leak"],
            )
        finally:
            _dl.three_layer_enabled = _ot3
        assert plan["source"] == "heuristic"
        disabled = {d["engine"] for d in plan["disable"]}
        assert "fastjson_deserialization" not in disabled
        assert "shiro_rememberme" not in disabled
        assert "backup_file_leak" in disabled
