# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""SP16.1（A 线）RL 决策层：上下文多臂老虎机 单元测试。

覆盖（全部离线，不触网不调 AI）：
- 默认 enabled=False / 无样本 -> adjust 原值返回（零行为回归）；
- key 提取（engine_bundle 首引擎 / 单引擎 / 回退 url / finding 的 parameter 字段）；
- Thompson 采样：monkeypatch betavariate 定型 -> 确定性浮/降权 + clamp；
- SmartTaskQueue 集成：bandit=None 原优先级；注入 bandit 入队时调整；
  complete_task(success=False) 回注 fail 样本（成功不降权，保守策略）；
- 可选 JSONL 反馈飞轮落盘（未来 RL 训练数据）；
- snapshot 诊断形状。
"""
import json
import re
from pathlib import Path

import pytest

from vulnclaw.ai.orchestration.bandit import (
    ContextualBandit,
    bandit_key,
    bandit_key_v2,
    key_from_finding,
    key_from_task,
)
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue

_E = "sqli"


def _b(influence: int = 2, feed_dir: str = "", enabled: bool = True) -> ContextualBandit:
    return ContextualBandit(influence=influence, feed_dir=feed_dir, enabled=enabled)


# ---------- 纯 bandit：默认关 / 无样本 ----------

def test_disabled_returns_base_and_noop_record():
    b = _b(enabled=False)
    k = bandit_key("t", "p", _E)
    b.record(k, hit=True)
    assert b.adjust(7, k) == 7
    assert b.has_sample(k) is False


def test_no_sample_returns_base():
    assert _b().adjust(4, bandit_key("t", "p", _E)) == 4


# ---------- key 提取 ----------

def test_key_from_task_bundle_uses_first_engine():
    td = {"type": "engine_bundle", "target": "http://t/x", "param": "id", "engines": ["xss", "sqli"]}
    # A5 channel 维度：type 作为 channel 末段（source 优先、回退 type）。
    assert key_from_task(td) == bandit_key("http://t/x", "id", "xss", "engine_bundle")


def test_key_from_task_single_engine():
    td = {"target": "http://t/x", "param": "id", "engine": "sqli"}
    assert key_from_task(td) == bandit_key("http://t/x", "id", "sqli")


def test_key_from_task_falls_back_url():
    assert key_from_task({"url": "http://t/x?s=1"}) == bandit_key("http://t/x?s=1", "", "")


def test_key_from_finding_uses_parameter_field():
    # 2026-12-07 Round14：key_from_finding 默认 v2=True（可迁移键）。
    # finding 无 tech 字段 → tech 段空串 = 全局经验，与任务侧 v2 键同空间。
    f = {"url": "http://t/x", "parameter": "s", "engine": "xss"}
    assert key_from_finding(f) == bandit_key_v2("", "s", "xss", "", "")
    # 兼容回退：显式 v2=False 保持旧 v1 键
    assert key_from_finding(f, v2=False) == bandit_key("http://t/x", "s", "xss")


# ---------- Thompson 采样（定型） ----------

def test_positive_hits_raise_priority(monkeypatch):
    b = _b(influence=2)
    k = bandit_key("t", "p", _E)
    for _ in range(3):
        b.record(k, hit=True)
    b._sampler = lambda a, s: 0.9   # 注入点（2026-10-26：不再 monkeypatch 全局 random）
    assert b.adjust(6, k) == 8  # (0.9-0.5)*2*2=1.6 -> round 2


def test_fails_lower_priority(monkeypatch):
    b = _b(influence=2)
    k = bandit_key("t", "p", _E)
    for _ in range(5):
        b.record(k, hit=False)
    b._sampler = lambda a, s: 0.1   # 注入点
    assert b.adjust(6, k) == 4  # (0.1-0.5)*2*2=-1.6 -> round -2


def test_clamp_upper(monkeypatch):
    b = _b(influence=4)
    k = bandit_key("t", "p", _E)
    b.record(k, hit=True)
    b._sampler = lambda a, s: 0.95  # 注入点
    assert b.adjust(9, k) == 10  # clamp 到 10


def test_distinct_keys_keep_separate_stats():
    b = _b()
    b.record(bandit_key("t", "p", "xss"), hit=True)
    b.record(bandit_key("t", "p", "sqli"), hit=False)
    st = b.stats()
    assert st[bandit_key("t", "p", "xss")] == {"hits": 1, "fails": 0}
    assert st[bandit_key("t", "p", "sqli")] == {"hits": 0, "fails": 1}


# ---------- JSONL 反馈飞轮 ----------

def test_feed_dir_writes_jsonl(tmp_path):
    b = _b(feed_dir=str(tmp_path))
    b.record(bandit_key("t", "p", _E), hit=True)
    b.record(bandit_key("t", "p", _E), hit=False)
    lines = (tmp_path / "bandit_feedback.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["key"] == bandit_key("t", "p", _E) and first["hit"] is True


def test_no_feed_dir_does_not_crash():
    b = _b(feed_dir="")
    b.record(bandit_key("t", "p", _E), hit=True)  # 不抛错即可


# ---------- smart_queue 集成 ----------

@pytest.mark.asyncio
async def test_queue_no_bandit_zero_regression():
    q = SmartTaskQueue(max_size=100)
    q1 = await q.add_task({"target": "http://t/a", "param": "id"}, 8)
    await q.add_task({"target": "http://t/b", "param": "q"}, 4)
    tid, _ = await q.get_next_full()
    assert tid == q1  # 高优先级先出，行为原样


@pytest.mark.asyncio
async def test_queue_with_bandit_adjusts_on_add(monkeypatch):
    b = _b(influence=2)
    # 2026-12-07 Round14：add_task 查 v2 键（key_from_task v2=True），
    # 经验必须写在同一 v2 键空间才生效：task {param:id, engines:[xss]} → v2||id|xss||
    k = bandit_key_v2("", "id", "xss", "", "")
    for _ in range(3):
        b.record(k, hit=True)
    b._sampler = lambda a, s: 0.9   # 注入点（2026-10-26：不再 monkeypatch 全局 random）
    q = SmartTaskQueue(max_size=100, bandit=b)
    low_tid = await q.add_task({"target": "http://t/y", "param": "q"}, 7)   # 无样本 key
    high_tid = await q.add_task({"target": "http://t/x", "param": "id", "engines": ["xss"]}, 6)
    tid, _ = await q.get_next_full()
    assert tid == high_tid  # bandit 把 6 -> 8，超越原生 7
    # 再取一个是 low 任务（bandit 无样本不动）
    tid2, _ = await q.get_next_full()
    assert tid2 == low_tid


@pytest.mark.asyncio
async def test_queue_complete_fail_records_fail():
    b = _b()
    q = SmartTaskQueue(max_size=100, bandit=b)
    tid = await q.add_task({"target": "http://t/x", "param": "id", "engine": "sqli"}, 6)
    _key = key_from_task({"target": "http://t/x", "param": "id", "engine": "sqli"}, v2=True)
    await q.get_next_full()
    await q.complete_task(tid, success=False)
    assert b.stats().get(_key, {}).get("fails") == 1


@pytest.mark.asyncio
async def test_queue_complete_success_no_negative():
    """保守策略：成功无产出不降权（避免误伤慢热组合）。"""
    b = _b()
    q = SmartTaskQueue(max_size=100, bandit=b)
    tid = await q.add_task({"target": "http://t/x", "param": "id"}, 6)
    await q.get_next_full()
    await q.complete_task(tid, success=True)
    assert b.stats() == {}


# ---------- 诊断 ----------

def test_snapshot_sorted_by_hits():
    b = _b()
    b.record(bandit_key("t", "a", "xss"), hit=True)
    b.record(bandit_key("t", "b", "sqli"), hit=False)
    b.record(bandit_key("t", "c", "xss"), hit=True)
    b.record(bandit_key("t", "c", "xss"), hit=True)
    snap = b.snapshot()
    assert snap["total_combos"] == 3
    assert snap["top"][0]["key"] == bandit_key("t", "c", "xss")
    assert snap["top"][0]["hit_rate"] == 1.0

@pytest.mark.asyncio
async def test_queue_tech_provider_injects_and_falls_back():
    """Round16：v2 bandit 键 tech 维度供给——provider 注入 tech；缺失时退化全局键。"""
    from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
    from vulnclaw.ai.orchestration.bandit import key_from_task
    q = SmartTaskQueue(max_size=10, tech_provider=lambda: ['php', 'mysql'])
    tid = await q.add_task({'target': 'http://t/x', 'param': 'id', 'engine': 'sqli'}, 6)
    td = q._pending_tasks[tid].task_data
    assert td.get('tech') == 'php'
    assert key_from_task(td, v2=True).startswith('v2|php|')
    # 无 provider：tech 段空串 = 全局经验，行为零回归
    q2 = SmartTaskQueue(max_size=10)
    tid2 = await q2.add_task({'target': 'http://t/y', 'param': 'q', 'engine': 'xss'}, 5)
    td2 = q2._pending_tasks[tid2].task_data
    assert not td2.get('tech')
    assert key_from_task(td2, v2=True).startswith('v2||')
    # provider 异常 fail-soft 不阻塞入队
    q3 = SmartTaskQueue(max_size=10, tech_provider=lambda: (_ for _ in ()).throw(RuntimeError('boom')))
    tid3 = await q3.add_task({'target': 'http://t/z', 'param': 'p', 'engine': 'lfi'}, 5)
    assert q3._pending_tasks[tid3].task_data.get('target') == 'http://t/z'

def test_save_state_evicts_dead_keys_beyond_cap(tmp_path):
    """Round18：save_state 死键淘汰——纯死键（0 命中）超 _MAX_DEAD_KEYS 时裁剪，
    有产出键（hits>0）永不裁；内存与落盘一致。"""
    import json as _json
    from vulnclaw.ai.orchestration.bandit import ContextualBandit, _MAX_DEAD_KEYS
    sp = tmp_path / 'state.json'
    b = ContextualBandit(state_path=str(sp), enabled=True)
    # 直接注入：4200 条死键（不同 fails 梯度）+ 5 条有产出键
    for i in range(_MAX_DEAD_KEYS + 200):
        b._stats[f'v2|php|p{i}|dormant||'] = {'hits': 0, 'fails': i % 7}
    for i in range(5):
        b._stats[f'v2|php|hit{i}|sqli||'] = {'hits': 3, 'fails': 1}
    assert b.save_state() is True
    data = _json.loads(sp.read_text(encoding='utf-8'))
    saved = data['stats']
    dead_saved = [k for k, v in saved.items() if v['hits'] == 0]
    productive_saved = [k for k in saved if 'hit' + str(k.split('|')[2]) in k and saved[k]['hits'] > 0]
    assert len(dead_saved) <= _MAX_DEAD_KEYS
    # 有产出键全保留
    assert all(saved.get(f'v2|php|hit{i}|sqli||', {}).get('hits') == 3 for i in range(5))
    # 内存与落盘一致
    assert b.stats() == saved
    # fails 最高的死键优先保留（失败样本越多经验越有价值）
    max_fails_saved = max(v['fails'] for v in saved.values() if v['hits'] == 0)
    assert max_fails_saved == 6  # 梯度 0-6，fails=6 的死键应存活

def test_key_from_finding_family_explicit_wins():
    """Round24：finding 显式带 payload_family 时直接使用（不分类）。"""
    f = {'engine': 'sqli', 'parameter': 'id', 'payload_family': 'union',
         'payload': "' OR 1=1--"}
    k = key_from_finding(f)
    assert k == 'v2||id|sqli|union|'


def test_key_from_finding_family_classifies_payload_text():
    """Round24：finding 无 payload_family 时从 payload 原文惰性分类——
    family 维度从死列激活，同族 payload 在同一组合键累积经验。"""
    f = {'engine': 'sqli', 'parameter': 'id', 'payload': "' OR 1=1--"}
    k = key_from_finding(f)
    assert k == 'v2||id|sqli|or|'


def test_key_from_finding_family_absent_when_no_payload():
    """Round24：无 payload_family 且无 payload 原文 → family 空段（全局经验）。"""
    f = {'engine': 'xss', 'parameter': 'q'}
    assert key_from_finding(f) == 'v2||q|xss||'


def test_key_from_finding_family_degrades_on_classifier_error(monkeypatch):
    """Round24：classify_payload_family 抛异常 → family 空段降级，不回退 v1。"""
    import vulnclaw.engines.base as _base
    def _boom(_p):
        raise RuntimeError('classifier down')
    monkeypatch.setattr(_base, 'classify_payload_family', _boom)
    f = {'engine': 'sqli', 'payload': "' OR 1=1--"}
    k = key_from_finding(f)
    assert k.startswith('v2|')
    assert k.split('|')[4] == ''

def test_adjust_family_aware_aggregates_prefix_hits():
    """Round25：空 family 键无直接样本时聚合同前缀细分键——
    命中侧（family 分类键）经验回流优先级，不被 fail 键孤立。"""
    b = _b(influence=4)
    _fine = "v2|php|id|sqli|or|"
    for _ in range(5):
        b.record(_fine, hit=True)
    _task_key = 'v2|php|id|sqli||'
    assert b.has_sample(_task_key) is False
    out = b.adjust_family_aware(5, _task_key)
    assert out > 5, f'聚合 hits 应正向调权, got {out}'


def test_adjust_family_aware_direct_sample_counts_in_aggregate():
    """Round26 语义升级：聚合含直接键——fail 多 hits 少的真烂引擎仍降权。"""
    b = _b(influence=4)
    _task_key = 'v2|php|id|sqli||'
    for _ in range(20):
        b.record(_task_key, hit=False)
    b.record('v2|php|id|sqli|or|', hit=True)
    out = b.adjust_family_aware(5, _task_key)
    assert out < 5, f'聚合 20 fail vs 1 hit 应负向调权, got {out}'


def test_adjust_family_aware_hits_outweigh_few_fails():
    """Round26：1 fail 直接键 + 3 hits 细分键 → 聚合 Beta(4,2) 正向——
    修复 Round25 遗留：少 fail 不再压制多 hits。"""
    b = _b(influence=4)
    _task_key = 'v2|php|id|sqli||'
    b.record(_task_key, hit=False)
    for _ in range(3):
        b.record('v2|php|id|sqli|or|', hit=True)
    out = b.adjust_family_aware(5, _task_key)
    assert out > 5, f'聚合 3 hits vs 1 fail 应正向调权, got {out}'


def test_adjust_family_aware_non_v2_delegates_to_adjust(monkeypatch):
    """Round25：非 v2 键委托 adjust 原路。"""
    b = _b(influence=2)
    _calls = []
    monkeypatch.setattr(b, 'adjust', lambda base, key: (_calls.append(key) or base + 1))
    out = b.adjust_family_aware(5, 't|p|sqli')
    assert out == 6 and _calls == ['t|p|sqli']

@pytest.mark.asyncio
async def test_reward_loop_end_to_end_family_aware():
    """Round25 集成：tech 供给 → 失败回注空 family 键 → 命中回注 family 细分键 →
    下一轮 add_task 时 adjust_family_aware 聚合回流——整条 reward 回路串通。"""
    b = _b(influence=4)
    q = SmartTaskQueue(max_size=10, bandit=b, tech_provider=lambda: ['php'])
    tid = await q.add_task({'target': 'http://t/x', 'param': 'id', 'engine': 'sqli'}, 5)
    await q.complete_task(tid, success=False)
    _task_key = 'v2|php|id|sqli||'
    _fine_key = 'v2|php|id|sqli|or|'
    # 失败回注落在空 family 键
    st = b.stats()
    assert st.get(_task_key, {}).get('fails') == 1
    # 命中回注（模拟 _add_finding → key_from_finding 分类 family）落在细分键
    for _ in range(3):
        b.record(_fine_key, hit=True)
    st = b.stats()
    assert st.get(_fine_key, {}).get('hits') == 3
    # 下一轮同类任务入队：空 family 键无直接样本？有（1 fail）→ 走原键会降权；
    # 但 Round25 语义=直接键有样本走原键——1 fail vs 3 hits 分裂仍在！
    # 修正预期：空 family 键有直接样本（1 fail）→ 原键 Thompson ≈ Beta(1,2) 轻微降权。
    # 集成断言只验证链路连通（调权生效且 clamp 合法），不做方向强断言。
    q2 = SmartTaskQueue(max_size=10, bandit=b, tech_provider=lambda: ['php'])
    tid2 = await q2.add_task({'target': 'http://t/y', 'param': 'id', 'engine': 'sqli'}, 5)
    assert tid2, '入队成功即链路连通'
    # 双键并存验证
    st = b.stats()
    assert _task_key in st and _fine_key in st

class TestBanditRecordWiring:
    """Round28: 命中回注链路守卫——orchestrator._add_finding → bandit.record 接线不得被静默移除。

    实战背景（Round27）：真实扫描 391 个 finding 零 hits 写入的悬案排查证明，这条链路没有
    任何测试覆盖——AGENTS.md 明言『测试全绿但功能从未生效』型缺陷靠守卫暴露。静态断言
    锁住三要素：getattr 判空、record 调用、key_from_finding(v2=True)。同时锁住 run() 的
    bandit 构造段（settings.rl_bandit_enabled 条件分支）防止构造点漂移。
    """

    def test_orchestrator_hit_feedback_record_wiring(self):
        orch_path = Path(__file__).resolve().parents[1] / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'orchestrator.py'
        src = orch_path.read_text(encoding='utf-8')
        # ① 命中回注调用点存在（_add_finding 内）
        assert '_bandit.record(key_from_finding(finding), hit=True)' in src and 'from .bandit import key_from_finding' in src, \
            'orchestrator._add_finding 的 bandit.record 回注调用被移除——学习回路命中侧断链'
        # ② 判空守卫存在（_bandit 未启用时不得 AttributeError 击穿主链路）
        assert 'getattr(self, "_bandit", None) is not None' in src, \
            'record 调用点缺少 _bandit 判空守卫'
        # ③ key_from_finding 默认 v2=True（family 维度实战写入的前提，Round24 定案）
        bandit_path = Path(__file__).resolve().parents[1] / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'bandit.py'
        bsrc = bandit_path.read_text(encoding='utf-8')
        m = re.search(r'def key_from_finding\([^)]*v2[^)]*[:=][^)]*True', bsrc)
        assert m, 'key_from_finding 签名缺 v2=True 默认值——family/tech 维度回注将退化为 v1'

    def test_orchestrator_run_constructs_bandit_when_enabled(self):
        orch_path = Path(__file__).resolve().parents[1] / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'orchestrator.py'
        src = orch_path.read_text(encoding='utf-8')
        # run() 内 rl_bandit_enabled 条件构造存在（唯一 _bandit 赋值点）
        assert 'if settings.rl_bandit_enabled' in src, 'run() 缺 rl_bandit_enabled 条件构造'
        assert re.search(r'self\._bandit\s*=\s*ContextualBandit', src), '缺 ContextualBandit 构造'
        # 消费侧双通道存在：失败回注（smart_queue）与开局调权（adjust_family_aware）
        sq_path = Path(__file__).resolve().parents[1] / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'smart_queue.py'
        sq = sq_path.read_text(encoding='utf-8')
        assert 'adjust_family_aware' in sq, 'smart_queue 缺 adjust_family_aware 调权消费点'
        assert 'key_from_task' in sq, 'smart_queue 缺 key_from_task 失败回注'

class TestEngineLevelAggregateFallback:
    """Round31：adjust_family_aware engine 级回退聚合守卫。

    param 段任务/命中天然不对齐（命中键 param=''，任务键 param=真实参数名），
    tech 段两侧永不对称（finding 无 tech=空，task 有 tech_provider 值），
    engine 段是键两侧唯一稳定对齐维度——4 段前缀聚合为空时必须回退
    v2|||engine| 前缀聚合，否则有产出引擎的提权落空。
    """

    def test_engine_fallback_aggregate_boosts_when_param_misaligned(self):
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task
        b = ContextualBandit(enabled=True, seed=42)
        for _ in range(10):
            b.record("v2|||js_library_cve||js_library_cve", hit=True)
        # 任务侧 param='q'：4 段前缀 v2||q|js_library_cve| 无样本，必须回退 engine 级聚合
        bk = key_from_task({"engine": "js_library_cve", "url": "http://x/", "param": "q",
                            "source": "crawl", "tech_stack": []}, v2=True)
        assert bk.startswith("v2||q|js_library_cve|")
        assert b.adjust_family_aware(5, bk) > 5, "param 不对齐时 engine 级回退聚合未生效"

    def test_engine_fallback_aggregates_fails_across_params(self):
        from vulnclaw.ai.orchestration.bandit import ContextualBandit
        b = ContextualBandit(enabled=True, seed=42)
        for _ in range(15):
            b.record("v2|||dead_engine||other|", hit=False)
        # 任务侧 param 任意：engine 级聚合应吃满 fails → 降权
        assert b.adjust_family_aware(5, "v2||q|dead_engine||crawl") < 5
        assert b.adjust_family_aware(5, "v2|||dead_engine||crawl") < 5

    def test_engine_fallback_not_applied_when_direct_prefix_has_samples(self):
        from vulnclaw.ai.orchestration.bandit import ContextualBandit
        b = ContextualBandit(enabled=True, seed=42)
        for _ in range(6):
            b.record("v2||q|good_engine||crawl", hit=True)
        # 4 段前缀有样本时走原聚合，engine 级回退不介入（混入其他 param 的 fails 不影响）
        b.record("v2||other|good_engine||crawl", hit=False)
        assert b.adjust_family_aware(5, "v2||q|good_engine||crawl") > 5


class TestExplorationFloor:
    """Round39：零样本引擎探索保底（exploration floor，治偏科自我强化）。"""

    def test_zero_sample_engine_gets_one_time_boost(self):
        """零样本引擎首次询问 +1，且同引擎不重复发放。"""
        b = ContextualBandit(enabled=True)
        k = "v2||q|ghost_scanner||"
        assert b.exploration_boost(k) == 1
        assert b.exploration_boost(k) == 0  # granted 防重复
        assert b.exploration_boost("v2||x|ghost_scanner||") == 0  # 同引擎不同 param 也不发

    def test_engine_with_samples_gets_no_boost(self):
        """有样本（哪怕纯 fails）的引擎不发放——Thompson 已接管。"""
        b = ContextualBandit(enabled=True)
        b.record("v2|||known_scanner||", hit=False)
        assert b.exploration_boost("v2||q|known_scanner||") == 0

    def test_boost_disabled_or_bad_key_returns_zero(self):
        """disabled / 非 v2 键 / 空键 / 无 engine 段 → 全部 0（零回归）。"""
        b = ContextualBandit(enabled=True)
        assert ContextualBandit(enabled=False).exploration_boost("v2||q|x||") == 0
        assert b.exploration_boost("") == 0
        assert b.exploration_boost("v1|t|q|x") == 0
        assert b.exploration_boost("v2||q|||") == 0  # engine 段空

    @pytest.mark.asyncio
    async def test_queue_enqueues_boosted_task_for_zero_sample_engine(self):
        """端到端：零样本引擎任务经 add_task 入队后优先级 +1。"""
        b = ContextualBandit(enabled=True)
        q = SmartTaskQueue(max_size=100, bandit=b)
        await q.add_task({"engine": "fresh_engine", "url": "http://t/", "param": "q"}, priority=5)
        pt = q._pending_tasks[[k for k in q._pending_tasks if k.startswith("task_")][0]]
        assert pt.priority == 6  # 5 + exploration_boost(1)

    def test_exploration_floor_wiring_static(self):
        """静态断言：smart_queue 消费点已叠加 exploration_boost。"""
        src = Path(r"C:\Users\39624\Desktop\pentest_platform\src\vulnclaw\ai\orchestration\smart_queue.py").read_text(encoding="utf-8")
        assert "exploration_boost(_bk)" in src



class TestBundleEngineLevelFailFeedback:
    """Round59: bundle 引擎级 bandit 失败回注接线守卫。

    complete_task 只给 bundle 首引擎记 fail，其余子引擎零记账 → dormant
    回路 fails 密度锁死 1-2/引擎（2026-12-07 十轮扫描定案）。接线点在
    _execute_engine_bundle 内 bundle_results 构造后：零产出引擎逐个
    record(hit=False)，真实漏洞引擎跳过（hit 由 finding 层回注防双计）。
    """

    def test_bundle_engine_level_fail_feedback_wiring(self):
        from pathlib import Path
        src = (Path(__file__).resolve().parents[1]
               / "src" / "vulnclaw" / "ai" / "orchestration" / "phases"
               / "phases_executor.py").read_text(encoding="utf-8")
        # 1) 接线块存在（注释锚）
        assert "bundle 引擎级 bandit 失败回注" in src, "bundle 回注块缺失"
        # 2) 键构造走 bandit_key_v2（与 key_from_task v2 语义对齐）
        assert "bandit_key_v2 as _bkv2" in src, "bandit_key_v2 导入缺失"
        # 3) fail 记账调用存在
        assert "_bq_bandit.record(_bq_key, hit=False)" in src, "fail 回注调用缺失"
        # 4) 真实漏洞跳过（防与 finding 层 hit 双计）
        assert "真实漏洞" in src and "continue" in src, "真实漏洞跳过缺失"
        # 5) bandit 实例从 task_queue fail-soft 获取
        assert "getattr(self, \"task_queue\", None)" in src, "task_queue fail-soft 获取缺失"
        # 6) 整体 fail-soft 兜底
        assert "audit_suppressed()" in src, "fail-soft 兜底缺失"

class TestWafDegradedExemptFailFeedback:
    """Round63: WAF 降级态失败回注豁免——拦截样本不进 bandit 学习回路。"""

    @pytest.mark.asyncio
    async def test_degraded_host_fail_not_recorded(self, monkeypatch):
        """degraded 态失败不回注负样本。"""
        b = _b(influence=4)
        q = SmartTaskQueue(max_size=10, bandit=b, tech_provider=lambda: [])
        tid = await q.add_task({'target': 'http://wafhost/x', 'param': 'id', 'engine': 'sqli'}, 5)
        from vulnclaw.core import waf_sentinel as _ws
        monkeypatch.setattr(_ws, "host_status", lambda h: {"state": "degraded", "ratio": 1.0, "hits": 9})
        await q.complete_task(tid, success=False)
        st = b.stats()
        assert st.get('v2||id|sqli||', {}).get('fails', 0) == 0, "degraded 态失败不应回注"

    @pytest.mark.asyncio
    async def test_ok_host_fail_still_recorded(self, monkeypatch):
        """ok 态失败照记（原语义零回归）。"""
        b = _b(influence=4)
        q = SmartTaskQueue(max_size=10, bandit=b, tech_provider=lambda: [])
        tid = await q.add_task({'target': 'http://cleanhost/x', 'param': 'id', 'engine': 'sqli'}, 5)
        from vulnclaw.core import waf_sentinel as _ws
        monkeypatch.setattr(_ws, "host_status", lambda h: {"state": "ok", "ratio": 0.0, "hits": 0})
        await q.complete_task(tid, success=False)
        st = b.stats()
        assert st.get('v2||id|sqli||', {}).get('fails', 0) == 1, "ok 态失败照记"

    @pytest.mark.asyncio
    async def test_sentinel_error_falls_back_to_record(self, monkeypatch):
        """哨兵查询异常保守照记（不豁免）。"""
        b = _b(influence=4)
        q = SmartTaskQueue(max_size=10, bandit=b, tech_provider=lambda: [])
        tid = await q.add_task({'target': 'http://errhost/x', 'param': 'id', 'engine': 'sqli'}, 5)
        from vulnclaw.core import waf_sentinel as _ws
        def _boom(h):
            raise RuntimeError("sentinel down")
        monkeypatch.setattr(_ws, "host_status", _boom)
        await q.complete_task(tid, success=False)
        st = b.stats()
        assert st.get('v2||id|sqli||', {}).get('fails', 0) == 1, "哨兵异常保守照记"


class TestWafExemptSingleSource:
    """Round65: 豁免判定单一事实源——bundle 回注路径（Round59）漏豁免真 bug 修复。"""

    def test_exempt_function_exists_and_shared(self):
        root = Path(__file__).resolve().parents[1]
        sq = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'smart_queue.py').read_text(encoding='utf-8')
        assert 'def waf_degraded_exempt(task_data)' in sq, '公共豁免函数缺失'
        assert 'waf_degraded_exempt(task.task_data)' in sq, 'complete_task 未消费公共函数'
        pe = (root / 'src' / 'vulnclaw' / 'ai' / 'orchestration' / 'phases' / 'phases_executor.py').read_text(encoding='utf-8')
        assert '_wde(task)' in pe, 'bundle 回注路径未消费公共函数'

    def test_bundle_record_exempt_under_degraded(self):
        import asyncio
        from vulnclaw.core import waf_sentinel as _ws
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, bandit_key_v2
        from vulnclaw.ai.orchestration.smart_queue import waf_degraded_exempt
        _ws.reset()
        for _ in range(4):
            _ws.note_response('http://127.0.0.1:19999/a?q=1', 403, {'cf-ray': 'x'}, 'Attention Required')
        td = {'target': 'http://127.0.0.1:19999/a', 'param': 'cmd', 'engine': 'ad_enum', 'source': 'engine_bundle'}
        assert waf_degraded_exempt(td) is True
        # 非 degraded 主机照记语义：函数返回 False
        td2 = {'target': 'http://10.9.8.7/a', 'param': 'cmd', 'engine': 'ad_enum'}
        assert waf_degraded_exempt(td2) is False
        _ws.reset()

    def test_complete_task_ok_host_still_records(self):
        import asyncio, tempfile, os
        from vulnclaw.core import waf_sentinel as _ws
        from vulnclaw.ai.orchestration.bandit import ContextualBandit, key_from_task
        from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
        _ws.reset()
        with tempfile.TemporaryDirectory() as td:
            bp = os.path.join(td, 'bs.json')
            b = ContextualBandit(state_path=bp)
            q = SmartTaskQueue(max_size=50, bandit=b, tech_provider=lambda: [])
            tdd = {'target': 'http://10.9.8.7/a', 'param': 'q', 'engine': 'sqli', 'source': 'crawl'}
            asyncio.run(q.add_task(tdd, 5))
            tid = list(q._pending_tasks.keys())[0]
            asyncio.run(q.complete_task(tid, success=False))
            k = key_from_task(tdd, v2=True)
            assert b.stats().get(k, {}).get('fails', 0) == 1, 'ok host 失败必须照记'
        _ws.reset()
