# -*- coding: utf-8 -*-
"""目标级 global_scan 任务优先级守卫（2026-10-21）

事故背景（R13 实测，standard 档 114 个任务 / 攻击预算 2641s）：
- 目标级 global_scan 任务原先固定 priority=6（phases_taskgen.py 原 :2343/:2350）。
- 参数级 bundle 任务取 engine_priority 分数（sqli 10 / xss 9 / lfi 9 / cmdi 8 /
  idor 8 / file_upload 8 …，取值域 4-10）。
- SmartTaskQueue.PrioritizedTask.__lt__ 为 "return self.priority > other.priority"
  ⇒ 数值大者先出队 ⇒ 全部参数级任务都排在目标级之前。
- 结果：2520s 内 27 次 pick 全是参数级 bundle，46 个目标级任务（含
  js_library_cve / dependency_manifest）一条都没执行 —— 而 GT 72 端点里
  38 条（53%）正是这两个引擎的覆盖范围。

本文件锁住修复后的取值契约，防止有人把优先级改回固定值或把 GT 直连引擎
从集合里删掉。
"""
import pytest

from vulnclaw.ai.orchestration.phases.phases_taskgen import (
    _COVERAGE_FALLBACK_PRIORITY,
    _GT_DIRECT_GLOBAL_ENGINES,
    _GLOBAL_ENGINE_PRIORITY_DIRECT_GT,
    _GLOBAL_ENGINE_PRIORITY_DEFAULT,
    _global_engine_priority,
)


# ---------------------------------------------------------------- 常量契约

def test_direct_gt_engines_contains_sca_pair():
    """38/72 GT 由这两个引擎覆盖，缺一个就丢 18~20 条召回。"""
    assert "js_library_cve" in _GT_DIRECT_GLOBAL_ENGINES
    assert "dependency_manifest" in _GT_DIRECT_GLOBAL_ENGINES


def test_direct_gt_engines_contains_leak_family():
    assert "backup_file_leak" in _GT_DIRECT_GLOBAL_ENGINES
    assert "shiro_rememberme" in _GT_DIRECT_GLOBAL_ENGINES
    assert "info_leak" in _GT_DIRECT_GLOBAL_ENGINES


def test_direct_gt_engines_contains_ua_gate():
    """2026-12-14 R16: ua_gate 在 pico-picobrowser 实测被参数级洪泛饿死
    （1501s 墙钟内 660 次 pick 全是 priority-8 参数任务，ua_gate 兜底入池
    priority=6 ⇒ 0 次派发）⇒ 与 form_post_probe 同判据升 GT 直连档。"""
    assert "ua_gate" in _GT_DIRECT_GLOBAL_ENGINES


def test_direct_gt_engines_contains_source_code_leak():
    """2026-12-20 R16aw: source_code_leak is scan-type (check() -> None);
    leaving it in coverage_fallback (check-only + alpha truncation) caused
    zero recall on parameterless targets (natas-6). Must be GT-direct.
    """
    assert "source_code_leak" in _GT_DIRECT_GLOBAL_ENGINES


def test_priority_constants_ordering():
    """全仓阶梯必须严格单调：默认 6 < 参数最高档 10 < 兜底 11 < GT 直连 12。

    2026-10-21 二次修正：初版把 GT 直连设成 10，与参数最高档并列，而兜底
    _COVERAGE_FALLBACK_PRIORITY=11 反而更高 ⇒ 20 个零 GT 价值的兜底引擎
    先于承载 38/72 GT 的 5 个引擎出队，38 条 SCA GT 照样饿死。
    现按"对 GT 的直接覆盖度"严格单调，不再与参数级共用 10 档。
    """
    assert 1 <= _GLOBAL_ENGINE_PRIORITY_DEFAULT < 10
    assert _COVERAGE_FALLBACK_PRIORITY > 10
    assert _GLOBAL_ENGINE_PRIORITY_DIRECT_GT > _COVERAGE_FALLBACK_PRIORITY


def test_direct_gt_stays_above_fallback_bandit_clamp():
    """GT 直连档必须严格大于兜底档，且落在 12。

    为什么必须是 12 而不是 11：bandit.adjust 会把优先级夹回 [1,10]，若 GT 与
    兜底都取 11，有样本时两者同被夹到 10，就只能靠入队序区分（脆弱）。
    取 12 后即使被夹到 10 也不低于兜底，无样本时则严格更高。
    """
    assert _GLOBAL_ENGINE_PRIORITY_DIRECT_GT == 12
    assert _COVERAGE_FALLBACK_PRIORITY == 11


def test_default_stays_at_original_six():
    """非 GT 目标级引擎**刻意保持原值 6**。

    抬高它们的代价实测过：46 个目标级任务 × ~93s ≈ 4278s > 攻击预算 2641s，
    会把 xss(9)/lfi(9)/cmdi(8)/cors(6) 等参数级任务全部挤掉，比修复前更糟。
    本断言锁住"只抬 5 个 GT 直连引擎"这个决策，防止后人顺手把默认档改成 8。
    """
    assert _GLOBAL_ENGINE_PRIORITY_DEFAULT == 6


# ---------------------------------------------------------------- 取值行为

@pytest.mark.parametrize("engine", [
    "js_library_cve",
    "dependency_manifest",
    "backup_file_leak",
    "shiro_rememberme",
    "info_leak",
    "ua_gate",
    "source_code_leak",
])
def test_direct_gt_engines_get_top_priority(engine):
    assert _global_engine_priority(engine) == _GLOBAL_ENGINE_PRIORITY_DIRECT_GT


@pytest.mark.parametrize("engine", [
    "nuclei", "nmap", "waf_detect", "tech_fingerprint", "cors",
    "security_headers", "dns_security", "http2_ws", "cloud_container_exposure",
])
def test_other_global_engines_get_default_priority(engine):
    assert _global_engine_priority(engine) == _GLOBAL_ENGINE_PRIORITY_DEFAULT


def test_unknown_and_empty_engine_falls_back_to_default():
    for value in (None, "", "no_such_engine_xyz", 0, object()):
        assert _global_engine_priority(value) == _GLOBAL_ENGINE_PRIORITY_DEFAULT


def test_case_sensitive_lookup():
    """引擎名是注册表 key，大小写敏感；避免误把变体当 GT 直连。"""
    assert _global_engine_priority("JS_LIBRARY_CVE") == _GLOBAL_ENGINE_PRIORITY_DEFAULT


# ---------------------------------------------------------------- 回归防线

def test_gt_direct_engines_outrank_param_tasks():
    """核心回归：修复前恒为 6，被 sqli(10)/xss(9)/cmdi(8) 全线压住。

    GT 直连引擎必须 >= 10（不低于 sqli）—— 否则又会重演"38 条 SCA GT
    随 46 个目标级任务一起饿死队尾"。
    """
    for engine in ("js_library_cve", "dependency_manifest", "backup_file_leak",
                   "ua_gate", "source_code_leak"):
        assert _global_engine_priority(engine) > 10
        assert _global_engine_priority(engine) > _COVERAGE_FALLBACK_PRIORITY


def test_returns_int_not_bool():
    """bool 是 int 子类；显式断言类型，避免比较运算符误用。"""
    for engine in ("js_library_cve", "nuclei", None):
        v = _global_engine_priority(engine)
        assert type(v) is int


def test_queue_lt_reversal_still_matches_contract():
    """锁住 SmartTaskQueue 的反转比较语义 —— 本修复的正确性依赖它。

    若有人把 __lt__ 改回普通升序，则 priority=10 会变成最后出队，
    本修复反而会制造更严重的饥饿。
    """
    import time

    from vulnclaw.ai.orchestration.smart_queue import PrioritizedTask

    _now = time.time()
    hi = PrioritizedTask(
        priority=10, created_at=_now, task_id="hi",
        task_data={"type": "global_scan", "engine": "js_library_cve"},
    )
    lo = PrioritizedTask(
        priority=8, created_at=_now, task_id="lo",
        task_data={"type": "global_scan", "engine": "nuclei"},
    )
    # __lt__ 反转 ⇒ hi < lo 为 True ⇒ 最小堆里 hi 先出队
    assert (hi < lo) is True
    assert (lo < hi) is False
