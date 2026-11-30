# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""参数级引擎评分为空 ⇒ 不抛 IndexError、不冒充扫描成功（coverage gap 回归）。

缺陷链（2026-10-20 抽函数时锁定）：
  参数级引擎池（profile 白名单裁剪后 / 业务开关裁剪后 / 上游战术评估清空后）可以为空，
  但**即使池非空，评分结果也可能为空**：本文件覆盖的是后一类同型事故。
  旧实现在两处直接写 top_engines[0][1]（phases_taskgen.py task_data["priority"] 与
  task_queue.add_task 的 priority 参数），engine_scores=[] ⇒ top_engines=[] ⇒
  IndexError: list index out of range，整个 _generate_tasks 中断、整轮扫描报废。
  姊妹守卫 tests/test_engine_allowlist_empty_guard.py 守的是「池为空」那条路径
  （白名单 ∩ 池 = ∅ 时在循环门处提前收口）；本文件守的是「池非空但评分为空」：
  守卫必须落在**取下标之前**，而不是只在池入口挡一次。

要守住的语义：
  1) 不抛异常（_generate_tasks 跑完，本轮其余任务照常入队——一轮废 ≠ 只丢一个参数）；
  2) 该参数跳过参数级派发：不下发空 engines 的 bundle，也**不**因此放宽白名单；
  3) 如实记缺口 brief["recon_gaps"]（step=engine_allowlist，reason 要点名参数），
     绝不让「本轮没测」被读成「目标没漏洞」；
  4) 评分非空时优先级取首位分数（与历史逐字一致），常量默认档只在空列表时生效。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import asyncio

import pytest

from vulnclaw.ai.orchestration.phases import phases_taskgen as m
from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue


@pytest.fixture
def offline(monkeypatch):
    """确定性离线：关内容折叠/增量扫描、抽掉账本加成（与姊妹守卫同一套夹具口径）。"""
    monkeypatch.setattr(m.settings, "content_fold_enable", 0, raising=False)
    monkeypatch.setattr(m.settings, "incremental_scan", 0, raising=False)
    monkeypatch.setattr(m, "_ledger_boosted_engines", lambda _engines: set(), raising=True)


# =========================================================================
# 1) _param_task_priority：默认值有定义、非空取值不变（纯函数单测，无 IO）
# =========================================================================
def test_param_task_priority_falls_back_to_default_on_empty_score_list():
    """空评分 ⇒ 默认档（与覆盖率兜底 engine_priority.get(e, 5) /
    SmartTaskQueue.add_task(priority=5) 同档，常量见 _PARAM_TASK_PRIORITY_DEFAULT）。"""
    assert m._param_task_priority([]) == m._PARAM_TASK_PRIORITY_DEFAULT
    assert m._param_task_priority([]) == 5


def test_param_task_priority_keeps_first_engine_score_when_present():
    """非空评分 ⇒ 首位分数（与修复前的 top_engines[0][1] 逐字一致）。"""
    assert m._param_task_priority([("xss", 9), ("sqli", 8)]) == 9
    assert m._param_task_priority([("business_logic", 10)]) == 10


# =========================================================================
# 2) 缺陷主链路：池非空但评分为空 ⇒ 整轮 taskgen 不再报废（红测点）
# =========================================================================
class _StubFilter:
    """最小 local_filter 桩：永不放行 skip。"""

    def should_skip(self, *_a, **_k):
        return (False, "")


class _FakeSelf:
    """最小 self 桩：只提供 _generate_tasks 真实路径上被读到的属性/方法。"""

    def __init__(self, brief, target=LAB_BASE + "/"):
        self._recon_brief = brief
        self.target = target
        self.task_queue = SmartTaskQueue()
        self.local_filter = _StubFilter()
        self.batch_processor = None
        self._a32_skipped = 0
        self._rotation_offset = 0

    async def _gen_cve_task(self):
        return None

    async def _ai_tactical_assessment(self, _engine_priority):
        return None


def _brief(params=("id", "name")):
    """固定 brief：无 crawled/apis/forms，确保只有参数级循环在动（防真实网络噪音）。"""
    return {
        "status": 200,
        "tech_stack": [],
        "url_params": list(params),
        "forms": [],
        "apis": [],
        "js_endpoints": [],
        "crawled_endpoints": [],
        "intel": {},
        "param_mining": [],
    }


def _run(monkeypatch, params=("id", "name")):
    """真跑一次 taskgen，参数级评分被钉成空列表（monkeypatch 改的是模块级函数引用，
    _generate_tasks 内部按名字查 module globals ⇒ 只在测试期生效，跑完自动还原）。"""
    monkeypatch.setattr(m, "_score_param_engines", lambda *_a, **_k: [], raising=True)
    fake = _FakeSelf(_brief(params))
    asyncio.run(m._generate_tasks(fake))  # 修复前这里抛 IndexError
    return fake, [t.task_data for t in fake.task_queue._pending_tasks.values()]


SCAN_TARGET = LAB_BASE + "/"


def _param_level_tasks(tasks):
    """参数级派发产生的任务（与姊妹守卫 tests/test_engine_allowlist_empty_guard.py 同口径）。
    三重限定缺一不可：
      1) type ∈ {engine_bundle, engine_check}；
      2) param ∈ 报给 taskgen 的参数池；
      3) target == 扫描根 URL —— 端点级 bundle 也用 param 字段，但其 target 是端点 URL
         （source="crawl"；crawled_endpoints 为空时 taskgen 还会合成 /sqli、/xss、/ssti
         等兜底端点），只按 param 过滤会把端点级覆盖误判成参数级派发；
    以及**排除 coverage_fallback 兜底组**——参数级循环颗粒无收时它仍按池补派
    （既有行为，不由本守卫收紧），param 同样落在参数池内。"""
    out = []
    for t in tasks:
        if t.get("coverage_fallback"):
            continue
        if t.get("target") != SCAN_TARGET:
            continue
        if t.get("type") in ("engine_bundle", "engine_check") and t.get("param") in ("id", "name"):
            out.append(t)
    return out


def test_empty_param_scores_do_not_abort_task_generation(offline, monkeypatch):
    """红⇒绿：修复前 IndexError 直接冒泡出 _generate_tasks（整轮报废）。"""
    _fake, tasks = _run(monkeypatch)  # 抛异常则 asyncio.run 直接让本用例失败
    assert isinstance(tasks, list)


def test_empty_param_scores_emit_no_param_level_dispatch(offline, monkeypatch):
    """该参数跳过参数级派发：不发空 engines 的 bundle，也不为凑数放宽白名单。"""
    _fake, tasks = _run(monkeypatch)
    assert _param_level_tasks(tasks) == [], f"应为空，实际 {_param_level_tasks(tasks)}"
    for t in tasks:
        assert t.get("type") != "engine_bundle" or t.get("engines"), f"空 engines bundle: {t}"


def test_empty_param_scores_record_coverage_gap(offline, monkeypatch):
    """缺口必须如实落到 brief["recon_gaps"]：点名 step/参数/reason，且每个参数各一条。"""
    fake, _tasks = _run(monkeypatch)
    gaps = [g for g in fake._recon_brief.get("recon_gaps") or []
            if g.get("step") == "engine_allowlist"]
    assert gaps, fake._recon_brief.get("recon_gaps")
    assert all(g.get("source") == "taskgen" for g in gaps), gaps
    reasons = "\n".join(str(g.get("reason")) for g in gaps)
    for param in ("id", "name"):
        assert param in reasons, f"缺口未点名参数 {param}: {reasons}"
        assert "无可用参数级引擎" in reasons, reasons


def test_round_survives_empty_param_scores(offline, monkeypatch):
    """整轮不报废：参数级全空时，本轮其余任务（global_scan 端点级）照常入队。"""
    _fake, tasks = _run(monkeypatch)
    assert len(tasks) > 0, "参数级评分为空不应让整轮任务生成颗粒无收"
    assert any(t.get("type") != "engine_bundle" for t in tasks)


def test_empty_param_scores_gap_never_masks_as_success(offline, monkeypatch, caplog):
    """日志侧同样留痕：缺口必须走 warning（而不是静默跳过）。"""
    with caplog.at_level("WARNING", logger="vulnclaw"):
        _fake, _tasks = _run(monkeypatch)
    assert "无可用参数级引擎" in caplog.text, caplog.text[-2000:]


def test_fallback_tasks_stay_labelled_when_param_dispatch_skipped(offline, monkeypatch):
    """参数级跳过后仍可能入队的 bundle 只有「覆盖兜底」这一家族（target==根 URL、
    param 取自参数池）：它们必须显式带 coverage_fallback 标记且 engines 非空，
    否则下游无法区分「真参数级派发」与「兜底补派」，报告会把没测说成测了。"""
    _fake, tasks = _run(monkeypatch)
    for t in tasks:
        if t.get("type") != "engine_bundle" or t.get("target") != SCAN_TARGET:
            continue
        # 2026-11-24 R12 勘误（stash 探针证真：本红灯在 10-25 树上即存在）：
        # crawled_endpoints 为空时 taskgen 会合成兜底端点，其中带参端点经
        # source='crawl' 的端点级派发落在根 target 上——这是**第三家族**，
        # 自带 source 字段可追溯，不是漏标的参数级/兜底任务。
        # 不变量由此收紧为「root bundle 必须可归家」：覆盖兜底标记 或 端点级来源。
        if t.get("source") == "crawl":
            assert t.get("engines"), f"空 engines 的 crawl bundle: {t}"
            continue
        assert t.get("coverage_fallback") is True, f"参数级已跳过却出现未标记 bundle: {t}"
        assert t.get("engines"), f"空 engines 的 bundle 不应入队: {t}"


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
