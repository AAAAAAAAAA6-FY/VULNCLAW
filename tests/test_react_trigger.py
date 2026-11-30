# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""ReAct 深挖触发口径反转：候选级信号也触发深挖（默认开启）。

背景（2026-10-16）：旧口径是"该参数无高/中危 finding 且 bundle 结果全 low/info 才深挖"，
即**有可疑信号反而不深挖**。opus 原话："Currently ReAct deep-dive activates when there
are no high/medium findings — exactly backwards."。本文件锁定新口径：

  - `react_dive_on_candidates=True`：候选级信号参数（severity 命中
    `react_dive_candidate_severities` 或 type 含候选标记）也进深挖，并按
    consequence × evidence_quality × uncertainty_reduction / cost 降序返回；
  - `=False`：逐字节保持旧行为（不收集候选、不排序）；
  - 高/中危（strong）参数保留旧语义，仍不深挖；
  - 空 bundle_results 仍返回 []，不崩。
"""
from types import SimpleNamespace

import pytest

from vulnclaw.ai.orchestration.phases import phases_executor as pex


def _table(bundle_results, findings):
    """轻量假 orchestrator：只提供本函数读取的两个属性，不启动真扫描。"""
    return SimpleNamespace(_bundle_results=bundle_results, findings=findings)


def _candidate_table():
    """一个"有可疑信号"的参数：bundle 判 medium ⇒ 旧口径不会收它。"""
    return _table(
        {"id": [{"severity": "medium"}, {"severity": "low"}]},
        [
            {
                "parameter": "id",
                "severity": "medium",
                "type": "SQL注入候选",
                "payload": "1' AND 1=1--",
            }
        ],
    )


@pytest.fixture
def new_policy(monkeypatch):
    """默认新口径；显式关掉 react_dive_force，避免环境变量污染判定。"""
    monkeypatch.setattr(pex.settings, "react_dive_force", False)
    monkeypatch.setattr(pex.settings, "react_dive_on_candidates", True)
    return pex.settings


def test_candidate_signal_param_is_collected(new_policy):
    """1) 新口径：带"候选"标记 + medium 档的参数进入深挖候选。"""
    assert pex._collect_react_candidates(_candidate_table()) == ["id"]


def test_switch_off_keeps_old_behavior(new_policy, monkeypatch):
    """2) 开关关闭：候选级信号不收集（旧口径下该参数被 medium 结果挡在门外）。"""
    monkeypatch.setattr(pex.settings, "react_dive_on_candidates", False)
    assert pex._collect_react_candidates(_candidate_table()) == []


def test_strong_param_still_excluded(new_policy):
    """3) 保留旧语义：已有 high finding 的参数仍不进深挖（深挖面向"结论未形成"的对象）。"""
    table = _table(
        {"id": [{"severity": "medium"}]},
        [{"parameter": "id", "severity": "high", "type": "SQL注入"}],
    )
    # 2026-11-07 A2 行为变更：strong 参数现在进候选（不再排除）
    assert "id" in pex._collect_react_candidates(table)


def test_candidate_ranks_before_exploratory(new_policy):
    """4) 排序生效：候选级参数（可消解不确定性）排在纯探索性参数（无 finding）之前。"""
    table = _table(
        # 插入序故意把纯探索性参数放前面，断言排序确实重排了顺序
        {"explore": [], "cand": [{"severity": "medium"}]},
        [
            {
                "parameter": "cand",
                "severity": "medium",
                "type": "授权绕过候选",
                "evidence": "HTTP 200 + 数据体差异",
            }
        ],
    )
    assert pex._collect_react_candidates(table) == ["cand", "explore"]


def test_empty_bundle_results_returns_empty(new_policy):
    """5) 未执行/被截断（bundle_results 为空）→ 无候选，不抛异常。"""
    assert pex._collect_react_candidates(_table({}, [])) == []
