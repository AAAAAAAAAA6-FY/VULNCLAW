# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""R14-H 引擎 deadline 确定化回归（2026-12-13）。

根因：framework_zero_day_engines（Log4Shell / Fastjson / Struts2 OGNL /
Spring4Shell）的 payload 循环以裸 wall-clock（time.monotonic() >= deadline）
提前收口，收口点随 bundle 信号量等待 / QPS 限速在轮次间漂移。修复：复用
EL 三层预算（R13-4 样板，见 input_injection_engines.ELInjectionEngine.check）：
确定性尝试次数上限（settings.el_max_payload_attempts，共享 EL 键，无新增
settings 字段）为主判据；wall-clock 仅作兜底（cap=0）并按 100ms 桶量化；
实际判据写入 finding 的 <engine>_budget_criterion 字段留痕。

用例家族（参数化收敛，9 collected < 10）：
1. 双跑全等（fastjson / spring4shell / struts2_ognl）—— 同 fixture 两次执行
   URL 序列与 finding 一致；
2. cap 截断（log4shell / fastjson / struts2_ognl）—— 多循环引擎按共享总预算
   计量：log4shell = 基线采样 3（固定测量腿）+ payload 3；struts2 数学循环 4
   吃满 cap、报错指纹兜底循环被共享预算挡住；
3. 审计字段（fastjson / log4shell / spring4shell）—— 命中 finding 记录
   attempt_cap[N] 判据。

桩设计沿用 test_el_deadline_determinism._SeqGet 同构（按调用计数循环返回
预置响应，记录全部 URL）；_run_oob_scan / 自探针 / POST 向量经 monkeypatch
中和，避免 OOB 通道与本地监听依赖。
"""

import asyncio
import json

import pytest

from vulnclaw.core.settings import settings
from vulnclaw.engines.framework_zero_day_engines import (
    FastjsonDeserializationEngine,
    Log4ShellEngine,
    Spring4ShellEngine,
    Struts2OGNLEngine,
)

_FW_MOD = "vulnclaw.engines.framework_zero_day_engines"
_CLEAN = "clean page ok"


class _SeqGet:
    """按预置响应序列循环返回的 async_get 桩（记录全部请求 URL）。"""

    def __init__(self, status, bodies):
        self.status = status
        self.bodies = list(bodies)
        self.urls = []
        self.calls = 0

    async def __call__(self, url, session=None, timeout=None, **kwargs):
        self.urls.append(url)
        body = self.bodies[min(self.calls, len(self.bodies) - 1)]
        self.calls += 1
        return (self.status, body, {})


@pytest.fixture(autouse=True)
def _neutralize_side_paths(monkeypatch):
    """中和 OOB 盲打 / 自探针 / POST 兜底，专注 payload 主循环预算语义。"""

    async def _no_oob(*a, **k):
        return None

    async def _no_probe(self, *a, **k):
        return None

    monkeypatch.setattr(_FW_MOD + '._run_oob_scan', _no_oob, raising=False)
    monkeypatch.setattr(Log4ShellEngine, '_probe_known_semantic_endpoints', _no_probe, raising=False)
    monkeypatch.setattr(FastjsonDeserializationEngine, '_probe_post_body', _no_probe, raising=False)
    monkeypatch.setattr(Struts2OGNLEngine, '_probe_s2045', _no_probe, raising=False)


def _run_check(engine_cls, url, param, stub, deadline=None):
    engine = engine_cls()
    kwargs = {}
    if deadline is not None:
        kwargs["deadline"] = deadline
    return asyncio.run(engine.check(
        url=url,
        param=param,
        normal_resp=(200, _CLEAN, {}),
        parsed_query=f'{param}=1',
        session=None,
        **kwargs,
    ))


_CASES = {
    "log4shell": {
        "cls": Log4ShellEngine,
        "url": "http://t.local/solr?q=1",
        "param": "q",
        "hit_body": "java version : 1.8.0_202",
        "hit_payload": "${sys:java.version}",
        "criterion_key": "log4shell_budget_criterion",
    },
    "fastjson": {
        "cls": FastjsonDeserializationEngine,
        "url": "http://t.local/api?data=1",
        "param": "data",
        "hit_body": "com.alibaba.fastjson exception trace",
        "hit_payload": '{"@type":"java.lang.AutoCloseable"}',
        "criterion_key": "fastjson_budget_criterion",
    },
    "struts2_ognl": {
        "cls": Struts2OGNLEngine,
        "url": "http://t.local/index.action?id=1",
        "param": "id",
        "hit_body": "result 579",
        "hit_payload": "%{123+456}",
        "criterion_key": "struts2_ognl_budget_criterion",
    },
    "spring4shell": {
        "cls": Spring4ShellEngine,
        "url": "http://t.local/app?x=1",
        "param": "x",
        "hit_body": "class.module requestrejectedexception detail",
        "hit_payload": "class.module.classLoader.resources.context.parent.pipeline.first.pattern=vlc",
        "criterion_key": "spring4shell_budget_criterion",
    },
}


_DUAL_RUN_ENGINES = ('fastjson', 'spring4shell', 'struts2_ognl')


@pytest.mark.parametrize('engine_name', _DUAL_RUN_ENGINES)
def test_fw_same_fixture_two_runs_identical(monkeypatch, engine_name):
    """同 fixture 两次执行：请求 URL 序列与 finding 逐字段相等（确定性总验收）。"""
    case = _CASES[engine_name]
    monkeypatch.setattr(settings, 'el_max_payload_attempts', 48, raising=True)
    bodies = [_CLEAN, _CLEAN, case['hit_body']]
    runs = []
    for _ in range(2):
        stub = _SeqGet(200, bodies)
        monkeypatch.setattr(_FW_MOD + '.async_get', stub, raising=False)
        result = _run_check(
            case['cls'], case['url'], case['param'], stub,
        )
        runs.append({'urls': list(stub.urls), 'result': result})
    assert runs[0]['urls'] == runs[1]['urls'], '两次执行的请求序列必须一致'
    assert (
        json.dumps(runs[0]['result'], sort_keys=True, ensure_ascii=False)
        == json.dumps(runs[1]['result'], sort_keys=True, ensure_ascii=False)
    ), '同 fixture 双跑 finding 必须逐字段相等'


_CAP_CASES = {
    # (cap, 期望总请求数)：多循环引擎按共享总预算计量
    # log4shell: 基线采样 3（固定测量腿，不受 cap 限）+ payload 主循环 3，
    #            jndi 时差向量被共享预算挡住
    # struts2_ognl: 数学回显循环 4 吃满 cap，报错指纹兜底循环被共享预算挡住
    "log4shell": (3, 6),
    "fastjson": (3, 3),
    "struts2_ognl": (4, 4),
}


@pytest.mark.parametrize('engine_name', sorted(_CAP_CASES))
def test_fw_attempt_cap_truncates_payload_loop(monkeypatch, engine_name):
    """cap=N、全程无命中：总请求数恰好等于共享预算上限（确定性截断）。"""
    case = _CASES[engine_name]
    cap, expected_total = _CAP_CASES[engine_name]
    monkeypatch.setattr(settings, 'el_max_payload_attempts', cap, raising=True)
    stub = _SeqGet(200, [_CLEAN])
    monkeypatch.setattr(_FW_MOD + '.async_get', stub, raising=False)
    result = _run_check(
        case['cls'], case['url'], case['param'], stub,
    )
    assert stub.calls == expected_total, (
        f'cap={cap} 应在 {expected_total} 次请求后确定性截断，实际 {stub.calls}'
    )
    assert result is None


_AUDIT_ENGINES = ('fastjson', 'log4shell', 'spring4shell')


@pytest.mark.parametrize('engine_name', _AUDIT_ENGINES)
def test_fw_finding_records_budget_criterion(monkeypatch, engine_name):
    """首 payload 即命中：照常出 finding 且 <engine>_budget_criterion 留痕。"""
    case = _CASES[engine_name]
    monkeypatch.setattr(settings, 'el_max_payload_attempts', 48, raising=True)
    stub = _SeqGet(200, [case['hit_body']])
    monkeypatch.setattr(_FW_MOD + '.async_get', stub, raising=False)
    result = _run_check(
        case['cls'], case['url'], case['param'], stub,
    )
    assert result is not None, 'cap 内命中必须照常产出 finding'
    # spring4shell finding 按源码语义记录 payload[:60] 截断，其余引擎全量
    expected_payload = (
        case['hit_payload'][:60] if engine_name == 'spring4shell'
        else case['hit_payload']
    )
    assert result['payload'] == expected_payload, (
        f"payload 不符: {result.get('payload')!r}"
    )
    assert result[case['criterion_key']] == 'attempt_cap[48]'
