# -*- coding: utf-8 -*-
"""tests/test_experiment_loop_real_data.py -- mega_lab 真实响应形态跑完整实验闭环"""

import json
import os
import tempfile

import vulnclaw.core.chain_proof as cp
from vulnclaw.ai.orchestration.experiment_loop import CandidateExperiment, ExperimentLoop

import pytest

@pytest.fixture(autouse=True)
def _isolate_globals():
    from vulnclaw.core.experiment_spec import ACTION_REGISTRY as _REG
    from vulnclaw.ai.orchestration.experiment_loop import ensure_default_actions, ensure_executor_actions
    _REG.clear()
    ensure_default_actions()
    ensure_executor_actions(None)
    yield
    _REG.clear()
    ensure_default_actions()
    ensure_executor_actions(None)

_MAP = {
    "anon_read": "anon_read_private",
    "low_write_own": "low_write_own_rejected",
    "high_write_own": "high_write_own_allowed",
    "low_write_high": "low_write_high_rejected",
}


def _real_legs(low_own=403, low_high=403):
    """mega_lab /logic/vuln/reset 真实响应形态（字段取自实测）。"""
    return [
        {"leg": "anon_read", "identity": "anon", "identity_kind": "anon",
         "resource_id": "bob", "status": 200,
         "body": "reset ok (impersonated bob)",
         "markers": {"secret_marker": "impersonated"}},
        {"leg": "low_write_own", "identity": "alice", "identity_kind": "low",
         "resource_id": "bob", "resource_owner": "bob",
         "owner_source": "observed_in_body", "status": low_own,
         "body": "denied" if low_own == 403 else "V1 accepted",
         "echo_value": "alice"},
        {"leg": "high_write_own", "identity": "system", "identity_kind": "high",
         "resource_id": "bob", "resource_owner": "bob",
         "owner_source": "observed_in_body", "status": 200,
         "body": "reset ok (impersonated bob)", "echo_value": "bob"},
        {"leg": "low_write_high", "identity": "alice", "identity_kind": "low",
         "resource_id": "system", "resource_owner": "system",
         "owner_source": "declared", "status": low_high,
         "body": "denied" if low_high == 403 else "V2 accepted",
         "echo_value": "alice"},
    ]


def _expected(legs):
    out = {}
    for lg in legs:
        ob = _MAP.get(lg["leg"])
        if ob:
            out[ob] = cp._sha256_text("identity:%s" % lg["identity"])
    return out


def _run(legs, claim):
    led = tempfile.mkdtemp()
    loop = ExperimentLoop(ledger_dir=led, force_enabled=True, max_specs=2)
    cand = CandidateExperiment(
        family="idor", claim=claim,
        alternatives=["对象原本就是共享的", "缓存返回了公共内容",
                      "登录页伪装成成功响应"],
        target="http://127.0.0.1:8092/logic/vuln/reset",
        action_ref="idor_four_leg_probe", bundle_id="taskgen-idor:bob",
        typed_arguments={
            "base_url": "http://127.0.0.1:8092",
            "resource_path": "/logic/vuln/reset",
            "session_anon": "anon", "session_low": "alice",
            "session_high": "system", "payload_marker": "taskgen",
            "legs": legs,
        },
        observations=[],
        expected_identity_by_obligation=_expected(legs),
        origin="real-data-validation",
    )
    return led, loop, loop.run_candidate(cand)


def test_real_data_reaches_supported_with_full_ledger():
    """真实响应形态 => supported 且台账事件序完整。"""
    led, loop, res = _run(_real_legs(), "匿名/低权身份可越界访问非其拥有的对象")
    assert res.status == "adjudicated"
    assert res.verdict == "supported", "实测 %s/%s" % (res.verdict, res.reason_code)
    files = os.listdir(led)
    jsonl = [f for f in files if f.endswith(".jsonl")]
    assert jsonl, "台账必须是 JSONL 文件"
    events = []
    for f in jsonl:
        path = os.path.join(led, f)
        content = open(path, encoding="utf-8").read()
        events += [json.loads(x) for x in content.strip().splitlines() if x.strip()]
    names = [e.get("event", "?") for e in events]
    for required in ("hypothesis_proposed", "hypothesis_declared",
                     "test_begun", "evaluated"):
        assert required in names, "台账缺 %s 事件: %s" % (required, names)
    obs_n = names.count("observation_recorded")
    assert obs_n == 4, "四条腿应各产生一条观测记录，实测 %d" % obs_n


def test_real_data_counter_evidence_falsifies():
    """反证：绑定校验失效（低权写高权成功）=> falsified / FALSIFY_HIT。"""
    led, loop, res = _run(_real_legs(200, 200), "绑定有效（低权写高权应被拒）")
    assert res.verdict == "falsified"
    assert res.reason_code == "FALSIFY_HIT"


def test_real_data_funnel_seven_stages():
    """漏斗七级全通（真实数据形态下）。"""
    led, loop, res = _run(_real_legs(), "匿名/低权身份可越界访问非其拥有的对象")
    for stage in ("triggered", "inputs_ok", "proposed", "accepted",
                  "executed", "observed", "adjudicated"):
        assert loop.funnel.get(stage, 0) >= 1, "漏斗停在 %s: %s" % (stage, loop.funnel)
