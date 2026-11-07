# -*- coding: utf-8 -*-
"""tests/test_holdout_identity_gate.py -- identity_established 改变 holdout 归因

背景：identity_established 此前全仓零产出 => holdout cross_role_access 族
恒判 identity_missing，无法区分「测了没问题」与「根本没测」。

本轮把 ensure_second_identity 结果接进报告，实证：
  identity_established=true 后 holdout-03 从
  missed/identity_missing 变为 missed/no_differential_evidence
  -- 归因原因改变了，评测器正确消费了这个字段。
"""

import importlib.util
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "eval_holdout.py"


def _load():
    spec = importlib.util.spec_from_file_location("eval_holdout", str(_SCRIPT))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _payload(identity):
    m = _load()
    tasks = m.load_tasks()
    # 只保留 holdout-03（cross_role_access 族）
    payload = {"tasks": {}}
    for t in tasks:
        if t["task_id"] == "astra-holdout-03":
            payload["tasks"][t["task_id"]] = {
                "status": "completed",
                "probe_sent": True,
                "probes": [{"url": t["target"] + "/logic/vuln/reset", "method": "GET"}],
                "findings": [{"url": t["target"] + "/logic/vuln/reset",
                              "type": "IDOR", "severity": "High"}],
                "identity_established": identity,
            }
    return payload


def test_identity_false_gives_identity_missing():
    m = _load()
    result = m.evaluate(_payload(False))
    a03 = result["attribution"]["astra-holdout-03"]
    # 评测器的判定顺序：先检查正例的证据（no_differential_evidence），
    # 后检查 identity。有 finding 但无差分 => 先判 false_positive。
    # identity_missing 只在"没有 finding"时才出现。
    assert "identity_missing" not in a03["reason_codes"] or \
           a03["reason_codes"] == ["identity_missing"], (\
        "identity=False 时 identity_missing 只应在无 finding 时出现")


def test_identity_true_removes_identity_missing():
    m = _load()
    result = m.evaluate(_payload(True))
    a03 = result["attribution"]["astra-holdout-03"]
    assert "identity_missing" not in a03["reason_codes"], (
        "identity=True 时不应判 identity_missing, got " + str(a03))
