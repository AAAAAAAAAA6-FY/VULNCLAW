# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""候选 → 确认转化路径插桩（astra 分母指标）回归锁。

覆盖：完整链路计数 / inconclusive 与 blocked 必须是**两个不同桶** / 失败原因聚合 /
四个分母指标可算且未新建计数器 / 开关关闭零副作用 / append-only / 坏输入跳过不抛。
"""
import json
import re

import pytest

from vulnclaw.core import coverage as cov


@pytest.fixture()
def funnel(tmp_path, monkeypatch):
    """把漏斗落盘路径改到 tmp_path，并把插桩开关显式打开（不依赖本机 .env）。"""
    from vulnclaw.config.settings import settings
    monkeypatch.setattr(settings, "confirmation_funnel", True)
    p = tmp_path / "metrics" / "confirmation_funnel.jsonl"
    monkeypatch.setattr(cov, "CONFIRMATION_FUNNEL_PATH", str(p))
    return p


def _chain(case_id, steps, duration_s=0.0):
    for frm, to in steps:
        assert cov.record_confirmation_transition(
            case_id, frm, to, duration_s=duration_s) is True


def test_full_chain_state_counts(funnel):
    """1) 一条完整链 candidate→eligible→attempted→evidence_sufficient→confirmed ⇒ 计数正确。"""
    _chain("C1", [("candidate", "eligible"), ("eligible", "attempted"),
                  ("attempted", "evidence_sufficient"), ("evidence_sufficient", "confirmed")],
           duration_s=10.0)
    s = cov.confirmation_funnel_summary()
    assert s["total_events"] == 4
    assert s["total_cases"] == 1
    assert s["state_counts"]["eligible"] == 1
    assert s["state_counts"]["attempted"] == 1
    assert s["state_counts"]["evidence_sufficient"] == 1
    assert s["state_counts"]["confirmed"] == 1
    assert s["state_counts"]["candidate"] == 0   # candidate 只作为起点出现
    assert s["state_counts"]["refuted"] == 0
    assert s["cases_reached"]["confirmed"] == 1
    assert s["cases_reached"]["evidence_sufficient"] == 1
    assert s["candidates"] == 1
    assert s["confirmed_cases"] == 1
    assert s["refuted_cases"] == 0
    assert s["conversion_rate_candidate_to_confirmed"] == 1.0
    assert s["time_to_verdict_avg_s"] == pytest.approx(40.0)
    assert s["time_to_verdict_cases"] == 1
    assert s["unresolved_cases"] == 0
    assert s["unresolved_case_age_avg_s"] is None
    assert set(s["failure_reasons"]) == set(cov.CONFIRMATION_FAILURE_REASONS)
    assert sum(s["failure_reasons"].values()) == 0


def test_inconclusive_and_blocked_are_two_distinct_buckets(funnel):
    """2) 【最重要】inconclusive 与 blocked 必须落在**两个不同的桶**，不得合并。"""
    cov.record_confirmation_transition("C_inconv", "attempted", "refuted",
                                       reason="inconclusive_evidence")
    cov.record_confirmation_transition("C_blocked", "eligible", "attempted",
                                       reason="scope_blocked")
    cov.record_confirmation_transition("C_compliance", "eligible", "attempted",
                                       reason="compliance_blocked")
    s = cov.confirmation_funnel_summary()
    assert s["inconclusive"]["count"] == 1
    assert s["blocked"]["count"] == 2
    assert set(s["inconclusive"]["reasons"]) == {"inconclusive_evidence"}
    assert set(s["blocked"]["reasons"]) == {"scope_blocked", "compliance_blocked"}
    # 两个桶的 key 空间不相交：没有任何原因同时算进两边，也没有合并桶
    assert not (set(s["inconclusive"]["reasons"]) & set(s["blocked"]["reasons"]))
    assert "inconclusive_evidence" not in s["blocked"]["reasons"]
    assert "scope_blocked" not in s["inconclusive"]["reasons"]
    assert "compliance_blocked" not in s["inconclusive"]["reasons"]
    # 原始枚举计数仍在（分桶是叠加视图，不是替代）
    assert s["failure_reasons"]["inconclusive_evidence"] == 1
    assert s["failure_reasons"]["scope_blocked"] == 1
    assert s["failure_reasons"]["compliance_blocked"] == 1
    # 这两个桶都不是垃圾桶：no_verifier 不属任一桶
    assert s["inconclusive"]["count"] + s["blocked"]["count"] == 3
    cov.record_confirmation_transition("C_nv", "eligible", "attempted",
                                       reason="no_verifier")
    s2 = cov.confirmation_funnel_summary()
    assert s2["inconclusive"]["count"] == 1
    assert s2["blocked"]["count"] == 2
    assert s2["failure_reasons"]["no_verifier"] == 1


def test_all_failure_reasons_aggregated(funnel):
    """3) 每个失败原因都能被记录并被聚合。"""
    reasons = list(cov.CONFIRMATION_FAILURE_REASONS)
    for i, r in enumerate(reasons):
        assert cov.record_confirmation_transition(
            "C%d" % i, "attempted", "refuted", reason=r) is True
    s = cov.confirmation_funnel_summary()
    assert s["total_events"] == len(reasons)
    assert s["total_cases"] == len(reasons)
    for r in reasons:
        assert s["failure_reasons"][r] == 1, r
    assert sum(s["failure_reasons"].values()) == len(reasons)
    assert s["unknown_reasons"] == {}
    # 同一原因重复出现 ⇒ 累加
    cov.record_confirmation_transition("Cdup1", "attempted", "refuted", reason="duplicate")
    cov.record_confirmation_transition("Cdup2", "attempted", "refuted", reason="duplicate")
    s2 = cov.confirmation_funnel_summary()
    assert s2["failure_reasons"]["duplicate"] == 3
    # 枚举外的原因如实进 unknown_reasons（不丢事实、不误计）
    cov.record_confirmation_transition("Cx", "attempted", "refuted", reason="brand_new_reason")
    s3 = cov.confirmation_funnel_summary()
    assert s3["unknown_reasons"] == {"brand_new_reason": 1}
    assert "brand_new_reason" not in s3["failure_reasons"]
    assert s3["inconclusive"]["count"] == 1
    assert s3["blocked"]["count"] == 2


def test_efficiency_four_denominators_without_new_counters(funnel, monkeypatch):
    """4) confirmation_efficiency() 四个量都能算出来，且**没有**创建新计数器。"""
    from vulnclaw.core import utils as _utils

    monkeypatch.setattr(_utils, "_HTTP_REQ_COUNT", {"h1": 6, "h2": 4})
    _chain("C1", [("candidate", "eligible"), ("eligible", "attempted"),
                  ("attempted", "evidence_sufficient"), ("evidence_sufficient", "confirmed")],
           duration_s=60.0)
    cov.record_confirmation_transition("C2", "candidate", "eligible", duration_s=120.0)
    eff = cov.confirmation_efficiency()
    assert eff["confirmed"] == 1
    assert eff["exchanges"] == 10
    assert eff["operator_hours"] == pytest.approx(360.0 / 3600.0, rel=1e-6)
    assert eff["confirmed_per_exchange"] == pytest.approx(0.1)
    assert eff["confirmed_per_operator_hour"] == pytest.approx(10.0, rel=1e-3)
    assert eff["time_to_verdict_avg_s"] == pytest.approx(240.0)
    assert eff["unresolved_case_age_avg_s"] is not None
    assert eff["unresolved_case_age_avg_s"] >= 120.0
    for k in ("confirmed_per_exchange", "confirmed_per_operator_hour",
              "time_to_verdict_avg_s", "unresolved_case_age_avg_s"):
        assert eff[k] is not None, k
    # ---- 分母复用既有计数：既不新建计数器，也不与既有计数脱钩 ----
    assert eff["exchange_source"] == "http_budget_stats"
    assert eff["exchanges"] == sum(_utils.http_budget_stats().values()) == 10
    # 既有计数器归零 ⇒ 分母跟着归零：说明读的是同一份既有状态，而不是本模块自己攒的
    monkeypatch.setattr(_utils, "_HTTP_REQ_COUNT", {})
    eff2 = cov.confirmation_efficiency()
    assert eff2["exchanges"] == 0
    assert eff2["confirmed_per_exchange"] is None   # 分母 0 ⇒ None，不伪造 0 指标
    assert eff2["confirmed"] == 1
    # 本模块不得新增任何计数器（astra：分母必须复用既有授权交换计数）
    suspicious = [n for n in vars(cov)
                  if re.search(r"(?:^|_)(?:count|counter|tally|stats)$", n, re.I)]
    assert suspicious == [], "coverage 模块不得新增计数器: %s" % suspicious
    assert not hasattr(cov, "CONFIRMATION_EXCHANGE_COUNT")


def test_disabled_setting_is_zero_side_effect(tmp_path, monkeypatch):
    """5) confirmation_funnel=False ⇒ 不写 jsonl、summary 为空（且不抛）。"""
    from vulnclaw.config.settings import settings
    p = tmp_path / "metrics" / "funnel.jsonl"
    monkeypatch.setattr(cov, "CONFIRMATION_FUNNEL_PATH", str(p))
    monkeypatch.setattr(settings, "confirmation_funnel", False)
    assert cov.record_confirmation_transition("C1", "candidate", "eligible") is False
    assert not p.exists()
    assert not p.parent.exists()
    s = cov.confirmation_funnel_summary()
    assert s["enabled"] is False
    assert s["total_events"] == 0
    assert s["total_cases"] == 0
    assert s["candidates"] == 0
    assert s["confirmed_cases"] == 0
    assert s["conversion_rate_candidate_to_confirmed"] is None
    assert s["time_to_verdict_avg_s"] is None
    assert s["unresolved_case_age_avg_s"] is None
    assert all(v == 0 for v in s["state_counts"].values())
    assert all(v == 0 for v in s["failure_reasons"].values())
    assert all(v == 0 for v in s["unresolved_age_buckets"].values())
    assert s["inconclusive"] == {"count": 0, "reasons": {}}
    assert s["blocked"] == {"count": 0, "reasons": {}}
    eff = cov.confirmation_efficiency()
    assert eff["confirmed"] == 0
    assert eff["confirmed_per_exchange"] in (None, 0.0)


def test_append_only_multiple_transitions(funnel):
    """6) append-only：多次迁移 ⇒ 多行，且早先行内容不变。"""
    for i in range(3):
        assert cov.record_confirmation_transition(
            "C%d" % i, "candidate", "eligible", family="sqli", target="http://t") is True
    assert funnel.exists()
    lines = [x for x in funnel.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert len(lines) == 3
    assert [json.loads(x)["case_id"] for x in lines] == ["C0", "C1", "C2"]
    assert all(json.loads(x)["to_state"] == "eligible" for x in lines)
    assert all(json.loads(x)["family"] == "sqli" for x in lines)
    assert cov.record_confirmation_transition("C0", "eligible", "attempted") is True
    lines2 = [x for x in funnel.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert len(lines2) == 4          # 追加而非覆盖
    assert lines2[:3] == lines
    s = cov.confirmation_funnel_summary()
    assert s["total_events"] == 4
    assert s["total_cases"] == 3


def test_bad_inputs_and_corrupt_lines_never_raise(funnel):
    """7) 异常输入（缺字段/坏 jsonl 行）⇒ 跳过不抛。"""
    assert cov.record_confirmation_transition("", "candidate", "eligible") is False
    assert cov.record_confirmation_transition("C1", "candidate", "") is False
    assert cov.record_confirmation_transition(None, None, None) is False
    assert cov.record_confirmation_transition("C1", "candidate", "eligible",
                                              duration_s="not-a-number",
                                              exchange_cost="nope") is True
    funnel.parent.mkdir(parents=True, exist_ok=True)
    with open(funnel, "a", encoding="utf-8") as f:
        f.write('{"case_id": "Cok", "to_state": "eligible", "duration_s": 5}\n')
        f.write('{"case_id": "Cbroken", "to_state"\n')      # 截断 JSON
        f.write('[1, 2, 3]\n')                                 # 非对象
        f.write('{"to_state": "confirmed"}\n')               # 缺 case_id
        f.write('{"case_id": "Cbadnum", "to_state": "attempted", "duration_s": "x", "ts": "y"}\n')
        f.write('\n')                                           # 空行
        f.write('   \n')                                        # 空白行
    s = cov.confirmation_funnel_summary()
    assert s["total_events"] == 3        # C1 / Cok / Cbadnum（坏数值已归一）
    assert s["total_cases"] == 3         # C1 / Cok / Cbadnum；坏行、非对象行、缺 case_id 行全被跳过
    assert s["state_counts"]["eligible"] == 2
    assert s["state_counts"]["attempted"] == 1
    assert s["state_counts"]["confirmed"] == 0
    assert s["confirmed_cases"] == 0
    eff = cov.confirmation_efficiency()
    assert eff["confirmed"] == 0
    assert isinstance(eff["exchanges"], (int, type(None)))
    for k in ("state_counts", "failure_reasons", "inconclusive", "blocked"):
        assert k in s


def test_failure_reasons_are_split_by_family(tmp_path, monkeypatch):
    """2026-11-17: a flat reason count hides that ONE prerequisite caused all of
    them (live: missing_prerequisite=220 cross_identity + 53 oob_blind). The
    summary must expose the per-family split next to the raw count."""
    import json

    from vulnclaw.core import coverage as cov

    log = tmp_path / "funnel.jsonl"
    rows = [
        {"case_id": "c1", "family": "cross_identity", "reason": "missing_prerequisite",
         "from_state": "attempted", "to_state": "blocked", "ts": 1.0},
        {"case_id": "c2", "family": "cross_identity", "reason": "missing_prerequisite",
         "from_state": "attempted", "to_state": "blocked", "ts": 2.0},
        {"case_id": "c3", "family": "oob_blind", "reason": "missing_prerequisite",
         "from_state": "attempted", "to_state": "blocked", "ts": 3.0},
    ]
    log.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    monkeypatch.setattr(cov, "_confirmation_funnel_path", lambda: str(log))
    monkeypatch.setattr(cov, "_load_confirmation_events", lambda: rows)

    summary = cov.confirmation_funnel_summary()
    assert summary["failure_reasons"]["missing_prerequisite"] == 3
    split = summary["failure_reasons_by_family"]["missing_prerequisite"]
    assert split == {"cross_identity": 2, "oob_blind": 1}, split
