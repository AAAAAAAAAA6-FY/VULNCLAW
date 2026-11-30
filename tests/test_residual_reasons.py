# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""P1-1：pending_review.REASONS 补 coverage_gap / tool_unavailable 两类（2026-11-30）。

audit-doc 二-2 实锤：core/pending_review.py 的 REASONS 此前只有 budget_exhausted，
而 REA:166-167 / SYNTHESIS:190 设计要求三类并列（budget_exhausted / coverage_gap /
tool_unavailable）。本测试钉住新增两类的登记与台账行为：

  1. coverage_gap / tool_unavailable 已登记进 REASONS（reason_cn 可读、hint 非空），
     与 budget_exhausted 同列为验证残差三大口径；
  2. 两类 reason 均可通过 build_entry 构造合法台账条目（字段齐全、status=open）；
  3. summarize / to_markdown 对两类条目可见（by_reason 有键、分组标题非机器 token）；
  4. save_ledger → load_ledger 往返一致（落盘/读回字段全等，JSONL 逐行可解析）；
  5. 未知 reason 拒收语义：非白名单 reason 落入 _INVALID_REASON 桶
     （reason_cn=拒收文案、hint 给登记指引），绝不静默放行成盲数据。

登记点接线说明（超出本任务写入范围，留待下一步，如实记录）：
  - coverage_gap 真实登记点 = 覆盖率缺口判定消费点
    （grep engine_reachability / no_applicable_endpoint 定位：
    phases_taskgen.py 的 State 4 no_applicable_endpoint 记录点与
    scan_runner.py 的 coverage_gaps 汇总 _coverage_gaps_from_rows）；
  - tool_unavailable 真实登记点 = tool_available 为 False 的降级分支
    （core/tool_registry.tool_available 判定；capability_dispatch.py
    ordered_candidates._admit 的 skipped{reason=unavailable} 是该信息的
    现成载体）。接入 _pending_review_add 涉及 orchestrator/scan_runner
    多个在途改动文件，本轮只做 REASONS 登记 + 本文件测试。

零外网依赖：全部本地字典 + tmp_path 落盘，直接调生产函数。
"""

from __future__ import annotations

import json

import pytest

from vulnclaw.core.pending_review import (
    REASONS,
    STATUS_OPEN,
    _INVALID_REASON,
    build_entry,
    load_ledger,
    reason_cn,
    save_ledger,
    summarize,
    to_markdown,
)

NEW_REASONS = ("coverage_gap", "tool_unavailable")


# ------------------------------------------------------------------
# 1. 登记：三类并列，reason_cn 可读（不是机器 token 回落）
# ------------------------------------------------------------------
@pytest.mark.parametrize("reason", NEW_REASONS)
def test_new_reason_registered_alongside_budget_exhausted(reason):
    assert reason in REASONS, f"{reason} 未登记进 REASONS"
    assert "budget_exhausted" in REASONS
    cn = reason_cn(reason)
    assert cn != reason, "reason_cn 回落成机器 token => 登记缺失"
    assert cn.strip(), "reason_cn 为空 => 登记缺失"
    desc, hint = REASONS[reason]
    assert desc.strip() and hint.strip()


def test_budget_exhausted_still_registered():
    assert "budget_exhausted" in REASONS
    assert reason_cn("budget_exhausted") != "budget_exhausted"


def test_registered_descriptions_carry_semantics():
    cov_desc = REASONS["coverage_gap"][0]
    tool_desc = REASONS["tool_unavailable"][0]
    assert "没测到" in cov_desc or "未覆盖" in cov_desc
    assert "工具" in tool_desc or "tool" in tool_desc.lower()


# ------------------------------------------------------------------
# 2. 构造：两类 reason 可构造合法台账条目（字段齐全）
# ------------------------------------------------------------------
@pytest.mark.parametrize("reason", NEW_REASONS)
def test_new_reason_build_entry_fields(reason):
    e = build_entry(
        kind="gap", reason=reason,
        finding={"url": "http://t.local/a", "engine": "sqli",
                 "severity": "High", "confidence": "low"},
        extra={"endpoint": "/a", "note": "fixture"},
        review_id="RV-0001",
    )
    assert e["reason"] == reason
    assert e["reason_cn"] == reason_cn(reason) != reason
    assert e["hint"].strip()
    assert e["status"] == STATUS_OPEN
    assert e["kind"] == "gap"
    assert e["review_id"] == "RV-0001"
    assert e["url"] == "http://t.local/a"
    assert e["engine"] == "sqli"
    assert e["extra"]["note"] == "fixture"


@pytest.mark.parametrize("reason", NEW_REASONS)
def test_new_reason_visible_in_summarize_and_markdown(reason):
    entries = [
        build_entry(kind="gap", reason=reason, review_id="RV-0001"),
        build_entry(kind="finding", reason="budget_exhausted", review_id="RV-0002"),
    ]
    s = summarize(entries)
    assert s["by_reason"].get(reason) == 1
    assert s["by_reason"].get("budget_exhausted") == 1
    md = to_markdown(entries, target="fixture")
    assert ("`%s`" % reason) in md, "to_markdown 分组标题缺新增 reason"
    assert "budget_exhausted" in md


# ------------------------------------------------------------------
# 3. 落盘往返：save_ledger → load_ledger 字段全等
# ------------------------------------------------------------------
@pytest.mark.parametrize("reason", NEW_REASONS)
def test_new_reason_ledger_roundtrip(reason, tmp_path):
    entries = [build_entry(kind="gap", reason=reason,
                           finding={"url": "http://t.local/x"},
                           extra={"phase": "verify"},
                           review_id="RV-0001")]
    path = str(tmp_path / "pending_review_rt.jsonl")
    assert save_ledger(entries, path) == path
    loaded = load_ledger(path)
    assert len(loaded) == 1
    e = loaded[0]
    assert e["reason"] == reason
    assert e["reason_cn"] == reason_cn(reason)
    assert e["hint"] == entries[0]["hint"]
    assert e["status"] == STATUS_OPEN
    assert e["kind"] == "gap"
    assert e["url"] == "http://t.local/x"
    assert e["extra"] == {"phase": "verify"}
    assert e["review_id"] == "RV-0001"
    # JSONL 是文本格式：逐行可 json.loads 且 reason 保真
    with open(path, "r", encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    assert rows and rows[0]["reason"] == reason


# ------------------------------------------------------------------
# 4. 未知 reason 拒收语义：非白名单值落到 _INVALID_REASON 桶（不抛异常）
# ------------------------------------------------------------------
def test_unknown_reason_rejected_to_invalid_bucket():
    e = build_entry(kind="gap", reason="totally_made_up_reason")
    assert e["reason"] == _INVALID_REASON
    # 拒收文案带原 token（无损追溯），且 hint 给出补登记指引
    assert "拒收" in e["reason_cn"] and "totally_made_up_reason" in e["reason_cn"]
    assert "REASONS" in e["hint"] and _INVALID_REASON in e["hint"]
    assert "totally_made_up_reason" in e["hint"]
    assert e["status"] == STATUS_OPEN


def test_invalid_reason_bucket_registered():
    assert _INVALID_REASON in REASONS
    cn = reason_cn(_INVALID_REASON)
    assert cn != _INVALID_REASON and cn.strip()


def test_registered_reason_passes_verbatim():
    # 在 REASONS 里的 reason（含运行时 setdefault 注册的动态枚举）照常通过
    e = build_entry(kind="finding", reason="low_confidence",
                    hint="custom hint for review AI")
    assert e["reason"] == "low_confidence"
    assert e["reason_cn"] != "low_confidence"
    assert e["hint"] == "custom hint for review AI"  # 自定义 hint 原样保留
