"""业务逻辑边界探针守卫（阶段二，2026-10-17）。

钉住三件事：
  1. 只对数值型参数投探针（对 TEXT/ID 投金额边界是噪音）
  2. 冷启动保护：观测样本 <3 时只投结构性非法值（负/零/非数值）
  3. 判定三态：violated（接受）/ rejected（拒绝）/ inconclusive（判不了）
     —— 宁可 inconclusive 也不误报
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def _meta(name="price", vals=("100",), ptype="AMOUNT"):
    from vulnclaw.core.param_semantics import ParamMeta

    m = ParamMeta(name=name, inferred_type=ptype, observed_values=list(vals))
    m.numeric = True
    return m


def test_non_numeric_param_gets_no_probes():
    """TEXT/TOKEN 类参数不投数值边界（避免制造噪音）。"""
    from vulnclaw.core.business_logic_probe import build_boundary_probes

    for ptype in ("TEXT", "TOKEN", "ID", "UNKNOWN"):
        assert build_boundary_probes(_meta(ptype=ptype)) == [], ptype


def test_cold_start_only_structural_probes():
    """观测样本 <3 => 只投结构性非法值（负/零/非数值）。"""
    from vulnclaw.core.business_logic_probe import build_boundary_probes

    probes = build_boundary_probes(_meta(vals=("100",)))
    labels = {p.label for p in probes}
    assert "violated" not in labels
    # 不允许出现"仅因不等于观测值就判越界"的探针
    values = {p.value for p in probes}
    assert "0.01" not in values, "单点观测下 0.01 不该被当成越界"
    assert "999999999" not in values
    # 结构性非法值必须在
    assert "-1" in values and "0" in values


def test_enough_samples_allows_range_probes():
    """观测样本 >=3 => 允许投放范围类探针。"""
    from vulnclaw.core.business_logic_probe import build_boundary_probes

    probes = build_boundary_probes(_meta(vals=("100", "200", "300")))
    values = {p.value for p in probes}
    assert len(values) >= 4


def test_max_probes_respected():
    """探针数量受 max_probes 限制（防请求爆炸）。"""
    from vulnclaw.core.business_logic_probe import build_boundary_probes

    probes = build_boundary_probes(_meta(vals=("1", "2", "3")), max_probes=3)
    assert len(probes) <= 3


def test_judge_violated_when_accepted_and_shape_matches():
    """接受 + 结构一致 => violated。"""
    from vulnclaw.core.business_logic_probe import BoundaryProbe, judge_probe_outcome
    from vulnclaw.core.param_semantics import extract_response_signature

    baseline = extract_response_signature(200, '{"status":"created","total":100}')
    probe = BoundaryProbe(param="price", value="-1", label="negative")
    out = judge_probe_outcome(probe, 200, '{"status":"created","total":-1}', {}, baseline)
    assert out.verdict == "violated"
    assert out.shape_matches_baseline is True


def test_judge_rejected_when_error_shape():
    """拒绝（错误结构）=> rejected。"""
    from vulnclaw.core.business_logic_probe import BoundaryProbe, judge_probe_outcome
    from vulnclaw.core.param_semantics import extract_response_signature

    baseline = extract_response_signature(200, '{"status":"created","total":100}')
    probe = BoundaryProbe(param="price", value="-1", label="negative")
    out = judge_probe_outcome(probe, 400, '{"error":"invalid","code":"E1"}', {}, baseline)
    assert out.verdict == "rejected"


def test_judge_inconclusive_without_success_field():
    """无成功语义字段 => inconclusive（不猜）。"""
    from vulnclaw.core.business_logic_probe import BoundaryProbe, judge_probe_outcome
    from vulnclaw.core.param_semantics import extract_response_signature

    baseline = extract_response_signature(200, '{"status":"created"}')
    probe = BoundaryProbe(param="price", value="-1", label="negative")
    out = judge_probe_outcome(probe, 200, "plain text no json", {}, baseline)
    assert out.verdict == "inconclusive"


def test_judge_inconclusive_on_zero_status():
    """status=0（网络/守卫/去重）=> inconclusive。"""
    from vulnclaw.core.business_logic_probe import BoundaryProbe, judge_probe_outcome
    from vulnclaw.core.param_semantics import extract_response_signature

    baseline = extract_response_signature(200, '{"status":"created"}')
    probe = BoundaryProbe(param="price", value="-1", label="negative")
    out = judge_probe_outcome(probe, 0, "", {}, baseline)
    assert out.verdict == "inconclusive"
