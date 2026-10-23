"""字段解析口径守卫（2026-10-17）。

钉住「两套取值口径」这个历史事故不再复发：
  · 度量脚本与裁决层必须走同一个 _resolve_field
  · url 必须能从 reproduction.url 等嵌套路径回填（Burp 导入类 129 条实证）
  · 回填只对 url 生效，不波及其他字段
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def test_top_level_url_wins():
    """顶层 url 优先于嵌套回填。"""
    from vulnclaw.core.adjudication import _resolve_field

    f = {"url": "http://a/x", "reproduction": {"url": "http://b/y"}}
    assert _resolve_field(f, "url") == "http://a/x"


@pytest.mark.parametrize("outer,inner", [
    ("reproduction", "url"),
    ("chain_info", "url"),
    ("context", "url"),
])
def test_nested_url_fallback(outer, inner):
    """顶层缺 url 时必须能从嵌套路径回填。"""
    from vulnclaw.core.adjudication import _resolve_field

    f = {outer: {inner: "http://nested/target"}}
    assert _resolve_field(f, "url") == "http://nested/target"


def test_nested_fallback_only_for_url():
    """嵌套回填只对 url 生效（其他字段不得猜）。"""
    from vulnclaw.core.adjudication import _resolve_field

    f = {"reproduction": {"type": "XSS"}}
    assert _resolve_field(f, "type") == ""


def test_no_false_positive_on_empty():
    """空/None 不得被回填成有效值。"""
    from vulnclaw.core.adjudication import _resolve_field

    assert _resolve_field({"reproduction": {"url": ""}}, "url") == ""
    assert _resolve_field({"reproduction": None}, "url") == ""
    assert _resolve_field({}, "url") == ""


def test_metrics_uses_same_resolver():
    """度量脚本必须复用裁决层的字段解析（口径唯一，2026-10-18 收紧）。"""
    import inspect

    from scripts import judgment_metrics as jm

    src = inspect.getsource(jm.evidence_completeness)
    assert "_resolve_field" in src or "build_evidence_package" in src, (
        "judgment_metrics 又自带字段读取：两套口径复发"
    )


def test_metrics_ecr_is_authoritative_reconstructable():
    """ECR 必须直接取裁决层 reconstructable，禁止脚本自造「完整」定义。

    2026-10-18 事故：脚本自造「关键 3 项 + 两个类型专属项」算出 ECR 82.98%，
    而裁决层权威 reconstructable 同批数据是 99.65%——同一个概念两套答案。
    钉死：evidence_completeness 的分子必须来自 build_evidence_package。
    """
    import inspect

    from scripts import judgment_metrics as jm

    src = inspect.getsource(jm.evidence_completeness)
    assert "build_evidence_package" in src, (
        "ECR 偏离裁决层权威口径：脚本又在自造字段集（三个口径三个答案的事故复发）"
    )


def test_metrics_ecr_matches_adjudication_on_archive():
    """端到端对账：脚本 ECR 与裁决层 reconstructable 必须逐条一致。"""
    from pathlib import Path

    from scripts import judgment_metrics as jm
    from vulnclaw.core.adjudication import build_evidence_package

    fs = jm.load_findings()
    if not fs:  # 归档缺失时跳过对账（CI 环境可能没有报告产物）
        pytest.skip("no archived findings to reconcile")

    script_ecr = jm.evidence_completeness(fs)
    authoritative = sum(
        1 for f in fs if build_evidence_package(f).get("reconstructable")
    )
    assert script_ecr["numerator"] == authoritative, (
        f"ECR 对不上账：脚本 {script_ecr['numerator']} vs 裁决层 {authoritative}"
    )
    # 分母同源：脚本的 findings 必须就是裁决层算的那一批
    assert script_ecr["denominator"] == len(fs)
