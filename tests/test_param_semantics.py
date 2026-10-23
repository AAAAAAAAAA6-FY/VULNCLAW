"""参数语义与响应签名守卫（业务逻辑检测阶段一，2026-10-17）。

钉住三件事：
  1. 参数语义推断按名字优先、值形态兜底，不猜（UNKNOWN 是合法结果）
  2. ResponseSignature 的 schema_hash 对"值不同但结构相同"的响应必须一致
     —— 这是判定"接受了异常值"的唯一依据
  3. success_indicator 必须识别业务状态词（created/applied 等）
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


@pytest.mark.parametrize("name,vals,expect_type", [
    ("price", ["100"], "AMOUNT"),
    ("amount", ["100"], "AMOUNT"),
    ("coupon", ["ABC"], "DISCOUNT"),
    ("quantity", ["2"], "QUANTITY"),
    ("user_id", ["1"], "ID"),
    ("token", ["abc"], "TOKEN"),
])
def test_param_type_by_name(name, vals, expect_type):
    """名字关键词优先（开发者命名表达业务语义）。"""
    from vulnclaw.core.param_semantics import infer_param_meta

    assert infer_param_meta(name, vals).inferred_type == expect_type


def test_unknown_param_is_not_guessed():
    """名字与值都推断不出时必须是 UNKNOWN/TEXT，不得猜成 AMOUNT。"""
    from vulnclaw.core.param_semantics import infer_param_meta

    m = infer_param_meta("q", ["hello"])
    assert m.inferred_type in ("TEXT", "UNKNOWN")
    assert m.inferred_type != "AMOUNT"


def test_schema_hash_stable_across_values():
    """值不同但结构相同 => 同一 schema_hash（判定"接受异常值"的依据）。"""
    from vulnclaw.core.param_semantics import extract_response_signature

    a = extract_response_signature(200, json.dumps({"status": "created", "total": 100}))
    b = extract_response_signature(200, json.dumps({"status": "created", "total": -100}))
    assert a.schema_hash == b.schema_hash, "结构相同必须同指纹"


def test_schema_hash_differs_on_error_shape():
    """错误响应结构不同 => 指纹必须不同（否则无法区分接受/拒绝）。"""
    from vulnclaw.core.param_semantics import extract_response_signature

    ok = extract_response_signature(200, json.dumps({"status": "created", "total": 100}))
    err = extract_response_signature(400, json.dumps({"error": "invalid", "code": "E1"}))
    assert ok.schema_hash != err.schema_hash


@pytest.mark.parametrize("status_word", ["created", "applied", "ok", "success"])
def test_success_indicator_recognizes_business_words(status_word):
    """业务状态词必须被识别为成功（否则负数接受与拒绝都判 False）。"""
    from vulnclaw.core.param_semantics import extract_response_signature

    sig = extract_response_signature(200, json.dumps({"status": status_word}))
    assert sig.success_indicator is True


def test_error_code_extracted():
    """错误码必须被提取，供阶段二区分"拒绝"与"接受"。"""
    from vulnclaw.core.param_semantics import extract_response_signature

    sig = extract_response_signature(400, json.dumps({"error": "bad", "code": "E42"}))
    assert sig.error_code


def test_signature_never_raises_on_garbage():
    """坏输入绝不抛异常。"""
    from vulnclaw.core.param_semantics import extract_response_signature

    sig = extract_response_signature(0, "", None)
    assert sig.status == 0 and sig.is_json is False
