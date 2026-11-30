"""业务逻辑引擎守卫（2026-10-17）。

钉住引擎层两条路径的边界：
  1. 非数值参数不投边界探针（不制造噪音）
  2. 无可用基线时不做判定（不猜）
  3. 幂等性只对一次性操作 URL 生效（对查询接口重复请求无意义）
  4. 幂等性只在两次都 success 且结构一致时判 violated
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def test_engine_registered_with_name():
    """引擎必须有 name/description（ENGINE_REGISTRY 按 name 注册）。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    assert BusinessLogicEngine.name == "business_probe"
    assert BusinessLogicEngine.description


@pytest.mark.parametrize("url,expect", [
    ("http://t/api/coupon?code=X", True),
    ("http://t/api/redeem?id=1", True),
    ("http://t/api/order", True),
    ("http://t/api/search?q=x", False),
    ("http://t/static/app.js", False),
])
def test_oneshot_candidate_detection(url, expect):
    """只有一次性操作才做幂等性检测。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    assert BusinessLogicEngine.is_oneshot_candidate(url) is expect


@pytest.mark.asyncio
async def test_check_returns_none_without_baseline():
    """无可用基线（normal_resp 为 None）=> 不判定。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    eng = BusinessLogicEngine()
    out = await eng.check("http://t/api/order?price=1", "price",
                          normal_resp=None, session=object())
    assert out is None


@pytest.mark.asyncio
async def test_check_returns_none_for_text_param():
    """文本参数不投边界探针。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    eng = BusinessLogicEngine()
    out = await eng.check("http://t/api/search?q=abc", "q",
                          normal_resp=(200, "ok", {}), session=object())
    assert out is None


@pytest.mark.asyncio
async def test_idempotency_skips_non_oneshot():
    """非一次性操作 URL 直接返回 None（不发重复请求）。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    eng = BusinessLogicEngine()
    out = await eng.check_idempotency("http://t/api/search?q=x", object())
    assert out is None


def test_observed_values_extracts_param():
    """从 URL 提取参数当前值作为观测样本。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    vals = BusinessLogicEngine._observed_values("http://t/a?price=100", "price")
    assert vals == ["100"]
    assert BusinessLogicEngine._observed_values("http://t/a", "price") == []


# ---------------------------------------------------------------------------
# scan() 覆写接线守卫（2026-10-18）：BusinessLogicEngine 必须覆写 scan（路A 幂等性 + 路C 不变量），
# 否则 executor 的 engine.scan() 调用整体零产出（历史死代码病）。
import ast as _ast_bl
import pathlib as _pl_bl

_BLE_SRC = _pl_bl.Path("src/vulnclaw/engines/business_logic_engine.py").read_text(encoding="utf-8")


class TestScanOverrideWiring:
    """BusinessLogicEngine.scan 覆写守卫。"""

    def test_scan_is_overridden(self):
        tree = _ast_bl.parse(_BLE_SRC)
        found = False
        has_idem = False
        has_inv = False
        for cls in _ast_bl.walk(tree):
            if not (isinstance(cls, _ast_bl.ClassDef) and cls.name == "BusinessLogicEngine"):
                continue
            for node in cls.body:
                if isinstance(node, _ast_bl.AsyncFunctionDef) and node.name == "scan":
                    found = True
                    dump = _ast_bl.dump(node)
                    has_idem = "check_idempotency_stateful" in dump
                    has_inv = "check_invariants" in dump
        assert found, "BusinessLogicEngine 缺 scan() 覆写 ⇒ executor 全局扫描零产出"
        assert has_idem, "scan() 覆写缺幂等性（路A）调用"
        assert has_inv, "scan() 覆写缺业务不变量（路C）调用"

    def test_executor_passes_endpoint_pool(self):
        src = _pl_bl.Path("src/vulnclaw/ai/orchestration/phases/phases_executor.py").read_text(encoding="utf-8")
        assert "endpoints=_global_scan_endpoints(self)" in src, (
            "executor 未向 BusinessLogicEngine.scan 传端点池 ⇒ 不变量只在根 target 跑")