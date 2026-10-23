"""资源生命周期守卫（阶段四，2026-10-17）。

钉住「从无状态探针升级为有状态探针」的三件事：
  1. USED -> USED 必须判违反（一次性操作可重复）
  2. USED -> CREATED/APPLIED 必须判违反（状态回退/重发放）
  3. 台账必须能跨实例重载（持久化是真的，不是内存字典）
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


@pytest.fixture()
def store(tmp_path):
    from vulnclaw.core.resource_lifecycle import ResourceStore

    return ResourceStore(path=str(tmp_path / "lc.json"))


def test_normal_flow_has_no_violation(store):
    """CREATED -> APPLIED -> USED 是正常流，不得判违反。"""
    store.observe("COUPON", "C1", "CREATED")
    store.observe("COUPON", "C1", "APPLIED")
    assert store.observe("COUPON", "C1", "USED") is None


def test_used_to_used_is_violation(store):
    """USED -> USED 必须判违反。"""
    store.observe("COUPON", "C2", "APPLIED")
    store.observe("COUPON", "C2", "USED")
    v = store.observe("COUPON", "C2", "USED")
    assert v is not None and "USED" in v


@pytest.mark.parametrize("back", ["CREATED", "APPLIED"])
def test_used_rollback_is_violation(store, back):
    """USED -> CREATED/APPLIED（状态回退）必须判违反。"""
    store.observe("COUPON", "C3", back)
    store.observe("COUPON", "C3", "USED")
    v = store.observe("COUPON", "C3", back)
    assert v is not None


def test_persistence_reloads(tmp_path):
    """台账必须能跨实例重载（持久化真实生效）。"""
    from vulnclaw.core.resource_lifecycle import ResourceStore

    p = str(tmp_path / "lc.json")
    a = ResourceStore(path=p)
    a.observe("COUPON", "CX", "CREATED")
    a.observe("COUPON", "CX", "APPLIED")
    a.observe("COUPON", "CX", "USED")
    b = ResourceStore(path=p)
    lc = b.get("COUPON", "CX")
    assert lc is not None
    assert lc.observed_states == ["CREATED", "APPLIED", "USED"]


def test_bad_state_is_ignored(store):
    """非法状态名不得进台账。"""
    assert store.observe("COUPON", "C4", "BOGUS") is None
    assert store.get("COUPON", "C4") is None


def test_violations_aggregates(store):
    """violations() 必须汇总所有违反。"""
    store.observe("COUPON", "C5", "USED")
    store.observe("COUPON", "C5", "USED")
    vs = store.violations()
    assert len(vs) >= 1
    assert vs[0]["resource_id"] == "C5"


def test_resource_id_extraction():
    """从 URL 提取资源标识（code/id/token）。"""
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    assert BusinessLogicEngine._resource_id_of(
        "http://t/api/coupon?code=SAVE10") == "SAVE10"
    assert BusinessLogicEngine._resource_id_of(
        "http://t/a?id=42") == "42"
    assert BusinessLogicEngine._resource_id_of("http://t/a") == ""
