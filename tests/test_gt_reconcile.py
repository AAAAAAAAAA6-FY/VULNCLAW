# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""GT 覆盖对账守卫单元测试（2026-12-09，端点级覆盖审计闭环）。

全部离线纯函数测试（真值清单与覆盖行均为手工构造），不需要网络/靶场：
- fetch_gt_manifest_async：200/404/异常 → manifest/None/None（宽容降级）；
- gt_has_endpoints：None/空/非字典 endpoints → False；
- reconcile：裸基址资产 + 端点前缀匹配 + confirmed + missed 汇总；
- log_reconcile_warning：异常吞掉不抛（日志失败不影响主流程）。
"""
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.lab import LAB_BASE
from vulnclaw.core.gt_reconcile import (
    GT_ROUTE,
    fetch_gt_manifest_async,
    gt_has_endpoints,
    log_reconcile_warning,
    reconcile,
)

_MANIFEST = {
    "target": LAB_BASE,
    "endpoints": {
        "/sqli?id=1": {"expect": ["SQL注入"], "min_severity": "High"},
        "/deser-php?data=": {"expect": ["反序列化", "PHP对象注入"], "tier": "hard"},
        "/graphql?query=__schema": {"expect": ["GraphQL", "introspection"]},
        "/safe": {"expect": []},
    },
}


# ---------------------------------------------------------------- fetch

@pytest.mark.asyncio
async def test_fetch_gt_manifest_success():
    """200 + JSON → 返回 manifest（走 shared session，mock 之）。"""
    class _Resp:
        status = 200

        async def text(self_inner):
            return json.dumps(_MANIFEST)

        async def __aenter__(self_inner):
            return self_inner

        async def __aexit__(self_inner, *a):
            return False

    session = MagicMock()
    session.get = MagicMock(return_value=_Resp())

    async def _fake_session(target=None):
        return session

    with patch("vulnclaw.core.gt_reconcile.get_shared_session", _fake_session, create=True):
        out = await fetch_gt_manifest_async(LAB_BASE)
    assert out == _MANIFEST


@pytest.mark.asyncio
async def test_fetch_gt_manifest_404_and_bad_base():
    """路由不存在 / 空 base → None（对账 no-op，绝不抛）。"""
    class _Resp:
        status = 404

        async def text(self_inner):
            return "{}"

        async def __aenter__(self_inner):
            return self_inner

        async def __aexit__(self_inner, *a):
            return False

    session = MagicMock()
    session.get = MagicMock(return_value=_Resp())

    async def _fake_session(target=None):
        return session

    with patch("vulnclaw.core.gt_reconcile.get_shared_session", _fake_session, create=True):
        assert await fetch_gt_manifest_async(LAB_BASE) is None
    assert await fetch_gt_manifest_async("") is None
    assert await fetch_gt_manifest_async("   ") is None


# ---------------------------------------------------------------- has

def test_gt_has_endpoints_truth_table():
    assert gt_has_endpoints(None) is False
    assert gt_has_endpoints({}) is False
    assert gt_has_endpoints({"endpoints": {}}) is False
    assert gt_has_endpoints({"endpoints": []}) is False
    assert gt_has_endpoints({"endpoints": {"/a": {"expect": ["XSS"]}}}) is True


# ---------------------------------------------------------------- reconcile

def test_reconcile_bare_base_assets_and_prefix_match():
    """裸基址 asset + 端点前缀匹配：ran 引擎命中 need → reached；
    finding URL 命中 → confirmed；零覆盖端点 → missed。"""
    rows = [
        # 裸基址（旧行为：GT 端点级对不出来）
        {"asset": LAB_BASE, "engine": "xss", "status": "ran"},
        # 端点级：sqli 跑过
        {"asset": LAB_BASE + "/sqli", "engine": "sqli", "status": "ran"},
        # 端点级：deser-php 被 blocked
        {"asset": LAB_BASE + "/deser-php", "engine": "deserialization",
         "status": "blocked"},
        # 端点级：/safe 有引擎跑过（空 expect → reached）
        {"asset": LAB_BASE + "/safe", "engine": "xss", "status": "ran"},
    ]
    findings = [
        {"url": LAB_BASE + "/sqli?id=1", "type": "SQL注入"},
    ]
    out = reconcile(_MANIFEST, rows, findings)
    s = out["summary"]
    assert s["gt_endpoints"] == 4
    by_path = {r["path"]: r for r in out["endpoints"]}

    assert by_path["/sqli"]["reached"] is True
    assert "sqli" in by_path["/sqli"]["ran"]
    assert by_path["/sqli"]["confirmed"] is True

    # blocked 不得计入 reached
    assert by_path["/deser-php"]["reached"] is False
    assert by_path["/deser-php"]["discovered"] is True
    assert "/deser-php" in s["missed"]

    # 零覆盖端点：missed
    assert by_path["/graphql"]["reached"] is False
    assert "/graphql" in s["missed"]

    # 空 expect 端点：任何 ran 引擎都算 reached
    assert by_path["/safe"]["engines"] == []
    assert by_path["/safe"]["reached"] is True
    assert s["reached"] == 2
    assert s["confirmed"] == 1
    assert sorted(s["missed"]) == ["/deser-php", "/graphql"]


def test_reconcile_never_raises_on_garbage():
    """垃圾输入不抛：非字典行 / 坏 URL / meta 非字典全部跳过。"""
    rows = ["garbage", None, {"asset": "", "engine": "", "status": "ran"}]
    findings = ["x", None, {}, {"url": ""}]
    out = reconcile(_MANIFEST, rows, findings)  # type: ignore[arg-type]
    assert out["summary"]["gt_endpoints"] == 4


def test_log_reconcile_warning_swallows():
    """logger 异常被吞（对账日志绝不打断报告收尾）。"""
    bad = {"summary": {"reached": "x", "gt_endpoints": None}}
    log_reconcile_warning(bad)  # 不抛即过


def test_gt_route_constant():
    assert GT_ROUTE == "/__lab_gt__"
