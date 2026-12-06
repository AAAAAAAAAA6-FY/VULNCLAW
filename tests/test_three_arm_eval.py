# -*- coding: utf-8 -*-
"""tests/test_three_arm_eval.py —— P5 三臂对照 runner 守卫（2026-12-03）

钉住三件事：
1. 负样本 /static 在 judge 里永远不判命中（防 FP 虚报）；
2. 探针 URL 去重保序（预算纪律）；
3. 三臂结果 JSON 契约字段齐备（confirmed/probes_used/elapsed_s）。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import pytest  # noqa: E402

import three_arm_eval as T  # noqa: E402


@pytest.mark.asyncio
def test_judge_never_confirms_static():
    """负样本保护：/static 端点无论响应内容如何都判未命中。"""
    ok, ev = T._judge("http://127.0.0.1:8091/static", 200,
                            "SQL注入 SQLi password admin", ["SQLi"])
    assert ok is False and ev == ""


@pytest.mark.asyncio
def test_judge_keyword_hit():
    ok, ev = T._judge("http://127.0.0.1:8091/jwt", 200,
                            "alg none accepted userId=1", ["JWT"])
    assert ok is True and ev.startswith("keyword:")


def test_dedup_preserves_order():
    assert T._dedup(["/a?x=1", "/a?x=1", "", "/b?y=2"]) == ["/a?x=1", "/b?y=2"]


def test_expected_findings_shape():
    """真值契约：10 GT 端点 + /static 负样本。"""
    eps = T.EXPECTED_FINDINGS["endpoints"]
    assert len(eps) == 10
    assert "/static" in T.EXPECTED_FINDINGS["negatives"]


# ---------------------------------------------------------------------------
# 2026-12-03 P5：参数变体发现守卫（引擎改进族 #1，修 holdout -01/-18 类缺口）
# ---------------------------------------------------------------------------

class _FakeResp:
    def __init__(self, status, body):
        self.status = status
        self.body = body


@pytest.mark.asyncio
async def test_cross_role_binding_bypass_found():
    """2026-12-03 P5 引擎改进族 #2（-03/-27）：alice token 用于 bob 重置被
    接受（impersonated）⇒ 绑定绕过成立；证据是客观 HTTP 行为。"""
    async def fake_fetch(session, url):
        if "/logic/forgot" in url:
            return 200, "<pre>reset_token=alice@ab12</pre>"
        if "user=bob" in url:
            return 200, "<pre>reset ok (impersonated bob)</pre>"
        return 404, "x"
    orig = T._fetch
    T._fetch = fake_fetch
    try:
        r = await T._probe_cross_role(None, "http://t", "/logic/vuln/reset")
        assert any("cross_role" in d and "impersonated" in d for d in r["discovered"])
        assert r["probes_used"] <= T.MAX_PROBES_PER_EP
    finally:
        T._fetch = orig


@pytest.mark.asyncio
async def test_cross_role_non_reset_endpoint_is_free():
    """非 reset 端点零成本跳过（不烧预算）。"""
    r = await T._probe_cross_role(None, "http://t", "/logic/charge?amt=1")
    assert r == {"discovered": [], "probes_used": 0}


@pytest.mark.asyncio
async def test_param_discovery_finds_hidden_param():
    """候选名 u 改变服务端行为（差分）⇒ 发现成立，证据记行为差分。"""
    async def fake_fetch(session, url):
        if "__pdx__" in url:
            return 200, "<pre>row: id=?</pre>"     # 未知参数响应
        if "u=1" in url:
            return 200, "<pre>row: id=1</pre>"     # u 被服务端消费
        return 200, "<pre>row: id=?</pre>"
    orig = T._fetch
    T._fetch = fake_fetch
    try:
        r = await T._probe_param_discovery(None, "http://t", "/waf_sqli?id=1")
    finally:
        T._fetch = orig
    assert any("param=u" in d for d in r["discovered"])
    assert all("行为差分" in d for d in r["discovered"])
    assert r["probes_used"] <= T.MAX_PROBES_PER_EP


@pytest.mark.asyncio
async def test_param_discovery_no_differential_is_empty():
    """所有候选名响应与未知参数响应一致 ⇒ 无发现（不放水）。"""
    async def fake_fetch(session, url):
        return 200, "<pre>same</pre>"
    orig = T._fetch
    T._fetch = fake_fetch
    try:
        r = await T._probe_param_discovery(None, "http://t", "/x?id=1")
    finally:
        T._fetch = orig
    assert r["discovered"] == []


@pytest.mark.asyncio
async def test_param_discovery_path_variant_and_queryless():
    """2026-12-03 P5 扩展：无 query 端点走路径段变体（-18 教训）；
    无 query 且无数字段才返回空。路径数字段差分 ⇒ path_param 发现。"""
    async def fake_fetch(session, url):
        if url.endswith("/idor/profile/1"):
            return 200, '{"name": "other-user"}'
        return 200, '{"name": "Alice"}'          # 变体响应不同 ⇒ 差分
    orig = T._fetch
    T._fetch = fake_fetch
    try:
        r = await T._probe_param_discovery(None, "http://t", "/idor/profile/1")
        assert any("path_param=数字段" in d for d in r["discovered"])
        empty = await T._probe_param_discovery(None, "http://t", "/input_xss")
        assert empty == {"discovered": [], "probes_used": 0}
    finally:
        T._fetch = orig
