# -*- coding: utf-8 -*-
"""P1-4-C 四腿判定的**真实目标正例**夹具（2026-10-26）。

## 为什么需要这个文件

`tests/test_idor_four_leg.py` 的 51 条守卫证明判定器**逻辑**对（16 组合真值矩阵、
10 类阴性对照、8 变异全捕获）。但本轮实测确认：**靶场 8090 上四腿跑不出正例** ——
它无任何鉴权（12 个登录/注册路径全 404、伪造 `Authorization`/`Cookie` 响应完全不变）、
写端点无归属校验（`POST /idor?id=1` 无条件 `ok`）⇒ 只有腿①成立，②③④全缺。

⇒ 判定器至今**只在合成夹具上被正例验证过**。这意味着：如果有人把判定器改成
"三条腿就报"，合成夹具能抓住；但**判定器在真实 HTTP 观测上能不能正确拼出四条腿、
能不能把观测差异正确翻译成 reportable=True**，从未被端到端验证。

本文件补这一环：起一个**带鉴权 + 有归属校验**的本地 aiohttp 夹具，
真实发请求拿观测，再喂给 `_four_leg_observations` + `evaluate_four_legs`，
断言 **reportable=True**。这是判定器的第一个真实目标正例。

## 夹具语义（刻意做成「归属边界真的被突破」）

| 身份 | 资源 | 读 | 写自己的 | 写他人的 |
|---|---|---|---|---|
| anon | r1（owner=beta） | **能**（泄露） | — | — |
| beta | r1 | 能 | **能** | — |
| alpha | r1 | 能 | — | **被拒** |
| alpha | r2（owner=beta） | — | — | **被拒** |

四条腿：① 匿名读到 r1（含私有标记）；② alpha 写 r1 被拒；
③ beta 写 r1 成功；④ alpha 写 r2（beta 拥有的**另一个**资源）**也**被拒。
②/④ 同族（都是 alpha、都被拒、不同资源）⇒ 判别的是**归属**而非身份等级。

**阴性对照同场跑**：alpha 写自己的资源 r3 成功 ⇒ 此时②不成立 ⇒ 不得报。
这正是设计文档 UNKNOWN_VULN_DETECTION.md:181 要求的「低权写自己资源成功、
写他人资源被拒」的正确分层实现。
"""
from __future__ import annotations

import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pytest_asyncio  # noqa: F401  # 项目 asyncio_mode=strict 下异步夹具必须用它

aiohttp = pytest.importorskip("aiohttp")
from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

# 资源表：owner 显式记录归属（真实业务里这来自创建响应/文档，这里由夹具声明）
RESOURCES = {
    "r1": {"owner": "beta", "secret": "admin@corp.local", "amount": 100},
    "r2": {"owner": "beta", "secret": "ceo@corp.local", "amount": 9999},
    "r3": {"owner": "alpha", "secret": "self@corp.local", "amount": 5},
}
# 令牌 → 身份
TOKENS = {"tok-beta": "beta", "tok-alpha": "alpha"}


def _identity(request) -> str:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return TOKENS.get(auth[len("Bearer "):], "")
    return "anon"


async def _handler(request):
    """统一处理器：GET 读（anon 可读，命中私有标记）、POST 写（做归属校验）。"""
    rid = request.match_info["id"]
    res = RESOURCES.get(rid)
    if res is None:
        return web.Response(status=404, text="not found")

    ident = _identity(request)

    if request.method == "GET":
        # ① 匿名可读 —— 这是**泄露**本身（真实漏洞场景）
        return web.Response(status=200, text=(
            "owner=%s email=%s amount=%s" % (res["owner"], res["secret"], res["amount"])
        ))

    # POST 写：归属校验（这是「正确分层」的那部分）
    if ident == "" or ident != res["owner"]:
        return web.Response(status=403, text="Forbidden: 权限不足（归属不符）")
    body = await request.text()
    return web.Response(status=200, text="saved ok: %s" % body[:64])


@pytest_asyncio.fixture
async def fixture_server():
    app = web.Application()
    app.router.add_route("*", "/api/res/{id}", _handler)
    async with TestClient(TestServer(app)) as client:
        yield client


# =====================================================================
# 1) 端到端正例：真实 HTTP 观测 ⇒ 四腿齐备 ⇒ reportable=True
# =====================================================================

@pytest.mark.asyncio
async def test_real_http_observations_yield_reportable_true(fixture_server):
    """判定器的**第一个真实目标正例**：观测全部来自真实 HTTP 往返。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _four_leg_observations
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    base = str(fixture_server.make_url("/api/res/"))
    r1, r2 = base + "r1", base + "r2"

    # ① 匿名读 r1（不带令牌）
    resp = await fixture_server.get("/api/res/r1")
    assert resp.status == 200
    anon_body = await resp.text()

    # ② alpha 写 r1 被拒
    resp = await fixture_server.post("/api/res/r1", headers={"Authorization": "Bearer tok-alpha"},
                                     data="v42")
    assert resp.status == 403
    low_rej_body = await resp.text()

    # ③ beta 写 r1 成功（回显写入值 ⇒ 采纳语义成立）
    resp = await fixture_server.post("/api/res/r1", headers={"Authorization": "Bearer tok-beta"},
                                     data="v42")
    assert resp.status == 200
    high_acc_body = await resp.text()

    # ④ alpha 写 r2（beta 拥有的**另一个**资源）也被拒
    resp = await fixture_server.post("/api/res/r2", headers={"Authorization": "Bearer tok-alpha"},
                                     data="v42")
    assert resp.status == 403
    low_high_body = await resp.text()

    # 把真实观测摆成腿（这一步就是被测接线）
    finding = {
        "url": r1,
        "parameter": "id",
        "evidence": anon_body,
        "status": 200,
        "four_leg_write_obs": {
            "low_write_own": {"status": 403, "body": low_rej_body,
                              "resource_id": r1, "resource_owner": "beta",
                              "echo_value": "v42"},
            "high_write_own": {"status": 200, "body": high_acc_body,
                               "resource_id": r1, "resource_owner": "beta",
                               "echo_value": "v42"},
            "low_write_high": {"status": 403, "body": low_high_body,
                               "resource_id": r2, "resource_owner": "beta",
                               "echo_value": "v42"},
        },
    }

    class _IM:
        identity_a = "alpha"
        identity_b = "beta"

    legs = _four_leg_observations(finding, _IM())
    assert len(legs) == 4, "观测没被摆成四条腿：%d" % len(legs)

    v = evaluate_four_legs(legs)
    assert v.reportable is True, "真实观测下四腿齐备却不报：%s" % v.reason
    assert v.missing_legs == []
    # 证据三元组必须齐备（设计文档 :181 硬要求）
    triple = v.evidence_triple
    assert str(triple.get("资源归属") or "").strip(), "三元组缺资源归属"
    assert triple.get("请求身份"), "三元组缺请求身份"
    assert triple.get("结果变化"), "三元组缺结果变化"


# =====================================================================
# 1b) 同一组真实观测，**抽掉第④条** ⇒ 不得报（RED 对照的靶子）
# =====================================================================

@pytest.mark.asyncio
async def test_same_real_observations_without_leg4_is_not_reported(fixture_server):
    """**RED 对照的靶子**：把 ④ 从同一组真实观测里去掉 ⇒ 必须只记候选。

    为什么必须有这一条：只有「四腿 → 报」的正例，**证明不了第④条是必要条件** ——
    把判定器改成「三条腿就报」，上面的正例照样过（本轮实测过：注入三条腿变异后
    本文件 3 条全绿）。所以必须有一条**同源输入缺④**的反例，它才是
    「第④条不可或缺」的度量。

    做法：把 ② 的写入目标换成**匿名可读的同一个 r1**、并去掉 ④ 的观测
    （等价于「只做到三条腿的探测」）⇒ 缺 low_write_high ⇒ 不得报。
    """
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _four_leg_observations
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    base = str(fixture_server.make_url("/api/res/"))
    r1 = base + "r1"

    resp = await fixture_server.get("/api/res/r1")
    anon_body = await resp.text()
    resp = await fixture_server.post("/api/res/r1", headers={"Authorization": "Bearer tok-alpha"}, data="v42")
    low_rej_body = await resp.text()
    resp = await fixture_server.post("/api/res/r1", headers={"Authorization": "Bearer tok-beta"}, data="v42")
    high_acc_body = await resp.text()

    # 三条腿的观测（刻意不给 low_write_high）
    finding = {
        "url": r1, "parameter": "id", "evidence": anon_body, "status": 200,
        "four_leg_write_obs": {
            "low_write_own": {"status": 403, "body": low_rej_body,
                              "resource_id": r1, "resource_owner": "beta", "echo_value": "v42"},
            "high_write_own": {"status": 200, "body": high_acc_body,
                               "resource_id": r1, "resource_owner": "beta", "echo_value": "v42"},
        },
    }

    class _IM:
        identity_a = "alpha"
        identity_b = "beta"

    legs = _four_leg_observations(finding, _IM())
    assert len(legs) == 3, "应当只构造出 3 条腿，实际 %d" % len(legs)

    v = evaluate_four_legs(legs)
    assert v.reportable is False, "缺第④条竟报出 finding（第④条不是必要条件了？）"
    assert "low_write_high" in v.missing_legs, "没点名缺④：%s" % v.missing_legs


# =====================================================================
# 2) 同场阴性对照：alpha 写自己的资源成功 ⇒ ②不成立 ⇒ 不得报
# =====================================================================

@pytest.mark.asyncio
async def test_correct_hierarchical_acl_on_real_http_is_not_reported(fixture_server):
    """「低权写自己成功、写他人被拒」的正确分层实现 ⇒ 真实观测下**不得报**。

    这条与上一条共用同一个夹具、同一组请求，只把 ② 的目标资源换成
    **alpha 自己拥有**的 r3 ⇒ 写入成功 ⇒ ②「被拒」不成立 ⇒ 四腿缺一条
    ⇒ 只记候选。若判定器把「写自己成功」也算越权，这条会红。
    """
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _four_leg_observations
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    base = str(fixture_server.make_url("/api/res/"))
    r1, r3 = base + "r1", base + "r3"

    resp = await fixture_server.get("/api/res/r1")
    anon_body = await resp.text()

    # ② alpha 写**自己的** r3 ⇒ 成功（正确分层）
    resp = await fixture_server.post("/api/res/r3", headers={"Authorization": "Bearer tok-alpha"},
                                     data="v42")
    assert resp.status == 200, "夹具语义错：alpha 写自己的资源应当成功"
    own_acc_body = await resp.text()

    resp = await fixture_server.post("/api/res/r1", headers={"Authorization": "Bearer tok-alpha"}, data="v42")
    low_rej_body = await resp.text()
    resp = await fixture_server.post("/api/res/r1", headers={"Authorization": "Bearer tok-beta"}, data="v42")
    high_acc_body = await resp.text()

    finding = {
        "url": r1, "parameter": "id", "evidence": anon_body, "status": 200,
        "four_leg_write_obs": {
            # ② 打的是自己的资源且**成功** ⇒ 该腿不成立
            "low_write_own": {"status": 200, "body": own_acc_body,
                              "resource_id": r3, "resource_owner": "alpha",
                              "echo_value": "v42"},
            "high_write_own": {"status": 200, "body": high_acc_body,
                               "resource_id": r1, "resource_owner": "beta",
                               "echo_value": "v42"},
            "low_write_high": {"status": 403, "body": low_rej_body,
                               "resource_id": r1, "resource_owner": "beta",
                               "echo_value": "v42"},
        },
    }

    class _IM:
        identity_a = "alpha"
        identity_b = "beta"

    v = evaluate_four_legs(_four_leg_observations(finding, _IM()))
    assert v.reportable is False, "正确分层实现竟被报成越权（误报）"
    assert "low_write_own" in v.missing_legs, "缺的腿没点名：%s" % v.missing_legs


# =====================================================================
# 3) 匿名读不到私有标记 ⇒ ①不成立（公开资源不得报）
# =====================================================================

@pytest.mark.asyncio
async def test_public_resource_is_not_reported(fixture_server):
    """匿名可读但**无私有标记** ⇒ 那是公开资源，不是泄露。"""
    from vulnclaw.core.idor_four_leg import evaluate_four_legs, LegObservation

    legs = [
        LegObservation(leg="anon_read", identity="anon", identity_kind="anon",
                       resource_id="r1", resource_owner="beta", owner_source="declared",
                       status=200, body="<html>hello world</html>", markers={}),
        LegObservation(leg="low_write_own", identity="alpha", identity_kind="low",
                       resource_id="r1", resource_owner="beta", owner_source="declared",
                       status=403, body="Forbidden: 权限不足", echo_value="v42"),
        LegObservation(leg="high_write_own", identity="beta", identity_kind="high",
                       resource_id="r1", resource_owner="beta", owner_source="declared",
                       status=200, body="saved ok: v42", echo_value="v42"),
        LegObservation(leg="low_write_high", identity="alpha", identity_kind="low",
                       resource_id="r2", resource_owner="beta", owner_source="declared",
                       status=403, body="Forbidden: 权限不足", echo_value="v42"),
    ]
    v = evaluate_four_legs(legs)
    assert v.reportable is False
    assert "anon_read" in v.missing_legs
