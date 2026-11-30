# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# tests/test_statechain_fixture_proof.py
"""状态跳过 / 序列重放 判定的可证明性测试（本地 aiohttp fixture，不碰任何真实目标）。

业务流（3 步状态机，进程内内存存储）：
    1. POST /api/order/create  → 下单        （stage: created）
    2. POST /api/order/pay     → 支付        （要求 stage == created）
    3. POST /api/order/ship    → 发货/提现   （要求 stage == paid）

判定要证明的四件事：
  A. 正例 · 直接跳第 3 步（未支付）被服务端执行 ⇒ 状态机跳过命中，severity High；
  B. 反例 · 直接跳第 3 步被 403/409/前置校验挡下 ⇒ 不命中
     （含 200 + "请先完成支付" 的业务前置错误页，这是历史误报形态）；
  C. 正例 · 同一幂等键重复提交导致重复发货（两个不同 shipment_id）⇒ 重放命中；
  D. 反例 · 服务端幂等（409 already_shipped / 200 同一 shipment_id）⇒ 不命中。

运行：
  venv/Scripts/python.exe -X utf8 -m pytest tests/test_statechain_fixture_proof.py -o addopts='' -q --tb=short
"""
import pytest
import pytest_asyncio
from aiohttp import ClientSession, ClientTimeout, web
from aiohttp.test_utils import TestServer

from vulnclaw.config.settings import settings
from vulnclaw.engines.sequence_engines import SequenceChainEngine, default_biz_oracle
from vulnclaw.engines.state_chain import StateChainEngine


# ---------------------------------------------------------------- fixture 应用
# 进程内"数据库"：每个测试在 lab fixture 里重置
LAB = {
    "orders": {},          # order_id -> {"stage": "created|paid|shipped", "shipments": [sid], "idem": {}}
    "seq": 0,              # 订单号自增
    "ship_calls": 0,       # 发货执行次数（副作用计数器）
    "guard": True,         # True=发货校验前置支付（安全实现）；False=不校验（漏洞实现）
    "idempotent": False,   # True=服务端按幂等键去重
    "idem_mode": "409",    # 幂等实现形态："409"（冲突拒绝）/ "200"（同结果幂等回放）
    "deny_status": 409,    # 前置校验拒绝状态码（409 / 403 两种常见实现）
}


def _reset():
    LAB["orders"] = {}
    LAB["seq"] = 0
    LAB["ship_calls"] = 0
    LAB["guard"] = True
    LAB["idempotent"] = False
    LAB["idem_mode"] = "409"
    LAB["deny_status"] = 409


def _build_app():
    app = web.Application()

    async def _create(request):
        LAB["seq"] += 1
        oid = "ORD%04d" % LAB["seq"]
        LAB["orders"][oid] = {"stage": "created", "shipments": [], "idem": {}}
        return web.json_response({"ok": True, "order_id": oid, "stage": "created"})

    async def _pay(request):
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = {}
        oid = str((body or {}).get("order_id") or "")
        order = LAB["orders"].get(oid)
        if not order:
            return web.json_response(
                {"error": "order_not_found", "message": "订单不存在"}, status=404
            )
        if order["stage"] != "created":
            # 业务正常的前置校验失败：不是漏洞，只是流程不允许
            return web.json_response(
                {"error": "invalid_state", "message": "请先完成下单", "required_step": 1},
                status=409,
            )
        order["stage"] = "paid"
        return web.json_response({"ok": True, "order_id": oid, "stage": "paid"})

    async def _ship(request):
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = {}
        body = body or {}
        oid = str(body.get("order_id") or "")
        idem = str(request.headers.get("Idempotency-Key") or body.get("idempotency_key") or "")
        order = LAB["orders"].get(oid)
        if not order:
            return web.json_response(
                {"error": "order_not_found", "message": "订单不存在"}, status=404
            )
        # 前置状态校验（安全实现）
        if LAB["guard"] and order["stage"] != "paid":
            return web.json_response(
                {"error": "precondition_required", "message": "请先完成支付", "required_step": 2},
                status=LAB["deny_status"],
            )
        # 服务端幂等（安全实现）：同一幂等键第二次提交不产生新副作用
        if LAB["idempotent"] and order["stage"] == "shipped":
            same = order["shipments"][0]
            if LAB["idem_mode"] == "409":
                return web.json_response(
                    {"error": "already_shipped", "message": "订单已发货，本次未重复执行",
                     "shipment_id": same},
                    status=409,
                )
            return web.json_response(
                {"ok": True, "status": "shipped", "shipment_id": same, "replayed": True}
            )
        if LAB["idempotent"] and idem and idem in order["idem"]:
            same = order["idem"][idem]
            return web.json_response(
                {"ok": True, "status": "shipped", "shipment_id": same, "replayed": True}
            )
        # 真正的业务副作用：每次执行都产生新的发货单号
        LAB["ship_calls"] += 1
        sid = "SHP%04d" % LAB["ship_calls"]
        order["shipments"].append(sid)
        order["stage"] = "shipped"
        if idem:
            order["idem"][idem] = sid
        return web.json_response(
            {"ok": True, "status": "shipped", "order_id": oid, "shipment_id": sid}
        )

    # 业务失败但 HTTP 200 的软错误信封（"只靠字符串包含"最容易误判的形态）
    async def _ship_soft(request):
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = {}
        oid = str((body or {}).get("order_id") or "")
        return web.json_response(
            {"code": 403, "message": "订单不存在，请先完成支付", "order_id": oid}
        )

    async def _order_detail(request):
        oid = request.match_info["oid"]
        order = LAB["orders"].get(oid)
        if not order:
            return web.json_response({"error": "order_not_found"}, status=404)
        return web.json_response(
            {"order_id": oid, "stage": order["stage"], "shipments": order["shipments"]}
        )

    # 200 业务前置错误页（>200B，历史误报形态：状态码 2xx + 与登录页差异大 ⇒ 被当成越序）
    async def _checkout_step3(request):
        filler = "<p>checkout layout block</p>" * 12
        return web.Response(
            text=(
                "<html><body><h1>Checkout Step 3</h1>"
                "<p>请先完成支付，未支付订单不能进入发货步骤。</p>"
                "<p>required_step=2</p>" + filler + "</body></html>"
            )
        )

    # 200 但无任何业务提交证据的 JSON ack（>200B，历史启发式会因"与登录页差异大"误报）
    async def _step2_ack(request):
        return web.json_response({
            "status": "accepted",
            "note": "queued for processing",
            "detail": "your request has been accepted and queued, " * 6,
        })

    # 登录页（历史判定链的对照页）
    async def _login(request):
        return web.Response(
            text=(
                "<html><body><h1>Login</h1><form action=/login method=post>"
                "<input name=user><input name=pass type=password></form>"
                "<p>please sign in / 请登录</p></body></html>"
            )
        )

    app.router.add_post("/api/order/create", _create)
    app.router.add_post("/api/order/pay", _pay)
    app.router.add_post("/api/order/ship", _ship)
    app.router.add_get("/api/order/{oid}", _order_detail)
    app.router.add_get("/checkout/step3", _checkout_step3)
    app.router.add_post("/api/order/ship-soft", _ship_soft)
    app.router.add_get("/checkout/confirm/ack", _step2_ack)
    app.router.add_get("/login", _login)
    return app


@pytest_asyncio.fixture
async def lab():
    _reset()
    server = TestServer(_build_app())
    await server.start_server(host="127.0.0.1", port=None)
    try:
        yield "http://127.0.0.1:%d" % server.port
    finally:
        await server.close()


@pytest_asyncio.fixture
async def session():
    async with ClientSession(timeout=ClientTimeout(total=30)) as s:
        yield s


@pytest.fixture(autouse=True)
def _sequence_enabled(monkeypatch):
    """序列/重放引擎总开关（默认关闭，测试内显式开启）。"""
    monkeypatch.setattr(settings, "sequence_chain_enabled", True, raising=False)


async def _create_order(base, session):
    async with session.post(base + "/api/order/create", json={"item": "demo"}) as r:
        data = await r.json()
    return str(data["order_id"])


async def _pay_order(base, session, oid):
    async with session.post(base + "/api/order/pay", json={"order_id": oid}) as r:
        return r.status, await r.json()


def _normal_resp():
    return (200, "<html><body></body></html>", {})


# ============================================================
# A. 正例 · 状态机跳过（直接跳第 3 步被执行）⇒ High
# ============================================================
@pytest.mark.asyncio
async def test_state_skip_direct_to_step3_is_high(lab, session):
    oid = await _create_order(lab, session)          # stage=created，未支付
    LAB["guard"] = False                             # 目标未校验前置状态
    eng = StateChainEngine()

    finding = await eng.detect_state_skip(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )

    assert finding, "越序直达第 3 步被执行，却未产出 finding（漏报）"
    assert finding["type"] == "state_order_bypass"
    assert finding["severity"] == "High", finding["severity"]
    assert finding["method"] == "POST"
    assert finding["url"].endswith("/api/order/ship")
    assert "SHP" in finding["evidence"], finding["evidence"]
    assert "shipped" in finding["evidence"], finding["evidence"]
    # 副作用真实发生（不是页面假象）：状态被推进到 shipped
    assert LAB["orders"][oid]["stage"] == "shipped"
    assert len(LAB["orders"][oid]["shipments"]) == 1


@pytest.mark.asyncio
async def test_state_skip_finding_shape_matches_repo_schema(lab, session):
    oid = await _create_order(lab, session)
    LAB["guard"] = False
    eng = StateChainEngine()
    finding = await eng.detect_state_skip(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )
    assert finding
    for key in ("url", "method", "type", "severity", "confidence", "evidence"):
        assert key in finding and finding[key], "缺字段 %s: %s" % (key, finding)
    assert finding["severity"] in {"Critical", "High", "Medium", "Low", "Info"}
    assert finding["confidence"] in {"high", "medium", "low"}
    from vulnclaw.core.finding_schema import to_schema_v1
    schema = to_schema_v1(finding)
    assert schema["schema_version"] == 1
    assert schema["finding_id"].startswith("f1-")


# ============================================================
# B. 反例 · 业务正常的前置校验失败 ⇒ 不命中
# ============================================================
@pytest.mark.asyncio
async def test_state_skip_no_fp_on_409_precondition(lab, session):
    oid = await _create_order(lab, session)
    LAB["guard"] = True
    eng = StateChainEngine()

    finding = await eng.detect_state_skip(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )

    assert finding is None, "前置校验 409 被误判成绕过: %s" % (finding,)
    assert LAB["orders"][oid]["stage"] == "created"
    assert LAB["orders"][oid]["shipments"] == []


@pytest.mark.asyncio
async def test_state_skip_no_fp_on_403_denial(lab, session):
    """同样的越序请求被 403 拒绝（另一种正确实现）⇒ 不命中。"""
    oid = await _create_order(lab, session)
    LAB["guard"] = True
    LAB["deny_status"] = 403
    eng = StateChainEngine()

    finding = await eng.detect_state_skip(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )

    assert finding is None, "403 拒绝被误判成绕过: %s" % (finding,)
    assert LAB["orders"][oid]["shipments"] == []


@pytest.mark.asyncio
async def test_state_skip_no_fp_on_precondition_error_page_200(lab, session):
    """200 + 前置条件错误页（>200B）—— 历史判定链上的真实误报形态。"""
    eng = StateChainEngine()
    finding = await eng.check(lab + "/checkout/step3", "", _normal_resp(), "", session)
    assert finding is None, "业务前置错误页被误判成越序直达: %s" % (finding,)


@pytest.mark.asyncio
async def test_state_skip_no_fp_on_uncommitted_json_200(lab, session):
    """2xx 但没有业务提交证据（仅 ack）⇒ 不命中（不是'响应不同就报'）。"""
    eng = StateChainEngine()
    finding = await eng.detect_state_skip(lab + "/checkout/confirm/ack", session)
    assert finding is None, "无提交证据的 200 页面被误判: %s" % (finding,)


@pytest.mark.asyncio
async def test_state_skip_no_fp_when_order_already_terminal(lab, session):
    """已发货终态：再次直达不产生新副作用（409 already_shipped）⇒ 不算状态跳过。

    证明"状态是否真的被推进"是判据之一：服务端未产生新业务标识时不得报绕过。
    """
    oid = await _create_order(lab, session)
    await _pay_order(lab, session, oid)
    LAB["guard"] = False
    LAB["idempotent"] = True
    async with session.post(lab + "/api/order/ship", json={"order_id": oid}) as r:
        assert r.status == 200
    assert len(LAB["orders"][oid]["shipments"]) == 1

    eng = StateChainEngine()
    finding = await eng.detect_state_skip(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )
    assert finding is None, "已发货终态被误判成越序: %s" % (finding,)
    assert len(LAB["orders"][oid]["shipments"]) == 1


@pytest.mark.asyncio
async def test_state_skip_no_fp_on_404_missing_order(lab, session):
    eng = StateChainEngine()
    finding = await eng.detect_state_skip(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": "ORD-NOPE"}
    )
    assert finding is None, "缺少订单（404）被误判: %s" % (finding,)


# ============================================================
# C. 正例 · 同一幂等键重复提交导致重复发货 ⇒ 重放命中
# ============================================================
@pytest.mark.asyncio
async def test_replay_same_idempotency_key_duplicates_shipment(lab, session):
    oid = await _create_order(lab, session)
    status, _ = await _pay_order(lab, session, oid)
    assert status == 200
    LAB["guard"] = False
    LAB["idempotent"] = False         # 服务端不按幂等键去重

    eng = SequenceChainEngine()
    finding = await eng.detect_replay(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )

    assert finding, "幂等键重复提交造成重复发货，却未产出 finding（漏报）"
    assert finding["type"] == "sequence_replay"
    assert finding["severity"] == "High", finding["severity"]
    assert finding["method"] == "POST"
    assert finding["url"].endswith("/api/order/ship")
    assert finding["confidence"] in {"high", "medium"}
    assert "Idempotency-Key" in finding["evidence"] or "幂等键" in finding["evidence"]

    shipments = LAB["orders"][oid]["shipments"]
    assert len(shipments) == 2, "副作用应为 2 次真实发货，实际 %s" % (shipments,)
    for sid in shipments:
        assert sid in finding["evidence"], "证据应列出新增发货单 %s: %s" % (
            sid, finding["evidence"])


# ============================================================
# D. 反例 · 服务端幂等 ⇒ 不命中
# ============================================================
@pytest.mark.asyncio
async def test_replay_no_fp_when_server_idempotent_409(lab, session):
    oid = await _create_order(lab, session)
    await _pay_order(lab, session, oid)
    LAB["guard"] = False
    LAB["idempotent"] = True
    LAB["idem_mode"] = "409"

    eng = SequenceChainEngine()
    finding = await eng.detect_replay(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )
    assert finding is None, "幂等实现（409 already_shipped）被误判成重放: %s" % (finding,)
    assert len(LAB["orders"][oid]["shipments"]) == 1


@pytest.mark.asyncio
async def test_replay_no_fp_when_server_idempotent_same_id_200(lab, session):
    oid = await _create_order(lab, session)
    await _pay_order(lab, session, oid)
    LAB["guard"] = False
    LAB["idempotent"] = True
    LAB["idem_mode"] = "200"

    eng = SequenceChainEngine()
    finding = await eng.detect_replay(
        lab + "/api/order/ship", session, method="POST", json_body={"order_id": oid}
    )
    assert finding is None, "幂等回放（同一 shipment_id）被误判成重放: %s" % (finding,)
    assert len(LAB["orders"][oid]["shipments"]) == 1


# ============================================================
# E. 业务 oracle 的字符串包含缺陷（"只靠字符串包含"）
# ============================================================
def test_oracle_rejects_substring_ok_false_positive():
    """'cookie' 里的 ok 不是业务成功。"""
    assert default_biz_oracle(200, '{"message":"cookie set ok?"}') is False


def test_oracle_rejects_negated_order_text():
    """'订单不存在' 含'订单'，但不是业务成功。"""
    assert default_biz_oracle(200, '{"message":"订单不存在，无法发货"}') is False


def test_oracle_accepts_structured_success():
    assert default_biz_oracle(200, '{"success": true, "order_id": "ORD0001"}') is True


@pytest.mark.asyncio
async def test_sequence_no_fp_on_soft_200_precondition_final_step(lab, session):
    """末步 200 + 软错误信封（code=403 / 订单不存在）⇒ 不得报'序列可达'。

    这是"只靠字符串包含"的真实误判形态：正文含"订单"（旧成功词表）且无失败
    词表命中，HTTP 又是 200。
    """
    oid = await _create_order(lab, session)
    eng = SequenceChainEngine()
    finding = await eng.run_sequence(
        steps=[
            {"url": lab + "/api/order/create", "method": "POST", "json": {"item": "x"}},
            {"url": lab + "/api/order/ship-soft", "method": "POST",
             "json": {"order_id": oid}},
        ],
    )
    assert finding is None, "软错误信封被误判成序列可达: %s" % (finding,)


@pytest.mark.asyncio
async def test_sequence_no_fp_on_409_final_step(lab, session):
    """末步 409 前置条件失败 ⇒ 不产出。"""
    oid = await _create_order(lab, session)
    eng = SequenceChainEngine()
    finding = await eng.run_sequence(
        steps=[
            {"url": lab + "/api/order/create", "method": "POST", "json": {"item": "x"}},
            {"url": lab + "/api/order/ship", "method": "POST", "json": {"order_id": oid}},
        ],
    )
    assert finding is None, "前置条件失败被误判成序列可达: %s" % (finding,)
    assert LAB["orders"][oid]["shipments"] == []
