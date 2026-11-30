# -*- coding: utf-8 -*-
"""业务逻辑不变量：本地 fixture 正反例证明（不访问外网、端口随机）。

为什么要有这个文件
------------------
engines/business_logic_engine.py 与 engines/invariant_diff_engine.py 的判定以前只被
"规则存在"级别的单测覆盖——证明**跑得动**，没证明**判得对**。本文件用一个进程内的
aiohttp 电商 API 把每条不变量跑成端到端用例，每条判定都必须同时具备：

  · 正例：服务端真的违反不变量 ⇒ 必须命中，且 severity / 证据字段齐备；
  · 反例：服务端正确校验（或该参数根本不参与业务）⇒ 必须不命中。

**只有正例没有反例的判定视为未完成**，所以下面每条测试都是成对的。

fixture 的四条实现线（同一进程、同一随机端口，只有路径前缀不同）
----------------------------------------------------------------
  /vuln/...     真漏洞：采纳非法输入 / 缺授权 / 缺幂等 / 缺状态机校验 / 缺二次确认
  /secure/...   正确实现：拒绝非法输入、服务端派生归属、乐观锁、二次确认
  /ignore/...   参数完全不参与业务（响应与基线一致）—— 合法实现，不得误报
  /benign/...   响应**存在合法差异**（trace_id 等）但业务语义正确 —— 合法实现，不得误报

后两条是"差分判定的反例"：响应确实不同（或参数确实被忽略），但差异与不变量无关。
"""
from __future__ import annotations

import asyncio
import json
import sys
import threading
import uuid
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web

SRC = str(Path(__file__).resolve().parents[1] / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

CATALOG_PRICE = 100.0
ORDERS = {
    "1001": {"user_id": "alice", "total": 100, "status": "pending"},
    "2002": {"user_id": "bob", "total": 66, "status": "pending"},
}
BOUND_TOKENS = {"T1": "alice", "T9": "alice"}
LEGAL_NEXT = {"pending": ("paid",)}

_STATE: dict = {}
_LOCK: dict = {}


# ============================================================
# 1) fixture 应用：一个"正常电商 API"，四条实现线
# ============================================================

def _lock() -> asyncio.Lock:
    """server loop 内共享的核销锁（secure 线用；vuln 线故意不用）。"""
    lk = _LOCK.get("redeem")
    if lk is None:
        lk = asyncio.Lock()
        _LOCK["redeem"] = lk
    return lk


def _hit(tag: str) -> None:
    _STATE.setdefault("hits", []).append(tag)


def _j(status: int, payload: dict):
    return web.json_response(payload, status=status)


async def _cart_price(mode, req):
    price = _num(req.query.get("price"), CATALOG_PRICE)
    qty = int(_num(req.query.get("qty"), 2))
    item = str(req.query.get("item_id") or "SKU-9")
    if mode == "secure":
        if price != CATALOG_PRICE:
            return _j(400, {"success": False,
                            "error": "invalid price: server price is %s" % CATALOG_PRICE})
        if price <= 0 or qty <= 0:
            return _j(400, {"success": False,
                            "error": "invalid quantity: quantity must be positive"})
        return _j(200, {"success": True, "item_id": item, "price": CATALOG_PRICE,
                        "qty": qty, "total": CATALOG_PRICE * qty, "currency": "CNY"})
    if mode == "ignore":
        # 客户端价格/数量不参与结算（服务端定价 + 服务端默认数量）
        return _j(200, {"success": True, "item_id": item, "price": CATALOG_PRICE,
                        "qty": 3, "total": CATALOG_PRICE * 3, "currency": "CNY"})
    if mode == "benign":
        # 合法差异：只多了一个 quote_id
        return _j(200, {"success": True, "item_id": item, "price": CATALOG_PRICE,
                        "qty": 2, "total": 200, "currency": "CNY",
                        "quote_id": uuid.uuid4().hex})
    # vuln：客户端 price/qty 直接被采纳为结算依据（价格篡改 + 负数量）
    return _j(200, {"success": True, "item_id": item, "price": price, "qty": qty,
                    "total": price * qty, "currency": "CNY"})


async def _orders_get(mode, req):
    oid = str(req.query.get("order_id") or "1001")
    caller = str(req.headers.get("X-User") or "alice")
    client_owner = str(req.query.get("user_id") or "")
    if mode == "vuln":
        owner = client_owner or ORDERS.get(oid, ORDERS["1001"])["user_id"]
        return _j(200, {"success": True, "order_id": oid, "user_id": owner,
                        "total": 100, "status": "pending"})
    if mode == "ignore":
        return _j(200, {"success": True, "order_id": "1001", "user_id": "alice",
                        "total": 100, "status": "pending"})
    if mode == "benign":
        # 合法差异：返回的是**调用者自己**的订单（归属由会话派生），只多了 trace_id
        return _j(200, {"success": True, "order_id": "1001", "user_id": caller,
                        "total": 100, "status": "pending",
                        "trace_id": uuid.uuid4().hex})
    # secure：会话身份决定可见性，归属字段只能由服务端派生
    order = ORDERS.get(oid)
    if order is None:
        return _j(404, {"success": False, "error": "order not found"})
    if caller != order["user_id"]:
        return _j(403, {"success": False,
                        "error": "not allowed: this order belongs to another account"})
    return _j(200, {"success": True, "order_id": oid, "user_id": order["user_id"],
                    "total": order["total"], "status": order["status"]})


async def _orders_status(mode, req):
    oid = str(req.query.get("order_id") or "1001")
    target = str(req.query.get("status") or "pending")
    current = ORDERS.get(oid, {"status": "pending"})["status"]
    if mode == "secure":
        if target != current and target not in LEGAL_NEXT.get(current, ()):
            return _j(409, {"success": False,
                            "error": "invalid transition: %s -> %s (allowed: %s)"
                                     % (current, target, ",".join(LEGAL_NEXT.get(current, ())))})
        return _j(200, {"success": True, "order_id": oid, "status": target})
    if mode == "ignore":
        # 状态参数不参与业务：只会读出当前状态，不做任何迁移
        return _j(200, {"success": True, "order_id": oid, "status": current})
    if mode == "benign":
        return _j(200, {"success": True, "order_id": oid, "status": current,
                        "trace_id": uuid.uuid4().hex})
    # vuln：任意目标状态都直接落地（状态机越级）
    return _j(200, {"success": True, "order_id": oid, "status": target})


async def _orders_create(mode, req):
    key = str(req.query.get("idempotency_key") or "K1")
    if mode == "secure":
        store = _STATE.setdefault("idem", {})
        oid = store.setdefault(key, "ORD-1001")
        return _j(200, {"success": True, "order_id": oid})
    if mode in ("ignore", "benign"):
        payload = {"success": True, "order_id": "ORD-9000"}
        if mode == "benign":
            payload["trace_id"] = uuid.uuid4().hex
        return _j(200, payload)
    # vuln：幂等键没有唯一约束，每次重放都新建一单
    seq = _STATE.get("order_seq", 1000)
    _STATE["order_seq"] = seq + 1
    return _j(200, {"success": True, "order_id": "ORD-%d" % (seq + 1)})


async def _orders_list(mode, req):
    limit = int(_num(req.query.get("limit"), 10))
    if mode == "secure":
        capped = min(max(limit, 1), 10)
        return _j(200, {"success": True, "total": 100, "limit": 10,
                        "items": [{"order_id": "ORD-%d" % i} for i in range(capped)]})
    if mode in ("ignore", "benign"):
        return _j(200, {"success": True, "total": 100, "limit": 10,
                        "items": [{"order_id": "ORD-1"}]})
    # vuln：limit 不夹取，客户端要多少给多少
    n = min(max(limit, 0), 100)
    return _j(200, {"success": True, "total": 100, "limit": n,
                    "items": [{"order_id": "ORD-%d" % i} for i in range(n)]})


async def _checkout_quote(mode, req):
    coupons = [c for c in req.query.getall("coupon", []) if c]
    total = _num(req.query.get("total"), 100.0)
    if total <= 0:
        return _j(400, {"success": False, "error": "invalid total: total must be positive"})
    # 订单原价放在 payable 之前：真实报价接口就是这样暴露"原价 + 应付"的，
    # 判定器按键名取第一个金额（见 test_inv005_payable_first_fragility__known_defect）。
    if mode == "secure":
        discount = min(10.0 * len(set(coupons)), total)
        return _j(200, {"success": True, "total": total, "payable": total - discount,
                        "discount": discount, "coupon_count": len(set(coupons))})
    if mode == "ignore":
        discount = 10.0 if coupons else 0.0
        return _j(200, {"success": True, "total": total, "payable": total - discount,
                        "discount": discount, "coupon_count": 1 if coupons else 0})
    if mode == "benign":
        discount = 10.0 if coupons else 0.0
        return _j(200, {"success": True, "total": total, "payable": total - discount,
                        "discount": discount, "coupon_count": 1 if coupons else 0,
                        "trace_id": uuid.uuid4().hex})
    # vuln：每张券都按面额叠加且不做夹取 ⇒ 应付金额可为负
    discount = 10.0 * len(coupons)
    return _j(200, {"success": True, "total": total, "payable": total - discount,
                    "discount": discount, "coupon_count": len(coupons)})


async def _wallet_transfer(mode, req):
    otp = str(req.query.get("otp") or "")
    wallet = "wallet-alice-01"
    if mode == "secure":
        if otp != "123456":
            return _j(403, {"success": False, "error": "not allowed: second factor missing"})
        return _j(200, {"success": True, "wallet": wallet, "txn": "TX-1001", "debited": True})
    if mode == "ignore":
        # 二次确认在网关前置，本端点恒成功（但这不构成"缺少校验"的证据）
        return _j(200, {"success": True, "wallet": wallet, "txn": "TX-1002", "debited": True})
    if mode == "benign":
        # 合法差异：二次确认照样强制，只是成功响应多带一个 trace_id
        if otp != "123456":
            return _j(403, {"success": False, "error": "not allowed: second factor missing"})
        return _j(200, {"success": True, "wallet": wallet, "txn": "TX-1003",
                        "debited": True, "trace_id": uuid.uuid4().hex})
    # vuln：移除 otp 仍然提交成功，且副作用标识（wallet）与带 otp 时一致
    return _j(200, {"success": True, "wallet": wallet, "txn": "TX-1002", "debited": True})


async def _stock_adjust(mode, req):
    sku = str(req.query.get("sku") or "SKU-77")
    qty = int(_num(req.query.get("qty"), 5))
    if mode == "secure":
        if qty < 0 or qty > 50:
            return _j(400, {"success": False,
                            "error": "invalid qty: must be within 0..50"})
        stored = _STATE.setdefault("stock_qty", {}).get(sku)
        if stored is not None and stored != qty:
            return _j(409, {"success": False,
                            "error": "state conflict: stock was modified concurrently"})
        _STATE["stock_qty"][sku] = qty
        return _j(200, {"success": True, "sku": sku, "qty": qty, "stock": qty})
    if mode in ("ignore", "benign"):
        payload = {"success": True, "sku": sku, "qty": qty, "stock": qty}
        if mode == "benign":
            payload["trace_id"] = uuid.uuid4().hex
        return _j(200, payload)
    # vuln：写请求回执"已受理"，但读路径来自滞后副本 ⇒ 读回永远是旧快照（写丢失）
    replica = _STATE.setdefault("stock_replica", {})
    replica.setdefault(sku, 100)
    return _j(200, {"success": True, "sku": sku, "qty": replica[sku],
                    "accepted_qty": qty, "stock": replica[sku]})


async def _account_reset(mode, req):
    token = str(req.query.get("token") or "")
    user = str(req.query.get("user") or "")
    bound = BOUND_TOKENS.get(token)
    if mode == "secure":
        if bound is None:
            return _j(404, {"success": False, "error": "token not found"})
        if user and user != bound:
            return _j(403, {"success": False,
                            "error": "not allowed: token is bound to another account"})
        return _j(200, {"success": True, "user": bound, "reset": True})
    if mode == "ignore":
        # user 参数不参与业务：属主只由 token 决定
        return _j(200, {"success": True, "user": bound or "alice", "reset": True})
    if mode == "benign":
        # 合法差异：只多了 trace_id，属主仍由 token 决定
        return _j(200, {"success": True, "user": bound or "alice", "reset": True,
                        "trace_id": uuid.uuid4().hex})
    # vuln：user 参数覆盖 token 属主（凭据未与属主绑定）
    owner = user or bound or "alice"
    return _j(200, {"success": True, "user": owner, "reset_for": owner, "reset": True})


async def _pay_charge(mode, req):
    amt = _num(req.query.get("amt"), 5.0)
    if mode == "secure":
        if amt <= 0:
            return _j(400, {"success": False, "error": "invalid amt: amt must be positive"})
        return _j(200, {"success": True, "amt": amt, "balance": 100 - amt})
    if mode == "ignore":
        return _j(200, {"success": True, "amt": 5.0, "balance": 95.0})
    if mode == "benign":
        return _j(200, {"success": True, "amt": 5.0, "balance": 95.0,
                        "trace_id": uuid.uuid4().hex})
    # vuln：负值金额被采纳
    return _j(200, {"success": True, "amt": amt, "balance": 100 - amt})


async def _pay_charge_soft(mode, req):
    """HTTP 200 + 结构化失败信封：正确的拒绝，但状态码是 200。"""
    return _j(200, {"success": False, "error": "invalid amt: amt must be positive"})


async def _pay_redirect(mode, req):
    """未登录 ⇒ 302 跳登录页：正确的拒绝，但状态码 < 400。"""
    raise web.HTTPFound("/login")


async def _coupon_redeem(mode, req):
    code = str(req.query.get("code") or "")
    if mode == "secure":
        async with _lock():
            if code in _STATE.setdefault("redeemed", {}):
                return _j(409, {"success": False, "error": "coupon already redeemed"})
            _STATE["redeemed"][code] = 1
        _STATE.setdefault("accepts", []).append(code)
        return _j(200, {"success": True, "code": code, "redeemed": 1, "redeem_count": 1})
    if mode == "ignore":
        # 只做校验不核销：redeem_count 永远是 0
        return _j(200, {"success": True, "code": code, "redeem_count": 0})
    if mode == "benign":
        return _j(200, {"success": True, "code": code, "redeem_count": 0,
                        "trace_id": uuid.uuid4().hex})
    # vuln：读-改-写之间有窗口 + 无幂等 ⇒ 同一张券可重复核销（并发双花）
    counts = _STATE.setdefault("redeem_count", {})
    seen = counts.get(code, 0)
    await asyncio.sleep(0.02)
    counts[code] = seen + 1
    _STATE.setdefault("accepts", []).append(code)
    return _j(200, {"success": True, "code": code, "applied": 1,
                    "redeem_count": seen + 1})


async def _coupon_info(mode, req):
    """只读查询端点：同一请求重复多少次都合法（幂等性判定的反例）。"""
    code = str(req.query.get("code") or "")
    return _j(200, {"success": True, "code": code, "title": "满15减10", "redeem_count": 0})


async def _order_complete(mode, req):
    oid = str(req.query.get("oid") or "O-1")
    if mode == "vuln":
        # 漏洞线：前置状态校验只是个可被 `ok=1` 跳过的开关
        if str(req.query.get("ok") or "") == "1":
            return _j(200, {"success": True, "status": "completed", "order_id": oid})
        return _j(409, {"success": False,
                        "error": "invalid transition: must pay before completing"})
    if mode == "secure":
        return _j(409, {"success": False, "error": "invalid transition: must pay before completing"})
    if mode == "ignore":
        # ok 参数不参与业务：状态不变
        return _j(200, {"success": True, "order_id": oid, "status": "pending"})
    if mode == "benign":
        # 合法差异：仅返回进度，不含任何"已完成"语义
        return _j(200, {"order_id": oid, "step": "awaiting_payment",
                        "trace_id": uuid.uuid4().hex})
    return _j(200, {"success": True, "status": "completed", "order_id": oid})


async def _order_settle(mode, req):
    """只读端点：响应里恰好出现含 "ok" 字样的单词（token/cookie）。"""
    return _j(200, {"token": "tk-abcdef", "cookie": "ck-1", "item": "SKU-77"})


_ROUTES = {
    "cart/price": _cart_price,
    "orders/get": _orders_get,
    "orders/status": _orders_status,
    "orders/create": _orders_create,
    "orders/list": _orders_list,
    "checkout/quote": _checkout_quote,
    "wallet/transfer": _wallet_transfer,
    "stock/adjust": _stock_adjust,
    "account/reset": _account_reset,
    "pay/charge": _pay_charge,
    "pay/charge_soft": _pay_charge_soft,
    "pay/redirect": _pay_redirect,
    "coupon/redeem": _coupon_redeem,
    "coupon/info": _coupon_info,
    "order/complete": _order_complete,
    "order/settle": _order_settle,
}


def _num(raw, default):
    try:
        return float(str(raw))
    except (TypeError, ValueError):
        return float(default)


async def _handle(request):
    mode = request.match_info.get("mode", "")
    tail = request.match_info.get("tail", "")
    if tail.startswith("api/"):
        tail = tail[len("api/"):]
    _hit("%s:%s" % (mode, tail))
    fn = _ROUTES.get(tail)
    if fn is None:
        return _j(404, {"success": False, "error": "endpoint not found"})
    return await fn(mode, request)


def _build_app():
    app = web.Application()
    app.router.add_route("*", "/{mode}/{tail:.*}", _handle)
    return app


class _FixtureServer:
    """在独立线程/事件循环里跑 aiohttp，端口 0（随机），只监听 127.0.0.1。"""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.url = ""
        self._runner = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="bizlogic-fixture")

    def start(self):
        self._thread.start()
        if not self._ready.wait(30):
            raise RuntimeError("fixture server 未就绪")
        return self

    def _serve(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_until_complete(self._boot())
        self.loop.run_forever()

    async def _boot(self):
        runner = web.AppRunner(_build_app(), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        self._runner = runner
        self.url = "http://127.0.0.1:%d" % runner.addresses[0][1]
        self._ready.set()

    def stop(self):
        if self._runner is not None:
            fut = asyncio.run_coroutine_threadsafe(self._runner.cleanup(), self.loop)
            try:
                fut.result(timeout=15)
            except Exception:  # noqa: BLE001 - teardown 不掩盖用例结果
                pass
        self.loop.call_soon_threadsafe(self.loop.stop)


@pytest.fixture(scope="session")
def shop():
    srv = _FixtureServer().start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.fixture(autouse=True)
def _fresh_state():
    _STATE.clear()
    _STATE.setdefault("hits", [])
    yield
    _STATE.clear()


# ============================================================
# 2) 工具：跑判定 / 断言口径
# ============================================================

def _engine():
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    return BusinessLogicEngine()


async def _invariants(shop, path, **kw):
    url = shop.url + path
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        return await _engine().check_invariants(url, session=session, **kw)


def _hits(findings, inv_id):
    return [f for f in findings if inv_id in str(f.get("type") or "")]


def _kinds(finding):
    return [str(t.get("kind") or "") for t in (finding or {}).get("evidence_trace") or []]


class _HeaderMatrix:
    """IdentityMatrix 的最小替身：role → 身份值（user id），并按身份加 X-User 头。

    真实 IdentityMatrix 已有 list_identities()/request()；identity_value() 是本 fixture
    补的那一半（见报告"需要 Lead 处理"：生产矩阵目前不暴露身份值 ⇒ 002 恒不适用）。
    """

    def __init__(self, session):
        self._session = session
        self._values = {"role_owner": "alice", "role_attacker": "bob"}

    def list_identities(self, include_anon: bool = False):
        return list(self._values)

    def identity_value(self, role):
        return self._values.get(str(role), "")

    async def request(self, identity, method, url, timeout=10, **kwargs):
        for key in [k for k in kwargs if k.startswith("_")]:
            kwargs.pop(key, None)
        headers = dict(kwargs.pop("headers", None) or {})
        headers["X-User"] = self._values.get(identity, "")
        async with self._session.request(method, url, headers=headers, timeout=timeout,
                                         **kwargs) as resp:
            return resp.status, await resp.text(), dict(resp.headers)


# ============================================================
# 3) BL-INV-001 金额/数量域外值（负数量、负价格、价格篡改）
# ============================================================

@pytest.mark.asyncio
async def test_inv001_negative_price_accepted_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/cart/price?item_id=SKU-9&price=100&qty=2")
    hits = _hits(findings, "BL-INV-001")
    assert hits, "客户端可传负价 ⇒ 必须命中 BL-INV-001；实际 %r" % (findings,)
    hit = hits[0]
    assert hit["severity"] == "High"
    assert "adopted_value" in json.dumps(hit, ensure_ascii=False)
    assert hit["confidence"] in ("high", "medium")


@pytest.mark.asyncio
async def test_inv001_negative_price_rejected_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/cart/price?item_id=SKU-9&price=100&qty=2")
    assert not _hits(findings, "BL-INV-001"), "服务端正确拒绝负价 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv001_server_price_not_client_controlled_is_not_hit(shop):
    findings = await _invariants(shop, "/ignore/api/cart/price?item_id=SKU-9&price=100&qty=2")
    assert not _hits(findings, "BL-INV-001"), "价格由服务端目录价决定 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv001_benign_trace_id_difference_is_not_hit(shop):
    findings = await _invariants(shop, "/benign/api/cart/price?item_id=SKU-9&price=100&qty=2")
    assert not _hits(findings, "BL-INV-001"), "响应有 quote_id 差异但业务合法 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv001_negative_quantity_and_ceiling_are_hit(shop):
    findings = await _invariants(shop, "/vuln/api/stock/adjust?sku=SKU-77&qty=5")
    hits = _hits(findings, "BL-INV-001")
    assert len(hits) >= 1, "负数量/超上界数量被采纳 ⇒ 必须命中；实际 %r" % (findings,)
    payloads = " ".join(str(h.get("payload_or_poc") or "") for h in hits)
    assert "-1" in payloads or "999999999" in payloads


@pytest.mark.asyncio
async def test_inv001_quantity_domain_rejected_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/stock/adjust?sku=SKU-77&qty=5")
    assert not _hits(findings, "BL-INV-001"), "数量域校验生效 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv001_price_tampering_adopted_is_hit(shop):
    """价格篡改：客户端把结算价改成 1（域内值），但服务端直接采纳 ⇒ 违反"服务端重算"。"""
    from vulnclaw.core import business_invariants as binv
    from vulnclaw.core.scanner import safe_request
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    eng = BusinessLogicEngine()
    url = shop.url + "/vuln/api/cart/price?item_id=SKU-9&price=100&qty=2"
    facts = binv.derive_facts(
        url, method="GET",
        query=(("item_id", "SKU-9"), ("price", "100"), ("qty", "2")),
        numeric_targets=(("price", "1", "客户端传入与服务端目录价不一致的价格"),),
    )
    plans = [p for p in binv.build_plans(facts) if p.invariant_id == "BL-INV-001"]
    assert plans, "同一批事实必须生成 001 计划"
    plan = plans[0]
    legs = {}
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        for spec in plan.legs:
            leg_url = eng._inv_url(plan.endpoint, spec.query, spec.form)
            legs[spec.label] = await eng._inv_fetch(leg_url, spec.method, session, spec, None, 10)
    assert all(legs.get(k) is not None for k in ("control", "probe"))
    verdict = binv.judge(binv.Probe("BL-INV-001", plan.endpoint, legs, dict(plan.facts)))
    assert verdict.violated, "客户端价格 1 被采纳为结算价 ⇒ 必须判违反；实际 %s / %s" % (
        verdict.status, verdict.reason)


@pytest.mark.asyncio
async def test_inv001_price_tampering_rejected_is_not_hit(shop):
    from vulnclaw.core import business_invariants as binv
    from vulnclaw.engines.business_logic_engine import BusinessLogicEngine

    eng = BusinessLogicEngine()
    url = shop.url + "/secure/api/cart/price?item_id=SKU-9&price=100&qty=2"
    facts = binv.derive_facts(
        url, method="GET",
        query=(("item_id", "SKU-9"), ("price", "100"), ("qty", "2")),
        numeric_targets=(("price", "1", "客户端传入与服务端目录价不一致的价格"),),
    )
    plan = [p for p in binv.build_plans(facts) if p.invariant_id == "BL-INV-001"][0]
    legs = {}
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        for spec in plan.legs:
            leg_url = eng._inv_url(plan.endpoint, spec.query, spec.form)
            legs[spec.label] = await eng._inv_fetch(leg_url, spec.method, session, spec, None, 10)
    verdict = binv.judge(binv.Probe("BL-INV-001", plan.endpoint, legs, dict(plan.facts)))
    assert not verdict.violated, "服务端按目录价重算并拒绝篡改 ⇒ 不得判违反；实际 %s" % verdict.reason


# ============================================================
# 4) BL-INV-002 低权限身份改写他人资源（越权读写，需 A/B 双身份）
# ============================================================

@pytest.mark.asyncio
async def test_inv002_cross_identity_write_is_hit(shop):
    url = shop.url + "/vuln/api/orders/get?order_id=1001&user_id=alice"
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        findings = await _engine().check_invariants(
            url, session=session, identity_matrix=_HeaderMatrix(session))
    hits = _hits(findings, "BL-INV-002")
    assert hits, "低权限身份也能改写/读取他人订单 ⇒ 必须命中 002；实际 %r" % (findings,)
    assert hits[0]["severity"] == "Critical"
    assert hits[0].get("cross_identity_evidence"), "越权 finding 必须带 cross_identity_evidence"


@pytest.mark.asyncio
async def test_inv002_cross_identity_write_rejected_is_not_hit(shop):
    url = shop.url + "/secure/api/orders/get?order_id=1001&user_id=alice"
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        findings = await _engine().check_invariants(
            url, session=session, identity_matrix=_HeaderMatrix(session))
    assert not _hits(findings, "BL-INV-002"), "服务端按会话身份做属主校验 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv002_applicable_only_with_identity_matrix(shop):
    """无身份矩阵 ⇒ 完全不发探针（fail-closed），这是适用性闸的正例证明。"""
    findings = await _invariants(shop, "/vuln/api/orders/get?order_id=1001&user_id=alice")
    assert not _hits(findings, "BL-INV-002"), "无双身份时不得猜测性判定越权；实际 %r" % (findings,)
    assert not [h for h in _STATE.get("hits", []) if h.count("orders/get") > 6]


@pytest.mark.asyncio
async def test_inv002_resolve_identities_picks_owner_param(shop):
    """A/B 身份的写入参数必须是**属主语义**参数，而不是"第一个查询参数"。"""
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        ids = await _engine()._resolve_identities(
            _HeaderMatrix(session),
            (("order_id", "1001"), ("user_id", "alice")),
        )
    assert ids.get("param") == "user_id", "应选中 user_id 而不是 order_id；实际 %r" % (ids,)
    assert ids.get("owner_value") == "alice" and ids.get("attacker_value") == "bob"


# ============================================================
# 5) BL-INV-003 状态机越级
# ============================================================

@pytest.mark.asyncio
async def test_inv003_state_skip_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/orders/status?order_id=1001&status=pending")
    hits = _hits(findings, "BL-INV-003")
    assert hits, "pending 直接跳到 shipped ⇒ 必须命中 003；实际 %r" % (findings,)
    assert hits[0]["severity"] == "Critical"


@pytest.mark.asyncio
async def test_inv003_illegal_transition_rejected_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/orders/status?order_id=1001&status=pending")
    assert not _hits(findings, "BL-INV-003"), "越级迁移被 409 拒绝 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv003_state_param_ignored_is_not_hit(shop):
    findings = await _invariants(shop, "/ignore/api/orders/status?order_id=1001&status=pending")
    assert not _hits(findings, "BL-INV-003"), "状态参数未参与业务 ⇒ 不得命中；实际 %r" % (findings,)


# ============================================================
# 6) BL-INV-004 幂等键重放（含并发双花）
# ============================================================

@pytest.mark.asyncio
async def test_inv004_idempotency_replay_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/orders/create?idempotency_key=K1&item_id=9")
    hits = _hits(findings, "BL-INV-004")
    assert hits, "同一幂等键重放建出两单 ⇒ 必须命中 004；实际 %r" % (findings,)
    assert "resource_ids" in json.dumps(hits[0], ensure_ascii=False)


@pytest.mark.asyncio
async def test_inv004_idempotency_key_respected_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/orders/create?idempotency_key=K1&item_id=9")
    assert not _hits(findings, "BL-INV-004"), "重放返回同一资源标识 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv004_concurrent_double_spend_vuln(shop):
    """并发双花：同一张券并发核销两次 —— 两次都成功，账本只 +1（丢失更新）。"""
    url = shop.url + "/vuln/api/coupon/redeem?code=C1"

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        async def one():
            async with session.get(url) as resp:
                return resp.status, await resp.json()

        results = await asyncio.gather(one(), one())
    statuses = [s for s, _ in results]
    assert statuses == [200, 200], "vuln 线应两次都成功（双花成立），实际 %r" % (results,)
    assert len(_STATE.get("accepts", [])) == 2
    assert _STATE["redeem_count"]["C1"] == 1, "两次核销只落了 1 次账 ⇒ 双花 + 丢失更新"


@pytest.mark.asyncio
async def test_inv004_concurrent_double_spend_secure(shop):
    url = shop.url + "/secure/api/coupon/redeem?code=C1"

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        async def one():
            async with session.get(url) as resp:
                return resp.status

        results = await asyncio.gather(one(), one())
    assert sorted(results) == [200, 409], "正确实现下第二次必须被拒绝，实际 %r" % (results,)
    assert _STATE.get("accepts") == ["C1"]


# ============================================================
# 7) BL-INV-005 优惠叠加
# ============================================================

@pytest.mark.asyncio
async def test_inv005_coupon_stacking_overdraw_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/checkout/quote?coupon=C1&total=15")
    hits = _hits(findings, "BL-INV-005")
    assert hits, "叠加后应付金额为负 ⇒ 必须命中 005；实际 %r" % (findings,)
    assert hits[0]["severity"] == "High"
    assert "money_fields" in json.dumps(hits[0], ensure_ascii=False)


@pytest.mark.asyncio
async def test_inv005_coupon_stacking_clamped_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/checkout/quote?coupon=C1&total=15")
    assert not _hits(findings, "BL-INV-005"), "折扣被夹取到 [0, total] ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv005_single_coupon_only_is_not_hit(shop):
    findings = await _invariants(shop, "/ignore/api/checkout/quote?coupon=C1&total=15")
    assert not _hits(findings, "BL-INV-005"), "只认一张券、金额合法 ⇒ 不得命中；实际 %r" % (findings,)


# ============================================================
# 8) BL-INV-006 订单归属被客户端改写 / 对象级越权读
# ============================================================

@pytest.mark.asyncio
async def test_inv006_owner_rewrite_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/orders/get?order_id=1001&user_id=alice")
    hits = _hits(findings, "BL-INV-006")
    assert hits, "客户端 user_id 覆盖订单归属 ⇒ 必须命中 006；实际 %r" % (findings,)
    assert "ownership" in json.dumps(hits[0], ensure_ascii=False)


@pytest.mark.asyncio
async def test_inv006_owner_derived_from_session_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/orders/get?order_id=1001&user_id=alice")
    assert not _hits(findings, "BL-INV-006"), "归属由服务端派生、忽略客户端字段 ⇒ 不得命中；实际 %r" % (
        findings,)


@pytest.mark.asyncio
async def test_inv006_benign_caller_scoped_read_is_not_hit(shop):
    findings = await _invariants(shop, "/benign/api/orders/get?order_id=1001&user_id=alice")
    assert not _hits(findings, "BL-INV-006"), "返回调用者自己的订单（有 trace 差异）⇒ 不得命中；实际 %r" % (
        findings,)


# ============================================================
# 9) BL-INV-007 分页越界
# ============================================================

@pytest.mark.asyncio
async def test_inv007_pagination_over_limit_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/orders/list?limit=10&offset=0&user_id=alice")
    hits = _hits(findings, "BL-INV-007")
    assert hits, "limit 不夹取、单页返回 100 条 ⇒ 必须命中 007；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv007_pagination_clamped_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/orders/list?limit=10&offset=0&user_id=alice")
    assert not _hits(findings, "BL-INV-007"), "limit 被服务端夹取到 10 ⇒ 不得命中；实际 %r" % (findings,)


# ============================================================
# 10) BL-INV-008 二次确认
# ============================================================

@pytest.mark.asyncio
async def test_inv008_missing_second_factor_is_hit(shop):
    findings = await _invariants(
        shop, "/vuln/api/wallet/transfer?to=alice&amount=10&otp=123456")
    hits = _hits(findings, "BL-INV-008")
    assert hits, "移除 otp 仍提交成功且副作用标识一致 ⇒ 必须命中 008；实际 %r" % (findings,)
    assert _observed(hits[0])["differential"]["shared_marker"], _observed(hits[0])


@pytest.mark.asyncio
async def test_inv008_second_factor_enforced_is_not_hit(shop):
    findings = await _invariants(
        shop, "/secure/api/wallet/transfer?to=alice&amount=10&otp=123456")
    assert not _hits(findings, "BL-INV-008"), "缺 otp 被 403 拒绝 ⇒ 不得命中；实际 %r" % (findings,)


@pytest.mark.asyncio
async def test_inv008_benign_no_side_effect_semantics_is_not_hit(shop):
    findings = await _invariants(
        shop, "/benign/api/wallet/transfer?to=alice&amount=10&otp=123456")
    assert not _hits(findings, "BL-INV-008"), "仅为进度回执、无副作用 ⇒ 不得命中；实际 %r" % (findings,)


# ============================================================
# 11) BL-INV-009 并发写丢失更新
# ============================================================

@pytest.mark.asyncio
async def test_inv009_lost_update_is_hit(shop):
    findings = await _invariants(shop, "/vuln/api/stock/adjust?sku=SKU-77&qty=5")
    hits = _hits(findings, "BL-INV-009")
    assert hits, "写回执成功但读回仍是旧快照（写丢失）⇒ 必须命中 009；实际 %r" % (findings,)
    diff = _observed(hits[0])["differential"]
    assert diff.get("read_back_value") is not None, diff
    assert diff.get("lost_update") is True and diff.get("param") == "qty"


@pytest.mark.asyncio
async def test_inv009_conflicting_write_rejected_is_not_hit(shop):
    findings = await _invariants(shop, "/secure/api/stock/adjust?sku=SKU-77&qty=5")
    assert not _hits(findings, "BL-INV-009"), "第二条冲突写被 409 拒绝 ⇒ 不得命中；实际 %r" % (findings,)


def test_inv009_readback_leg_is_pure_read():
    """2026-11-19 修复：read_back 腿必须是**纯读**，不得再带写入参数。

    旧实现读回腿复用原始请求 =「把基线值再写一次」⇒ 参数正常持久化的应用读回值
    恒等于基线 ⇒ 恒判违反（FP）。现在 query 与 form 里都去掉写入参数，方法不变。
    """
    from vulnclaw.core import business_invariants as binv

    facts = binv.derive_facts(
        "http://t/api/stock/adjust", method="GET",
        query=(("sku", "SKU-77"), ("qty", "5")),
    )
    plan = [p for p in binv.build_plans(facts) if p.invariant_id == "BL-INV-009"][0]
    labels = {s.label: (s.query, s.form) for s in plan.legs}
    param = str(plan.facts.get("param") or "")
    assert param, "009 必须有写入参数，否则计划本身不成立"
    assert labels["write_a"][0] != labels["write_b"][0], "A/B 两腿载荷必须不同"
    read_q, read_form = labels["read_back"]
    assert all(str(k) != param for k, _v in read_q), (
        "read_back 仍带着写入参数 %s ⇒ 等于再写一次基线值（FP 回归）" % param)
    assert all(str(k) != param for k, _v in read_form), (
        "read_back 的 body 里仍带着写入参数 %s ⇒ 不是纯读" % param)


# ============================================================
# 12) invariant_diff_engine：四组差分的正例 / 反例
# ============================================================

def _observed(finding) -> dict:
    """把 finding 里的 observed_evidence 反序列化（判定相关的额外字段都在里面）。"""
    try:
        return json.loads(str(finding.get("observed_evidence") or "{}"))
    except Exception:  # noqa: BLE001 - 坏证据串返回空字典（不掩盖用例结论）
        return {}


async def _diagnose(shop, path):
    from vulnclaw.engines.invariant_diff_engine import InvariantDiffEngine

    return await InvariantDiffEngine(timeout=5).diagnose(shop.url + path)


@pytest.mark.asyncio
async def test_diff_binding_vuln_is_hit(shop):
    finding = await _diagnose(shop, "/vuln/api/account/reset?token=T1&user=alice")
    assert finding, "凭据未绑定属主（换 user 仍成功并回显）⇒ 必须命中"
    assert "binding" in _kinds(finding)
    assert finding["severity"] == "High"


@pytest.mark.asyncio
async def test_diff_binding_rejected_is_not_hit(shop):
    finding = await _diagnose(shop, "/secure/api/account/reset?token=T1&user=alice")
    assert finding is None, "token 与 user 不匹配即 403 ⇒ 不得命中；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_binding_param_ignored_is_not_hit(shop):
    finding = await _diagnose(shop, "/ignore/api/account/reset?token=T1&user=alice")
    assert finding is None, "身份参数被忽略（属主只由 token 决定）⇒ 不得命中；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_binding_benign_difference_is_not_hit(shop):
    finding = await _diagnose(shop, "/benign/api/account/reset?token=T1&user=alice")
    assert finding is None, "响应有合法差异（trace_id）但未采纳被替换的身份 ⇒ 不得命中；实际 %r" % (
        finding,)


@pytest.mark.asyncio
async def test_diff_amount_negative_accepted_is_hit(shop):
    finding = await _diagnose(shop, "/vuln/api/pay/charge?amt=5")
    assert finding, "负金额被采纳并回显 ⇒ 必须命中"
    assert "amount" in _kinds(finding)


@pytest.mark.asyncio
async def test_diff_amount_rejected_is_not_hit(shop):
    # 注意：/pay/* 路径同时命中 state 检查器；这里只断言 amount 判定（见
    # test_diff_state_kind_still_fires_on_legit_charge__known_defect 的已知缺陷）。
    finding = await _diagnose(shop, "/secure/api/pay/charge?amt=5")
    assert "amount" not in _kinds(finding), "负金额被 400 拒绝 ⇒ amount 不得命中；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_amount_param_ignored_is_not_hit(shop):
    finding = await _diagnose(shop, "/ignore/api/pay/charge?amt=5")
    assert "amount" not in _kinds(finding), "服务端按目录价出账（响应未采纳 -1）⇒ amount 不得命中；实际 %r" % (
        finding,)


@pytest.mark.asyncio
async def test_diff_amount_http_200_with_failure_envelope_is_not_hit(shop):
    finding = await _diagnose(shop, "/secure/api/pay/charge_soft?amt=5")
    assert "amount" not in _kinds(finding), "HTTP 200 + {\"success\": false} 是拒绝而不是漏洞；实际 %r" % (
        finding,)


@pytest.mark.asyncio
async def test_diff_once_repeat_redeem_is_hit(shop):
    finding = await _diagnose(shop, "/vuln/api/coupon/redeem?code=C9")
    assert finding, "同一码连续两次核销都成功 ⇒ 必须命中"
    assert "once" in _kinds(finding)


@pytest.mark.asyncio
async def test_diff_once_second_use_rejected_is_not_hit(shop):
    finding = await _diagnose(shop, "/secure/api/coupon/redeem?code=C9")
    assert finding is None, "第二次被 409 already redeemed 拒绝 ⇒ 不得命中；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_once_unknown_code_is_not_hit(shop):
    finding = await _diagnose(shop, "/ignore/api/coupon/redeem?code=C9")
    assert finding is None, "未知码不核销（redeem_count=0）⇒ 不得命中；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_state_skip_is_hit(shop):
    finding = await _diagnose(shop, "/vuln/api/order/complete?oid=1")
    assert finding, "直接补 ok=1 即推进到 completed ⇒ 必须命中"
    assert "state" in _kinds(finding)


@pytest.mark.asyncio
async def test_diff_state_precondition_rejected_is_not_hit(shop):
    finding = await _diagnose(shop, "/secure/api/order/complete?oid=1")
    assert finding is None, "前置状态不满足即 409 ⇒ 不得命中；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_state_login_redirect_is_not_hit(shop):
    finding = await _diagnose(shop, "/secure/api/pay/redirect?amt=5")
    assert finding is None, "302 跳登录是拒绝而不是成功（302 < 400 不得当成功）；实际 %r" % (finding,)


@pytest.mark.asyncio
async def test_diff_state_ok_substring_is_not_hit(shop):
    finding = await _diagnose(shop, "/secure/api/order/settle?oid=1")
    assert finding is None, "token/cookie 里的 ok 不是业务成功语义（必须词边界匹配）；实际 %r" % (
        finding,)


@pytest.mark.asyncio
async def test_diff_state_param_ignored_is_not_hit(shop):
    finding = await _diagnose(shop, "/ignore/api/order/complete?oid=1")
    assert finding is None, "ok=1 与基线响应完全一致（参数未被采纳）⇒ 不得命中；实际 %r" % (finding,)


def test_diff_state_kind_still_fires_on_legit_charge__known_defect():
    """已知缺陷（锁定现状）：state 检查器在"路径含 pay/complete"的**正常成功**端点上误报。

    `/secure/api/pay/charge?amt=5` 是一个合法扣款接口：裸请求 200，
    随手加 `ok=1` 也 200。检查器把"它本来就成功"归因于"跳过前置校验"。
    修法需要"基线本身不得是成功语义"这道闸，但旧单测的 /vuln_pay 靶场
    （裸请求就返回 paid/shipped done）会因此失效 —— 需 Lead 决定是否改造旧靶场。
    """
    from vulnclaw.engines.invariant_diff_engine import _is_2xx, _OK_WORDS, _struct_rejects

    baseline = (200, '{"success": true, "amt": 5.0, "balance": 95.0}')
    probe = (200, '{"success": true, "amt": 5.0, "balance": 95.0}')
    # 判据现状：2xx + 无拒绝信封 + 有 OK 词 ⇒ 判 state 违反（与基线是否成功无关）
    assert _is_2xx(probe[0]) and _OK_WORDS.search(probe[1]) and not _struct_rejects(*probe)
    assert _is_2xx(baseline[0]), "锁定：基线也是成功语义，这正是误报来源"


def test_inv005_payable_first_is_not_violation():
    """2026-11-19 修复：`payable` 排在 `total` 之前时，正确实现不得被判叠加超额。

    旧实现把「单券腿应付额」当订单原价（那是已打折的钱）⇒ 折扣总额更容易"大于原价"。
    现在：应付(payable) 与 原价(gross/order_total) 分开取，应付<0 单独判定，
    折扣比较只在原价可得时进行（或用 payable+discount 自洽推导）。
    """
    from vulnclaw.core import business_invariants as binv

    def leg(label, body):
        return binv.Leg(label, "GET", "http://t/api/checkout/quote", 200, body, {}, "",
                       label)

    # 正确实现：原价 15、两张券各抵 10、折扣被夹取到 15、应付 0（合法）
    probe = binv.Probe("BL-INV-005", "http://t/api/checkout/quote", {
        "control": leg("control", '{"success": true, "payable": 5.0, "total": 15.0, "discount": 10.0}'),
        "probe": leg("probe", '{"success": true, "payable": 0.0, "total": 15.0, "discount": 15.0}'),
    }, {"param": "coupon"})
    verdict = binv.judge(probe)
    assert not verdict.violated, (
        "payable 在前时正确实现（折扣被夹取到原价、应付 0）不得判违规：%s" % verdict.reason)
    assert verdict.status == "held", verdict


@pytest.mark.asyncio
async def test_diff_transport_failure_is_not_violation(monkeypatch):
    """传输层失败（status 0/-1）不是"接受"，必须 fail-closed 返回 None。"""
    from vulnclaw.engines.invariant_diff_engine import InvariantDiffEngine

    eng = InvariantDiffEngine(timeout=1)

    async def dead_get(url):
        return -1, ""

    monkeypatch.setattr(eng, "_get", dead_get)
    assert await eng._amount_check("http://127.0.0.1:9/pay/charge?amt=5") is None
    assert await eng._binding_check("http://127.0.0.1:9/account/reset?token=T1&user=alice") is None
    assert await eng._once_check("http://127.0.0.1:9/coupon/redeem?code=C9") is None
    assert await eng._state_skip_check("http://127.0.0.1:9/order/complete?oid=1") is None


# ============================================================
# 13) business_logic_engine.check_idempotency：正例 / 反例
# ============================================================

@pytest.mark.asyncio
async def test_idempotency_double_spend_is_hit(shop):
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        finding = await _engine().check_idempotency(
            shop.url + "/vuln/api/coupon/redeem?code=C1", session)
    assert finding, "同一张券两次核销都成功（redeem_count 递增）⇒ 必须命中"
    assert finding["method"] == "idempotency_diff"
    assert finding["severity"] in ("Medium", "High")
    assert _STATE["redeem_count"]["C1"] == 2, "两条腿必须是两次真实请求（不得被响应缓存合并）"


@pytest.mark.asyncio
async def test_idempotency_second_use_rejected_is_not_hit(shop):
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        finding = await _engine().check_idempotency(
            shop.url + "/secure/api/coupon/redeem?code=C1", session)
    assert finding is None, "第二次已被 409 拒绝 ⇒ 不得命中；实际 %r" % (finding,)
    assert _STATE["redeemed"].get("C1") == 1


@pytest.mark.asyncio
async def test_idempotency_readonly_coupon_endpoint_is_not_hit(shop):
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        finding = await _engine().check_idempotency(
            shop.url + "/ignore/api/coupon/info?code=C1", session)
    assert finding is None, "只读查询端点重复请求合法 ⇒ 不得命中；实际 %r" % (finding,)


# ============================================================
# 14) 适用性闸 / 预算：不适用就一条请求都不发
# ============================================================

@pytest.mark.asyncio
async def test_application_gate_sends_no_request_when_inapplicable(shop):
    findings = await _invariants(shop, "/vuln/api/coupon/info?code=X")
    assert findings == [], "无可判定不变量时不得产出 finding；实际 %r" % (findings,)
    assert not _STATE.get("hits"), "不适用时不得发任何探针请求；实际 %r" % (_STATE.get("hits"),)

def test_inv007_probe_builds_oversized_offset():
    """2026-11-19 修复：越界分页必须真的构造「超界 offset」，否则该判据等于没实现。

    旧实现 facts['probe_offset'] 直接取原请求里的 offset（通常很小）⇒
    judge 的「offset > total 仍返回数据」分支几乎永不触发。
    现在：总数已知 ⇒ total+1；未知 ⇒ 声明上限的 10 倍，并写进 probe 腿。
    """
    from vulnclaw.core import business_invariants as binv

    facts = binv.derive_facts(
        "http://t/api/items", method="GET",
        query=(("limit", "10"), ("offset", "0")),
    )
    facts["page_plan"]["total"] = 42
    plan = [p for p in binv.build_plans(facts) if p.invariant_id == "BL-INV-007"][0]
    assert plan.facts.get("probe_offset") == 43, plan.facts
    probe = [s for s in plan.legs if s.label == "probe"][0]
    qs = dict(probe.query)
    assert str(qs.get("offset")) == "43", "probe 腿必须真的带超界 offset：%r" % (probe.query,)


def test_inv007_probe_offset_without_total_uses_cap_multiple():
    """总数未知时也要有越界值（上限×10），不能退化成原请求的 offset=0。"""
    from vulnclaw.core import business_invariants as binv

    facts = binv.derive_facts(
        "http://t/api/items", method="GET", query=(("limit", "10"), ("offset", "0")),
    )
    facts["page_plan"]["total"] = None
    plan = [p for p in binv.build_plans(facts) if p.invariant_id == "BL-INV-007"][0]
    off = plan.facts.get("probe_offset")
    assert isinstance(off, int) and off >= 100, off
