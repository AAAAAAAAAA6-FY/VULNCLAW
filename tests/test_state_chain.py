# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# tests/test_state_chain.py
"""
StateChainEngine 单元测试：二次存储触发 + 越序直达（2 正 2 反）。

运行：python -m pytest tests/test_state_chain.py -v
"""
import pytest
import pytest_asyncio
from aiohttp import ClientTimeout, web, ClientSession
from aiohttp.test_utils import TestServer

from vulnclaw.engines.state_chain import StateChainEngine

# 进程内"存储"（每个测试在 fixture 里清空）
_STORE = []
# 越序守卫开关：on 时 /admin/step3 无 cookie 返回 403 登录页
_GUARD = {"on": False}


def _build_app():
    app = web.Application()

    # 存储型注入点：带 stchain_ 标记的 q 被持久化
    async def _store(request):
        q = request.query.get("q", "")
        if q.startswith("stchain_"):
            _STORE.append(q)
        return web.Response(text="<html><body><h1>Store</h1><p>saved</p></body></html>")

    # 消费端点：回显已存储的标记
    async def _consume(request):
        lis = "".join(f"<li>{p}</li>" for p in _STORE)
        return web.Response(text=f"<html><body><h1>Consume</h1><ul>{lis}</ul><p>ok</p></body></html>")

    # 纯反射：只回显参数，不存储
    async def _reflect(request):
        q = request.query.get("q", "")
        return web.Response(text=f"<html><body><h1>Reflect</h1><div>{q}</div></body></html>")

    # 登录页（正常流程首步）
    async def _login(request):
        return web.Response(
            text="<html><body><h1>Login</h1><form action=/login>user pass</form>"
                 "<p>sign in</p></body></html>"
        )

    # 小响应 + 服务端自证供认串：跳过 len>200 形态门直接取证（越序自证通道）
    async def _api_reset(request):
        return web.Response(text="<pre>reset ok (impersonated )</pre>")

    # 小响应 + 无供认串：len<=200 门仍然守得住，必须判 None（防误报）
    async def _api_charge(request):
        return web.Response(text="<pre>ok</pre>")

    # 阶段端点：未加守卫时无 cookie 也返回 200 业务页（越序直达）
    async def _admin3(request):
        if _GUARD["on"]:
            return web.Response(
                text="<html><body><h1>Login</h1><p>please login</p></body></html>", status=403
            )
        return web.Response(
            text="<html><body><h1>Dashboard</h1>" + "<p>row</p>" * 40 + "</body></html>"
        )

    app.router.add_get("/store", _store)
    app.router.add_get("/consume", _consume)
    app.router.add_get("/reflect", _reflect)
    app.router.add_get("/login", _login)
    app.router.add_get("/admin/step3", _admin3)
    app.router.add_get("/api/reset", _api_reset)
    app.router.add_get("/api/charge", _api_charge)
    return app


@pytest_asyncio.fixture
async def lab():
    app = _build_app()
    server = TestServer(app)
    await server.start_server(host="127.0.0.1", port=None)
    try:
        _STORE.clear()
        _GUARD["on"] = False
        yield f"http://127.0.0.1:{server.port}"
    finally:
        await server.close()


@pytest_asyncio.fixture
async def session():
    async with ClientSession(timeout=ClientTimeout(total=30)) as s:
        yield s


def _normal_resp():
    return (200, "<html><body></body></html>", {})


# ============================================================
# 正例
# ============================================================
@pytest.mark.asyncio
async def test_state_chain_second_order_detected(lab, session):
    eng = StateChainEngine()
    store_url = f"{lab}/store?q=x"
    consume_url = f"{lab}/consume"
    result = await eng.check(
        store_url, "q", _normal_resp(), "q=x", session, endpoints=[consume_url]
    )
    assert result, "未检出二次存储触发"
    type_l = str(result.get("type", "")).lower()
    assert "stored" in type_l or "second" in type_l, f"类型异常: {result.get('type')}"
    assert "stchain_" in str(result.get("evidence", "")), f"证据应含随机标记: {result}"


@pytest.mark.asyncio
async def test_state_chain_bypass_detected(lab, session):
    _GUARD["on"] = False
    eng = StateChainEngine()
    url = f"{lab}/admin/step3"
    result = await eng.check(url, "x", _normal_resp(), "", session)
    assert result, "未检出越序直达"
    type_l = str(result.get("type", "")).lower()
    assert "bypass" in type_l or "越序" in str(result.get("type", "")), \
        f"类型异常: {result.get('type')}"


@pytest.mark.asyncio
async def test_state_chain_bypass_on_small_self_attest(lab, session):
    """小响应（<200B）只要正文自证越序，仍须检出（钉住自证通道，防被形态门打死）。"""
    eng = StateChainEngine()
    url = f"{lab}/api/reset"
    result = await eng.check(url, "", _normal_resp(), "", session)
    assert result, f"小响应自证越序未检出: {result}"
    assert isinstance(result, dict), f"返回值应为 dict: {type(result)}"
    type_l = str(result.get("type", "")).lower()
    assert "bypass" in type_l, f"类型异常: {result.get('type')}"
    assert "impersonated" in str(result.get("evidence", "")), f"证据应含供认串: {result}"


@pytest.mark.asyncio
async def test_state_chain_no_fp_on_tiny_reflect(lab, session):
    """小响应且无供认串：len<=200 形态门仍须判 None（钉住不误报）。"""
    eng = StateChainEngine()
    url = f"{lab}/api/charge"
    result = await eng.check(url, "", _normal_resp(), "", session)
    assert result is None, f"小响应无供认串却误报: {result}"


# ============================================================
# 反例
# ============================================================
@pytest.mark.asyncio
async def test_state_chain_no_fp_on_guarded(lab, session):
    _GUARD["on"] = True
    eng = StateChainEngine()
    url = f"{lab}/admin/step3"
    result = await eng.check(url, "x", _normal_resp(), "", session)
    assert result is None, f"受保护端点上误报: {result}"


@pytest.mark.asyncio
async def test_state_chain_no_fp_on_pure_reflect(lab, session):
    eng = StateChainEngine()
    url = f"{lab}/reflect?q=x"
    consume_url = f"{lab}/consume"
    result = await eng.check(
        url, "q", _normal_resp(), "q=x", session, endpoints=[consume_url]
    )
    assert result is None, f"纯反射端点上误报: {result}"