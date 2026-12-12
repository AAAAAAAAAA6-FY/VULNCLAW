# -*- coding: utf-8 -*-
"""POST/HEADER 向量自探针专项测试（tests/test_vector_post_bodies.py）。

锁定 framework_zero_day_engines 两个 2026-11-30 新增向量（对齐
Log4ShellEngine._probe_known_semantic_endpoints 形态）：

1) FastjsonDeserializationEngine._probe_post_body：POST JSON body @type 探针
   - 端点存在（非 404）→ 第二跳发出 @type payload → 指纹命中 → finding；
   - 端点 404 → 零后续请求（预算不浪费）；
   - 非本地 URL 零请求（opt-in 门）；预算截断 ≤4 POST；端点去重。

2) Struts2OGNLEngine._probe_s2045：Content-Type header %{OGNL} 探针
   - 水印命中（mock 响应含 579 且字面量消失）→ Critical finding；
   - 报错指纹命中 → High 疑似；
   - 非本地 URL 零请求；预算截断 ≤6 请求。

全部 mock（monkeypatch 模块级 async_get/async_post），零真实外连。
背景事实（2026-12-09 R148 深挖）：local_lab 的 POST /json 是 404（该探针面向
vulhub fastjson:1.2.45），struts2 真实载体在 GET query（本测试锁 header 向量语义）。
"""
import json

import pytest

import vulnclaw.core.utils as core_utils
import vulnclaw.core.utils as core_utils
import vulnclaw.engines.framework_zero_day_engines as eng_mod
from vulnclaw.engines.framework_zero_day_engines import (
    FastjsonDeserializationEngine,
    Struts2OGNLEngine,
)


@pytest.fixture(autouse=True)
def _fresh_probe_state():
    """每个用例重置自探针去重状态，避免跨用例串台。"""
    eng_mod._SELF_PROBE_ATTEMPTED.clear()
    yield
    eng_mod._SELF_PROBE_ATTEMPTED.clear()


def _clip(v):
    s = json.dumps(v, ensure_ascii=False, default=str)
    return s if len(s) <= 2400 else s[:2400] + "...TRUNC"


class _Recorder:
    """双通道请求记录器：get_log/post_log + 按需 canned 响应。"""

    def __init__(self, monkeypatch):
        self.get_log = []
        self.post_log = []
        self.get_route = None   # fn(url, headers) -> (status, text) | None
        self.post_route = None  # fn(url, data/json) -> (status, text) | None
        mp = monkeypatch

        async def fake_get(url, session=None, headers=None, timeout=None,
                           no_retry=False, **kwargs):
            self.get_log.append({"url": url, "headers": dict(headers or {})})
            if self.get_route is None:
                return (200, "ok", {})
            r = self.get_route(url, headers or {})
            if r is None:
                return (404, "", {})
            return (r[0], r[1], {})

        async def fake_post(url, data=None, json=None, session=None,
                            headers=None, timeout=None, no_retry=False, **kwargs):
            self.post_log.append({"url": url, "data": data, "json": json})
            if self.post_route is None:
                return (200, "{}", {})
            r = self.post_route(url, data, json)
            if r is None:
                return (404, "", {})
            return (r[0], r[1], {})

        # 探针方法内部 from vulnclaw.core.utils import async_get/async_post
        # （函数内 import 每次调用时取属性）⇒ 必须打 core_utils 层才拦得住；
        # 模块级绑定一并 patch（check() 主路径用的是模块级 async_get）。
        mp.setattr(core_utils, "async_get", fake_get)
        mp.setattr(core_utils, "async_post", fake_post)
        # 探针方法内部 from vulnclaw.core.utils import async_get/async_post
        # （函数内 import 每次调用时取属性）⇒ 必须打 core_utils 层才拦得住；
        # 模块级绑定一并 patch（check() 主路径用的是模块级 async_get）。
        mp.setattr(core_utils, "async_get", fake_get)
        mp.setattr(core_utils, "async_post", fake_post)
        mp.setattr(eng_mod, "async_get", fake_get)
        mp.setattr(eng_mod, "async_post", fake_post)


# ============================================================
# ① fastjson：端点存在 → POST body 探针 → 指纹命中 finding
# ============================================================
@pytest.mark.asyncio
async def test_fastjson_post_body_probe_emits_finding(monkeypatch):
    rec = _Recorder(monkeypatch)
    rec.post_route = lambda url, data, j: (500, "com.alibaba.fastjson.JSONException: autoType not support", None)

    eng = FastjsonDeserializationEngine()
    res = await eng._probe_post_body("http://127.0.0.1:18090/fastjson-app", None)
    assert res, "端点存在 + 指纹命中必须出 finding"
    assert res["severity"] == "Critical"
    assert "POST body" in res["type"]
    # 两跳：先无害探端点，再 @type payload
    assert len(rec.post_log) == 2, _clip(rec.post_log)
    assert rec.post_log[0]["url"] == "http://127.0.0.1:18090/json"
    assert rec.post_log[1]["json"] == FastjsonDeserializationEngine.POST_PROBE_PAYLOAD
    assert res["url"] == "http://127.0.0.1:18090/json"


# ============================================================
# ② fastjson：端点 404 → 零后续请求
# ============================================================
@pytest.mark.asyncio
async def test_fastjson_endpoint_404_stops_further_posts(monkeypatch):
    rec = _Recorder(monkeypatch)
    rec.post_route = lambda url, data, j: (404, "not found", None)

    eng = FastjsonDeserializationEngine()
    res = await eng._probe_post_body("http://127.0.0.1:18090/x", None)
    assert res is None
    # /json 404 → 跳过；/ 回退端点 200 会被继续探（探针 payload 已带指纹响应，
    # 这里把 / 也 404 掉 ⇒ 全程只有 2 次端点探测、0 次 payload 探针）
    assert len(rec.post_log) == 2, _clip(rec.post_log)
    payload_posts = [p for p in rec.post_log if p["json"] == FastjsonDeserializationEngine.POST_PROBE_PAYLOAD]
    assert payload_posts == [], "404 端点不得发 @type 探针"


# ============================================================
# ③ struts2：Content-Type 水印命中（mock 响应含求值结果）→ finding
# ============================================================
@pytest.mark.asyncio
async def test_struts2_content_type_watermark_hit(monkeypatch):
    rec = _Recorder(monkeypatch)
    # 模拟 Jakarta Multipart 对 Content-Type 里的 %{123+456} 求值：响应含 579
    # 且 OGNL 字面量消失（判据=回显求值结果，非状态码）。
    rec.get_route = lambda url, headers: (500, "java.lang.NumberFormatException: value=579", None)

    eng = Struts2OGNLEngine()
    res = await eng._probe_s2045("http://127.0.0.1:8081/struts2/action", None, "clean baseline")
    # 2026-12-10 契约升级：header 观测面（OGNL setHeader nonce）先打，命中即返回，
    # 水印/报错面只在 header 面落空后继续 —— 此 mock 只在 watermark 路由命中，
    # header 面 200 干净页落空 → 走到水印面，仍应返回 579 回证 finding。
    assert res, "水印 579 回显必须出 finding"
    assert res["severity"] == "Critical"
    assert "S2-045" in res["type"]
    assert res["parameter"] == "(Content-Type header)"
    assert res["probe_source"] == "target-self-probe"
    # 请求确实带 Content-Type header 载体
    ct_reqs = [g for g in rec.get_log if "%{" in (g["headers"].get("Content-Type") or "")]
    assert ct_reqs, _clip(rec.get_log)
    assert res["url"] == ct_reqs[-1]["url"]


# ============================================================
# ③b struts2：报错指纹命中 → High 疑似
# ============================================================
@pytest.mark.asyncio
async def test_struts2_content_type_error_sig_high(monkeypatch):
    rec = _Recorder(monkeypatch)
    rec.get_route = lambda url, headers: (500, "ognl.OgnlException: header parse failed", None)

    eng = Struts2OGNLEngine()
    res = await eng._probe_s2045("http://127.0.0.1:8081/doUpload.action", None, "clean baseline")
    assert res, "报错指纹必须出疑似 finding"
    assert res["severity"] == "High"
    assert "疑似" in res["type"]


# ============================================================
# ④ 非本地 URL：请求计数 = 0（两个引擎一致）
# ============================================================
@pytest.mark.asyncio
async def test_non_local_url_zero_requests(monkeypatch):
    rec = _Recorder(monkeypatch)

    eng = FastjsonDeserializationEngine()
    res = await eng._probe_post_body("http://example.com/app", None)
    assert res is None

    eng2 = Struts2OGNLEngine()
    res2 = await eng2._probe_s2045("http://example.com/action", None, "clean baseline")
    assert res2 is None

    assert len(rec.get_log) == 0, _clip(rec.get_log)
    assert len(rec.post_log) == 0, _clip(rec.post_log)


# ============================================================
# ⑤ 预算截断：fastjson ≤4 POST / struts2 ≤6 请求
# ============================================================
@pytest.mark.asyncio
async def test_fastjson_budget_truncation(monkeypatch):
    rec = _Recorder(monkeypatch)
    rec.post_route = lambda url, data, j: (200, "clean", None)

    eng = FastjsonDeserializationEngine()
    eng.POST_PROBE_ENDPOINTS = ("/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h")
    assert eng.POST_PROBE_MAX_POSTS == 4
    await eng._probe_post_body("http://127.0.0.1:18090/", None)
    # 每端点先 1 次端点探测（≤4）——预算吃满后不再发（含 payload 跳）
    assert len(rec.post_log) <= eng.POST_PROBE_MAX_POSTS, _clip(rec.post_log)
    assert len(rec.post_log) == 4


@pytest.mark.asyncio
async def test_struts2_budget_truncation(monkeypatch):
    rec = _Recorder(monkeypatch)
    rec.get_route = lambda url, headers: (200, "clean page", None)

    eng = Struts2OGNLEngine()
    eng._S2045_ENDPOINTS = ("/e1", "/e2", "/e3", "/e4", "/e5", "/e6", "/e7")
    # 2026-12-10 契约升级：预算 6→8（2 header 面 + 6 水印面）；header 面端点
    # 仍为默认 doUpload.action 与 /，加上 7 个水印端点共 9 个 key，吃满预算 8。
    assert eng._S2045_MAX_REQUESTS == 8
    await eng._probe_s2045("http://127.0.0.1:8081/action", None, "clean baseline")
    assert len(rec.get_log) <= eng._S2045_MAX_REQUESTS, _clip(rec.get_log)
    assert len(rec.get_log) == 8


# ============================================================
# ⑥ 端点去重：同进程第二次调用零新增请求
# ============================================================
@pytest.mark.asyncio
async def test_probe_dedup_second_call_zero_requests(monkeypatch):
    rec = _Recorder(monkeypatch)
    rec.post_route = lambda url, data, j: (404, "not found", None)

    eng = FastjsonDeserializationEngine()
    await eng._probe_post_body("http://127.0.0.1:18090/x", None)
    n1 = len(rec.post_log)
    assert n1 > 0
    await eng._probe_post_body("http://127.0.0.1:18090/x", None)
    assert len(rec.post_log) == n1, "去重生效：第二次零新增"


# ============================================================
# ⑦ 本地判定 helper：纯函数边界
# ============================================================
def test_post_probe_is_local_semantics():
    f = FastjsonDeserializationEngine._post_probe_is_local
    assert f("http://127.0.0.1:18090/x") is True
    assert f("http://localhost/x") is True
    assert f("http://192.168.1.5/x") is True
    assert f("http://10.0.0.1/x") is True
    assert f("http://172.16.0.1/x") is True
    assert f("http://172.32.0.1/x") is False
    assert f("http://example.com/x") is False
    assert f("http://11.0.0.1/x") is False
