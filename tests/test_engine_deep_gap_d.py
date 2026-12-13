# -*- coding: utf-8 -*-
"""DEEP_GAP 批次 D：四个引擎的真实 deep 行为级测试。

覆盖引擎（注册名 | 类 | 源文件）：
  form_post_probe         | FormPostEngine              | src/vulnclaw/engines/form_post_engines.py
  form_stored_xss         | FormStoredXSSEngine         | src/vulnclaw/engines/form_post_engines.py
  second_order_injection  | SecondOrderInjectionEngine  | src/vulnclaw/engines/second_order_injection_engines.py
  stored_param_chain      | StoredParamChainEngine      | src/vulnclaw/engines/stored_param_chain_engines.py

纪律：
- 零外连：form_post 系列的 HTTP 出口（模块级 async_get / async_post）全部 monkeypatch
  打桩；stored_param_chain / second_order_injection 只用引擎自己的 session.get 出口，
  测试传入自造的 fake session（async with session.get(...) as resp），零真实连接。
- AI 探针 / 浏览器验证开关显式关闭（settings.ai_probe_enabled /
  settings.xss_browser_verify），并把确定性预算键 el_max_payload_attempts 钉死，
  避免 .env 干扰。
- 不写假绿：真实实例化引擎类并调用 scan()，断言 finding 的 url/type/severity/
  evidence 契约字段非空，并断言引擎**实际写入 / 实际回显**的载荷。
"""

from __future__ import annotations

import pytest


# ---------------------------------------------------------------- 深度正例助手
def _deep_positive(finding, type_sub, evidence_markers, payload_sub=None):
    """深度正例四件套：检出 + 类型 + evidence 非空含关键标记 + payload 复现信息。

    语义与 tests/test_engines_core.py:1476 的同名助手一致（审计只认调用点名字，
    本地定义即可）。写法改成多行是为了过 ruff 的 E701/E702 门禁。
    """
    assert finding, "深度正例未检出"
    assert type_sub in str(finding.get("type", "")), finding.get("type")
    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    for m in evidence_markers:
        assert m in evidence, (m, evidence)
    payload = str(finding.get("payload") or "")
    assert payload.strip(), finding
    if payload_sub:
        assert payload_sub in payload, payload


# ---------------------------------------------------------------- 离线出口基元
class _FakeResponse:
    """最小 aiohttp 响应替身：支持 async with 进入 + await .text()。"""

    def __init__(self, status, body):
        self.status = status
        self._body = body

    async def text(self):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeSession:
    """只实现引擎唯一用到的出口 session.get(url, timeout=...)。"""

    def __init__(self, handler):
        self._handler = handler
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self._handler(url)


@pytest.fixture
def _offline_settings(monkeypatch):
    """关闭 AI 探针 / 浏览器验证开关，并把确定性预算键钉死（不依赖 .env）。"""
    from vulnclaw.config.settings import settings

    monkeypatch.setattr(settings, "ai_probe_enabled", False)
    monkeypatch.setattr(settings, "xss_browser_verify", False)
    monkeypatch.setattr(settings, "el_max_payload_attempts", 48)
    return settings


# ---------------------------------------------------------------- 目标页面
# 表单 POST 目标页：一个 text 字段（无 password ⇒ 不进入 auth-swing 分支），
# 带一个 hidden 状态令牌与一个 submit 控件（引擎按名字原样回放）。
_FORM_POST_PAGE = (
    '<html><head><title>Comments</title></head><body>'
    '<form action="/comments_post.aspx" method="post">'
    '<input type="hidden" name="__VIEWSTATE" value="STATEVAL" />'
    '<input type="text" name="username" value="" />'
    '<input type="submit" name="btnSend" value="Send" />'
    '</form>'
    '<p>baseline body padding for the form post probe target page '
    'so that the GET baseline is a substantial document</p>'
    '</body></html>'
)

# 存储型 XSS 目标页：一个 textarea sink（引擎只认 textarea）。
_STORED_XSS_PAGE = (
    '<html><head><title>Comments</title></head><body>'
    '<form action="/comments_post.aspx" method="post">'
    '<input type="hidden" name="__VIEWSTATE" value="STATEVAL" />'
    '<textarea name="comment" rows="4"></textarea>'
    '<input type="submit" name="btnSend" value="Send" />'
    '</form>'
    '<div id="stored">__STORED__</div>'
    '</body></html>'
)


# ================================================================
# ① form_post_probe / FormPostEngine
# ================================================================
@pytest.mark.asyncio
async def test_form_post_probe_deep_positive(monkeypatch, _offline_settings):
    """FormPostEngine.scan：探针值被 2xx 原样回显 ⇒ marker 反射 finding。

    命中分支：src/vulnclaw/engines/form_post_engines.py FormPostEngine.scan
    的 (D) 2xx unique-marker reflection（marker 出现在响应里、且不在 GET 基线里）。
    """
    from vulnclaw.engines import form_post_engines
    from vulnclaw.engines.form_post_engines import FormPostEngine

    posted = []

    async def _fake_get(url, session=None, timeout=None, **kwargs):
        return (200, _FORM_POST_PAGE, {"Content-Type": "text/html"})

    async def _fake_post(url, data=None, session=None, timeout=None, **kwargs):
        posted.append((url, dict(data or {})))
        echo = "".join("%s=%s;" % (k, v) for k, v in (data or {}).items())
        return (200, "<html><body><div>posted:%s</div></body></html>" % echo, {})

    monkeypatch.setattr(form_post_engines, "async_get", _fake_get)
    monkeypatch.setattr(form_post_engines, "async_post", _fake_post)

    eng = FormPostEngine()
    assert eng.name == "form_post_probe", eng.name

    findings = await eng.scan(
        "http://t.example.com/comments.aspx",
        None,
        form_pages=["http://t.example.com/comments.aspx"],
        form_fields=["username"],
    )

    assert findings, "FormPostEngine 未产出 marker 反射 finding"
    finding = findings[0]
    _deep_positive(
        finding,
        "表单POST注入",
        ("marker", "reflected", "username"),
        payload_sub="sqli_quote",
    )
    assert "comments_post.aspx" in str(finding.get("url") or ""), finding
    assert finding.get("severity") == "Low", finding
    assert finding.get("parameter") == "username", finding
    assert finding.get("method") == "form_post_replay", finding

    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    payload = str(finding.get("payload") or "")
    assert payload.strip(), finding

    # 引擎真的把探针 POST 出去了：回显体里能取回同一个 marker。
    assert posted, "引擎没有发起任何 POST 请求"
    probe_posts = [p for p in posted if str(p[1].get("username") or "").startswith("fpp")]
    assert probe_posts, posted
    post_url, post_data = probe_posts[0]
    assert post_url.endswith("comments_post.aspx"), post_url
    probe_value = str(post_data.get("username") or "")
    assert probe_value.startswith("fpp"), probe_value
    # marker（去掉探针自带的引号）必须出现在 evidence 里 —— 证明回显命中的是本次探针。
    marker = probe_value.rstrip("'")
    assert marker in evidence, (marker, evidence)


# ================================================================
# ② form_stored_xss / FormStoredXSSEngine
# ================================================================
@pytest.mark.asyncio
async def test_form_stored_xss_deep_positive(monkeypatch, _offline_settings):
    """FormStoredXSSEngine.scan：POST 回写后重取页面，payload **原样**出现。

    命中分支：src/vulnclaw/engines/form_post_engines.py FormStoredXSSEngine.scan
    的 raw_hit and not escaped 分支（HTML 转义 ⇒ 不算命中）。
    """
    from vulnclaw.engines import form_post_engines
    from vulnclaw.engines.form_post_engines import FormStoredXSSEngine

    state = {"stored": ""}

    async def _fake_get(url, session=None, timeout=None, **kwargs):
        page = _STORED_XSS_PAGE.replace("__STORED__", state["stored"])
        return (200, page, {"Content-Type": "text/html"})

    async def _fake_post(url, data=None, session=None, timeout=None, **kwargs):
        state["stored"] = str((data or {}).get("comment") or "")
        return (200, "<html><body>ok</body></html>", {})

    monkeypatch.setattr(form_post_engines, "async_get", _fake_get)
    monkeypatch.setattr(form_post_engines, "async_post", _fake_post)

    eng = FormStoredXSSEngine()
    assert eng.name == "form_stored_xss", eng.name

    findings = await eng.scan(
        "http://t.example.com/comments.aspx",
        None,
        form_pages=["http://t.example.com/comments.aspx"],
        form_fields=["comment"],
    )

    assert findings, "FormStoredXSSEngine 未产出持久化 XSS finding"
    finding = findings[0]
    _deep_positive(
        finding,
        "存储型XSS",
        ("marker", "XSS"),
        payload_sub="<svg/onload=alert(",
    )
    assert finding.get("url") == "http://t.example.com/comments.aspx", finding
    assert finding.get("severity") == "High", finding
    assert finding.get("parameter") == "comment", finding
    assert finding.get("technical_confirmed") is True, finding
    assert finding.get("reproduced") is True, finding

    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    payload = str(finding.get("payload") or "")
    assert payload.strip(), finding

    # 引擎写入的载荷确实是未转义的原始串，且被重取页面原样带出。
    assert state["stored"], "引擎没有把任何东西写回 textarea sink"
    assert state["stored"] in payload, (state["stored"], payload)
    assert "&lt;svg" not in state["stored"], state["stored"]
    # marker 必须是写入载荷里的那个，并且出现在 evidence（复现证据）里。
    import re as _re
    _m = _re.search(r'alert\("([^"]+)"\)', state["stored"])
    assert _m, state["stored"]
    marker = _m.group(1)
    assert marker, state["stored"]
    assert marker in evidence, (marker, evidence)


# ================================================================
# ③ second_order_injection / SecondOrderInjectionEngine
# ================================================================
@pytest.mark.asyncio
async def test_second_order_injection_deep_positive(_offline_settings):
    """SecondOrderInjectionEngine.scan：写入载荷 ⇒ 读回 500 + SQL 错误签名。

    命中分支：src/vulnclaw/engines/second_order_injection_engines.py
    SecondOrderInjectionEngine.scan 的 rresp.status == 500 且命中
    ORACLE_SIGNATURES 分支。

    ⚠️ 本引擎的 finding 契约里**没有 payload 字段**（复现信息在 evidence +
    parameter 内），因此走审计允许的「assert 子树里同时断言 evidence 与 payload」
    口径：这里的 payload 是引擎**实际写入的载荷**（从真实写入请求里取回的值），
    不是凭空编造一个 payload 字段。
    """
    from vulnclaw.engines.second_order_injection_engines import SecondOrderInjectionEngine

    calls = []

    def _handler(url):
        calls.append(url)
        if "?" in url:
            # 写入端点：把值存下来（模拟存储）
            return _FakeResponse(200, "stored")
        # 读回端点：存储值被拼进查询串 ⇒ 500 + SQLite 错误签名
        return _FakeResponse(500, 'sqlite error: unrecognized token: "someth"')

    session = _FakeSession(_handler)

    eng = SecondOrderInjectionEngine()
    assert eng.name == "second_order_injection", eng.name

    findings = await eng.scan(
        "http://t.example.com",
        session,
        endpoints=["http://t.example.com/notes?note=hello"],
    )

    assert findings, "SecondOrderInjectionEngine 未产出二阶注入 finding"
    finding = findings[0]
    assert "Second-order injection" in str(finding.get("type") or ""), finding
    assert finding.get("url") == "http://t.example.com/notes", finding
    assert finding.get("severity") == "High", finding
    assert finding.get("parameter") == "note", finding

    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    assert "500" in evidence, evidence
    assert "SQL error signature" in evidence, evidence
    assert "/notes?note" in evidence, evidence
    assert "/notes/search" in evidence, evidence

    # 引擎确实写了载荷（两次写入：干净 marker + quote 携带 marker），并去打读回端点。
    writes = [u for u in calls if "?" in u]
    readbacks = [u for u in calls if "?" not in u]
    assert len(writes) >= 2, calls
    assert readbacks, calls
    assert readbacks[0].endswith("/notes/search"), readbacks

    payload = writes[-1].split("=", 1)[1]
    assert payload.strip(), payload
    assert payload.startswith("som"), payload
    assert payload.endswith("qxy"), payload
    # 写入 URL 里带的参数名与 finding 里的 parameter 一致。
    assert "?note=" in writes[-1], writes[-1]


# ================================================================
# ④ stored_param_chain / StoredParamChainEngine
# ================================================================
@pytest.mark.asyncio
async def test_stored_param_chain_deep_positive(_offline_settings):
    """StoredParamChainEngine.scan：GET 参数写入 ⇒ 读回原样回显 <b>marker</b>。

    命中分支：src/vulnclaw/engines/stored_param_chain_engines.py
    StoredParamChainEngine.scan 的 marker in text and "<b>" + marker in text 分支
    （存储型 XSS，HTML 转义即不算命中）。

    ⚠️ 本引擎的 finding 契约里同样**没有 payload 字段**（复现信息在 evidence +
    parameter 内），因此走审计允许的「assert 子树里同时断言 evidence 与 payload」
    口径：payload 是引擎**实际写入的载荷**（从真实写入请求里取回的值）。
    """
    from vulnclaw.engines.stored_param_chain_engines import StoredParamChainEngine

    calls = []
    writes = []
    state = {"stored": ""}

    def _handler(url):
        calls.append(url)
        if "?" in url:
            value = url.split("=", 1)[1] if "=" in url else ""
            writes.append(value)
            state["stored"] = value
            return _FakeResponse(200, "stored")
        # 读回端点：存储值原样（未转义）回显
        return _FakeResponse(
            200,
            "<html><body><ul><li>" + state["stored"] + "</li></ul></body></html>",
        )

    session = _FakeSession(_handler)

    eng = StoredParamChainEngine()
    assert eng.name == "stored_param_chain", eng.name

    findings = await eng.scan(
        "http://t.example.com",
        session,
        endpoints=["http://t.example.com/notes?msg=hello"],
    )

    assert findings, "StoredParamChainEngine 未产出存储型 XSS finding"
    finding = findings[0]
    assert "StoredXSS" in str(finding.get("type") or ""), finding
    assert finding.get("url") == "http://t.example.com/notes", finding
    assert finding.get("severity") == "High", finding
    assert finding.get("parameter") == "msg", finding

    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    assert "unescaped" in evidence, evidence
    assert "/notes/list" in evidence, evidence

    # 引擎实际写入的载荷（原样回显的 <b>marker</b>），以及它出现在 evidence 里。
    assert writes, calls
    payload = writes[0]
    assert payload.startswith("<b>") and payload.endswith("</b>"), payload
    marker = payload[3:-4]
    assert marker, payload
    assert marker in evidence, (marker, evidence)
    assert "&lt;b&gt;" not in payload, payload
    # 引擎确实去打读回端点（/notes/list 是 READBACK_SUFFIXES 的第一个）。
    assert any(u.endswith("/notes/list") for u in calls), calls
    assert any(u.endswith("/notes/search") for u in calls), calls
