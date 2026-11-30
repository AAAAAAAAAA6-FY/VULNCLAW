# -*- coding: utf-8 -*-
"""守卫：控制面哨兵（框架自述文本）绝不可当漏洞证据 / 参与 diff 比对。

缺陷来源（2026-10-18 standard 轮实测 53 条 finding）：
  core/utils.py:_http_request 在去重 / 熔断 / 预算 / 护栏拦截时**返回 status=0
  且正文是自述串**（"[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过" 仅 36 字节），
  从不抛异常。上游多处把这串文本当"服务端响应体"：
    - SSRFEngine _has_ssrf_indicator 在哨兵正文里命中 127.0.0.1 ⇒ /cmdi、/redirect、
      /nosql、/xss 上凭空产出 SSRF(localhost) / SSRF(10.0.0.1)；
    - CMDI / LFI 兜底 has_response_diff(threshold=0.2 / 0.3) 把"哨兵正文 vs 真实正文"
      的长度差算成"响应长度异常变化 100%" ⇒ 17 条疑似注入全是假的；
    - 一条 SSRF 的 evidence 直接写成 "[REQUEST-BUDGET] 127.0.0.1 已达单目标请求预算上限 0，跳过"，
      仍被判 verdict=confirm / ai_confidence=100.0。

本文件是通用守卫：只断言"哨兵不是服务端输出"这一条口径，不含任何靶场特征。
"""
import asyncio
import inspect

import pytest


# ---------------------------------------------------------------- 口径层（正 / 负）
def test_transport_sentinel_detection_is_exact():
    """正：6 类哨兵串 + 传输失败态必须被判为"不是服务端输出"。"""
    from vulnclaw.engines.base import is_server_output, is_transport_sentinel

    sentinels = [
        (0, "[REQUEST-FAILED] Timeout after 10s"),
        (0, "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过"),
        (0, "[REQUEST-BREAKER] 127.0.0.1 熔断冷却中，跳过（剩余 60s）"),
        (0, "[REQUEST-BUDGET] 127.0.0.1 已达单目标请求预算上限 0，跳过"),
        (0, "[REQUEST-KILLSWITCH] 已触发急停"),
        (200, "Blocked by egress/SSRF guard: 目标在内网网段"),
        (None, "anything"),
        (0, ""),
    ]
    for status, text in sentinels:
        assert is_transport_sentinel(status, text) is True, (status, text)
        assert is_server_output(status, text) is False, (status, text)


def test_real_server_output_is_not_rejected():
    """负：真实响应（含 SSRF / cmdi / LFI / XSS 特征的真实页面）必须照常通过。

    这是"不放宽判定"的正面保证：守卫只拦框架自述串，不拦真漏洞响应，
    否则会把真 SSRF / 真 LFI / 真 XSS 一起弄丢。
    """
    from vulnclaw.engines.base import is_server_output, is_transport_sentinel

    real_pages = [
        (200, "<html>hello</html>"),
        (200, "metadata: instance-id=i-0a1b2c3d; host=internal-svc.local"),
        (200, "uid=0(root) gid=0(root) groups=0(root)"),
        (200, "root:x:0:0:root:/root:/bin/bash"),
        (200, "<script>alert(1)</script>"),
        (500, "internal error"),
        (403, "forbidden"),
    ]
    for status, text in real_pages:
        assert is_transport_sentinel(status, text) is False, (status, text)
        assert is_server_output(status, text) is True, (status, text)


def test_has_response_diff_rejects_sentinel_on_either_side():
    """正：任一侧为哨兵 ⇒ 判无差异（36~44 字节不得变成"100% 变化"）。"""
    from vulnclaw.engines.base import BaseEngine

    class _E(BaseEngine):
        name = "guard"

        async def check(self, *a, **k):
            return None

    e = _E()
    real = (200, "w " * 800, {})
    for sentinel in (
        (0, "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过"),
        (0, "[REQUEST-BUDGET] 127.0.0.1 已达单目标请求预算上限 0，跳过"),
        (200, "Blocked by egress/SSRF guard: 目标在内网网段"),
    ):
        assert e.has_response_diff(sentinel, real) == (False, 0.0)
        assert e.has_response_diff(real, sentinel) == (False, 0.0)


def test_has_response_diff_still_reports_real_diff():
    """负：两侧都是真实响应时 diff 判定必须照常工作（守卫不得把 diff 整体关掉）。"""
    from vulnclaw.engines.base import BaseEngine

    class _E(BaseEngine):
        name = "guard2"

        async def check(self, *a, **k):
            return None

    e = _E()
    a = (200, " ".join("w%d" % i for i in range(400)), {})
    b = (200, " ".join("z%d" % i for i in range(400)), {})
    has, ratio = e.has_response_diff(a, b)
    assert has is True and ratio > 0.2, (has, ratio)


# ---------------------------------------------------------------- 引擎层（正 / 负）
_ENGINE_SPECS = [
    ("vulnclaw.engines.net_ssrf_engines", "SSRFEngine", "http://t.local/s?u=1", "u"),
    ("vulnclaw.engines.web_injection_engines", "CMDIEngine", "http://t.local/s?cmd=1", "cmd"),
    ("vulnclaw.engines.web_file_engines", "LFIEngine", "http://t.local/s?file=1", "file"),
    ("vulnclaw.engines.web_xss_engines", "XSSEngine", "http://t.local/s?q=1", "q"),
]

_REAL_BODIES = [
    ("vulnclaw.engines.net_ssrf_engines", "SSRFEngine", "http://t.local/s?u=1", "u",
     "<pre>metadata: instance-id=i-0a1b2c3d; host=internal-svc.local</pre>"),
    ("vulnclaw.engines.web_injection_engines", "CMDIEngine", "http://t.local/s?cmd=1", "cmd",
     "<pre>uid=0(root) gid=0(root) groups=0(root)</pre>"),
    ("vulnclaw.engines.web_file_engines", "LFIEngine", "http://t.local/s?file=1", "file",
     "<extensions>" + chr(10) + "root:x:0:0:root:/root:/bin/bash</extensions>"),
]


def _load(spec):
    mod_name, cls_name = spec[0], spec[1]
    return getattr(__import__(mod_name, fromlist=[cls_name]), cls_name)()


@pytest.mark.parametrize("engine_spec", _ENGINE_SPECS)
def test_engines_never_emit_finding_from_sentinel_body(monkeypatch, engine_spec):
    """正：四个引擎收到哨兵正文时一律不出 finding（层二错配的总闸门）。

    把 SSRF 宽指标 + cmdi 输出特征 + 文件内容特征 + 反射脚本全塞进哨兵串，
    断言任何引擎都不得把它读成漏洞证据。
    """
    mod_name, cls_name, url, param = engine_spec
    engine = _load(engine_spec)

    nl = chr(10)
    poison = nl.join([
        "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过",
        "127.0.0.1 localhost 169.254.169.254 instance-id",
        "uid=0(root) gid=0(root) groups=0(root)",
        "root:x:0:0:root:/root:/bin/bash",
        "Volume Serial Number is ABCD-1234 OS Name Microsoft",
        "For /etc/passwd: [extensions] [forbidden] [inc]",
        "<script>alert(1)</script>" + chr(60) + "svg onload=1" + chr(62),
    ])
    normal = (200, "<html><p>ok</p></html>", {})

    async def _fake_get(u, session=None, timeout=None, **kw):
        return (0, poison)

    async def _fake_waf(self, text, *a, **k):
        return None

    monkeypatch.setattr(mod_name + ".async_get", _fake_get, raising=False)
    monkeypatch.setattr(type(engine), "detect_waf", _fake_waf, raising=False)

    result = asyncio.run(
        engine.check(url=url, param=param, normal_resp=normal,
                      parsed_query=param + "=1", session=None)
    )
    assert result is None, cls_name + " 把控制面哨兵当成了漏洞证据: " + str(result)


@pytest.mark.parametrize("engine_spec", _REAL_BODIES)
def test_engines_still_detect_real_response(monkeypatch, engine_spec):
    """负：真实服务端输出里的漏洞特征必须照常检出（守卫不得吞掉真阳性）。

    没有这条，"把哨兵排除"就可能退化成"把判定整体关掉"——那才是放宽/退化。
    """
    mod_name, cls_name, url, param, real_body = engine_spec
    engine = _load(engine_spec)
    normal = (200, "<html><p>ok</p></html>", {})

    async def _fake_get(u, session=None, timeout=None, **kw):
        return (200, real_body)

    async def _fake_waf(self, text, *a, **k):
        return None

    monkeypatch.setattr(mod_name + ".async_get", _fake_get, raising=False)
    monkeypatch.setattr(type(engine), "detect_waf", _fake_waf, raising=False)

    result = asyncio.run(
        engine.check(url=url, param=param, normal_resp=normal,
                      parsed_query=param + "=1", session=None)
    )
    assert result is not None, cls_name + " 漏检了真实响应中的漏洞特征"
    assert str(result.get("type", "")).strip(), "finding 必须带 type"


# ---------------------------------------------------------------- 基线链路
def test_baseline_fetch_bypasses_request_dedup():
    """正：基线抓取必须传 no_dedup=True。

    否则拿到 36 字节 DEDUPLICATED 哨兵当基线，所有 diff 类引擎对着它比对。
    no_dedup 进入 scanner._build_cache_key ⇒ 基线走独立缓存槽，属于"重新观测"，
    不改变任何判定阈值。
    """
    from vulnclaw.ai.orchestration.phases import phases_executor

    src = inspect.getsource(phases_executor._fetch_normal_response)
    assert "no_dedup=True" in src, (
        "_fetch_normal_response 未传 no_dedup=True：基线会被进程级去重替换成哨兵文本"
    )


# ============================================================
# 反射型自证误报 · 引擎层正 / 负回归（2026-10-18）
# ============================================================
#
# 靶场 standard 轮实测铁证（scripts/local_lab.py @127.0.0.1:8090）：
#   · /ldap?user=http://127.0.0.1 真实响应 = <pre>welcome</pre>（不含 127.0.0.1），
#     报告仍给出 SSRF(localhost)，evidence=「响应中包含目标地址: 127.0.0.1」；
#   · 同报告 SSRF(10.0.0.1) 的 evidence 字面是
#     「[REQUEST-FAILED] Cannot connect to host 127.0.0.1:8090 ...」；
#   · 该 finding 的 baseline_comparison.note =
#     「[REQUEST-BUDGET] 127.0.0.1 已达单目标请求预算上限 0，跳过」；
#   · 12 条 EL 误报的 expected 全是 '0' / '1'（payload ${7 - 7} / ${7 / 7}），
#     而那条预算哨兵串同时含 '0'、'1' 与 '127.0.0.1'。
# => 根因：core/utils.py 的控制面哨兵（status=0 + 自述文本）被注入类引擎当成响应体。
# 判据（不可放宽）：注入类 finding 的证据必须来自**本次请求的响应体**；
#       仅凭「请求发出去了 / 目标可连 / 返回 200」不得判定注入成立。

import asyncio as _asyncio  # noqa: E402


class _SentinelGet:
    """async_get 定桩：返回给定 (status, text)，并记录真实收到的 URL。"""

    def __init__(self, status, text):
        self.status = status
        self.text = text
        self.urls = []

    async def __call__(self, url, session=None, headers=None, timeout=None, **kw):
        self.urls.append(url)
        return (self.status, self.text, {})


def _pin_engine(monkeypatch, mod_name, engine, stub):
    monkeypatch.setattr(mod_name + '.async_get', stub, raising=False)

    async def _no_waf(self, *a, **k):
        return None

    monkeypatch.setattr(type(engine), 'detect_waf', _no_waf, raising=False)
    monkeypatch.setattr(type(engine), 'try_waf_bypass', _no_waf, raising=False)
    return stub


def _control_plane_sentinel():
    """构造**通用**哨兵串：只表达「框架自述」形态，不含任何靶场路径 / 漏洞名。"""
    from vulnclaw.engines import base as _b

    assert _b._TRANSPORT_SENTINEL_PREFIXES, '哨兵前缀常量缺失'
    body = _b._TRANSPORT_SENTINEL_PREFIXES[0] + ' 10.0.0.1 已达单目标请求预算上限 0，跳过'
    # 刻意混入各注入引擎的判别 token：内网地址 / 命令输出 / 算术结果 / 短词
    return body + ' | 127.0.0.1 | uid=0(root) | 49 | true | te | filter'


# (模块, 类, url, 参数名, 基线响应, 真阳性正文, 无 marker 的 200 正文)
_RB_SPECS = [
    ('vulnclaw.engines.net_ssrf_engines', 'SSRFEngine',
     'http://t.local/fetch?url=1', 'url',
     (200, '<pre>welcome</pre>', {}),
     '<pre>metadata: instance-id=i-0abc; host=internal-svc.local</pre>',
     '<pre>welcome</pre>'),
    ('vulnclaw.engines.input_injection_engines', 'ELInjectionEngine',
     'http://t.local/el?expr=1', 'expr',
     (200, '<html><body><h1>Login</h1><p>welcome</p></body></html>', {}),
     '<pre>computed=4928</pre>',
     '<html><body><h1>Login</h1><p>welcome</p></body></html>'),
    ('vulnclaw.engines.web_injection_engines', 'CMDIEngine',
     'http://t.local/exec?cmd=1', 'cmd',
     (200, '<html><body><h1>Exec</h1><p>no output</p></body></html>', {}),
     '<pre>uid=0(root) gid=0(root) groups=0(root)</pre>',
     '<html><body><h1>Exec</h1><p>no output</p></body></html>'),
]


@pytest.mark.parametrize('mod_name,cls_name,url,param,normal,real_body,clean_body', _RB_SPECS,
                         ids=['ssrf', 'el', 'cmdi'])
def test_reflective_selfproof_positive_response_carries_marker(
        monkeypatch, mod_name, cls_name, url, param, normal, real_body, clean_body):
    # 正：响应体**确实含**漏洞特征 ⇒ 必须照常出 finding（修复不得降级检测能力）
    engine = getattr(__import__(mod_name, fromlist=[cls_name]), cls_name)()
    engine.max_payloads = 6
    stub = _pin_engine(monkeypatch, mod_name, engine, _SentinelGet(200, real_body))
    result = _asyncio.run(engine.check(
        url=url, param=param, normal_resp=normal,
        parsed_query=param + '=1', session=None))
    assert stub.urls, '定桩未收到任何请求（用例已失效）'
    assert result is not None, cls_name + ' 漏检了真实响应中的漏洞特征 —— 修复过宽'
    assert str(result.get('type') or '').strip(), 'finding 必须带 type'
    assert str(result.get('evidence') or '').strip(), 'evidence 为空'


@pytest.mark.parametrize('mod_name,cls_name,url,param,normal,real_body,clean_body', _RB_SPECS,
                         ids=['ssrf', 'el', 'cmdi'])
def test_reflective_selfproof_negative_sentinel_body_no_finding(
        monkeypatch, mod_name, cls_name, url, param, normal, real_body, clean_body):
    # 负：正文是框架控制面哨兵（status=0）⇒ 不得出 finding。
    # 哨兵里塞满判别 token（127.0.0.1 / uid= / 49 / true / te），
    # 但服务端一个字节都没吐出来 ⇒ 任何注入类判定都不成立。
    engine = getattr(__import__(mod_name, fromlist=[cls_name]), cls_name)()
    engine.max_payloads = 6
    _pin_engine(monkeypatch, mod_name, engine, _SentinelGet(0, _control_plane_sentinel()))
    result = _asyncio.run(engine.check(
        url=url, param=param, normal_resp=normal,
        parsed_query=param + '=1', session=None))
    assert result is None, (cls_name + ' 把控制面哨兵当成了漏洞证据: '
                           + str(result)[:300])


@pytest.mark.parametrize('mod_name,cls_name,url,param,normal,real_body,clean_body', _RB_SPECS,
                         ids=['ssrf', 'el', 'cmdi'])
def test_reflective_selfproof_negative_ok_response_without_marker(
        monkeypatch, mod_name, cls_name, url, param, normal, real_body, clean_body):
    # 负：请求成功（status=200）但响应**不含任何判别 token** ⇒ 不得出 finding。
    # 这正是靶场实测的那一类：/ldap 返回 welcome、/cors 返回 cors、/upload 返回表单，
    # 却在报告里拿到了 SSRF / EL finding。
    engine = getattr(__import__(mod_name, fromlist=[cls_name]), cls_name)()
    engine.max_payloads = 6
    stub = _pin_engine(monkeypatch, mod_name, engine, _SentinelGet(200, clean_body))
    result = _asyncio.run(engine.check(
        url=url, param=param, normal_resp=normal,
        parsed_query=param + '=1', session=None))
    assert stub.urls, '定桩未收到任何请求（用例已失效）'
    assert result is None, (cls_name + ' 在无 marker 的 200 响应上误报: '
                           + str(result)[:300])


def test_reflective_selfproof_el_marker_not_from_reflection(monkeypatch):
    # 负（EL 专项）：payload 被**原样回显**不算求值结果。
    # 实测回显端点正文里确有 payload 自身，但那是反射不是求值 ⇒ 不得出 finding。
    mod_name = 'vulnclaw.engines.input_injection_engines'
    engine = getattr(__import__(mod_name, fromlist=['ELInjectionEngine']),
                   'ELInjectionEngine')()
    reflected = '<div id="out">${7 * 7}</div>'
    _pin_engine(monkeypatch, mod_name, engine, _SentinelGet(200, reflected))
    result = _asyncio.run(engine.check(
        url='http://t.local/el?expr=1', param='expr',
        normal_resp=(200, 'expression page ok', {}),
        parsed_query='expr=1', session=None))
    assert result is None, ('payload 反射被当成 EL 求值结果: ' + str(result)[:300])


def test_reflective_selfproof_el_short_expected_needs_word_boundary(monkeypatch):
    # 负（EL 专项）：短词型 expected 只能在正文里**独立成词**才算命中。
    # 回归实测：expected='te' 曾命中 'invalid search filter syntax' 里的 filter。
    mod_name = 'vulnclaw.engines.input_injection_engines'
    engine = getattr(__import__(mod_name, fromlist=['ELInjectionEngine']),
                   'ELInjectionEngine')()
    body = '<pre>LDAPException: invalid search filter syntax</pre>'
    _pin_engine(monkeypatch, mod_name, engine, _SentinelGet(200, body))
    result = _asyncio.run(engine.check(
        url='http://t.local/el?expr=1', param='expr',
        normal_resp=(200, 'expression page ok', {}),
        parsed_query='expr=1', session=None))
    assert result is None, ('短词 expected 命中正常英文单词: ' + str(result)[:300])


def test_reflective_selfproof_ssrf_evidence_quotes_real_body(monkeypatch):
    # SSRF 专项：evidence 声称的响应片段必须真的出现在服务端正文里。
    # 回归实测：/ldap 响应是 <pre>welcome</pre>，evidence 却写「响应中包含目标地址:"
    #             127.0.0.1」—— evidence 描述的响应内容与实际响应不符。
    mod_name = 'vulnclaw.engines.net_ssrf_engines'
    engine = getattr(__import__(mod_name, fromlist=['SSRFEngine']), 'SSRFEngine')()
    body = '<pre>metadata: instance-id=i-0abc; host=internal-svc.local</pre>'
    _pin_engine(monkeypatch, mod_name, engine, _SentinelGet(200, body))
    result = _asyncio.run(engine.check(
        url='http://t.local/fetch?url=1', param='url',
        normal_resp=(200, '<pre>welcome</pre>', {}),
        parsed_query='url=1', session=None))
    assert result is not None, '云元数据回显未检出'
    ev = str(result.get('evidence') or '')
    assert 'internal-svc.local' in body, '测试数据自检失败'
    if '内网地址' in ev or '目标地址' in ev:
        quoted = ev.split(':', 1)[-1].strip()
        assert quoted and quoted in body, (
            'evidence 声称的响应片段不在真实响应正文里: %r vs %r' % (quoted, body))
