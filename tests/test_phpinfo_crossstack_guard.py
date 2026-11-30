# -*- coding: utf-8 -*-
'''跨栈放大器负对照守卫（2026-11-12 rest.vulnweb.com/info.php 实测驱动）。

两类恒真形态：
  A) find_signature_outside_payload 的反射区间用 text.lower() 匹配，但 quote()
     产出大写十六进制 %3D ⇒ 编码形态回声整体漏算 ⇒ Spring4Shell 在 PHP 站点复活；
  B) DotNetDeserializationEngine 的 K3『响应次数 > payload 次数』被 phpinfo
     多栏回声（QUERY_STRING / REQUEST_URI / $_REQUEST / ...）喂成立 ⇒ PHP 站点
     报 .NET 反序列化注入 High。
正对照必须仍成立：真 Spring 报错 / 真 .NET 异常栈都要命中。
'''
import pytest
from urllib.parse import quote_plus

from vulnclaw.engines.base import find_signature_outside_payload, is_likely_reflection
from vulnclaw.engines.dotnet_deserialization import DotNetDeserializationEngine
from vulnclaw.engines.framework_zero_day_engines import Spring4ShellEngine


S4S_PAYLOAD = 'class.module.classLoader.resources.context.parent.pipeline.first.pattern=vlc'
DOT_PAYLOAD = DotNetDeserializationEngine().PAYLOADS[0][0]
TRUE_DOTNET_ERROR = (
    'JsonSerializationException: Type System.Windows.Data.ObjectDataProvider '
    'cannot be resolved from assembly'
)


def _phpinfo_multicolumn_echo(payload, columns=8):
    '''复刻 phpinfo 把 query 原样铺进多栏（urlencoded 形态）的回声。'''
    enc = quote_plus(payload)
    rows = []
    for i in range(columns):
        rows.append('<tr><td>_SERVER argv ' + str(i) + '</td><td>account=' + enc + '</td></tr>')
    return '<table>' + ''.join(rows) + '</table>'


def test_encoded_reflection_span_is_excluded():
    '''编码形态（%3D 大写）回声必须整体落在 span 内 ⇒ 不得当成服务端解析证据。'''
    body = _phpinfo_multicolumn_echo(S4S_PAYLOAD)
    assert is_likely_reflection(body, S4S_PAYLOAD) is True
    assert find_signature_outside_payload(body, ['class.module'], S4S_PAYLOAD) == ''


def test_true_spring_error_outside_span_still_detected():
    '''区间外的 Spring 专有报错必须仍认（防修死）。'''
    body = _phpinfo_multicolumn_echo(S4S_PAYLOAD) + (
        '<pre>java.lang.IllegalStateException: Invalid property classLoader '
        'of bean class [java.lang.Class]</pre>'
    )
    sig = find_signature_outside_payload(body, Spring4ShellEngine.S4S_ERROR_PATTERNS, S4S_PAYLOAD)
    assert sig != ''


def test_dotnet_phpinfo_echo_not_detected():
    eng = DotNetDeserializationEngine()
    body = _phpinfo_multicolumn_echo(DOT_PAYLOAD)
    assert eng._match_error_sig(body, DOT_PAYLOAD) is False


@pytest.mark.parametrize('body', [
    TRUE_DOTNET_ERROR,
    _phpinfo_multicolumn_echo(DOT_PAYLOAD) + TRUE_DOTNET_ERROR,
])
def test_dotnet_true_error_still_detected(body):
    assert DotNetDeserializationEngine()._match_error_sig(body, DOT_PAYLOAD) is True


def test_dotnet_pure_reflection_even_x8_not_detected():
    eng = DotNetDeserializationEngine()
    body = _phpinfo_multicolumn_echo(DOT_PAYLOAD, columns=8)
    assert eng._match_error_sig(body, DOT_PAYLOAD) is False


def test_dotnet_unrelated_page_not_detected():
    eng = DotNetDeserializationEngine()
    assert eng._match_error_sig('<html><body>welcome</body></html>', DOT_PAYLOAD) is False


@pytest.mark.asyncio
async def test_dotnet_check_phpinfo_echo_no_finding(monkeypatch):
    import vulnclaw.engines.dotnet_deserialization as mod
    from vulnclaw.core import scanner

    body = _phpinfo_multicolumn_echo(DOT_PAYLOAD)

    from urllib.parse import parse_qs, urlparse

    async def _fake_safe(test_url, *_a, **_k):
        # 真实 phpinfo 回声的是本次请求自己的 query，不是固定的第一个 payload。
        sent = parse_qs(urlparse(test_url).query, keep_blank_values=True).get('account', [''])[0]
        return (200, _phpinfo_multicolumn_echo(sent), {})

    monkeypatch.setattr(scanner, 'safe_request', _fake_safe)
    eng = mod.DotNetDeserializationEngine()
    res = await eng.check(
        'http://phpinfo.local/info.php?account=1', 'account',
        (200, '<html><body>ok</body></html>', {}), 'account=1', None,
    )
    assert not res, 'phpinfo multicolumn echo misreported as dotnet deserialization: ' + repr(res)
