# -*- coding: utf-8 -*-
"""Burp XML importer tests（interop.py import_burp_xml）。"""
def test_import_burp_xml_basic():
    """Burp XML 报告 → 统一模型：severity/confidence 归一、请求行提取 method/param。"""
    from vulnclaw.core.interop import import_burp_xml
    import base64

    req = base64.b64encode(b"GET /item?id=1 HTTP/1.1\r\nHost: t\r\n\r\n").decode()
    resp = base64.b64encode(b"HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:").decode()
    xml = (
        '<issues>'
        '<issue>'
        '<serialNumber>1234</serialNumber>'
        '<type>1048640</type>'
        '<name>SQL injection</name>'
        '<host>https://t.example.com</host>'
        '<path>/item</path>'
        '<severity>High</severity>'
        '<confidence>Certain</confidence>'
        '<issueBackground>union 注入成立</issueBackground>'
        '<requestresponse><request>' + req + '</request>'
        '<response>' + resp + '</response></requestresponse>'
        '</issue></issues>')
    out = import_burp_xml(xml)
    assert len(out) == 1
    f = out[0]
    assert f.source == 'burp'
    assert f.severity == 'high'
    assert f.confidence == 'high'
    assert f.title == 'SQL injection'
    assert f.method == 'GET'
    assert f.parameter == 'id'
    assert 'union' in f.evidence


def test_import_burp_xml_bad_input():
    """非 XML / 无 issue 节点 ⇒ skip 计数而不是抛异常。"""
    from vulnclaw.core.interop import import_burp_xml
    out = import_burp_xml("<not-issues><x/></not-issues>")
    assert len(out) == 0
    out2 = import_burp_xml("<broken")
    assert len(out2) == 0