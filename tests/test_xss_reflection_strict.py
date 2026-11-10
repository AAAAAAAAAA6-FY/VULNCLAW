# -*- coding: utf-8 -*-
"""payload 锚定的 XSS 反射判定（2026-11-08）。

背景：真实扫描 testaspnet 的 70 条 finding 中有 18 条 XSS 族假阳性，
evidence 形如 `quot;&lt;script&gt;alert(1)&lt;/sc...` —— 目标把 payload 做
HTML 转义后回显，扫描器按"反射即命中"报了 XSS。

本文件钉住收紧后的判据：
- 实体编码 / URL 编码 / JSON 反斜杠-u 转义后的回显 ⇒ 不算结构反射命中；
- 原样结构反射仍然命中（不得过度收紧，零 FN 底线）；
- 响应里的裸词（alert / script / onerror=）不算命中也不算 JS 执行；
- 事件处理器形态（onerror=）在 payload 锚定下仍然命中；
- 证据必须能定位到本次 payload 或其变体片段。
"""
import json

import pytest

from vulnclaw.engines.web_xss_engines import XSSEngine


PAYLOAD = "<script>alert(1)</script>"


@pytest.fixture(scope="module")
def eng():
    return XSSEngine()


class TestEscapedReflectionRejected:
    """转义 / 编码后的回显不再是结构反射（假阳性主因）。"""

    def test_html_entity_reflection_not_hits(self, eng):
        """HTML 实体转义回显（&lt;script&gt;…）→ 不命中。"""
        html = "<div>q=&lt;script&gt;alert(1)&lt;/script&gt;</div>"
        assert eng._is_xss_reflected(html, PAYLOAD) is False

    def test_decimal_entity_reflection_not_hits(self, eng):
        """十进制实体转义回显（&#60;script&#62;…）→ 不命中。"""
        html = "<div>q=&#60;script&#62;alert(1)&#60;/script&#62;</div>"
        assert eng._is_xss_reflected(html, PAYLOAD) is False

    def test_hex_entity_reflection_not_hits(self, eng):
        """十六进制实体转义回显（&#x3c;script&#x3e;…）→ 不命中。"""
        html = "<div>q=&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;</div>"
        assert eng._is_xss_reflected(html, PAYLOAD) is False

    def test_url_encoded_reflection_not_hits(self, eng):
        """URL(percent)编码回显（%3Cscript%3E…）→ 不命中。"""
        html = "<div>q=%3Cscript%3Ealert(1)%3C/script%3E</div>"
        assert eng._is_xss_reflected(html, PAYLOAD) is False

    def test_json_unicode_escape_reflection_not_hits(self, eng):
        """JSON 反斜杠-u 转义回显（\\u003cscript\\u003e…）→ 不命中。"""
        body = '{"query":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e","status":"ok"}'
        assert "\\u003c" in body  # 确认是字面反斜杠-u 形态
        assert eng._is_xss_reflected(body, PAYLOAD) is False

    def test_json_dumps_escaped_not_hits(self, eng):
        """JSON 序列化后 < > 被转义成 \\u003c / \\u003e 的回显 → 不命中。"""
        body = json.dumps({"query": PAYLOAD}).replace("<", "\\u003c").replace(">", "\\u003e")
        assert "<script>" not in body
        assert eng._is_xss_reflected(body, PAYLOAD) is False

    def test_json_dumps_raw_still_hits(self, eng):
        """对照组：未转义的 JSON 回显仍然命中（不得过度收紧）。"""
        body = json.dumps({"query": PAYLOAD})
        assert eng._is_xss_reflected(body, PAYLOAD) is True


class TestStructuralReflectionStillHits:
    """收紧不得过度：原样结构反射仍然命中。"""

    def test_raw_reflection_hits(self, eng):
        html = "<html><body><p>search: <script>alert(1)</script></p></body></html>"
        assert eng._is_xss_reflected(html, PAYLOAD) is True

    def test_raw_reflection_in_attr_hits(self, eng):
        html = '<input value="<script>alert(1)</script>">'
        assert eng._is_xss_reflected(html, PAYLOAD) is True


class TestBareWordRejected:
    """响应里的裸词不算命中（页面模板自带这些词是常态）。"""

    def test_bare_alert_word_not_hits(self, eng):
        html = "<html><body><script>function alert(x){} window.addEventListener('error',function(){});</script></body></html>"
        assert eng._is_xss_reflected(html, PAYLOAD) is False

    def test_bare_word_has_no_js_execution(self, eng):
        """裸词页面不构成 JS 执行（不得对通用词直接判 True）。"""
        html = "<html><body><script>function alert(x){} var s='onerror=1';</script></body></html>"
        assert eng._has_js_execution(html, PAYLOAD) is False


class TestHandlerFormStillHits:
    """onerror= 形态：payload 锚定下仍然命中。"""

    def test_handler_form_hits(self, eng):
        html = "<html><body><img src=x onerror=alert(1)></body></html>"
        payload = "<img src=q onerror=alert(1)>"
        assert eng._is_xss_reflected(html, payload) is True

    def test_handler_form_js_execution_anchored(self, eng):
        """payload 自带 onerror= 且响应里回显 ⇒ JS 执行成立。"""
        html = "<html><body><img src=x onerror=alert(1)></body></html>"
        payload = "<img src=q onerror=alert(1)>"
        assert eng._has_js_execution(html, payload) is True

    def test_handler_without_payload_anchor_not_js_execution(self, eng):
        """响应有 onerror= 但与本次 payload 无关 ⇒ 不算 JS 执行。"""
        html = "<html><body><img src=x onerror=alert(1)></body></html>"
        assert eng._has_js_execution(html, PAYLOAD) is False


class TestEvidenceAnchored:
    """证据必须定位到本次 payload 或其变体片段。"""

    def test_evidence_contains_payload(self, eng):
        html = "<html><body><p>search: <script>alert(1)</script></p></body></html>"
        evidence = eng._extract_reflected_evidence(html, PAYLOAD)
        assert evidence.startswith("[context=")
        assert PAYLOAD in evidence

    def test_evidence_contains_handler_fragment(self, eng):
        html = "<html><body><img src=x onerror=alert(1)></body></html>"
        payload = "<img src=q onerror=alert(1)>"
        evidence = eng._extract_reflected_evidence(html, payload)
        assert evidence.startswith("[context=")
        assert "onerror=" in evidence

    def test_evidence_does_not_use_bare_word(self, eng):
        """响应只有裸词、没有本次 payload ⇒ 证据不得拿裸词凑数。"""
        html = "<html><body><script>function alert(x){}</script></body></html>"
        evidence = eng._extract_reflected_evidence(html, PAYLOAD)
        assert evidence.startswith("[context=")
        assert "alert(1)</script>" not in evidence

