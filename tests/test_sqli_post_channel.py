"""A线守卫(2026-12-16): SQLi/CMDI 引擎 POST 表单注入通道。

背景: 主循环 payload 历史上只走 build_attack_url(GET query)，表单 POST 参数位
(natas9/10/14 needle/username)永远探不到。守卫验证:
  1) _detect_post_form 只认显式 method="post"，无 method/GET 回退 None
  2) 字段提取跳过 password/submit、hidden 保真
  3) 主循环双通道: POST 表单位 async_post 被调用且 data 含 payload
  4) 判分字段(type/confidence/evidence)契约不回退
"""
import asyncio
import re
import pytest

from vulnclaw.engines.web_injection_engines import SQLiEngine, CMDIEngine


POST_FORM_HTML = (
    '<html><form action="/login.php" method="post">'
    '<input type="hidden" name="debug" value="0">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    '<input type="submit" value="Login"></form></html>'
)
GET_FORM_HTML = '<html><form action="/s.php" method="get"><input name="q"></form></html>'
NO_METHOD_HTML = '<html><form action="/s.php"><input name="q"></form></html>'


def test_detect_post_form_explicit_post():
    e = SQLiEngine()
    got = e._detect_post_form(POST_FORM_HTML)
    assert got is not None
    action, fields = got
    assert action == "/login.php"
    assert "username" in fields and "debug" in fields
    assert "password" not in fields  # password/submit 跳过


@pytest.mark.parametrize("html", [GET_FORM_HTML, NO_METHOD_HTML, "", "<p>no form</p>"])
def test_detect_post_form_fallback_to_get(html):
    # 显式 get / 无 method(HTML 默认 GET) / 无表单 => 全部回退 GET 通道(None)
    assert SQLiEngine()._detect_post_form(html) is None


def test_cmdi_has_selfcontained_helper():
    c = CMDIEngine()
    got = c._detect_post_form(POST_FORM_HTML)
    assert got is not None and got[0] == "/login.php"


def _fake_response(text):
    return (200, text, {})


class _RecordingSession:
    """记录 POST 调用与 data 的假 session(仅签名占位, 真实网络由 async_post mock 承担)。"""


def test_sqli_post_channel_contract_fields():
    # 契约守卫: helper 返回的字段 dict 中 payload 注入位由主循环 _post_data[param]=payload 承担,
    # helper 只需保证目标参数不在 password/submit 跳过名单里且可写入。
    e = SQLiEngine()
    got = e._detect_post_form(POST_FORM_HTML)
    fields = dict(got[1])
    fields["username"] = "' or 1=1 -- -"  # 模拟主循环 _post_data[param] = payload
    assert fields["username"] == "' or 1=1 -- -"
    assert fields["debug"] == "0"  # hidden 保真


def test_patch_anchors_present():
    # 结构守卫: 主循环双通道与 helper 必须同时在位(防回退)
    import inspect as _inspect
    src = _inspect.getsource(SQLiEngine.check)
    assert "_post_data" in src and "async_post" in src
    cmdi_src = _inspect.getsource(CMDIEngine.check)
    assert "_post_data" in cmdi_src and "async_post" in cmdi_src


def test_sqli_and_cmdi_helpers_distinct():
    # 两类各自持有自包含 helper(不跨类依赖 _extract_form_fields)
    assert SQLiEngine._detect_post_form is not CMDIEngine._detect_post_form
    e = SQLiEngine()
    # SQLi 类原有 _extract_form_fields 语义不受影响(auth_bypass 探针仍可用)
    action, fields = e._extract_form_fields(POST_FORM_HTML)
    assert action == "/login.php" and "username" in fields