# -*- coding: utf-8 -*-
"""phpinfo / 反射型页面 六族放大器守卫 (2026-11-12).

Live 事故: REST info.php 8 条 confirm、ASPNET 3 条 confirm、GINJ V14/V17/V18
全部落在「自家 payload 组成 + 响应回显」这一类恒真放大器上 (b40 三类形态之三)。

本文件用 tests/test_phpinfo_crossstack_guard.py 的桩法驱动**真实判据**:
  - echo(url) 按本次请求 URL 的 query 派生 quote_plus 多栏回声 (固定 body 会串台)
  - monkeypatch 各模块 async_get / 前置门, 不重写 find_signature_outside_payload
  - 每族 1 负 (phpinfo 多栏回声) + 1 正 (响应体固有强特征), 正例一律不吞

设计约束 (勿改):
  HPP 正例本身是反射型 fixture (tests/fixtures/engines/hpp.yaml:8/:28
  evidence_contains 逐字「同名参数双值注入后，后端采用 last（后值生效） 语义，
  marker 被回显」), benchmark 棘轮 TP390/FN0/FP0/TN189 禁手改 ⇒ HPP 负例只断言
  「降级 + needs_manual + semantic_basis」, 不断言不产出。
"""
import asyncio
import re
from urllib.parse import parse_qs, quote_plus, urlparse

import pytest

import vulnclaw.engines.web_advanced_engines as wa
import vulnclaw.engines.web_injection_engines as wi
import vulnclaw.engines.web_file_engines as wf
import vulnclaw.engines.input_header_engines as ih
import vulnclaw.engines.net_ssrf_engines as ns
import vulnclaw.engines.input_injection_engines as ii
from vulnclaw.engines.base import find_signature_outside_payload

URL = "http://t/api?p=1"
NR = (200, "OK", {})

# GINJ V17 的 Flask RCE payload: expected="json" 是 payload 自身组成词,
# 页面把 payload 编码进 JS 字符串 (var searchText = '{{ request... }}')
FLASK_RCE = "{{ request.application.__self__._get_data_for_json.__globals__['json'].loads }}"
CYCLER_RCE = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
AWS_META = "http://169.254.169.254/latest/meta-data/"
HPP_EVIDENCE_CONTRACT = "同名参数双值注入后，后端采用 last（后值生效） 语义，marker 被回显"

# REST needs_review_http___rest_vulnweb_com_20261112_030952_6652238000.jsonl
# 两条 SSI注入-Token报错回显 的 live token (param=account / action)
REST_SSI_TOKENS = ("vlcssi86f3af4d", "vlcssi6f8d588d")

# ASPNET V5 'SSTI-L2配置泄露(Flask request)' 的 .NET 通用错误页片段
DOTNET_ERROR_PAGE = (
    "<h2>Server Error in '/' Application.</h2>"
    '<p>This error page might contain sensitive information because ASP.NET is '
    'configured to show verbose error messages using &lt;customErrors mode="Off"/&gt;.</p>'
)


def echo(url, extra="", cols=8):
    """phpinfo 多栏回声: 用本次请求自己的 query 值拼串再 quote_plus 铺 cols 栏."""
    vals = []
    for _k, vs in parse_qs(urlparse(url).query, keep_blank_values=True).items():
        vals.extend(vs)
    enc = quote_plus(" ".join(vals))
    rows = "".join(
        "<tr><td>_SERVER argv %d</td><td>%s</td></tr>" % (i, enc)
        for i in range(cols)
    )
    return "<html><table>" + rows + "</table>" + extra + "</html>"


def install(monkeypatch, mod, body_fn):
    async def fake(url, **kwargs):
        return (200, body_fn(url) if callable(body_fn) else body_fn, {})
    monkeypatch.setattr(mod, "async_get", fake, raising=False)


async def _true(*a, **k):
    return True


async def _none(*a, **k):
    return None


def drive(coro):
    return asyncio.run(coro)


def gate(monkeypatch, eng, name):
    monkeypatch.setattr(eng, name, _true, raising=False)


# ---------------------------------------------------------------- base helper
def test_base_flask_encoded_echo_has_no_outside_signature():
    """json 只出现在 payload 反射区间 ⇒ find_signature_outside_payload 必须否决."""
    body = echo("http://t/?q=" + quote_plus(FLASK_RCE))
    assert "json" in body                      # 回声确实把 expected 词带进来了
    assert FLASK_RCE not in body               # 但 payload 原文不在 (旧守卫被绕过)
    assert find_signature_outside_payload(body, ["json"], FLASK_RCE) == ""


# ---------------------------------------------------------------------- SSI
def test_ssi_phpinfo_echo_only_is_suppressed(monkeypatch):
    install(monkeypatch, wa, lambda u: echo(u))
    assert drive(wa.SSIInjectionEngine().check(URL, "page", NR, "p=1", None)) is None


def test_ssi_real_errmsg_outside_reflection_still_detected(monkeypatch):
    def body_fn(u):
        body = echo(u)
        m = re.search(r"vlcssi[0-9a-f]{8}", body)
        tok = m.group(0) if m else "vlcssideadbeef"
        return body + "<div>SSI errmsg output: " + tok + "</div>"
    install(monkeypatch, wa, body_fn)
    r = drive(wa.SSIInjectionEngine().check(URL, "page", NR, "p=1", None))
    assert r is not None
    assert r["type"] == "SSI注入-Token报错回显"
    assert r["severity"] == "High"
    assert r["confidence"] == "high"


@pytest.mark.parametrize("token", REST_SSI_TOKENS)
def test_rest_ssi_token_live_replay_is_suppressed(monkeypatch, token):
    """REST info.php 两条 live token: token 只被 QUERY_STRING 回显 ⇒ 当前判据归零."""
    payload = (
        '<!--#config errmsg="%s"--><!--#exec cmd="vlc_no_such_cmd_%s"-->' % (token, token)
    )
    body = echo("http://t/?account=" + quote_plus(payload))
    assert token in body
    assert find_signature_outside_payload(body, [token], payload) == ""
    install(monkeypatch, wa, body)
    assert drive(wa.SSIInjectionEngine().check(URL, "account", NR, "p=1", None)) is None


# --------------------------------------------------------------------- SSTI
def test_ssti_ginjuice_v17_js_escape_echo_is_suppressed(monkeypatch):
    """GINJ V17: payload 被 JS 页编码回显, 'json' 冒充 RCE 实锤 ⇒ 不产 finding."""
    eng = wi.SSTIEngine()
    eng.L3_PAYLOADS = [(FLASK_RCE, "json", "Flask RCE")]
    install(monkeypatch, wi, lambda u: echo(u))
    assert drive(eng._check_l3(URL, "q", NR, "q=1", None, False, None)) is None


def test_ssti_aspnet_dotnet_error_page_jinja_payload_is_suppressed(monkeypatch):
    """ASPNET .NET 通用错误页 + Jinja payload 回声 ⇒ L3 判据不认 'json'."""
    body = DOTNET_ERROR_PAGE + echo("http://t/?q=" + quote_plus(FLASK_RCE))
    assert "json" in body
    assert find_signature_outside_payload(body, ["json"], FLASK_RCE) == ""
    eng = wi.SSTIEngine()
    eng.L3_PAYLOADS = [(FLASK_RCE, "json", "Flask RCE")]
    install(monkeypatch, wi, body)
    assert drive(eng._check_l3(URL, "q", NR, "q=1", None, False, None)) is None


def test_ssti_real_uid_rce_still_detected(monkeypatch):
    eng = wi.SSTIEngine()
    eng.L3_PAYLOADS = [(CYCLER_RCE, "uid=", "Jinja2 RCE(cycler)")]
    install(monkeypatch, wi, "uid=0(root) gid=0(root) groups=0(root)")
    r = drive(eng._check_l3(URL, "q", NR, "q=1", None, False, None))
    assert r is not None
    assert r["type"].startswith("SSTI-L3 RCE验证")
    assert r.get("rce_confirmed") is True


# ---------------------------------------------------------------------- LFI
def test_lfi_payload_self_carrying_root_marker_is_suppressed(monkeypatch):
    """RFI payload 自带 root:x:0:0: ⇒ 回显不算读到了 /etc/passwd."""
    eng = wf.LFIEngine()
    gate(monkeypatch, eng, "_is_file_param")
    eng.get_payloads = lambda param, max_count=None, **k: [
        ("http://127.0.0.1/root:x:0:0:", "RFI-echo")
    ]
    install(monkeypatch, wf, lambda u: echo(u))
    assert drive(eng.check(URL, "file", NR, "file=1", None)) is None


def test_lfi_real_passwd_disclosure_still_detected(monkeypatch):
    eng = wf.LFIEngine()
    gate(monkeypatch, eng, "_is_file_param")
    eng.get_payloads = lambda param, max_count=None, **k: [("../../etc/passwd", "passwd")]
    install(monkeypatch, wf, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
    r = drive(eng.check(URL, "file", NR, "file=1", None))
    assert r is not None
    assert r["type"].startswith("文件包含-LFI")
    assert r["severity"] == "Critical"


# ---------------------------------------------------------------------- HPP
def test_hpp_ginjuice_v14_marker_echo_is_downgraded_not_confirmed(monkeypatch):
    """GINJ V14: marker 回显只证明回显, 不证明 last 语义 ⇒ 降级 + 手工复核."""
    install(monkeypatch, ih, lambda u: echo(u))
    r = drive(ih.HPPEngine().check(URL, "q", NR, "q=1", None))
    assert r is not None                       # 刻意保留产出 (不吞 TP)
    assert r["type"] == "HPP（HTTP参数污染）"
    assert r["severity"] == "Medium"
    assert r["confidence"] == "medium"         # 不再 high
    assert r.get("needs_manual") is True
    assert r.get("semantic_basis") == "marker_reflection_inferred"
    assert r["engine_confidence"] == "中（响应异常）"
    assert HPP_EVIDENCE_CONTRACT in r["evidence"]   # hpp.yaml 逐字契约


def test_hpp_evidence_contract_is_preserved_verbatim(monkeypatch):
    install(monkeypatch, ih, lambda u: echo(u))
    r = drive(ih.HPPEngine().check(URL, "q", NR, "q=1", None))
    assert "last（后值生效）" in r["evidence"]
    assert "marker 被回显" in r["evidence"]


# --------------------------------------------------------------------- SSRF
def test_ssrf_ginjuice_v18_metadata_echo_is_suppressed(monkeypatch):
    eng = ns.SSRFEngine()
    gate(monkeypatch, eng, "_is_ssrf_param")
    monkeypatch.setattr(eng, "_test_ssrf_oob", _none, raising=False)
    eng.reorder_payloads_by_param = lambda param: [(AWS_META, "AWS EC2 Metadata")]
    install(monkeypatch, ns, lambda u: echo(u))
    assert drive(eng.check(URL, "url", NR, "url=1", None)) is None


def test_ssrf_target_address_selfproof_branch_is_removed():
    """旧 :645 '响应中包含目标地址: {target}' 是请求侧自证, 无可执行分支."""
    body = echo("http://t/?url=" + quote_plus(AWS_META))
    ev = ns.SSRFEngine()._extract_ssrf_evidence(body, AWS_META)
    assert "响应中包含目标地址" not in ev
    src = open(ns.__file__, encoding="utf-8").read()
    assert 'return f"响应中包含目标地址' not in src
    assert "return f'响应中包含目标地址" not in src


@pytest.mark.parametrize("body", [
    "internal_secret=lab-only",
    "ami-id: ami-0abcdef1234567890&security-credentials",
    "root:x:0:0:root:/root:/bin/bash",
    "redis_version:6.2.6",
    r"[fonts] HKEY_LOCAL_MACHINE\SOFTWARE\Windows",
    "SSH-2.0-OpenSSH",
    "<pre>metadata: instance-id=i-0abc; host=internal-svc.local</pre>",
])
def test_ssrf_reply_signs_not_deleted(body):
    """ssrf.yaml 正例专有串不得被收紧判据误删."""
    assert ns.SSRFEngine()._has_ssrf_indicator(body) is True


def test_ssrf_real_internal_secret_still_detected(monkeypatch):
    eng = ns.SSRFEngine()
    gate(monkeypatch, eng, "_is_ssrf_param")
    monkeypatch.setattr(eng, "_test_ssrf_oob", _none, raising=False)
    eng.reorder_payloads_by_param = lambda param: [(AWS_META, "AWS EC2 Metadata")]
    install(monkeypatch, ns, "internal_secret=lab-only, ami-id: ami-0abcdef1234567890")
    r = drive(eng.check(URL, "url", NR, "url=1", None))
    assert r is not None
    assert r["type"].startswith("SSRF(")
    assert r["severity"] == "High"
    assert "internal_secret" in r["evidence"]


# --------------------------------------------------------------------- LDAP
def test_ldap_phpinfo_protocol_word_is_suppressed(monkeypatch):
    """phpinfo 协议表固有词 'ldap' + '*' 通配符 ⇒ 不产 High."""
    eng = ii.LDAPEngine()
    gate(monkeypatch, eng, "_is_ldap_param")
    eng.reorder_payloads_by_param = lambda param: [("*", "wildcard")]
    php = "<tr><td>Protocols</td><td>ldap, http, ftp</td></tr>"
    install(monkeypatch, ii, lambda u: echo(u, php))
    assert drive(eng.check(URL, "user", NR, "user=1", None)) is None


@pytest.mark.parametrize("body", [
    "javax.naming.directory.InvalidSearchFilterException: invalid DN",
    "LDAPException: bad search filter",
    "OpenLDAP: size limit exceeded",
    "com.sun.jndi.toolkit.dir.InvalidSearchFilterException",
])
def test_ldap_real_errors_still_detected(body):
    assert ii.LDAPEngine()._has_ldap_error(body) is True


def test_ldap_real_injection_finding_still_produced(monkeypatch):
    eng = ii.LDAPEngine()
    gate(monkeypatch, eng, "_is_ldap_param")
    eng.reorder_payloads_by_param = lambda param: [("*", "wildcard")]
    install(monkeypatch, ii, "javax.naming.directory.InvalidSearchFilterException: invalid DN")
    r = drive(eng.check(URL, "user", NR, "user=1", None))
    assert r is not None
    assert r["type"].startswith("LDAP注入(")
    assert r["severity"] == "High"
