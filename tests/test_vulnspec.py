# -*- coding: utf-8 -*-
"""声明式知识库专项测试：模型校验 + 四类 oracle + 执行器预算控制。

全部用注入的 requester 模拟响应（requester 收到 RequestSpec）。
"""
import asyncio

import pytest

from vulnclaw.core.attack_surface import spec_from_url
from vulnclaw.core.vulnspec import SpecRunner, from_dict, get_spec, validate


def _req_for(mapping, default=(200, "ok", {})):
    """按 URL 片段分派响应（用于区分基线请求与注入请求）。"""
    async def _req(spec):
        for needle, resp in mapping.items():
            if needle in spec.url:
                return resp
        return default
    return _req


# ---------------------------------------------------------------- 模型
def test_builtin_specs_are_valid():
    for sid in ("sql_error", "xss_reflect", "sqli_time_blind", "cmd_injection",
                "lfi", "ssrf_internal", "xxe", "ssti", "crlf",
                "open_redirect", "nosql_injection", "ldap_injection",
                "java_deserialization", "dotnet_deserialization", "php_object_injection",
                "python_pickle_injection", "graphql_introspection", "xpath_injection",
                "log4shell", "ssi_injection", "el_injection", "rfi"):
        assert validate(get_spec(sid)) == [], f"{sid} 声明不合法"


def test_validate_reports_missing_fields():
    bad = from_dict({"id": "b", "name": "b", "category": "c",
                     "payloads": [], "detect": {"type": "regex"}})
    errs = validate(bad)
    assert any("payloads" in e for e in errs)
    assert any("patterns" in e for e in errs)


def test_validate_reports_bad_time_threshold():
    bad = from_dict({"id": "t", "name": "t", "category": "c",
                     "payloads": ["x"], "detect": {"type": "time", "threshold": 0}})
    assert any("threshold" in e for e in validate(bad))


def test_posix_classes_are_translated_for_python_re():
    """回归（2026-09-18）：外部规则集（gitleaks 是 **Go** 规则）的 POSIX 字符类必须翻译。

    Python 的 `re` **不支持** `[[:alnum:]]`，会把它当成"含 `[ : a l n u m ]` 这些
    **字面字符**"的字符类 ⇒ **不报错、不抛异常，但静默失配**（只在 3.12+ 给一条 FutureWarning）。
    实测暴露：secret_leak 声明里 gitleaks 的 `pat[[:alnum:]]{14}\\.[a-f0-9]{64}`
    匹配不到真实形态的 Airtable token。
    """
    from vulnclaw.core.vulnspec.model import _translate_posix_classes

    assert _translate_posix_classes("pat[[:alnum:]]{14}") == "pat[A-Za-z0-9]{14}"
    assert _translate_posix_classes("[[:digit:]]+") == "[0-9]+"
    # 未知类必须原样保留 —— 绝不猜
    assert _translate_posix_classes("[[:nosuch:]]") == "[[:nosuch:]]"

    d = from_dict({"id": "posix", "name": "p", "category": "c", "payloads": ["p"],
                   "detect": {"type": "regex",
                              "patterns": ["pat[[:alnum:]]{14}\\.[a-f0-9]{64}"]}})
    rx = d.detect.compiled()
    assert rx, "翻译后必须可编译"
    token = "pat" + "Abc123Def456Gh" + "." + ("a" * 64)
    assert rx[0].search(token), "翻译后必须能匹配真实形态的 token"


@pytest.mark.asyncio
async def test_send_normalizes_non_tuple_response_to_request_error():
    """回归（2026-09-18）：自定义 requester 返回非 3-tuple（如 None）时，_send 必须
    把"没拿到响应"计为请求错误并告警，不能让 run() 静默跳过（request_errors 仍为 0
    却判不出），把失败伪装成已测且干净。"""
    from vulnclaw.core.vulnspec.runner import SpecRunner
    from vulnclaw.core.attack_surface import spec_from_url

    async def bad_requester(spec):
        return None  # httpx 路径失败时可能返回 None

    runner = SpecRunner(requester=bad_requester)
    resp, _ = await runner._send(spec_from_url("http://example.com/", "GET"))
    assert resp[0] == 0
    assert isinstance(resp, tuple) and len(resp) == 3
    assert isinstance(resp[2], dict)
    assert runner.request_errors == 1


def test_applies_to_location_and_param_hints():
    lfi = get_spec("lfi")
    assert lfi.applies_to("query", "file") is True      # 命中 param_hints
    assert lfi.applies_to("query", "q") is False        # 参数名不匹配 -> 不适用
    only_query = from_dict({"id": "x", "name": "x", "category": "c",
                            "payloads": ["p"], "detect": {"type": "regex", "patterns": ["a"]},
                            "locations": ["query"]})
    assert only_query.applies_to("query", "any") is True
    assert only_query.applies_to("body_json", "any") is False


# ---------------------------------------------------------------- oracle
@pytest.mark.asyncio
async def test_regex_oracle_hits():
    runner = SpecRunner(specs=[get_spec("sql_error")],
                        requester=_req_for({"%27": (500, "You have an error in your SQL syntax", {})}))
    out = await runner.run(spec_from_url("https://x.test/search?q=test"))
    assert out and out[0]["type"] == "sql_error"
    assert out[0]["point_location"] == "query"


@pytest.mark.asyncio
async def test_regex_oracle_no_hit_on_clean_response():
    runner = SpecRunner(specs=[get_spec("sql_error")], requester=_req_for({}))
    assert await runner.run(spec_from_url("https://x.test/search?q=test")) == []


@pytest.mark.asyncio
async def test_reflect_oracle_ignores_baseline_echo():
    """基线里已存在的字符串不算反射（避免把正常回显当漏洞）。"""
    decl = from_dict({"id": "r", "name": "r", "category": "c",
                      "payloads": ["<script>alert(1)</script>"],
                      "detect": {"type": "reflect", "extra": {"core": "alert(1)"}}})
    # 基线响应里就已经有 alert(1)（如静态页面自带）-> 不算反射
    runner = SpecRunner(specs=[decl], requester=_req_for({}, default=(200, "alert(1) static", {})))
    assert await runner.run(spec_from_url("https://x.test/p?q=test")) == []

    # 基线没有、注入后出现 -> 命中
    runner2 = SpecRunner(specs=[decl], requester=_req_for(
        {"script": (200, "echo <script>alert(1)</script>", {})}, default=(200, "plain", {})))
    out = await runner2.run(spec_from_url("https://x.test/p?q=test"))
    assert out and out[0]["type"] == "r"


@pytest.mark.asyncio
async def test_time_oracle_hits_on_delay():
    decl = from_dict({"id": "t", "name": "t", "category": "c",
                      "payloads": ["SLEEP"], "detect": {"type": "time", "threshold": 0.05}})

    async def _req(spec):
        if "SLEEP" in spec.url:
            await asyncio.sleep(0.1)
            return (200, "slow", {})
        return (200, "fast", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api?q=1"))
    assert out and out[0]["type"] == "t"


@pytest.mark.asyncio
async def test_diff_oracle_hits_on_big_change():
    decl = from_dict({"id": "d", "name": "d", "category": "c",
                      "payloads": ["P"], "detect": {"type": "diff", "threshold": 0.2}})
    runner = SpecRunner(specs=[decl], requester=_req_for(
        {"P": (200, "totally different response body here with other words", {})},
        default=(200, "same old same old", {})))
    out = await runner.run(spec_from_url("https://x.test/p?q=test"))
    assert out and out[0]["type"] == "d"


# ---------------------------------------------------------------- 执行器
@pytest.mark.asyncio
async def test_budget_caps_requests():
    """预算耗尽后不再发请求（防请求爆炸）。"""
    calls = {"n": 0}

    async def _req(spec):
        calls["n"] += 1
        return (200, "You have an error in your SQL syntax", {})

    runner = SpecRunner(specs=[get_spec("sql_error")], requester=_req)
    out = await runner.run(spec_from_url("https://x.test/search?q=test"), budget=1)
    assert calls["n"] == 1      # 只发了基线
    assert out == []


@pytest.mark.asyncio
async def test_header_oracle_detects_cors_wildcard():
    """响应头 oracle：ACAO 为 * 即命中。"""
    decl = from_dict({"id": "c", "name": "c", "category": "cors",
                      "payloads": ["probe"],
                      "detect": {"type": "header",
                                 "header_name": "Access-Control-Allow-Origin",
                                 "patterns": [r"^\*$"]}})

    async def _req(spec):
        return (200, "{}", {"Access-Control-Allow-Origin": "*"})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/a?x=1"))
    assert out and out[0]["type"] == "c"


@pytest.mark.asyncio
async def test_header_absent_flags_missing_hardening_header():
    """header_absent：安全头缺失即命中；存在则不报。"""
    decl = from_dict({"id": "m", "name": "m", "category": "hardening",
                      "payloads": ["probe"],
                      "detect": {"type": "header", "header_name": "X-Content-Type-Options",
                                 "header_absent": True}})

    async def _req_missing(spec):
        return (200, "ok", {"Content-Type": "text/html"})

    out = await SpecRunner(specs=[decl], requester=_req_missing).run(
        spec_from_url("https://x.test/a?x=1"))
    assert out and out[0]["type"] == "m"

    async def _req_present(spec):
        return (200, "ok", {"X-Content-Type-Options": "nosniff"})

    assert await SpecRunner(specs=[decl], requester=_req_present).run(
        spec_from_url("https://x.test/a?x=1")) == []


def test_validate_header_rule_requires_patterns_or_absent():
    bad = from_dict({"id": "h", "name": "h", "category": "c", "payloads": ["p"],
                     "detect": {"type": "header", "header_name": "X"}})
    assert any("header" in e for e in validate(bad))


@pytest.mark.asyncio
async def test_payload_injection_into_json_point():
    """声明可作用于 JSON 注入点（同一条声明，无需改代码）。"""
    async def _req(spec):
        if spec.json_obj and "id" in str(spec.json_obj.get("c", "")):
            return (200, '{"output":"uid=0(root) gid=0(root)"}', {})
        return (200, '{"output":"ok"}', {})

    runner = SpecRunner(specs=[get_spec("cmd_injection")], requester=_req)
    spec = spec_from_url("https://x.test/api/cmd", "POST", json_obj={"c": "ls"})
    out = await runner.run(spec)
    assert out and out[0]["type"] == "cmd_injection"
    assert out[0]["parameter"] == "json:c"
    assert out[0]["point_location"] == "body_json"


@pytest.mark.asyncio
async def test_regex_oracle_ssi_el_rfi_hits():
    """新增三条 regex 型声明（SSI / EL / RFI）各命中对应响应特征。"""
    cases = [
        ("ssi_injection", "page", "exec",
         (500, "[an error occurred while processing this directive]", {})),
        ("el_injection", "expr", "getClass",
         (500, "javax.el.ELException: Failed to parse expression", {})),
        ("rfi", "url", "rfi-probe",
         (500, "failed to open stream: http request failed", {})),
    ]
    for sid, param, marker, hit_resp in cases:
        runner = SpecRunner(specs=[get_spec(sid)], requester=_req_for({marker: hit_resp}))
        out = await runner.run(spec_from_url(f"https://x.test/p?{param}=test"))
        assert out and out[0]["type"] == sid, f"{sid} 未命中"


# ---------------------------------------------------------------- 重定向跟随
@pytest.mark.asyncio
async def test_send_get_does_not_follow_redirects(monkeypatch):
    """回归（2026-10-30）：_send 的默认 GET 分支必须以 allow_redirects=False 发请求。

    事故：aiohttp 的 session.request 对 GET **默认跟随重定向** ⇒ /open_redirect?next=
    返回的 302 + Location 头在执行器眼里变成 200 落地页（无 Location），
    open_redirect 的 header oracle 永远看不到证据 ⇒ 恒 FN（实测 hard_lab）。
    vulnspec oracle 要看的是**原始响应**（3xx Location、原始 body），跟随后的落地页
    反而丢证据。基线请求同样不跟随，对比口径一致。
    """
    import vulnclaw.core.vulnspec.runner as runner_mod

    captured = {}

    async def _fake_get(url, session=None, headers=None, timeout=None,
                        no_retry=False, **kwargs):
        captured["kwargs"] = kwargs
        # 模拟"跟随与否会改变证据"的 302：不跟随时头里才有 Location
        return (302, "", {"Location": "http://evil.test/landing"})

    monkeypatch.setattr(runner_mod, "async_get", _fake_get)

    runner = SpecRunner(specs=[get_spec("open_redirect")])
    out = await runner.run(spec_from_url("http://127.0.0.1:9/open_redirect?next=/"))
    assert captured["kwargs"].get("allow_redirects") is False, (
        "GET 分支必须显式 allow_redirects=False（否则 aiohttp 默认跟随，"
        "302 的 Location 证据丢失）"
    )
    assert out, "不跟随时 Location 头应能被 header oracle 看到"


@pytest.mark.asyncio
async def test_header_oracle_sees_redirect_location_unfollowed():
    """端到端语义锁：302 + Location: …evil.test 必须命中 open_redirect（不跟随）。"""
    decl = get_spec("open_redirect")

    async def _req(spec):
        if "evil.test" in spec.url:
            return (302, "", {"Location": "//evil.test/go"})
        if spec.url.rstrip("/").endswith("open_redirect"):
            # 基线 next=/ ：安全跳转
            return (302, "", {"Location": "/"})
        return (302, "", {"Location": "//evil.test/go"})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("http://lab.test/open_redirect?next=/"))
    assert out and out[0]["type"] == "open_redirect"

# ---- 2026-10-30：render_session 环境自愈守卫（playwright 驱动 TEMP EPERM / chrome 沙箱 0x5）----
# 根因见 _runtime_cache 与 settings.py:1897 同源记录：本机工具子进程对系统 %TEMP% 不可写，
# playwright 的 Node 驱动按 os.environ 继承 ⇒ 必须在 launch 前显式重定向 TMP/TEMP/TMPDIR；
# chrome 自身沙箱初始化报 0x5 ⇒ Windows 默认 --no-sandbox（可 VULNCLAW_RENDER_KEEP_SANDBOX 还原）。


def test_redirect_driver_temp_pins_tmp_to_settings_tempdir(monkeypatch):
    from vulnclaw.core import render_session as m
    import os
    import tempfile
    monkeypatch.setenv("TMP", r"C:\definitely-not-real")
    monkeypatch.setenv("TEMP", r"C:\definitely-not-real")
    monkeypatch.delenv("TMPDIR", raising=False)
    import vulnclaw.config.settings as _s  # noqa: F401  确保 settings 已 import（tempdir 钉定）
    # 直接调静态方法：行为锁 —— 三个变量都指到 gettempdir()（settings 钉过的项目 tmp）
    m.RenderSession._redirect_driver_temp()
    for var in ("TMP", "TEMP", "TMPDIR"):
        assert os.environ[var] == tempfile.gettempdir()


def test_launch_args_no_sandbox_on_windows(monkeypatch):
    from vulnclaw.core import render_session as m
    import sys
    monkeypatch.delenv("VULNCLAW_RENDER_KEEP_SANDBOX", raising=False)
    args = m.RenderSession._launch_args()
    assert "--disable-blink-features=AutomationControlled" in args
    if sys.platform == "win32":
        assert "--no-sandbox" in args
        monkeypatch.setenv("VULNCLAW_RENDER_KEEP_SANDBOX", "1")
        assert "--no-sandbox" not in m.RenderSession._launch_args()


# ---- 2026-10-30：idor_multisession 匿名差分模式（anon_probe）----
# 靶场真值 scripts/hard_lab.py:165-172：/idor/profile/1001 → {"name":"Alice"}，
# 其它 uid → {"name":"other-user","email":"secret@x"}——无凭据即可读他人隐私，
# 多会话双身份判据（owner_marker=admin@corp.local）在该端点恒不成立（响应无该邮箱）。
# anon_probe 语义：baseline（uid_baseline）无凭据请求不含隐私 marker、
# probe_uids 任一响应含 marker ⇒ 匿名越权证实。fail-closed：字段不全 return None。


def _idor_spec(extra_overrides=None):
    extra = {
        "anon_probe": {
            "path_template": "/idor/profile/{uid}",
            "baseline_uid": "1001",
            "probe_uids": ["2", "1002"],
            "anon_marker": r"(?i)secret@",
        }
    }
    extra.update(extra_overrides or {})
    return from_dict({
        "id": "idor_anon_test", "name": "idor anon", "category": "access_control",
        "payloads": ["probe"], "severity": "medium", "cvss": 6.5, "confidence": "medium",
        "detect": {"type": "idor_multisession", "extra": extra},
    })


def test_idor_anon_probe_flags_unauthenticated_cross_uid_read():
    # baseline(1001) 干净；probe(2) 读到他人 email ⇒ 证实
    req = _req_for({
        "/idor/profile/1001": (200, '{"name": "Alice"}', {}),
        "/idor/profile/2": (200, '{"name": "other-user", "email": "secret@x"}', {}),
        "/idor/profile/1002": (200, '{"name": "other-user", "email": "secret@x"}', {}),
    })
    runner = SpecRunner(specs=[_idor_spec()], requester=req)
    finding = asyncio.run(runner.run(
        spec_from_url("http://127.0.0.1:8091/idor/profile/1"),
        specs=[_idor_spec()]))
    assert finding, "匿名差分应证实越权（baseline 干净 + probe 读到他人隐私）"
    ev = finding[0]["evidence"] if isinstance(finding, list) else finding["evidence"]
    assert "匿名" in ev or "anon" in ev.lower()


def test_idor_anon_probe_clean_baseline_and_no_marker_is_silent():
    # baseline 与 probe 都无隐私 marker（公开资料）⇒ 不出 finding（排除"公开数据"假象）
    req = _req_for({
        "/idor/profile/1001": (200, '{"name": "Alice"}', {}),
        "/idor/profile/2": (200, '{"name": "Bob"}', {}),
        "/idor/profile/1002": (200, '{"name": "Bob"}', {}),
    })
    runner = SpecRunner(specs=[_idor_spec()], requester=req)
    finding = asyncio.run(runner.run(
        spec_from_url("http://127.0.0.1:8091/idor/profile/1"),
        specs=[_idor_spec()]))
    assert not finding


def test_idor_anon_probe_baseline_leaking_is_silent():
    # baseline 本身就含 marker ⇒ 人人可读，差分不成立 ⇒ 不出 finding
    req = _req_for({
        "/idor/profile/1001": (200, '{"name": "other-user", "email": "secret@x"}', {}),
        "/idor/profile/2": (200, '{"name": "other-user", "email": "secret@x"}', {}),
    })
    runner = SpecRunner(specs=[_idor_spec()], requester=req)
    finding = asyncio.run(runner.run(
        spec_from_url("http://127.0.0.1:8091/idor/profile/1"),
        specs=[_idor_spec()]))
    assert not finding


def test_idor_anon_probe_missing_fields_is_fail_closed():
    # 缺 path_template / baseline_uid / probe_uids / anon_marker 任一键 ⇒ return None
    for missing in ("path_template", "baseline_uid", "probe_uids", "anon_marker"):
        ex = {
            "path_template": "/idor/profile/{uid}",
            "baseline_uid": "1001",
            "probe_uids": ["2"],
            "anon_marker": r"(?i)secret@",
        }
        ex.pop(missing)
        runner = SpecRunner(specs=[_idor_spec({"anon_probe": ex})],
                            requester=_req_for({}))
        finding = asyncio.run(runner.run(
            spec_from_url("http://127.0.0.1:8091/idor/profile/1"),
            specs=[_idor_spec({"anon_probe": ex})]))
        assert not finding, f"缺 {missing} 时必须 fail-closed"
