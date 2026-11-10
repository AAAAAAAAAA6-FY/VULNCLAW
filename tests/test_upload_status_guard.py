# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""文件上传引擎「成功判据」守卫：状态码 + 特异标志 + 产物回显 三者缺一不可。

## 修的是什么（2026-11-08）

`FileUploadEngine` 旧的成功判据只看「响应文本里有没有裸词」：

* `SUCCESS_INDICATORS` 含裸 `ok` / `saved` / `created` / `success` ⇒
  'ok' 命中 book/took/look，'saved' 命中 unsaved ⇒ 成功判定近乎恒真；
* `test_upload` 判成功时**完全不看 status_code** ⇒ 任何 4xx/5xx 错误页
  只要出现这些词就报 High『文件上传漏洞』（一轮最多 3 条 ⇒ 误报放大器）；
* 竞争条件分支沿用同一套泛化判据。

## 锁死的不变量

I1 非 2xx 响应**绝不**产出任何『文件上传漏洞』High finding；
   如需留痕只能是 Info，且 evidence 必须写明 HTTP status；
I2 2xx 也**不够**：响应必须回显本次上传的 filename 或提取到 filepath，
   否则不得报 High（成功标志 + 产物回显缺一不可）；
I3 只有 2xx + 特异成功标志 + 产物回显三者齐备 ⇒ 才报 High；
I4 裸 `ok` / `saved` / `created` / `success` **不作为成功标志**
   （book/took/look/unsaved 之类不得被误判成上传成功）。

全部离线：async_get / async_post 用替身，不发任何网络请求。
"""
import pytest

from vulnclaw.engines import input_content_engines as mod

UPLOAD_URL = "http://fixture.local/upload"
TEST_FILE = ("shell.php", "<?php echo 'test'; ?>", "PHP文件", "application/x-php")

#: 『文件上传漏洞』类 High 的类型前缀
HIGH_TYPE_PREFIX = "文件上传漏洞"


def _engine():
    return mod.FileUploadEngine()


def _patch_http(monkeypatch, post_result, get_result=(404, "not found", {})):
    """把 HTTP 打桩：POST 恒返回 post_result，GET 恒返回 get_result。"""

    async def fake_post(url, **kw):
        return post_result

    async def fake_get(url, **kw):
        return get_result

    monkeypatch.setattr(mod, "async_post", fake_post)
    monkeypatch.setattr(mod, "async_get", fake_get)


def _assert_no_upload_high(findings):
    """断言里没有任何『文件上传漏洞』High finding。"""
    bad = [
        f for f in findings
        if str(f.get("severity") or "").lower() == "high"
        and str(f.get("type") or "").startswith(HIGH_TYPE_PREFIX)
    ]
    assert not bad, f"非 2xx/证据不足却产出 High 上传漏洞：{bad}"


# ============================================================
# I1：非 2xx 一律不得报 High
# ============================================================
@pytest.mark.parametrize("status", [400, 403, 404, 500, 502])
def test_4xx_error_page_with_bare_words_never_high(monkeypatch, status):
    """4xx/5xx 错误页里出现 ok/saved/created ⇒ 绝不报『文件上传漏洞』High。"""
    body = (
        "<html><body><h1>Upload failed</h1>"
        "<p>the book was saved but created an error</p>"
        "<p>ok</p></body></html>"
    )
    _patch_http(monkeypatch, (status, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    if finding is not None:
        _assert_no_upload_high([finding])
        assert str(finding.get("severity") or "").lower() == "info", (
            f"非 2xx 的留痕只能是 Info，实际：{finding.get('severity')}")
        assert str(status) in str(finding.get("evidence") or ""), (
            f"非 2xx 留痕必须写明 status，实际 evidence：{finding.get('evidence')}")


def test_non_2xx_with_generic_error_words_leaves_nothing(monkeypatch):
    """通用错误词（error/permission/denied/php）不构成证据 ⇒ 直接不留痕。"""
    body = (
        "<html><body>Permission denied: script error, "
        "please login</body></html>"
    )
    _patch_http(monkeypatch, (403, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    assert finding is None, f"通用错误词不构成上传证据，却留了痕：{finding}"
    _assert_no_upload_high([finding] if finding else [])


def test_non_2xx_with_real_error_fingerprint_is_info_with_status(monkeypatch):
    """命中语言/框架级错误指纹 ⇒ 只留 Info，且 evidence 必须写明 status。"""
    body = "<html>PHP Fatal error: Uncaught exception in /var/www/app.php</html>"
    _patch_http(monkeypatch, (500, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    assert finding is not None, "命中真实错误指纹却完全不留痕"
    assert str(finding.get("severity") or "").lower() == "info", finding
    assert str(finding.get("type") or "").startswith("文件上传-异常响应"), finding
    assert "500" in str(finding.get("evidence") or ""), finding
    _assert_no_upload_high([finding])


def test_3xx_with_success_words_and_path_is_not_high(monkeypatch):
    """3xx（既非成功也非错误）同样不得报 High，路径泄露分支只对 2xx 生效。"""
    body = "upload success: /uploads/shell.php saved"
    _patch_http(monkeypatch, (302, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    _assert_no_upload_high([finding] if finding else [])
    if finding is not None:
        assert str(finding.get("severity") or "").lower() != "medium", (
            f"非 2xx 不应产出 Medium 路径泄露：{finding}")


# ============================================================
# I2：2xx 也不够 —— 缺少产物回显不得报 High
# ============================================================
def test_2xx_without_artifact_echo_is_not_high(monkeypatch):
    """2xx + 特异成功标志，但没有 filename/filepath 回显 ⇒ 不报 High。"""
    body = "upload success: your request has been processed"
    _patch_http(monkeypatch, (200, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    _assert_no_upload_high([finding] if finding else [])


def test_2xx_with_indicator_but_no_upload_artifact_is_not_high(monkeypatch):
    """2xx + 邻近共现（upload↔success）但无产物回显 ⇒ 同样不报 High。"""
    body = "<html>upload finished, success</html>"
    _patch_http(monkeypatch, (200, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    _assert_no_upload_high([finding] if finding else [])


# ============================================================
# I3：2xx + 特异标志 + 产物回显 ⇒ 才报 High
# ============================================================
def test_2xx_with_specific_indicator_and_filename_echo_is_high(monkeypatch):
    """2xx + 特异成功标志 + 回显本次 filename ⇒ High。"""
    body = "upload success: shell.php saved"
    _patch_http(monkeypatch, (200, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    assert finding is not None, "三条件齐备却没产出 finding"
    assert str(finding.get("severity") or "").lower() == "high", finding
    assert str(finding.get("type") or "").startswith(HIGH_TYPE_PREFIX), finding
    evidence = str(finding.get("evidence") or "")
    assert "shell.php" in evidence, evidence
    assert "upload success" in evidence, evidence
    assert str(finding.get("status")) == "200", finding


def test_2xx_with_specific_indicator_and_path_echo_is_high(monkeypatch):
    """2xx + 特异成功标志 + 提取到 filepath ⇒ High（回连未证实时仍是 High）。"""
    body = "file saved at /uploads/shell.php"
    _patch_http(monkeypatch, (200, body, {}))
    eng = _engine()

    finding = _run(eng.test_upload(UPLOAD_URL, "file", TEST_FILE, session=None))

    assert finding is not None, finding
    assert str(finding.get("severity") or "").lower() == "high", finding
    assert str(finding.get("filepath") or "") == "/uploads/shell.php", finding


# ============================================================
# I4：裸 ok/saved/created/success 不作为成功标志
# ============================================================
@pytest.mark.parametrize("text", [
    "the book was on the table",
    "it took a while",
    "look at this",
    "unsaved changes",
    "recreated the record",
    "OK",
    "saved",
    "created",
    "success",
])
def test_bare_words_are_not_success_indicators(text):
    """裸 ok/saved/created/success 不得被当成功标志（book/took/look…）。"""
    eng = _engine()
    assert eng._match_success_indicator(text) is None, text
    assert eng._is_upload_success(text) is False, text


@pytest.mark.parametrize("text", [
    "uploaded successfully",
    "upload ok",
    "file saved",
    "file created",
    "上传成功",
    "存储成功",
    "upload successful",
])
def test_specific_indicators_are_recognized(text):
    """特异成功标志必须被识别（含任务书点名的那批）。"""
    eng = _engine()
    assert eng._match_success_indicator(text) is not None, text


def test_upload_success_proximity_is_recognized():
    """'upload' 与 'success' 邻近共现也算特异成功标志。"""
    eng = _engine()
    assert eng._match_success_indicator("the upload reported success") is not None
    assert eng._match_success_indicator("上传 完成 且 成功") is not None


def test_assess_upload_success_requires_all_three():
    """三条件判定：状态 / 特异标志 / 产物回显，缺一不可。"""
    eng = _engine()
    ok, indicator, filepath = eng._assess_upload_success(
        200, "upload success: shell.php", "shell.php")
    assert ok is True
    assert indicator
    assert filepath is None  # 无路径可提取，靠文件名回显成立

    # 缺 (a)：非 2xx
    assert eng._assess_upload_success(
        500, "upload success: shell.php", "shell.php")[0] is False
    # 缺 (b)：只有裸词
    assert eng._assess_upload_success(
        200, "ok saved created", "shell.php")[0] is False
    # 缺 (c)：无 filename / filepath 回显
    assert eng._assess_upload_success(
        200, "upload success", "shell.php")[0] is False


# ============================================================
# 竞争条件分支：同口径收紧
# ============================================================
def test_race_condition_ignores_non_2xx_and_bare_words(monkeypatch):
    """并发响应全是 4xx + 裸词 ⇒ 不得报『文件上传-竞争条件』。"""
    _patch_http(monkeypatch, (500, "book saved ok created", {}))
    eng = _engine()

    finding = _run(eng.test_race_condition(UPLOAD_URL, "file", session=None))

    assert finding is None, f"非 2xx 却报了竞争条件：{finding}"


def test_race_condition_reports_on_2xx_with_specific_indicator_and_path(monkeypatch):
    """并发 2xx + 特异标志 + 路径回显 ⇒ 只留 Info + needs_manual，不得升 Medium/High。

    2026-11-08 判据收紧：并发多次返回 2xx 本身不是竞态漏洞证据
    （幂等写入同样如此）⇒ 竞争条件分支与主上传判据同口径，
    只作人工复核线索，不产出 Medium/High finding。
    """
    _patch_http(monkeypatch, (200, "upload success: /uploads/race.txt", {}))
    eng = _engine()

    finding = _run(eng.test_race_condition(UPLOAD_URL, "file", session=None))

    assert finding is not None, "2xx + 特异标志 + 路径回显应留下人工复核线索"
    sev = str(finding.get("severity") or "").lower()
    assert sev == "info", finding
    assert sev not in ("medium", "high", "critical"), finding
    assert finding.get("needs_manual") is True, finding
    assert str(finding.get("type") or "") == "文件上传-竞争条件", finding

# ============================================================
# 非 2xx 留痕去重：同一端点只留一条 Info
# ============================================================
def test_dedupe_failure_traces_keeps_one_info_per_endpoint():
    """同一端点的多条『异常响应』Info 留痕只保留第一条。"""
    eng = _engine()
    findings = [
        {'url': 'http://a.local/upload', 'type': '文件上传-异常响应(PHP文件)',
         'severity': 'Info', 'evidence': 'HTTP 500'},
        {'url': 'http://a.local/upload', 'type': '文件上传-异常响应(PHP文件)',
         'severity': 'Info', 'evidence': 'HTTP 500'},
        {'url': 'http://a.local/upload', 'type': '文件上传-异常响应(PHP文件)',
         'severity': 'Info', 'evidence': 'HTTP 500'},
        {'url': 'http://b.local/upload', 'type': '文件上传-异常响应(PHP文件)',
         'severity': 'Info', 'evidence': 'HTTP 500'},
    ]
    out = eng._dedupe_failure_traces(findings)
    assert len(out) == 2, out
    assert [f['url'] for f in out] == ['http://a.local/upload', 'http://b.local/upload'], out


def test_dedupe_failure_traces_keeps_other_findings():
    """去重只作用于异常响应留痕，High/路径泄露等一律保留。"""
    eng = _engine()
    findings = [
        {'url': 'http://a.local/upload', 'type': '文件上传漏洞(PHP文件)',
         'severity': 'High'},
        {'url': 'http://a.local/upload', 'type': '文件上传-异常响应(PHP文件)',
         'severity': 'Info'},
        {'url': 'http://a.local/upload', 'type': '文件上传-异常响应(PHP文件)',
         'severity': 'Info'},
    ]
    out = eng._dedupe_failure_traces(findings)
    assert len(out) == 2, out
    assert out[0]['severity'] == 'High', out


def test_scan_non_2xx_endpoint_produces_single_info(monkeypatch):
    """端点整轮 500 ⇒ scan() 只留一条 Info（不得因 15 个文件类型刷屏）。"""
    body = "<html>PHP Fatal error: Uncaught exception</html>"

    async def fake_get(url, session=None, timeout=None, no_retry=False, **kw):
        return (200, '<html><form enctype="multipart/form-data">'
                     '<input type="file" name="file"></form></html>', {})

    async def fake_post(url, data=None, json=None, session=None, headers=None,
                        timeout=None, no_retry=False, **kw):
        return (500, body, {})

    monkeypatch.setattr(mod, "async_get", fake_get)
    monkeypatch.setattr(mod, "async_post", fake_post)
    eng = _engine()

    findings = _run(eng.scan("http://fixture.local/upload", object()))

    traces = [f for f in findings
              if str(f.get('type') or '').startswith('文件上传-异常响应')]
    assert traces, '整轮 500 应当至少留一条 Info 轨迹'
    # 同一个端点只允许一条『异常响应』Info（15 个文件类型不得刷屏）
    urls = [str(f.get('url') or '') for f in traces]
    assert len(urls) == len(set(urls)), urls
    for f in traces:
        assert str(f.get('severity') or '').lower() == 'info', f
        assert str(f.get('status') or ''), f
    _assert_no_upload_high(findings)


def _run(coro):
    """同步跑协程（asyncio_mode=strict 下不依赖 pytest-asyncio）。"""
    import asyncio
    return asyncio.run(coro)
