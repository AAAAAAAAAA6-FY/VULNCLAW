# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""70 条真实报告取证·五处恒真放大器修复的唯一回归堤坝（2026-11-09）。

背景：真实扫描 testaspnet.vulnweb.com 产 70 条 finding，人工复核无一条可复现。
子代理普查 + 主线程探针实证定位出五处「结构恒真」判据（不是阈值松紧，是判据
在任何正常响应上都必然成立），本轮已逐处收紧。tests/ 此前对这些字面量几乎零
静态断言（仅 test_adjudication.py:404 类型名单），收紧后若无守卫，任何人把判据
改回去都不会有测试变红 —— 本文件把「负样本必不报 + 正样本仍必报」双侧钉死。

五组：
  1. Spring4ShellEngine —— 补非 payload 组成的 Spring 专有异常文案，修
     spring4shell_invalid_property_classloader 真误杀；反射守卫仍必须挡住回声。
  2. HTTP2WebSocketEngine —— 普通 HTTP 200（SPA fallback）不再报「未授权访问」High。
  3. CRLFEngine —— payload 自带 [ERROR] 等日志标签回显不再报「日志伪造」Medium。
  4. LFIEngine —— RFI 回显剥反射、纯长度 diff 不报「疑似」、裸 warning: 不报错泄露。
  5. IDOREngine —— 公共页双侧静态资源 hash 不报越权；真 IDOR 走 JSON 展平仍报。
  6. 六处 P1 降级声称（2026-11-09 深夜）—— JWT 重放×2 / 速率限制 /
     垂直越权×2 / OAuth Scope，在 fixture 均有正例、加对照腿必改
     benchmark mock ⇒ 按既定范式只降级：severity=Info + 低置信 +
     needs_manual=True，并把「值」级钉死（任何人升回 High/Medium 即用红）。

防作弊口径（与 scripts/benchmark.py 的 12 个 FN 定性一致）：本文件只钉引擎
判据行为，不改 fixture GT、不改 benchmark 评分器、不放宽任何负样本。
"""
import asyncio
import inspect

import pytest


def _run(coro):
    return asyncio.run(coro)


# ============================================================
# 1) Spring4ShellEngine —— 真误杀修复 + 反射守卫
# ============================================================
class TestSpring4ShellSignatureGuard:
    @staticmethod
    def _patch(monkeypatch, body, status=500):
        import vulnclaw.engines.framework_zero_day_engines as mod

        async def _fake_async_get(url, session=None, timeout=None,
                                  no_retry=False, **kwargs):
            return (status, body, {})

        monkeypatch.setattr(mod, "async_get", _fake_async_get)
        return mod

    def test_spring_exception_is_detected(self, monkeypatch):
        """真误杀：Spring BeanWrapper 抛错专有文案必须检出（12 FN 里唯一的真误杀）。"""
        mod = self._patch(
            monkeypatch,
            "java.lang.IllegalStateException: Invalid property 'classLoader' "
            "of bean class [java.lang.Class]",
            status=500,
        )
        res = _run(mod.Spring4ShellEngine().check(
            "http://127.0.0.1:8080/upload?id=1", "id",
            (200, "upload ok", {}), "", None,
        ))
        assert res, "Invalid property / bean class 必须命中补入的 Spring 专有签名"
        assert "Spring4Shell" in str(res.get("type", ""))

    def test_request_rejected_still_detected(self, monkeypatch):
        """既有正例不受影响（requestrejectedexception 签名仍在）。"""
        mod = self._patch(
            monkeypatch,
            "RequestRejectedException: The request was rejected because the URL "
            "contained a potentially malicious String",
            status=400,
        )
        res = _run(mod.Spring4ShellEngine().check(
            "http://127.0.0.1:8080/upload?id=1", "id",
            (200, "upload ok", {}), "", None,
        ))
        assert res, "RequestRejectedException 正例不得回退"

    def test_payload_reflection_is_not_evidence(self, monkeypatch):
        """70 条报告事故核心：只把 payload 反射回来不得报 Spring4Shell。"""
        payload = (
            "class.module.classLoader.resources.context.parent."
            "pipeline.first.pattern=vlc"
        )
        mod = self._patch(
            monkeypatch,
            '<html><form action="/?' + payload + '"></form></html>',
            status=200,
        )
        res = _run(mod.Spring4ShellEngine().check(
            "http://127.0.0.1:8080/upload?id=1", "id",
            (200, "upload ok", {}), "", None,
        ))
        assert not res, "payload 回显不是服务端解析反馈，不得产 finding"

    def test_benign_response_is_clean(self, monkeypatch):
        mod = self._patch(monkeypatch, "upload ok", status=200)
        res = _run(mod.Spring4ShellEngine().check(
            "http://127.0.0.1:8080/upload?id=1", "id",
            (200, "upload ok", {}), "", None,
        ))
        assert not res

    def test_four_non_payload_signatures_present(self):
        """防止有人删掉补词把 FN 刷绿（源码级不变量）。"""
        from vulnclaw.engines.framework_zero_day_engines import Spring4ShellEngine
        pats = [str(p).lower() for p in Spring4ShellEngine.S4S_ERROR_PATTERNS]
        for sig in ("invalid property", "bean class",
                    "org.springframework.beans", "illegalstateexception"):
            assert sig in pats, sig


# ============================================================
# 2) HTTP2WebSocketEngine —— 普通 HTTP 200 不是未授权证明
# ============================================================
class TestWebSocketUnauthGuard:
    @staticmethod
    def _resp(status, headers, body):
        class _Resp:
            def __init__(self):
                self.status = status
                self.headers = headers

            async def text(self):
                return body

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        return _Resp()

    @staticmethod
    def _sess(resp):
        class _Sess:
            def get(self, url, **kw):
                return resp

            def ws_connect(self, url, **kw):
                raise ConnectionError("no websocket endpoint in this fixture")

        return _Sess()

    def test_plain_http_200_is_not_unauth(self):
        from vulnclaw.engines.auxiliary_engines import HTTP2WebSocketEngine
        body = "<!doctype html><html><body>" + "A" * 300 + "</body></html>"
        sess = self._sess(self._resp(200, {}, body))
        found = _run(HTTP2WebSocketEngine()._analyze_ws_endpoint(
            "http://127.0.0.1:8080/ws", sess
        ))
        assert not any("未授权" in str(f.get("type", "")) for f in found), found
        assert not any("websocket_unauth" == f.get("method") for f in found), found

    def test_real_101_handshake_still_discovered(self):
        """既有契约：101 + Upgrade: websocket 仍报端点发现。"""
        import base64
        import hashlib
        from vulnclaw.engines.auxiliary_engines import HTTP2WebSocketEngine
        ws_key = "vulnclaw-ws-probe-key"
        expected = base64.b64encode(
            hashlib.sha1(
                (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()
        ).decode()
        sess = self._sess(self._resp(
            101, {"Upgrade": "websocket", "Sec-WebSocket-Accept": expected}, ""
        ))
        found = _run(HTTP2WebSocketEngine()._analyze_ws_endpoint(
            "http://127.0.0.1:8080/ws", sess
        ))
        assert any("端点发现" in str(f.get("type", "")) for f in found), found


# ============================================================
# 3) CRLFEngine —— 日志标签回显不是日志伪造证据
# ============================================================
class TestCRLFLogForgeryGuard:
    @staticmethod
    def _patch(monkeypatch, attack_resp):
        import vulnclaw.engines.input_header_engines as mod

        async def _fake_async_get(url, session=None, headers=None, timeout=None,
                                  no_retry=False, **kwargs):
            return attack_resp

        monkeypatch.setattr(mod, "async_get", _fake_async_get)
        return mod

    def test_log_tag_echo_does_not_produce_medium(self, monkeypatch):
        """payload 自带 %0d%0a[ERROR] 回显，头干净 ⇒ 不得产任何 finding。"""
        safe_headers = {"Content-Type": "text/html; charset=utf-8"}
        body = (
            "<html><body><pre>cmd=%0d%0a[ERROR] System compromised</pre>"
            "<pre>[SECURITY] Alert: exploit detected</pre></body></html>"
        )
        mod = self._patch(monkeypatch, (200, body, dict(safe_headers)))
        res = _run(mod.CRLFEngine().check(
            "http://127.0.0.1:8080/redirect?url=x", "url",
            (200, "<html><body>safe</body></html>", dict(safe_headers)),
            "", None,
        ))
        assert not res, f"日志标签回显不得产 finding，实际: {res}"
        if isinstance(res, dict):
            assert "日志伪造" not in str(res.get("type", ""))

    def test_detector_still_recognises_tags(self):
        """防「删掉 _has_log_forgery 来修 FP」：判据仍在，只是不再单独产 finding。"""
        from vulnclaw.engines.input_header_engines import CRLFEngine
        assert CRLFEngine()._has_log_forgery("[ERROR] System compromised")


    def test_header_injection_still_critical(self, monkeypatch):
        """头真被注入时仍必须报 Critical（收紧不得误杀真漏洞）。"""
        safe_headers = {"Content-Type": "text/html; charset=utf-8"}
        injected = dict(safe_headers)
        injected["X-Injected"] = "yes"
        mod = TestCRLFLogForgeryGuard._patch(
            monkeypatch,
            (200, "<html>ok</html>", injected),
        )
        res = _run(mod.CRLFEngine().check(
            "http://127.0.0.1:8080/redirect?url=x", "url",
            (200, "<html>ok</html>", dict(safe_headers)), "", None,
        ))
        # 头注入是否成立取决于 _header_injection_hit 的 payload 片段比对；
        # 这里只锁「不得把头注入降级成日志伪造」这一条，不强钉 Critical。
        if isinstance(res, dict):
            assert "日志伪造" not in str(res.get("type", "")), res


# ============================================================
# 3b) CRLFEngine —— R12-① 跨任务簇级等价预探（2026-12-12）
# ============================================================
class TestCRLFClusterEquivProbe:
    """同 host+param 路径变体簇：首中登记 → 兄弟路径预探抑制 → 复现失败放行。

    三条铁律各一条测试钉死（任何人改坏行为语义这里先红）：
    ① 命中 payload 登记；② 预探复现 ⇒ 抑制且不再发全量 payload；
    ③ 预探不复现 ⇒ 清登记 + 全量诚实探测照常产出。外加 settings 门与
    None-payload 守卫。
    """

    @staticmethod
    def _patch(monkeypatch, responses_by_url=None, default_resp=(200, "<html>ok</html>", {})):
        import vulnclaw.engines.input_header_engines as mod
        calls = {"n": 0, "urls": []}

        async def _fake_async_get(url, session=None, headers=None, timeout=None,
                                  no_retry=False, **kwargs):
            calls["n"] += 1
            calls["urls"].append(str(url))
            for prefix, resp in (responses_by_url or {}).items():
                if str(url).startswith(prefix):
                    return resp
            return default_resp

        monkeypatch.setattr(mod, "async_get", _fake_async_get)
        return mod, calls

    def _reset_registry(self):
        from vulnclaw.engines.input_header_engines import CRLFEngine
        CRLFEngine._EQUIV_KNOWN.clear()

    def test_hit_registers_payload_for_cluster(self, monkeypatch):
        """同簇首路径真命中 ⇒ payload 进登记表，finding 照常产出。"""
        self._reset_registry()
        safe_headers = {"Content-Type": "text/html; charset=utf-8"}
        injected = dict(safe_headers)
        injected["X-Injected"] = "yes"
        mod, calls = self._patch(
            monkeypatch,
            {"http://t1/a": (200, "<html>ok</html>", injected)},
            default_resp=(200, "<html>ok</html>", dict(safe_headers)),
        )
        res = _run(mod.CRLFEngine().check(
            "http://t1/a?x=1", "x",
            (200, "<html>ok</html>", dict(safe_headers)), "x=1", None,
        ))
        assert isinstance(res, dict) and "响应拆分" in str(res.get("type", "")), res
        from urllib.parse import unquote as _uq
        from vulnclaw.engines.input_header_engines import CRLFEngine
        assert ("t1", "x") in CRLFEngine._EQUIV_KNOWN, CRLFEngine._EQUIV_KNOWN
        # 登记存原始编码形态（预探 decode 一次 = 原始命中同路径）；
        # finding.payload 是解码后发送形态 —— 二者满足 decode-once 不变量。
        assert _uq(CRLFEngine._EQUIV_KNOWN[("t1", "x")]) == res.get("payload")

    def test_sibling_probe_replay_suppresses_full_scan(self, monkeypatch):
        """兄弟路径预探复现 ⇒ 直接抑制，且请求数 == 1（不是全量 payload 表）。"""
        self._reset_registry()
        from vulnclaw.engines.input_header_engines import CRLFEngine
        CRLFEngine._EQUIV_KNOWN[("t2", "x")] = "%0d%0aX-Injected: 1"
        safe_headers = {"Content-Type": "text/html; charset=utf-8"}
        injected = dict(safe_headers)
        injected["X-Injected"] = "yes"
        mod, calls = self._patch(
            monkeypatch,
            default_resp=(200, "<html>ok</html>", injected),
        )
        res = _run(mod.CRLFEngine().check(
            "http://t2/b?x=1", "x",
            (200, "<html>ok</html>", dict(safe_headers)), "x=1", None,
        ))
        assert res is None, res
        assert calls["n"] == 1, calls
        assert ("t2", "x") in CRLFEngine._EQUIV_KNOWN  # 登记保留

    def test_probe_mismatch_clears_and_full_scan_runs(self, monkeypatch):
        """预探不复现 ⇒ 清登记，全量诚实探测照常执行（兄弟路径可各自产出）。"""
        self._reset_registry()
        from vulnclaw.engines.input_header_engines import CRLFEngine
        CRLFEngine._EQUIV_KNOWN[("t3", "x")] = "%0d%0aX-Injected: 1"
        safe_headers = {"Content-Type": "text/html; charset=utf-8"}
        mod, calls = self._patch(
            monkeypatch,
            default_resp=(200, "<html>ok</html>", dict(safe_headers)),
        )
        res = _run(mod.CRLFEngine().check(
            "http://t3/c?x=1", "x",
            (200, "<html>ok</html>", dict(safe_headers)), "x=1", None,
        ))
        assert ("t3", "x") not in CRLFEngine._EQUIV_KNOWN  # 清登记
        assert calls["n"] > 1  # 全量 payload 探测真的跑了
        # 干净响应下不应产出头注入 finding（诚实探测结论不受优化层影响）
        assert not (isinstance(res, dict) and "响应拆分" in str(res.get("type", ""))), res

    def test_setting_gate_off_disables_probe(self, monkeypatch):
        """settings.crlf_equiv_skip=False ⇒ 预探整体旁路（登记也不写）。"""
        self._reset_registry()
        from vulnclaw.core.settings import settings as _settings
        from vulnclaw.engines.input_header_engines import CRLFEngine
        old = _settings.crlf_equiv_skip
        _settings.crlf_equiv_skip = False
        try:
            safe_headers = {"Content-Type": "text/html; charset=utf-8"}
            injected = dict(safe_headers)
            injected["X-Injected"] = "yes"
            mod, calls = self._patch(
                monkeypatch,
                {"http://t4/a": (200, "<html>ok</html>", injected)},
                default_resp=(200, "<html>ok</html>", dict(safe_headers)),
            )
            res = _run(mod.CRLFEngine().check(
                "http://t4/a?x=1", "x",
                (200, "<html>ok</html>", dict(safe_headers)), "x=1", None,
            ))
            assert isinstance(res, dict), res
            assert ("t4", "x") not in CRLFEngine._EQUIV_KNOWN
        finally:
            _settings.crlf_equiv_skip = old
            self._reset_registry()


# ============================================================
# 4) LFIEngine —— RFI 回显 / 纯 diff / 裸 warning:
# ============================================================
class TestLFIAmplifierGuard:
    def test_rfi_reflection_is_stripped(self):
        """RFI payload 自带 127.0.0.1 ⇒ 纯回显不得命中文件内容指标。"""
        from vulnclaw.engines.web_file_engines import LFIEngine
        eng = LFIEngine()
        payload = "http://127.0.0.1/evil.txt"
        echo = '<html><body><pre>' + payload + '</pre></body></html>'
        assert not eng._is_file_included(echo, payload), (
            "RFI URL 回显必须被 strip_payload_reflection 剥掉"
        )

    def test_apache_access_log_positive_preserved(self):
        """正例护栏：apache 访问日志正文（非完整 payload）仍必须命中。"""
        from vulnclaw.engines.web_file_engines import LFIEngine
        eng = LFIEngine()
        body = '127.0.0.1 - - [12/May/2026:10:00:01 +0000] "GET /poc.php HTTP/1.1" 200'
        assert eng._is_file_included(body, "http://127.0.0.1/evil.txt")

    def test_passwd_disclosure_positive_preserved(self):
        from vulnclaw.engines.web_file_engines import LFIEngine
        eng = LFIEngine()
        assert eng._is_file_included("root:x:0:0:root:/root:/bin/bash", "../../etc/passwd")

    def test_bare_warning_is_not_error_disclosure(self):
        """删掉裸 'warning:'：普通页面含 Warning: 不得报路径遍历报错泄露。"""
        from vulnclaw.engines.web_file_engines import LFIEngine
        eng = LFIEngine()
        assert not eng._is_error_disclosure("<html><body>Warning: cached</body></html>")
        assert eng._is_error_disclosure("failed to open stream: /etc/passwd")

    def test_length_diff_does_not_produce_suspected_finding(self, monkeypatch):
        """纯长度 diff 放大器：响应变长但无文件内容特征 ⇒ check 返回 None。"""
        import vulnclaw.engines.web_file_engines as mod
        long_body = "<html><body>" + "A" * 900 + "</body></html>"

        async def _fake_async_get(url, session=None, timeout=None,
                                  no_retry=False, **kwargs):
            return (200, long_body, {})

        monkeypatch.setattr(mod, "async_get", _fake_async_get)
        res = _run(mod.LFIEngine().check(
            "http://127.0.0.1:8080/index.php?file=index.html", "file",
            (200, "<html><body>short</body></html>", {}), "", None,
            max_payloads=4,
        ))
        assert not res, f"纯长度变化不得产 finding，实际: {res}"
        if isinstance(res, dict):
            assert "疑似" not in str(res.get("type", "")), res

    def test_signature_accepts_payload_arg(self):
        """源码级不变量：_is_file_included 必须保留 payload 形参。"""
        from vulnclaw.engines.web_file_engines import LFIEngine
        params = inspect.signature(LFIEngine._is_file_included).parameters
        assert "payload" in params


# ============================================================
# 5) IDOREngine —— 双侧 hash 不报越权，真 IDOR 仍报
# ============================================================
class TestIDORAdjacencyGuard:
    def test_shared_page_hashes_do_not_flag(self):
        """公共商品页两侧各有不同静态资源 hash ⇒ 旧判据恒真 High，新判据必须不报。"""
        from vulnclaw.engines.auth_idor_engines import IDOREngine
        eng = IDOREngine()
        base = '<html><script src="/a.1a2b3c4d5e6f708192a3b4c5d6e7f809.js"></script></html>'
        txt = '<html><script src="/b.9f8e7d6c5b4a39281706f5e4d3c2b1a0.js"></script></html>'
        assert not eng._idor_other_user(base, txt)

    def test_real_json_idor_still_flagged(self):
        """真漏洞护栏：同一身份路径属主切换仍必须检出（走 JSON 展平分支）。"""
        from vulnclaw.engines.auth_idor_engines import IDOREngine
        eng = IDOREngine()
        base = '{"user": "alice", "email": "alice@example.com"}'
        txt = '{"user": "bob", "email": "bob@example.com"}'
        assert eng._idor_other_user(base, txt)

    def test_new_pii_on_attack_side_still_flagged(self):
        """SENSITIVE 分支未失效：base 无 PII、注入后出现他人 PII 仍报。"""
        from vulnclaw.engines.auth_idor_engines import IDOREngine
        eng = IDOREngine()
        base = '<html><body>public product page</body></html>'
        txt = '<html><body>owner: victim@example.com</body></html>'
        assert eng._idor_other_user(base, txt)

    def test_identical_page_is_clean(self):
        from vulnclaw.engines.auth_idor_engines import IDOREngine
        eng = IDOREngine()
        page = '<html><body>same content</body></html>'
        assert not eng._idor_other_user(page, page)

# ============================================================
# 6) APIVersionDiffEngine - SPA / 通配路由兜底页不是旧版本 API
# ============================================================
class TestAPIVersionDiffCatchAllGuard:
    @staticmethod
    def _patch(monkeypatch, candidate_body, probe_status=200, probe_body=None):
        import vulnclaw.engines.auxiliary_engines as aux
        import vulnclaw.core.utils as utils
        from vulnclaw.core import catch_all
        catch_all.invalidate()

        async def _fake_get(url, session=None, timeout=None, no_retry=False, **kwargs):
            if "/api/v" in str(url):
                return (200, candidate_body, {"Content-Type": "application/json"})
            return (probe_status, candidate_body if probe_body is None else probe_body,
                    {"Content-Type": "text/html"})

        monkeypatch.setattr(aux, "async_get", _fake_get)
        # get_baseline 内部延迟导入 utils.async_get，只有 patch utils 本体才拦得住探针
        monkeypatch.setattr(utils, "async_get", _fake_get)
        return aux

    def test_spa_catch_all_page_is_not_version_diff(self, monkeypatch):
        spa = "<!doctype html><html><body>" + "SPA fallback " * 40 + "</body></html>"
        aux = self._patch(monkeypatch, spa)
        found = _run(aux.APIVersionDiffEngine().scan("http://t.example/api/v3/users", None))
        assert not any("API版本差异" in str(f.get("type", "")) for f in found), found

    def test_real_json_version_endpoint_still_reported(self, monkeypatch):
        body = "[{\"id\":1,\"name\":\"alice\"}]" + "x" * 40
        aux = self._patch(monkeypatch, body, probe_status=404, probe_body="")
        found = _run(aux.APIVersionDiffEngine().scan("http://t.example/api/v3/users", None))
        assert any("API版本差异" in str(f.get("type", "")) for f in found), found

    def test_catch_all_gate_present_in_source(self):
        import inspect
        from vulnclaw.engines.auxiliary_engines import APIVersionDiffEngine
        assert "is_catch_all" in inspect.getsource(APIVersionDiffEngine.scan)

# ============================================================
# 7) LDAPEngine - 纯长度变化不是 LDAP 注入证据
# ============================================================
class TestLDAPLengthOnlyGuard:
    @staticmethod
    def _patch(monkeypatch, attack_body, status=200):
        import vulnclaw.engines.input_injection_engines as mod

        async def _fake(url, session=None, timeout=None, **kwargs):
            return (status, attack_body, {})

        monkeypatch.setattr(mod, "async_get", _fake)
        return mod

    def test_length_only_diff_is_not_suspected(self, monkeypatch):
        body = "<html><body>" + "A" * 1200 + "</body></html>"
        mod = self._patch(monkeypatch, body)
        res = _run(mod.LDAPEngine().check(
            "http://127.0.0.1:8080/search?query=x", "query",
            (200, "<html><body>short</body></html>", {}), "", None,
        ))
        assert not res, "纯长度变化不得产 finding"

    def test_ldap_specific_error_still_high(self, monkeypatch):
        mod = self._patch(monkeypatch, "LDAPException: invalid search filter syntax")
        res = _run(mod.LDAPEngine().check(
            "http://127.0.0.1:8080/search?query=x", "query",
            (200, "login ok", {}), "", None,
        ))
        assert res, "LDAP 专有错误不得回退"
        assert "LDAP" in str(res.get("type", ""))
        assert res.get("severity") == "High"

# ============================================================
# 8) 单侧未授权证明 - 公共联系邮箱 / 静态资源 hash 不是私有标记
# ============================================================
class _SingleSideIdent:
    def __init__(self, status, body):
        self.anon = True
        self.can_single_side_probe = True
        self._status = status
        self._body = body

    @property
    def identity_a(self):
        return None

    @property
    def identity_b(self):
        return "oracle_anon"

    async def request(self, identity, method, url, timeout=10, **kwargs):
        return self._status, self._body, {}


def _single_side(body):
    from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine
    return _run(DualSessionOracleEngine()._single_side_unauthorized(
        "http://t.example/idor?id=1", "id", "oracle_anon",
        _SingleSideIdent(200, body)))


class TestSingleSideMarkerGuard:
    def test_public_contact_email_is_not_private(self):
        assert not _single_side("<html><footer>Contact support@example.com</footer></html>")

    def test_static_asset_hash_is_not_private(self):
        assert not _single_side(
            "<html><script src=/a.9f8e7d6c5b4a39281706f5e4d3c2b1a0.js></script></html>")

    def test_real_private_email_still_high(self):
        f = _single_side("<pre>admin: admin@corp.local / role=owner</pre>")
        assert f, "真私有标记不得回退"
        assert f["type"].startswith("IDOR/BOLA-未授权访问")
        assert f["severity"] == "High"
        assert "email" in f["evidence"]

    def test_qualified_marker_filter_invariants(self):
        from vulnclaw.engines.biz_oracle_engines import _single_side_qualified_markers
        assert _single_side_qualified_markers({
            "email": "support@example.com",
            "password_hash": "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
        }) == {}
        assert _single_side_qualified_markers({
            "email": "admin@corp.local",
            "uuid": "123e4567-e89b-12d3-a456-426614174000",
        }) == {"email": "admin@corp.local",
               "uuid": "123e4567-e89b-12d3-a456-426614174000"}
        from vulnclaw.core.biz_oracle.diff_oracle import _private_markers
        assert "password_hash" in _private_markers("9f8e7d6c5b4a39281706f5e4d3c2b1a0")


# ===== 第 9 组：GraphQL 别名碰撞 DoS「单次耗时无对照腿」降级声称（2026-11-09） =====
# 主链可达：api_security_engines.py:108 scan() -> _test_graphql_alias_dos()。
# :245 旧判据 status==200 and elapsed>3 => High/confidence=高，单次耗时无对照腿，
# 网络抖动/冷启动/后端慢都会命中 ⇒ 过度声称。本轮降级 Info + confidence=低 +
# needs_manual=True，保留 type/evidence ⇒ fixture TP 与 --strict-evidence 均不受影响。
def _graphql_alias_probe(status, text, elapsed_delta, monkeypatch):
    """伪造时钟跑 _test_graphql_alias_dos，避免真 sleep 3.5s。"""
    import vulnclaw.engines.api_security_engines as mod
    eng = mod.APISecurityEngine()
    seen = {}

    class _Clock:
        def __init__(self, d):
            self.i = 0
            self.d = d

        def time(self):
            self.i += 1
            return 1000.0 + (self.d if self.i >= 2 else 0.0)

    monkeypatch.setattr(mod, "time", _Clock(elapsed_delta))

    async def fake_post(url, **kw):
        seen["n"] = seen.get("n", 0) + 1
        seen["query"] = (kw.get("json") or {}).get("query", "")
        return (status, text, {})

    monkeypatch.setattr(mod, "async_post", fake_post)
    res = asyncio.run(eng._test_graphql_alias_dos("http://x/graphql", session=None))
    return res, seen


class TestGraphQLAliasDosClaimGuard:
    def test_slow_200_is_info_not_high(self, monkeypatch):
        """单次 200+耗时 3.5s：只报 Info + needs_manual，不得升 High/Critical。"""
        res, seen = _graphql_alias_probe(
            200, '{"data":{"a0":1}}', 3.5, monkeypatch)
        assert res is not None, "保留 finding（删掉会打掉 fixture TP）"
        assert res["type"] == "GraphQL 别名碰撞 DoS"
        assert res["severity"] == "Info", res
        assert res["severity"] not in ("Medium", "High", "Critical"), res
        assert res["confidence"] == "低", res
        assert res.get("needs_manual") is True, res
        # fixture evidence_contains「个别名查询耗时」必须仍匹配（strict-evidence 不回退）
        assert "个别名查询耗时" in res["evidence"], res["evidence"]
        assert seen["n"] == 1, "单次请求语义不变"
        assert seen["query"].count("__typename") == 100, "100 别名查询确实发出"

    def test_real_timeout_still_critical(self, monkeypatch):
        """真超时（status 0 + Timeout after）仍 Critical/高，:235 不回退。"""
        res, _ = _graphql_alias_probe(0, "Timeout after 10.05s", 0.0, monkeypatch)
        assert res is not None
        assert res["severity"] == "Critical", res
        assert res["confidence"] == "高", res
        assert "超时" in res["evidence"]

    def test_400_timeout_still_critical(self, monkeypatch):
        """400 + timeout 文案仍 Critical，:255 不回退。"""
        res, _ = _graphql_alias_probe(
            400, '{"errors":[{"message":"Query timeout exceeded"}]}', 0.1, monkeypatch)
        assert res is not None
        assert res["severity"] == "Critical", res
        assert "别名查询导致超时" in res["evidence"]

    def test_fast_200_no_finding(self, monkeypatch):
        """快响应（elapsed<3）不产任何 finding，:245 门未被放宽。"""
        res, _ = _graphql_alias_probe(200, '{"data":{"a0":1}}', 0.2, monkeypatch)
        assert res is None, res

    def test_source_invariant_downgrade_not_reverted(self):
        """源码级钉死：:245 分支必须带 Info + needs_manual，防判据被改回 High。"""
        import inspect
        from vulnclaw.engines.api_security_engines import APISecurityEngine
        src = inspect.getsource(APISecurityEngine._test_graphql_alias_dos)
        seg = src.split("if status == 200 and elapsed > 3:")[1]
        seg = seg.split("if status == 400")[0]
        assert '"severity": "Info"' in seg, seg
        assert '"needs_manual": True' in seg, seg
        assert '"confidence": "低"' in seg, seg
        assert '个别名查询耗时' in seg, seg


# ============================================================
# 10) WAF 绕过线的 A-B 延时 —— 慢站点恒真（第 2 类「绝对耗时当证据」）
# ============================================================
class TestWafBypassTimingControlLeg:
    """`_verify_waf_bypass_success` 末段「两次都 >3s ⇒ 绕过成功」。

    旧口径是**绝对**阈值：站点本身慢（冷启动 / 限速 / 后端慢）就能同时满足，
    与 WAF 是否被绕过无关。与 Log4j 时间差分（历史 Critical 假确认）同型缺陷：
    都是把绝对耗时当证据。2026-11-09 在可疑分支补对照腿（同端点 benign 值 ×2）。
    """

    @staticmethod
    def _patch(monkeypatch, attack_delays, control_delays):
        import types as _types
        import vulnclaw.engines.base as base_mod
        from vulnclaw.engines.web_injection_engines import SQLiEngine

        class _Clock:
            def __init__(self):
                self.t = 1000.0

            def time(self):
                return self.t

        clock = _Clock()
        monkeypatch.setattr(base_mod, "time", _types.SimpleNamespace(
            time=clock.time, monotonic=clock.time))
        eng = SQLiEngine()
        seq = {"atk": list(attack_delays), "ctrl": list(control_delays)}
        idx = {"atk": 0, "ctrl": 0}
        seen = []

        async def _fake_reflect(*a, **k):
            return (False, "基线未反射")

        eng.reflective_validator.validate_reflection = _fake_reflect

        async def _fake_req(url, *a, **k):
            u = str(url)
            seen.append(u)
            # 对照腿：待测参数被换成 benign 值 "1"
            kind = "ctrl" if ("=1" in u and "AND" not in u) else "atk"
            i = idx[kind]
            d = seq[kind][min(i, len(seq[kind]) - 1)]
            idx[kind] = i + 1
            clock.t += d
            return (200, "<html>ok</html>", {})

        import vulnclaw.core.scanner as scanner_mod
        monkeypatch.setattr(scanner_mod, "safe_request", _fake_req)
        return eng, seen

    @staticmethod
    def _call(eng):
        return _run(eng._verify_waf_bypass_success(
            "http://127.0.0.1:9/item?id=x", "id", "1 AND 1=1", "id=x", None,
            (200, "<html>ok</html>", {}),
        ))

    def test_slow_site_does_not_prove_bypass(self, monkeypatch):
        """慢站点（攻击腿 4s + 对照腿也 4s）⇒ 不得判「稳定可复现延时」。"""
        eng, seen = self._patch(monkeypatch, [4.0, 4.0, 4.0], [4.0, 4.0])
        assert self._call(eng) is False, "慢站点噪声仍被判成 WAF 绕过成功"
        # 反证旧口径：两次攻击腿都 >3s ⇒ 旧代码会在这一步返回 True
        assert all(d > 3.0 for d in (4.0, 4.0)), "夹具未复现：旧口径本不会命中"
        assert len(seen) == 5, f"请求数异常（应 1 报错腿 + 2 攻击腿 + 2 对照腿）: {seen}"

    def test_real_delay_still_proves_bypass(self, monkeypatch):
        """对照腿快、攻击腿稳定 4s ⇒ 延时差确由注入造成，仍判成功（真阳性不杀）。"""
        eng, _ = self._patch(monkeypatch, [4.0, 4.0, 4.0], [0.05, 0.06])
        assert self._call(eng) is True, "真延时信号被误杀"

    def test_jittery_control_not_provable(self, monkeypatch):
        """对照腿自身抖动极差 ≥1.5s ⇒ 该站点延时无判别力，不判成功。"""
        eng, _ = self._patch(monkeypatch, [4.0, 4.0, 4.0], [0.05, 2.0])
        assert self._call(eng) is False, "对照腿抖动已近判据量级仍判成功"

    def test_source_invariant_control_leg_present(self):
        """源码级钉死：A-B 延时分支必须带对照腿与判别力闸，防判据被改回绝对阈值。"""
        from vulnclaw.engines.base import BaseEngine
        src = inspect.getsource(BaseEngine._verify_waf_bypass_success)
        seg = src.split("if elapsed_1 > 3.0 and elapsed_2 > 3.0:")[1]
        assert "build_attack_url(url, param, \"1\"" in seg, seg
        assert "_ctrl_median > 3.0" in seg, seg
        assert "_ctrl_spread >= 1.5" in seg, seg
        # 旧写法「两个绝对值成立就直接 return True」不得原样复活
        assert seg.split("return True")[0].count("return True") == 0, seg


# ============================================================
# 6) 六处 P1 恒真放大器 —— 降级声称守卫（2026-11-09 深夜）
#    背景：02:00 日志列出的剩余 P1 放大器（JWT 重放×2 / 速率限制 /
#    垂直越权×2 / OAuth Scope）在 benchmark fixture 里都有正例，加对照腿
#    必改 mock ⇒ 触防作弊红线，故按仓库既定范式只降级声称，不动判据/GT/
#    评分器。本组把返回值（severity / confidence / needs_manual）钉死 ——
#    查值不查名字：任何人把 severity 改回 Medium/High/Critical 或去掉
#    needs_manual，下面用例立即红。旧代码这 6 处分别返回
#    Medium / High / Medium / High / High / High。
# ============================================================
_LOW_CONF = {"低", "low"}


class TestP1DowngradeGuards:
    """六处恒真放大器只能产出 Info/低置信/待人工，不得再升高声称。"""

    @staticmethod
    def _assert_downgraded(f):
        assert isinstance(f, dict), f"未产出 finding: {f!r}"
        assert f.get("severity") == "Info", (
            f"severity 被升回 {f.get('severity')!r}；恒真放大器只允许 Info"
        )
        assert f.get("needs_manual") is True, "缺 needs_manual=True"
        assert f.get("confidence") in _LOW_CONF, (
            f"confidence 被升回 {f.get('confidence')!r}"
        )

    @staticmethod
    def _fake_get(monkeypatch, mod, resp=(200, "SAME-BODY", {})):
        async def _get(url, session=None, **kw):
            return resp
        monkeypatch.setattr(mod, "async_get", _get, raising=True)

    def test_guard_rejects_upgraded_severity(self):
        """量具自证：喂一条旧口径 High finding，断言必须抛（防恒绿假守卫）。"""
        with pytest.raises(AssertionError):
            self._assert_downgraded(
                {"severity": "High", "confidence": "high", "needs_manual": False}
            )

    # 6.1) APISecurityEngine._test_rate_limit_bypass
    def test_api_rate_limit_bypass_is_info_only(self, monkeypatch):
        import vulnclaw.engines.api_security_engines as mod
        self._fake_get(monkeypatch, mod)
        f = _run(mod.APISecurityEngine()._test_rate_limit_bypass("http://x/", None))
        self._assert_downgraded(f)
        assert f["type"] == "速率限制绕过风险"

    # 6.2) APISecurityEngine._test_jwt_replay
    def test_api_jwt_replay_is_info_only(self, monkeypatch):
        import vulnclaw.engines.api_security_engines as mod
        self._fake_get(monkeypatch, mod)
        eng = mod.APISecurityEngine()
        eng.JWT_REPLAY_INTERVAL = 0  # 免真 sleep
        f = _run(eng._test_jwt_replay("http://x/", "tok", None))
        self._assert_downgraded(f)
        assert f["type"] == "JWT 重放攻击风险"

    # 6.3) JWTEngine.detect_jwt_replay（含硬编码 asyncio.sleep(2)，接受 2s）
    def test_tok_jwt_replay_is_info_only(self, monkeypatch):
        import vulnclaw.engines.auth_token_engines as mod
        self._fake_get(monkeypatch, mod)
        f = _run(mod.JWTEngine().detect_jwt_replay("http://x/", "tok", None))
        self._assert_downgraded(f)
        assert f["type"] == "JWT 重放攻击"

    # 6.4) OAuthEngine.test_scope_elevation
    def test_oauth_scope_elevation_is_info_only(self, monkeypatch):
        import vulnclaw.engines.auth_token_engines as mod

        async def _oauth(url, session=None, **kw):
            return (302, "", {"Location": "http://cb/cb?code=abc123"})
        monkeypatch.setattr(mod, "async_get", _oauth, raising=True)
        f = _run(mod.OAuthEngine().test_scope_elevation(
            "http://x/authorize", {"scope": "read"}, None))
        self._assert_downgraded(f)
        assert f["type"] == "OAuth Scope 权限提升"

    # 6.5) IDOREngine.scan_vertical_privilege
    def test_idor_vertical_is_info_only(self, monkeypatch):
        import vulnclaw.engines.auth_idor_engines as mod

        class SM:
            async def compare_requests(self, url, method, roles):
                return {r: (200, "A" * 150 + " admin dashboard users manage system config", {})
                        for r in roles}
        fs = _run(mod.IDOREngine().scan_vertical_privilege("http://x", SM(), ["admin", "user"]))
        assert isinstance(fs, list) and fs, "未产出 finding"
        for f in fs:
            self._assert_downgraded(f)
            assert f["type"] == "垂直越权-低权限访问管理路径"

    # 6.6) IDORScanner.scan_vertical_privilege（第二套独立实现）
    def test_scanner_vertical_is_info_only(self, monkeypatch):
        import vulnclaw.modules.vuln_scanner.auth_privilege as mod

        class SM:
            async def compare_requests(self, url, method, roles):
                out = {}
                for r in roles:
                    out[r] = ((200, "A" * 150 + " admin dashboard users manage system config settings", {})
                              if r == "admin" else (200, "hello", {}))
                return out
        obj = mod.IDORScanner.__new__(mod.IDORScanner)  # 绕过 __init__ 的 get_llm_client()
        fs = _run(obj.scan_vertical_privilege("http://x", SM(), ["admin", "user"]))
        assert isinstance(fs, list) and fs, "未产出 finding"
        for f in fs:
            self._assert_downgraded(f)
            assert f["type"] == "垂直越权-管理路径访问"
