# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""「长度变化即判漏洞」恒真判据守卫（2026-10-28 靶场实测）。

## 问题族

本仓库已发现 **6 处**同一模式：把「响应长度变化」当成漏洞证据。

| # | 位置 | 后果 |
|---|---|---|
| 1 | `phases_executor._chain_upload` | 91 份报告里 31 条 High 误报 |
| 2 | `agent_coordinator` 上传 | 靶场 20 条 Critical 误报 |
| 3 | `input_content_engines._verify_uploaded_access` | `/upload` 假上传判"可执行" |
| 4 | `net_ssrf_engines` SSRF-疑似 | `/input_xss?q=` 报 SSRF |
| 5 | `web_injection_engines` NoSQL-疑似 | 4 个不相关端点全报 NoSQL |
| 6 | `web_injection_engines` CMDI-疑似 | `/ssrf?url=` 报命令注入 |

共同点：`if has_response_diff(...): 产出 finding`。
**为什么恒真**：把 payload 注入任意参数，只要目标页面回显该参数
（哪怕原样、哪怕 HTML 转义后回显），响应长度就必然变化。

## 另一个同族：「兜底返回值让判据恒真」

- `_extract_cloud_metadata`: `return ... if result else text[:200]` ⇒ 永远非空
- `_extract_nosql_error`: 末尾 `return text[:200]` ⇒ 永远非空
- `NOSQL_ERROR_INDICATORS` 含 `'$ne'` 等 **payload 原文** ⇒ 反射即命中

## 守卫口径

R1 三处「疑似」判定必须要求**专属证据函数**返回非空
R2 专属证据函数对「纯反射」必须返回空
R3 专属证据函数对「真证据」必须返回非空
R4 「兜底返回原文」的反模式不得回归
R5 payload 原文不得出现在错误特征表里
"""
import inspect

import pytest
import pytest_asyncio

from vulnclaw.engines.net_ssrf_engines import SSRFEngine
from vulnclaw.engines.web_injection_engines import CMDIEngine, NoSQLEngine


# ============================================================
# R1：三处判定必须要求专属证据
# ============================================================
class TestSuspicionRequiresDomainEvidence:
    @pytest.mark.parametrize("cls,method,evidence_fn", [
        (SSRFEngine, "_test_ssrf_param", "_ssrf_reply_evidence"),
        (NoSQLEngine, "check", "_nosql_structural_change"),
        (CMDIEngine, "check", "_cmd_exec_evidence"),
    ])
    def test_source_calls_evidence_fn(self, cls, method, evidence_fn):
        fn = getattr(cls, method, None)
        if fn is None:
            pytest.skip("%s.%s 不存在" % (cls.__name__, method))
        src = inspect.getsource(fn)
        if "响应长度异常变化" not in src and "has_response_diff" not in src:
            pytest.skip("%s 已不再用长度变化判定" % method)
        assert evidence_fn in src, (
            "%s 仍用『长度变化』判漏洞却没调用 %s ⇒ 恒真判据回归"
            % (method, evidence_fn))

    @pytest.mark.parametrize("cls,method", [
        (SSRFEngine, "_test_ssrf_param"),
        (NoSQLEngine, "check"),
        (CMDIEngine, "check"),
    ])
    def test_bare_has_diff_does_not_produce_finding(self, cls, method):
        """源码级：`if has_diff:` 分支不得**直接构造 finding**。

        只记日志后 `continue` 的分支是**正确的**（那是"拿不到证据就不判"），
        本守卫不能把它误判成问题 —— 判据是"块内是否出现 `_confirmed = {` /
        `return {` 这类**产出 finding** 的语句"。
        """
        fn = getattr(cls, method, None)
        if fn is None:
            pytest.skip("%s.%s 不存在" % (cls.__name__, method))
        lines = inspect.getsource(fn).split("\n")
        bad = []
        for i, ln in enumerate(lines):
            if ln.strip() not in ("if has_diff:", "if has_diff and len(text) > 100:"):
                continue
            indent = len(ln) - len(ln.lstrip())
            # 取该 if 的直属块（缩进更深的连续行）
            block_lines = []
            for nxt in lines[i + 1:]:
                if not nxt.strip():
                    block_lines.append(nxt)
                    continue
                if (len(nxt) - len(nxt.lstrip())) <= indent:
                    break
                block_lines.append(nxt)
            block = "\n".join(block_lines)
            produces = ("_confirmed = {" in block or "return {" in block)
            has_evidence = ("_ssrf_reply_evidence" in block
                            or "_nosql_structural_change" in block
                            or "_cmd_exec_evidence" in block
                            or "_struct" in block
                            or "_cmd_ev" in block)
            if produces and not has_evidence:
                bad.append((i + 1, lines[i].strip()))
        assert not bad, (
            "%s 里 `if has_diff` 分支**直接产出 finding** 却未要求专属证据"
            "（相对行 %s）⇒ 长度变化即判漏洞" % (method, bad))


# ============================================================
# R2/R3：专属证据函数的判别力
# ============================================================
class TestSsrfReplyEvidence:
    def setup_method(self):
        self.e = SSRFEngine()

    @pytest.mark.parametrize("body", [
        '<input value="http://127.0.0.1">',
        '<a href="http://localhost:8080">x</a>',
        "<html>nothing</html>",
        "",
    ])
    def test_reflection_is_not_evidence(self, body):
        assert self.e._ssrf_reply_evidence(body) == ""

    @pytest.mark.parametrize("body,sign", [
        ("root:x:0:0:root:/root:/bin/bash", "root:x:0:0"),       # /etc/passwd
        ("SSH-2.0-OpenSSH_8.9", "SSH-2.0-"),                     # SSH banner
        ("# Server\r\nredis_version:7.0", "redis_version:"),     # Redis
        ("ami-id\nami-launch-index", "ami-id"),                  # AWS 元数据
        ("[fonts]\n[extensions]", "[fonts]"),                    # win.ini
    ])
    def test_real_evidence_is_detected(self, body, sign):
        assert self.e._ssrf_reply_evidence(body) == sign

    def test_cloud_metadata_extractor_no_longer_falls_back_to_text(self):
        """`_extract_cloud_metadata` 不得在未命中时返回原文（恒真）。"""
        assert self.e._extract_cloud_metadata("<html>nothing</html>") == ""
        assert self.e._extract_cloud_metadata("") == ""
        assert "ami-id" in self.e._extract_cloud_metadata("ami-id\nother")


class TestNosqlStructuralEvidence:
    def setup_method(self):
        self.e = NoSQLEngine()

    @pytest.mark.parametrize("attack", [
        '<pre>file: {"$ne": ""}</pre>',
        '<input value="{&quot;$ne&quot;: &quot;&quot;}">',
        "<html>nothing</html>",
        "",
    ])
    def test_reflection_is_not_evidence(self, attack):
        assert self.e._nosql_structural_change('{"a":1}', attack) == ""

    @pytest.mark.parametrize("attack", [
        "MongoError: unknown top level operator",
        "Cast to ObjectId failed for value",
        '{"error":"bad_request"}',
    ])
    def test_db_error_is_evidence(self, attack):
        assert self.e._nosql_structural_change('{"a":1}', attack)

    def test_json_key_change_is_evidence(self):
        assert self.e._nosql_structural_change('{"a":1}', '{"a":1,"b":2}')

    def test_json_unchanged_is_not_evidence(self):
        assert self.e._nosql_structural_change('{"a":1}', '{"a":1}') == ""

    def test_payload_fragments_not_in_error_indicators(self):
        """错误特征表里不得含 payload 原文 —— 反射会直接命中。"""
        for banned in ("$ne", "$gt", "$regex", "$where", "$or", "$and",
                       "$nin", "$nor"):
            assert banned not in NoSQLEngine.NOSQL_ERROR_INDICATORS, (
                "%r 是 payload 原文，放进错误特征表 ⇒ 反射即命中" % banned)

    def test_js_errors_not_in_error_indicators(self):
        """前端 JS 错误不是数据库错误。"""
        for banned in ("TypeError", "ReferenceError", "SyntaxError"):
            assert banned not in NoSQLEngine.NOSQL_ERROR_INDICATORS

    def test_extract_nosql_error_no_fallback_to_text(self):
        """`_extract_nosql_error` 未命中必须返回空串（原来兜底返回 text[:200]）。"""
        assert self.e._extract_nosql_error("nothing here at all") == ""
        got = self.e._extract_nosql_error("x\nMongoError: bad\ny")
        assert "MongoError" in got


class TestCmdExecEvidence:
    def setup_method(self):
        self.e = CMDIEngine()

    @pytest.mark.parametrize("attack", [
        "echo: ;id",
        "echo: http://127.0.0.1",
        "<html>nothing</html>",
        "",
    ])
    def test_reflection_is_not_evidence(self, attack):
        assert self.e._cmd_exec_evidence(attack, ";id") == ""

    @pytest.mark.parametrize("attack,sign", [
        ("uid=0(root) gid=0(root) groups=0(root)", "uid=0("),
        ("total 0\ndrwxr-xr-x 2 root root", "total 0"),
        ("Microsoft Windows [Version 10.0]", "Microsoft Windows [Version"),
        ("GNU/Linux host 5.10", "GNU/Linux"),
    ])
    def test_exec_output_is_evidence(self, attack, sign):
        assert self.e._cmd_exec_evidence(attack, ";id") == sign

    def test_strips_payload_before_matching(self):
        """payload 自身含的特征词不得被当成执行回显。"""
        # payload 里含 '/bin/sh'，但响应只是把它回显出来
        got = self.e._cmd_exec_evidence("echo: file:///bin/sh", "file:///bin/sh")
        assert got == "", "payload 里的 /bin/sh 被当成执行回显 ⇒ 反射即命中"


# ============================================================
# R4：兜底返回原文的反模式
# ============================================================
class TestNoFallbackToRawText:
    @staticmethod
    def _code_lines(fn) -> str:
        """取函数源码中**真正可执行的语句行**（跳过 docstring 与 # 注释）。

        docstring 里会引用旧写法（"原实现 `else text[:200]`"）做说明，
        直接扫全文会把说明当成回归 —— 守卫必须只看代码。
        """
        import ast
        import textwrap

        src = textwrap.dedent(inspect.getsource(fn))
        tree = ast.parse(src)
        node = tree.body[0]
        drop: set = set()
        for stmt in node.body:
            # 跳过 docstring（第一层或任意层出现的裸字符串表达式）
            if (isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Constant)
                    and isinstance(stmt.value.value, str)):
                for ln in range(stmt.lineno, (stmt.end_lineno or stmt.lineno) + 1):
                    drop.add(ln)
        out = []
        for i, ln in enumerate(src.split("\n"), 1):
            if i in drop:
                continue
            if ln.strip().startswith("#"):
                continue
            out.append(ln)
        return "\n".join(out)

    def test_ssrf_extractor_has_no_else_text_fallback(self):
        code = self._code_lines(SSRFEngine._extract_cloud_metadata)
        assert "else text[" not in code, (
            "`_extract_cloud_metadata` 又出现 `else text[:N]` 兜底 ⇒ 恒真")

    def test_nosql_extractor_has_no_fallback_return(self):
        code = self._code_lines(NoSQLEngine._extract_nosql_error)
        assert "return text[" not in code, (
            "`_extract_nosql_error` 仍在未命中时返回原文 ⇒ 恒真")

# ============================================================
# R6：「反射即命中」恒真判据（2026-11-08 70 条报告取证）
# ============================================================
# 事故：一次真实扫描产出 70 条 findings，其中 Spring4Shell 16 条 +
# prototype_pollution 8 条（34%）**全部不可复现**。根因不是签名表写错，
# 而是判据方向反了 —— 签名表里的 class.module / __proto__ / fastjson
# **本来就是 payload 的字面组成部分**，只要目标把 query 反射进页面
# （form action 天然包含），判据就 100% 成立：
#
#     证明的只是「我把 payload 发出去并且看到了它」，不是「服务端解析了它」。
#
# 这类误报比漏报更毒：稳定复现、每次扫描都报、换一个参数就多一条。
# 修法见 engines/base.py 的 is_likely_reflection / find_signature_outside_payload：
#   ① 响应不能是 payload 回声（含 percent-encoded 形态）；
#   ② 命中的那一次出现必须在反射区间之外。
# 下面两向都钉：纯反射必须不报，真报错仍必须报（否则修成漏报）。
class TestReflectionIsNotErrorEvidence:
    """R6-a：反射辅助函数本身的语义。"""

    @pytest.mark.parametrize("payload,body", [
        # 原文反射
        ("class.module.classLoader.x=vlc", '<form action="/x?class.module.classLoader.x=vlc">'),
        # percent-encoded 反射（目标把 query 拼进 action 时是编码后的文本）
        ("class.module.classLoader=x",
         '<form action="/x?class.module.classLoader%3Dx">'),
        # 片段式反射（>=2 个长片段）
        ("a=1;__proto__[polluted]=vlcpp",
         "<p>a=1</p><p>__proto__[polluted]=vlcpp</p>"),
    ])
    def test_reflection_is_detected(self, payload, body):
        from vulnclaw.engines.base import is_likely_reflection
        assert is_likely_reflection(body, payload) is True

    def test_signature_inside_payload_is_never_evidence(self):
        """签名是 payload 的组成部分 ⇒ 只要反射就命中，一律不算证据。"""
        from vulnclaw.engines.base import find_signature_outside_payload
        payload = "class.module.classLoader.resources.context.parent.pipeline.first.pattern=vlc"
        body = '<form action="/x?' + payload + '">'
        assert find_signature_outside_payload(body, ["class.module"], payload) == ""

    def test_signature_outside_reflection_span_is_evidence(self):
        """同一签名出现在反射区间之外 ⇒ 是服务端自己的输出，算证据。"""
        from vulnclaw.engines.base import find_signature_outside_payload
        payload = "class.module.classLoader.x=vlc"
        body = '<form action="/x?' + payload + '"><pre>class.module</pre>'
        assert find_signature_outside_payload(body, ["class.module"], payload) == "class.module"

    def test_signature_not_in_payload_still_evidence(self):
        """签名与 payload 无关（真正的报错文案）⇒ 永远算证据。"""
        from vulnclaw.engines.base import find_signature_outside_payload
        body = "<h1>RequestRejectedException</h1>"
        got = find_signature_outside_payload(body, ["requestrejectedexception"], "class.module.x=1")
        assert got == "requestrejectedexception"


@pytest.mark.asyncio
class TestReflectionOnlyTargetsDoNotReport:
    """R6-b：端到端 —— 只会原样回显 query 的靶场不得被报成 0day。"""

    @pytest_asyncio.fixture
    async def echo_lab(self):
        """靶场：把整个 query string 原样打进 form action，永不解析成报错。"""
        from aiohttp import web
        from aiohttp.test_utils import TestServer

        app = web.Application()

        async def echo(request):
            qs = request.query_string
            return web.Response(
                text=f'<html><form action="/echo?{qs}"><input name="x"></form></html>',
                content_type="text/html",
            )

        app.router.add_route("*", "/echo", echo)
        server = TestServer(app)
        await server.start_server(host="127.0.0.1", port=None)
        try:
            yield f"http://127.0.0.1:{server.port}"
        finally:
            await server.close()

    @pytest_asyncio.fixture
    async def sess(self):
        from aiohttp import ClientSession, ClientTimeout
        async with ClientSession(timeout=ClientTimeout(total=30)) as s:
            yield s

    async def test_spring4shell_no_fp_on_echo_only(self, echo_lab, sess):
        from vulnclaw.engines.framework_zero_day_engines import Spring4ShellEngine
        eng = Spring4ShellEngine()
        normal = (200, '<html><form action="/echo"></form></html>', {})
        res = await eng.check(f"{echo_lab}/echo?id=1", "id", normal, "id=1", sess)
        assert not res, (
            "纯反射被打成 Spring4Shell ⇒ 回到 70 条报告里 16 条不可复现误报的形态: %r" % (res,))

    async def test_struts2_ognl_no_fp_on_echo_only(self, echo_lab, sess, monkeypatch):
        import vulnclaw.engines.framework_zero_day_engines as mod

        async def _no_oob(**_k):
            return None
        monkeypatch.setattr(mod, "_run_oob_scan", _no_oob)
        eng = mod.Struts2OGNLEngine()
        normal = (200, '<html><form action="/echo"></form></html>', {})
        res = await eng.check(f"{echo_lab}/echo?id=1", "id", normal, "id=1", sess)
        assert not res, "纯反射被打成 Struts2 OGNL 报错 ⇒ 同一恒真判据族: %r" % (res,)

    async def test_fastjson_no_fp_on_echo_only(self, echo_lab, sess):
        from vulnclaw.engines.framework_zero_day_engines import (
            FastjsonDeserializationEngine,
        )
        eng = FastjsonDeserializationEngine()
        normal = (200, '<html><form action="/echo"></form></html>', {})
        res = await eng.check(f"{echo_lab}/echo?data=1", "data", normal, "data=1", sess)
        assert not res, "payload 自带的 @type/autotype 被当成 fastjson 报错: %r" % (res,)

    async def test_prototype_pollution_no_fp_on_echo_only(self, echo_lab, sess):
        from vulnclaw.engines.web_advanced_engines import PrototypePollutionEngine
        eng = PrototypePollutionEngine()
        normal = (200, '<html><form action="/echo"></form></html>', {})
        res = await eng.check(f"{echo_lab}/echo?q=1", "q", normal, "q=1", sess)
        assert not res, (
            "payload 模板里的 __proto__ 被反射后当成污染成立: %r" % (res,))
