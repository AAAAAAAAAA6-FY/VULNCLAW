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
