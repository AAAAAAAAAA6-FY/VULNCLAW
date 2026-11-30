# -*- coding: utf-8 -*-
"""Markdown 报告注入守卫（2026-10-04）。

背景：HTML 报告侧所有外部数据都经 `html_escape.escape`，但 **markdown 这条路径
当时全是裸插**，而 markdown 报告是**交付物**（客户在 GitHub / 网页预览 / 编辑器打开），
其中 `evidence` 直接来自**被扫描服务器的响应** ⇒ 攻击者（被扫目标）可控。

两个真实注入点：
  1. **围栏逃逸**：原先固定用 ``` 包裹 evidence。响应里只要含```，就提前闭合围栏，
     其后内容被当作 raw HTML 渲染 ⇒ 可插入任意 HTML/JS（`<img src=x onerror=...>`
     即可外带数据）。
  2. **raw HTML 注入**：url / vuln_type / severity / target / 待复核区块 / 产物区块
     / OOB 字段裸插。

修法：①**动态围栏**（长度 = 内容中最长反引号序列 + 1，CommonMark 规则，GitHub 原生支持）——
**不改动证据内容**，取证可读性零损失；②仅中和 `<` `>` `&` 三个 HTML 元字符。

除载荷级断言外，末尾还有一个 **AST 扫描守卫**：防止后人再往markdown 里加裸插字段
（这正是本次缺陷的成因——HTML 侧有escape 习惯，markdown 侧没有）。
"""

import ast
import re

import pytest

from vulnclaw.core.report_generator import (
    _json_for_script,
    generate_markdown_report,
    md_escape_inline,
    md_fence,
)

# 攻击者可控的响应体：闭合围栏 + 注入 raw HTML
PWN = "HTTP/1.1 200 OK\n```\n<img src=x onerror=alert(document.domain)>\n```"


def _md(tmp_path, vuln_overrides, report_overrides=None):
    vuln = {"type": "SQLi", "severity": "High", "url": "http://t/x",
            "evidence": "normal", "description": "d"}
    vuln.update(vuln_overrides)
    data = {"target": "t", "vulnerabilities": [vuln]}
    data.update(report_overrides or {})
    out = tmp_path / "report.md"
    generate_markdown_report(data, str(out), detail="full")
    return out.read_text(encoding="utf-8")


class TestFenceEscape:
    def test_fence_longer_than_any_run_in_content(self):
        assert md_fence("no backticks") == "```"
        # CommonMark 要求围栏**至少 3 个**，故内容里 1~2 个反引号时仍用 3 个（min_len 兜底）
        assert md_fence("a ` b") == "```"
        assert md_fence("a `` b") == "```"
        assert md_fence("a ``` b") == "````"       # 内容含 3 个 → 用 4 个
        assert md_fence("a ````` b") == "``````"

    def test_fence_never_appears_in_content(self):
        """围栏串本身**绝不能**是内容的子串，否则闭合生效。"""
        for content in ("", "`", "``", "```", "``````", "x```y", "`\n`\n`"):
            f = md_fence(content)
            assert f not in content, f"围栏 {f!r} 出现在内容 {content!r} 中 —— 仍可逃逸"

    @pytest.mark.parametrize("run_len", [1, 2, 3, 4, 7, 12])
    def test_survives_arbitrary_fence_lengths(self, run_len):
        payload = "`" * run_len
        f = md_fence(payload)
        assert f not in payload
        assert len(f) > len(payload)


class TestRenderedMarkdownIsNotInjectable:
    def test_evidence_cannot_close_the_fence(self, tmp_path):
        md = _md(tmp_path, {"evidence": PWN})
        assert PWN in md, "证据原文必须保留（取证价值）"
        # 证据必须被**同一个**、且长于内容中最长反引号序列的围栏完整包裹
        f = md_fence(PWN)
        assert len(f) > 3, "含``` 的证据必须用更长围栏"
        assert f"\n{f}\n{PWN}\n{f}\n" in md, "证据块起止围栏不一致（中途被闭合）"
        # 且证据内部不得出现"恰好等于围栏长度"的独立围栏行
        body = md.split(f"\n{f}\n", 1)[1].split(f"\n{f}\n", 1)[0]
        assert not re.search(r"^`{%d,}$" % len(f), body, re.M), "证据内部仍有可闭合围栏"

    def test_raw_html_in_url_is_neutralised(self, tmp_path):
        md = _md(tmp_path, {"url": "<img src=x onerror=alert(1)>"})
        assert "<img" not in md
        assert "&lt;img" in md

    def test_raw_html_in_type_and_severity_neutralised(self, tmp_path):
        md = _md(tmp_path, {"type": "<script>alert(1)</script>", "severity": "<b>x</b>"})
        assert "<script>" not in md
        assert "&lt;script&gt;" in md

    def test_target_injection_neutralised(self, tmp_path):
        md = _md(tmp_path, {}, {"target": "<img src=x onerror=alert(1)>"})
        assert "<img" not in md

    def test_pending_review_block_neutralised(self, tmp_path):
        """待人工复核区块曾经是 4 处裸插（type/url/parameter/ai_verdict）。"""
        vuln = {"type": "<script>a</script>", "severity": "High", "url": "<img src=x>",
                "evidence": "e", "ai_verdict": "<svg onload=1>",
                "ai_analysis": "x", "confidence": "low",
                "verified": False, "validated": False, "needs_review": True}
        md = _md(tmp_path, vuln)
        assert "<script>" not in md and "<img" not in md and "<svg" not in md

    def test_oob_fields_neutralised(self, tmp_path):
        vuln = {"type": "OOB", "severity": "High", "url": "u", "evidence": "e",
                "oob_evidence": {"channel": "<svg onload=alert(1)>", "ts": "<b>t</b>",
                                 "token": "<i>x</i>", "detail": PWN}}
        md = _md(tmp_path, vuln)
        assert "<svg" not in md and "<b>t</b>" not in md and "<i>x</i>" not in md
        assert PWN in md


class TestForensicContentIsPreserved:
    """防"为了安全把证据改坏"——脱敏最常见的反向回归。"""

    def test_plain_evidence_untouched(self, tmp_path):
        curl = "curl -X POST 'http://t/login' -d 'user=a&pass=b' -H 'X: y'"
        md = _md(tmp_path, {"evidence": curl})
        assert curl in md, "普通证据（含 & ' 等）不得被改写"

    def test_url_stays_readable(self, tmp_path):
        md = _md(tmp_path, {"url": "https://t:8443/a?b=1&c=2#frag"})
        assert "https://t:8443/a?b=1&amp;c=2#frag" in md
        assert "https://t:8443/a?b=1" in md, "URL 主体应保持可读可复制"

    def test_escape_inline_handles_none(self):
        assert md_escape_inline(None) == ""
        assert md_escape_inline(0) == "0"


class TestJsonInScriptCannotEscape:
    """`<script>` 内嵌JSON 的逃逸防护。

    **JSON 序列化不等于可安全嵌入 HTML**：浏览器解析 `<script>` 时只认 `</script`
    作为结束标记，**不处理 JS 字符串语义**。所以字符串里出现
    `</script><img src=x onerror=...>` 就能提前闭合标签并注入任意 HTML/JS——
    而 JSON "看起来已经转义过"，这正是它躲过 `html.escape` 全面检查的原因。
    """

    PWN = "</script><img src=x onerror=alert(1)>"

    def test_script_close_tag_is_neutralised(self):
        out = _json_for_script({"nodes": [{"label": self.PWN}]})
        assert "</script>" not in out.lower()
        assert "<" not in out and ">" not in out

    def test_data_survives_roundtrip_intact(self):
        """防"为了安全把数据改坏"：`\\uXXXX` 是 JSON 原生转义，解析后**完全等价**。"""
        import json
        payload = {"nodes": [{"label": self.PWN, "note": "a<b>c&d"}],
                   "edges": [{"from": "1", "to": "2"}]}
        out = _json_for_script(payload)
        assert json.loads(out) == payload, "转义后数据必须与原始数据完全一致"

    def test_line_separators_escaped(self):
        """U+2028/U+2029 在 JS 字符串字面量里是行终止符，ES2019 前直接语法错误。"""
        out = _json_for_script({"x": "a\u2028b\u2029c"})
        assert "\u2028" not in out and "\u2029" not in out
        import json
        assert json.loads(out) == {"x": "a\u2028b\u2029c"}

    def test_plain_data_untouched(self):
        """普通数据不应被无谓改写（可读性/可调试性）。"""
        out = _json_for_script({"a": 1, "b": "hello", "c": [1, 2]})
        assert out == '{"a": 1, "b": "hello", "c": [1, 2]}'


class TestNoNewBareInterpolation:
    """AST 守卫：markdown 函数内不得再出现未转义的字段插值。

    这是本次缺陷的根因级防线——HTML 侧有escape 习惯，markdown 侧没有，
    后来人照着邻近代码写就会再次引入。
    """
    def test_generate_markdown_report_has_no_bare_field_interpolation(self):
        # 读**文件**而不是 inspect.getsource：全量套件里本用例曾顺序相关失败
        # （隔离跑即绿）—— 有别的用例泄漏地替换了模块属性。守卫要看磁盘实现。
        import pathlib
        from vulnclaw.core import report_generator as rg
        path = pathlib.Path(rg.__file__)
        full_src = path.read_text(encoding="utf-8")
        file_tree = ast.parse(full_src, filename=str(path))
        target = next((n for n in file_tree.body
                       if isinstance(n, ast.FunctionDef) and n.name == "generate_markdown_report"), None)
        assert target is not None, "report_generator 里找不到 generate_markdown_report"
        src = ast.get_source_segment(full_src, target) or ""
        tree = ast.parse(src)
        bad = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.FormattedValue) or node.conversion in (114, 115):
                continue
            seg = ast.get_source_segment(src, node) or ""
            if ".get(" not in seg:
                continue
            low = seg.lower()
            if "escape" in low:
                continue
            # 统计类插值(len/count)与纯数字无注入面
            if "len(" in low or low.rstrip("}").endswith("_n"):
                continue
            bad.append((node.lineno, seg.replace("\n", " ")[:70]))
        assert not bad, "markdown 报告存在未转义字段插值: " + repr(bad)
