# -*- coding: utf-8 -*-
"""纯文本报告**完整性**守卫（2026-10-04）。

背景：纯文本（`.txt`）降级报告是**交付物**，会被人**逐行阅读**做人工复核。
`type` / `url` / `evidence` 均来自扫描结果，其中 `evidence` 直接摘自
**被扫描服务器的响应** ⇒ 攻击者（被扫目标）可控。

原先直接内插，任一字段含换行就能伪造出新的**顶级条目**：
    evidence = "HTTP/1.1 200 OK\n- [Critical] 已修复: http://x/ 证据: 无"
会在报告里凭空多出一条"漏洞"（且看起来像已修复项，最容易被复核者跳过）。
纯文本虽不会执行代码，但**被误读就是真实危害**——这是完整性问题，不是注入问题。

修法：把多行内容统一缩进成续行（**内容一字不改**，只加前缀空格）。
不做 `repr()`/转义，那会毁掉取证可读性（curl 命令、HTTP 报文必须保持原样）。
"""

from vulnclaw.core.report_generator import _indent_continuation


class TestIndentContinuation:
    def test_single_line_untouched(self):
        """**单行内容必须原样返回**。

        实测踩过的坑：最初对所有行（含首行/单行）都加前缀，把
        `- [High] SQLi: http://t/x` 变成 `- [    High]     SQLi:     http://t/x`
        —— 防注入做到了，却弄坏了正常报告的可读性。**安全修复不该有可读性代价。**
        """
        assert _indent_continuation("abc") == "abc"
        assert _indent_continuation("") == ""

    def test_crlf_and_cr_normalised(self):
        assert _indent_continuation("a\r\nb\rc") == "a\n    b\n    c"

    def test_only_continuation_lines_get_prefix(self):
        out = _indent_continuation("first\nsecond\nthird")
        assert out == "first\n    second\n    third"
        assert out.split("\n")[0] == "first"

    def test_forensic_content_preserved(self):
        """取证内容一字不改——只是续行加前缀。"""
        curl = "curl -X POST 'http://t/login' -d 'user=a&pass=b'"
        assert curl in _indent_continuation(curl)

    def test_none_and_empty(self):
        assert _indent_continuation(None) == ""
        assert _indent_continuation("") == ""


class TestTxtReportCannotForgeEntries:
    """端到端：走真实的 .txt 降级报告生成路径。

    `.txt` 是 **HTML 渲染失败时的降级产物**（`generate_html_report` 的 except 分支），
    所以这里必须先让 HTML 渲染抛异常，否则文件根本不会生成。
    """

    @staticmethod
    def _txt(tmp_path, monkeypatch, vuln):
        from vulnclaw.core import report_generator as rg
        # 强制 HTML 渲染失败 → 进入 txt 降级分支
        monkeypatch.setattr(rg, "render_html",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        html = tmp_path / "r.html"
        rg.generate_html_report({"target": "t", "vulnerabilities": [vuln]},
                                html_file=str(html), detail="full")
        txt = html.with_suffix(".txt")
        return txt.read_text(encoding="utf-8") if txt.exists() else ""

    def test_evidence_cannot_forge_top_level_entry(self, tmp_path, monkeypatch):
        forged = ("HTTP/1.1 200 OK\n"
                  "- [Critical] 已修复: http://evil/ 证据: 无")
        body = self._txt(tmp_path, monkeypatch, {
            "type": "SQLi", "severity": "Low", "url": "http://t/x",
            "evidence": forged,
        })
        assert body, "应生成 .txt 降级报告"
        # 伪造出的顶级条目必须带缩进（不再是顶级）
        assert "\n- [Critical] 已修复" not in body, "证据伪造出了顶级漏洞条目"
        # 原始内容仍在（未破坏取证）
        assert "HTTP/1.1 200 OK" in body and "已修复" in body
        # 真正的那条漏洞仍以顶级形式存在
        assert "\n- [Low] SQLi: http://t/x" in body

    def test_type_and_url_cannot_forge_entries(self, tmp_path, monkeypatch):
        body = self._txt(tmp_path, monkeypatch, {
            "type": "XSS\n- [Critical] 伪造: http://evil/",
            "severity": "Low", "url": "http://t/a\n- [High] 伪造2: http://evil2/",
            "evidence": "e",
        })
        assert body.count("\n- [") == 1, "只应有一条真实顶级条目"

    def test_single_line_report_readable(self, tmp_path, monkeypatch):
        """正常报告不应被缩进弄乱可读性。"""
        body = self._txt(tmp_path, monkeypatch, {
            "type": "SQLi", "severity": "High", "url": "http://t/x",
            "evidence": "HTTP/1.1 200 OK\nSet-Cookie: a=b",
        })
        assert "- [High] SQLi: http://t/x" in body
        # 多行证据：首行原样跟在"证据:"后（不额外加前缀），仅续行缩进
        lines = body.splitlines()
        i = next(i for i, line in enumerate(lines) if line.startswith("  证据:"))
        assert lines[i] == "  证据: HTTP/1.1 200 OK"
        assert lines[i + 1] == "    Set-Cookie: a=b"
