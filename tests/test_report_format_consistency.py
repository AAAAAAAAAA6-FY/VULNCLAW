# -*- coding: utf-8 -*-
"""跨格式报告口径一致性守卫（2026-10-04）。

.txt 降级报告原先用 vulnerabilities 的**原始**列表，而 HTML/Markdown/SARIF
全仓 7 处都走 normalize_vulns()（按 url+type+parameter 去重）。
=> 多引擎重复报出同一 finding 时两���格式给出不同的"漏洞总数"。
"""

import re

from vulnclaw.core.report_generator import (
    normalize_vulns,
    render_html,
)

DUPES = [
    {"type": "SQLi", "severity": "High", "url": "http://t/a",
     "parameter": "id", "evidence": "HTTP/1.1 200 OK"},
    {"type": "SQLi", "severity": "high", "url": "http://t/a",
     "parameter": "id", "evidence": "HTTP/1.1 200 OK"},
    {"type": "SQLi", "severity": "HIGH", "url": "http://t/a",
     "parameter": "id", "evidence": "HTTP/1.1 200 OK"},
]


def _txt(tmp_path, monkeypatch, vulns):
    from vulnclaw.core import report_generator as rg
    monkeypatch.setattr(
        rg, "render_html",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    html = tmp_path / "r.html"
    rg.generate_html_report({"target": "t", "vulnerabilities": vulns},
                            html_file=str(html), detail="full")
    f = html.with_suffix(".txt")
    return f.read_text(encoding="utf-8") if f.exists() else ""


class TestTxtMatchesOtherFormats:
    def test_fixture_actually_dedupes(self):
        assert len(DUPES) == 3 and len(normalize_vulns(DUPES)) == 1

    def test_total_is_deduped(self, tmp_path, monkeypatch):
        body = _txt(tmp_path, monkeypatch, DUPES)
        m = re.search(r"漏洞总数:\s*(\d+)", body)
        assert m, body[:200]
        assert int(m.group(1)) == 1, f"报了 {m.group(1)} 条（原始值），应去重为 1"

    def test_detail_has_no_duplicates(self, tmp_path, monkeypatch):
        body = _txt(tmp_path, monkeypatch, DUPES)
        entries = [x for x in body.splitlines() if x.startswith("- [")]
        assert len(entries) == 1, f"明细应只有 1 条，实际 {len(entries)}"

    def test_txt_and_html_agree(self, tmp_path, monkeypatch):
        body = _txt(tmp_path, monkeypatch, DUPES)
        txt_n = int(re.search(r"漏洞总数:\s*(\d+)", body).group(1))
        html = render_html({"target": "t", "vulnerabilities": DUPES},
                           detail="full")
        card = re.search(r'<div class="number">(\d+)</div>漏洞总数', html)
        assert card, "HTML 未找到漏洞总数卡片"
        assert int(card.group(1)) == txt_n, f"HTML({card.group(1)}) vs TXT({txt_n})"

    def test_distinct_findings_all_kept(self, tmp_path, monkeypatch):
        vulns = DUPES + [
            {"type": "XSS", "severity": "Low", "url": "http://t/b",
             "parameter": "q", "evidence": "e"},
            {"type": "SQLi", "severity": "High", "url": "http://t/c",
             "parameter": "id", "evidence": "e"},
        ]
        body = _txt(tmp_path, monkeypatch, vulns)
        entries = [x for x in body.splitlines() if x.startswith("- [")]
        assert len(entries) == 3, f"应 3 条，实际 {len(entries)}"
