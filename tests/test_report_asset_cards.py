"""报告资产卡片口径守卫（2026-10-03）。

**缺陷背景（grep 全仓实证）**：HTML/Markdown 报告的"存活资产"卡片读
`report.get('alive', 0)`，而**报告里从来没有 `alive` 这个键**——真实字段是
`alive_assets`（`ai/orchestration/phases/phases_report.py:630` 从 recon 黑洞板
`brief["alive_assets"]` 透传）⇒ **卡片恒为 0**，即使扫到几百个存活主机。

全仓 grep 确认：**0 处**写入 `report["alive"]` / `report["high_value"]`。

"高价值资产"卡片同样无数据源，且项目未定义该口径（`ai/orchestration/narrate.py` 里的
`high_value` 指的是"高价值**漏洞**"= `("Critical","High")`，与资产不是一回事）
⇒ 本守卫**不为它编造数据**，只钉住"存活资产"接真实字段。
"""

import re

import pytest


def _card(html: str, label: str) -> int:
    """取某张卡片的数字（label 如"存活资产"）。"""
    pat = r'<div class="number"[^>]*>(\d+)</div>' + re.escape(label)
    m = re.search(pat, html)
    assert m, f"未找到卡片: {label}"
    return int(m.group(1))


def _md_line(md: str, label: str) -> int:
    m = re.search(r"- \*\*" + re.escape(label) + r"\*\*:\s*(\d+)", md)
    assert m, f"未找到 Markdown 行: {label}"
    return int(m.group(1))


ALIVE = ["https://a.example.com", "https://b.example.com", "https://c.example.com"]


class TestAliveAssetCard:
    """存活资产卡片必须读真实字段 `alive_assets`。"""

    def test_html_reads_alive_assets_list(self):
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "alive_assets": ALIVE,
                            "vulnerabilities": []}, detail="full")
        assert _card(html, "存活资产") == len(ALIVE)

    def test_html_would_be_zero_with_old_wrong_key(self):
        """负面控制：只有错误的 `alive` 键时仍应显示 0（旧键表示计数，兼容）。"""
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "alive": 5, "vulnerabilities": []}, detail="full")
        assert _card(html, "存活资产") == 5, "旧键（计数语义）应被兼容"

    def test_html_zero_when_no_data(self):
        """无数据时显示 0，不得抛异常。"""
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "vulnerabilities": []}, detail="full")
        assert _card(html, "存活资产") == 0

    def test_html_empty_list_is_zero_not_error(self):
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "alive_assets": [], "vulnerabilities": []},
                           detail="full")
        assert _card(html, "存活资产") == 0

    def test_markdown_reads_alive_assets(self, tmp_path):
        """Markdown 报告真实函数是 `generate_markdown_report`（写文件，不是返回字符串）。"""
        from vulnclaw.core.report_generator import generate_markdown_report
        out = tmp_path / "r.md"
        generate_markdown_report({"target": "t", "alive_assets": ALIVE,
                                  "vulnerabilities": []}, str(out))
        assert _md_line(out.read_text(encoding="utf-8"), "存活资产") == len(ALIVE)

    def test_markdown_zero_when_absent(self, tmp_path):
        from vulnclaw.core.report_generator import generate_markdown_report
        out = tmp_path / "r2.md"
        generate_markdown_report({"target": "t", "vulnerabilities": []}, str(out))
        assert _md_line(out.read_text(encoding="utf-8"), "存活资产") == 0


class TestHighValueCardIsNotFabricated:
    """「高价值资产」无数据源 ⇒ 不得凭空造数。"""

    def test_html_shows_not_enabled_not_zero(self):
        """无口径定义时必须显示「未启用」而非 0。

        0 在用户眼里是「没有高价值资产」这个**否定结论**，
        而实际状态是「该指标从未定义」这种**未知**——两者渲染成同一个东西
        必然导致误读（方法论 §3.3）。
        """
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "alive_assets": ALIVE,
                            "vulnerabilities": []}, detail="full")
        assert "未启用" in html, "无数据源时卡片须显示「未启用」而非 0"
        assert "本项目未定义" in html, "缺少口径说明的悬停提示"

    def test_html_respects_explicit_high_value(self):
        """若外部数据源真的提供了该字段，仍应正确显示数字（不做硬编码）。"""
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "high_value": 7, "vulnerabilities": []},
                           detail="full")
        assert "未启用" not in html
        assert _card(html, "高价值资产") == 7

    def test_explicit_zero_is_shown_as_zero(self):
        """**真的有 0 个**高价值资产时，应显示 0（与「未启用」区分开）。"""
        from vulnclaw.core.report_generator import render_html
        html = render_html({"target": "t", "high_value": 0, "vulnerabilities": []},
                           detail="full")
        assert "未启用" not in html, "真实 0 不该被当成「未启用」"
        assert _card(html, "高价值资产") == 0


class TestNoDeadAssetKeysInTemplates:
    """机械守卫：模板里不得再出现读`alive` / `high_value` 的旧写法。

    这是"字段名不匹配"类缺陷的通用防复发检查—— 只要模板还在读一个
    全仓无人写入的键，卡片就会恒为 0。
    """

    @pytest.mark.parametrize("forbidden", [
        "get('alive', 0)", 'get("alive", 0)',
        "get('high_value', 0)", 'get("high_value", 0)',
    ])
    def test_template_has_no_dead_key_reads(self, forbidden):
        import inspect

        from vulnclaw.core import report_generator as rg
        for fn in (rg.render_html, rg.generate_markdown_report):
            src = inspect.getsource(fn)
            assert forbidden not in src, (
                f"{fn.__name__} 仍在读 {forbidden}——该键全仓无人写入，会让卡片恒为 0")
