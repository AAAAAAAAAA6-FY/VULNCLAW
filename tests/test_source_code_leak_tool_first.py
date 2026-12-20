# -*- coding: utf-8 -*-
"""tests/test_source_code_leak_tool_first.py —— 模式C（只追加不替代）的首个引擎接线守卫。

2026-11-20：source_code_leak 接 nuclei 的 6 个精确模板 id（切片 http/exposures）。
守四件事：
  ① 同一 URL 上工具与自研都命中 ⇒ **只落一条**，且档位保持引擎的 High（模板 medium/low/info 不许拉低）；
  ② **工具跑过且没命中 ⇒ 自研照旧报**（模式C 与模式A 的分界线；.git/HEAD 本来就没有模板）；
  ③ 切片没覆盖（例如只登记了 CVE 线）⇒ 工具结论一律不采纳（防假覆盖）；
  ④ 模板档位留痕（tool_severity，已归一为大写），报告能区分"模板档位"与"事实强度"。
"""
import asyncio

import pytest

from vulnclaw.core import tool_hit_index as ix
from vulnclaw.engines import leak_logic_engines as m

T = "http://h:8080"
EXP = ("http/exposures",)


@pytest.fixture(autouse=True)
def _clean():
    ix.reset()
    yield
    ix.reset()


def _mock(monkeypatch, mapping):
    async def _fake(url, *a, **k):
        return mapping.get(url, (404, "", {}))
    monkeypatch.setattr(m, "async_get", _fake)


def _scan():
    return asyncio.run(m.SourceCodeLeakEngine().scan(T, None))


def _seed(hits, slices=EXP):
    ix.record_hits("nuclei", T, hits, slices=slices)


def test_same_url_is_one_finding_with_endorsement(monkeypatch):
    _seed([{"template": "git-config", "severity": "medium",
            "matched": T + "/.git/config", "url": T + "/.git/config"}])
    _mock(monkeypatch, {T + "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n", {})})
    rows = [f for f in _scan() if f["url"].endswith("/.git/config")]
    assert len(rows) == 1, rows                    # 同一 URL 不许重复报
    assert rows[0]["severity"] == "High"           # 模板 medium 不许把档位拉低
    assert rows[0]["judged_by"] == "tool:nuclei"
    assert rows[0]["template_id"] == "git-config"
    assert rows[0]["tool_severity"] == "Medium"


def test_tool_clean_does_not_silence_builtin(monkeypatch):
    """反向断言：工具跑过且 0 命中，自研仍要报（.git/HEAD 全库无模板）。"""
    _seed([])
    _mock(monkeypatch, {T + "/.git/HEAD": (200, "ref: refs/heads/main\n", {})})
    rows = [f for f in _scan() if f["url"].endswith("/.git/HEAD")]
    assert len(rows) == 1, rows
    assert rows[0]["type"] == "源码/版本控制泄露(.git/HEAD)"
    assert not str(rows[0].get("judged_by") or "").startswith("tool:")


def test_uncovered_slice_means_tool_not_adopted(monkeypatch):
    """切片没覆盖 ⇒ 工具结论不采纳（否则就是假覆盖：看起来接了，其实没证据）。"""
    _seed([{"template": "git-config", "severity": "medium",
            "matched": T + "/.git/config", "url": T + "/.git/config"}],
          slices=("severity:critical,high",))
    _mock(monkeypatch, {T + "/.git/config": (200, "[core]\n", {})})
    rows = [f for f in _scan() if f["url"].endswith("/.git/config")]
    assert len(rows) == 1
    assert not rows[0].get("template_id")           # 工具侧证据未采纳
    assert rows[0]["severity"] == "High"


def test_info_template_keeps_engine_severity(monkeypatch):
    _seed([{"template": "exposed-gitignore", "severity": "info",
            "matched": T + "/.gitignore", "url": T + "/.gitignore"}])
    _mock(monkeypatch, {T + "/.gitignore": (200, "# deps\nnode_modules/\n*.log\n", {})})
    rows = [f for f in _scan() if f["url"].endswith("/.gitignore")]
    assert len(rows) == 1
    assert rows[0]["severity"] == "High"            # 未被 info 拉低
    assert rows[0]["tool_severity"] == "Info"


# ---- R16au(2026-12-20): PHP include 资源文件族（natas6 形态） ----
def test_php_include_resource_direct_fetch(monkeypatch):
    """`include "includes/secret.inc"` 指向不经解释器执行的裸 .inc ⇒ GET 直取即泄露。

    实测 natas6: includes/secret.inc 200/39B 正文 `<? $secret = "..." ?>`，
    旧 PROBE_PATHS 只有 git/svn/.DS_Store/.idea 七条 ⇒ 引擎直跑 0 findings。
    行为级守卫：命中产出 `源码/版本控制泄露(includes/secret.inc)` High + 证据含赋值片段。
    """
    _mock(monkeypatch, {T + "/includes/secret.inc": (200, '<?\n$secret = "FOEIUWGHFEEUHOFUOIU";\n?>\n', {})})
    rows = [f for f in _scan() if f["url"].endswith("/includes/secret.inc")]
    assert len(rows) == 1, rows
    assert rows[0]["type"] == "源码/版本控制泄露(includes/secret.inc)"
    assert rows[0]["severity"] == "High"
    assert "$secret" in rows[0]["evidence"]


def test_php_include_probe_rejects_html_fallback(monkeypatch):
    """防误报三闸：404 / HTML 兜底页（SPA 回落首页）/ 超长正文 都不许报。"""
    html_page = "<html><head><title>home</title></head><body>welcome</body></html>"
    _mock(monkeypatch, {
        T + "/includes/secret.inc": (200, html_page, {}),          # HTML 兜底
        T + "/inc/secret.inc": (404, "", {}),                       # 404
        T + "/config.inc": (200, "<?php\n" + "// pad\n" * 500 + "$a=1;", {}),  # 超长（>2048）
    })
    rows = [f for f in _scan() if f["url"].endswith((".inc", ".inc.php"))]
    assert rows == [], f"HTML 兜底/404/超长正文不得判 include 资源泄露: {rows}"


def test_php_include_probe_list_has_secret_inc():
    """清单契约：R16au 的 8 条 include 族必须在 PROBE_PATHS（防清单回退）。"""
    for p in ("includes/secret.inc", "includes/config.inc", "secret.inc", "config.inc"):
        assert p in m.SourceCodeLeakEngine.PROBE_PATHS, f"PROBE_PATHS 缺 {p}"
