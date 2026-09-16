# -*- coding: utf-8 -*-
"""存储型漏洞追踪引擎（stored_tracker）测试（2026-09-17）。

定位
----
项目原有的存储型能力只有 `state_chain._detect_second_order` 雏形
（依赖调用方传 endpoints、只做"标记回显"）。本轮新增
`engines/stored_tracker.py` 补完整闭环。本测试用 **monkeypatch 桩掉 HTTP 层**
（从注入请求里反解随机 marker 再构造响应，与 `test_engines_offline_oracle.py` 同一套路），
零网络、可重复。

本测试钉死的关键判据
--------------------
1. **标签原样出现** → 存储型 XSS（未转义）；
2. **已 HTML 编码**（`&lt;i&gt;`）→ **必须不报**（这是相对"见到标记就报"最关键的防误报线）；
3. **裸标记回显**（无标签、无报错）→ **必须不报**（纯文本不构成可执行上下文）；
4. 数据库报错须与标记**同窗**出现 → 才判二阶 SQL 注入；
5. 消费端点 4xx/5xx → 不算证据；
6. 注入页自身路径被排除（那是反射，不是存储）；
7. fail-open：HTTP 层异常 → 返回 None，绝不抛。
"""
import re
import urllib.parse

import pytest

from vulnclaw.engines.stored_tracker import StoredPayloadTrackerEngine

_ENGINE_NAME = "stored_tracker"


def _mk_fake_http(consumer_body_tmpl="{token}", consumer_status=200, inject_status=200,
                  raise_on=None):
    """构造假 async_get：从注入请求里反解 marker，再按模板回消费端点的响应。

    Args:
        consumer_body_tmpl: 消费端点响应体模板，`{token}` 会被替换成真实 marker。
        raise_on: 命中该子串的 URL 抛异常（测 fail-open）。
    """
    state = {"token": ""}

    async def _fake(url, session=None, timeout=10, no_retry=False, **kwargs):
        if raise_on and raise_on in str(url):
            raise RuntimeError("network boom")
        params = urllib.parse.parse_qs(urllib.parse.urlparse(str(url)).query)
        for values in params.values():
            for v in values:
                m = re.search(r"<i>(vstored[0-9a-f]+)</i>", v)
                if m:
                    state["token"] = m.group(1)
                    return (inject_status, "<html>ok</html>", {})
        return (consumer_status, consumer_body_tmpl.format(token=state["token"]), {})

    return _fake


def _patch(monkeypatch, **kw):
    monkeypatch.setattr(
        "vulnclaw.engines.stored_tracker.async_get", _mk_fake_http(**kw)
    )


async def _run_check(engine, endpoints, url="http://t/guestbook", param="name"):
    return await engine.check(
        url, param, (200, "<form/>", {}), f"{param}=a", None, endpoints=endpoints
    )


class TestStoredTrackerEngine:
    """引擎判据与误报防线。"""

    def test_engine_name_is_registered(self):
        """GAP 门禁：新引擎名必须在测试中被提及（audit 只扫 tests/test_*.py）。

        同时验证它真的进了 `engines/__init__.py` 的注册链路 —— 否则
        `core/cost_model` 会走兜底画像、`get_engine_class` 也取不到。
        """
        from vulnclaw.engines import ENGINE_REGISTRY

        assert _ENGINE_NAME in ENGINE_REGISTRY, (
            "stored_tracker 必须注册进 engines/__init__.py（import + __all__）"
        )

    @pytest.mark.asyncio
    async def test_stored_xss_detected_when_tag_unescaped(self, monkeypatch):
        """消费端点原样输出 <i>token</i> → 存储型 XSS。"""
        _patch(monkeypatch, consumer_body_tmpl="<div>留言: <i>{token}</i></div>")
        eng = StoredPayloadTrackerEngine()
        f = await _run_check(eng, ["http://t/list"])
        assert f is not None
        assert f["type"].startswith("存储型XSS")
        assert f["severity"] == "High"
        assert f["url"] == "http://t/list"
        assert f["parameter"] == "name"
        assert "未转义" in f["evidence"] or "原样" in f["evidence"]

    @pytest.mark.asyncio
    async def test_html_escaped_output_is_not_reported(self, monkeypatch):
        """**核心防误报**：目标把 <i> 编码成 &lt;i&gt; → 不得报（这是安全情形）。"""
        _patch(monkeypatch, consumer_body_tmpl="<div>留言: &lt;i&gt;{token}&lt;/i&gt;</div>")
        eng = StoredPayloadTrackerEngine()
        assert await _run_check(eng, ["http://t/list"]) is None

    @pytest.mark.asyncio
    async def test_bare_marker_without_tags_is_not_reported(self, monkeypatch):
        """**核心防误报**：只回显裸标记（无标签、无报错）→ 不报。

        纯文本回显不构成可执行上下文；"见到标记就报"正是存储型检测最大的误报源。
        """
        _patch(monkeypatch, consumer_body_tmpl="<div>搜索关键词: {token}</div>")
        eng = StoredPayloadTrackerEngine()
        assert await _run_check(eng, ["http://t/search"]) is None

    @pytest.mark.asyncio
    async def test_second_order_sqli_when_error_adjacent_to_marker(self, monkeypatch):
        """标记与数据库报错特征同窗 → 二阶 SQL 注入。"""
        _patch(
            monkeypatch,
            consumer_body_tmpl=(
                "<pre>SELECT * FROM t WHERE k='{token}'"
                " You have an error in your SQL syntax; check the manual</pre>"
            ),
        )
        eng = StoredPayloadTrackerEngine()
        f = await _run_check(eng, ["http://t/report"])
        assert f is not None
        assert f["type"].startswith("二阶SQL注入")
        assert f["severity"] == "High"

    @pytest.mark.asyncio
    async def test_unrelated_sql_error_far_from_marker_not_reported(self, monkeypatch):
        """**防误报**：页面既有报错但离标记很远 → 不报（不能算成我们的输入触发）。"""
        far = "x" * 1200
        _patch(
            monkeypatch,
            consumer_body_tmpl=(
                "You have an error in your SQL syntax" + far + "{token}"
            ),
        )
        eng = StoredPayloadTrackerEngine()
        assert await _run_check(eng, ["http://t/report"]) is None

    @pytest.mark.asyncio
    async def test_consumer_4xx_is_not_evidence(self, monkeypatch):
        """消费端点 4xx/5xx 不算消费证据（与 state_chain 口径一致）。"""
        _patch(monkeypatch, consumer_body_tmpl="<i>{token}</i>", consumer_status=403)
        eng = StoredPayloadTrackerEngine()
        assert await _run_check(eng, ["http://t/admin"]) is None

    @pytest.mark.asyncio
    async def test_injection_page_itself_is_skipped(self, monkeypatch):
        """只回读注入页自身 → 那是反射型（别的引擎负责），本引擎不报。"""
        _patch(monkeypatch, consumer_body_tmpl="<i>{token}</i>")
        eng = StoredPayloadTrackerEngine()
        # endpoints 只有与注入 URL 同路径的地址 → 候选为空 → 不报
        assert await _run_check(
            eng, ["http://t/guestbook"], url="http://t/guestbook"
        ) is None

    @pytest.mark.asyncio
    async def test_max_consumers_limits_readback(self, monkeypatch):
        """消费端点回读数量受上限约束（防请求量爆炸）。"""
        calls = {"n": 0}
        inner = _mk_fake_http(consumer_body_tmpl="no marker here")

        async def _counting(url, session=None, timeout=10, no_retry=False, **kwargs):
            calls["n"] += 1
            return await inner(url, session=session, timeout=timeout, no_retry=no_retry, **kwargs)

        monkeypatch.setattr("vulnclaw.engines.stored_tracker.async_get", _counting)
        eng = StoredPayloadTrackerEngine()
        eps = [f"http://t/p{i}" for i in range(20)]
        await _run_check(eng, eps)
        # 1 次注入 + 最多 6 次回读
        assert calls["n"] <= 1 + 6, f"回读次数未受限: {calls['n']}"

    @pytest.mark.asyncio
    async def test_fail_open_on_inject_exception(self, monkeypatch):
        """注入阶段异常 → 返回 None，不抛（fail-open）。"""
        _patch(monkeypatch, raise_on="guestbook")
        eng = StoredPayloadTrackerEngine()
        assert await _run_check(eng, ["http://t/list"]) is None

    @pytest.mark.asyncio
    async def test_fail_open_on_readback_exception(self, monkeypatch):
        """回读阶段异常 → 不抛，继续/返回 None。"""
        _patch(monkeypatch, raise_on="/list")
        eng = StoredPayloadTrackerEngine()
        assert await _run_check(eng, ["http://t/list"]) is None

    @pytest.mark.asyncio
    async def test_scan_returns_empty_list(self):
        """scan 路径显式返回 []（本引擎核心在参数级 check）。"""
        eng = StoredPayloadTrackerEngine()
        assert await eng.scan("http://t/", None) == []

    @pytest.mark.asyncio
    async def test_empty_param_or_url_returns_none(self):
        eng = StoredPayloadTrackerEngine()
        assert await eng.check("", "p", (200, "", {}), "p=1", None) is None
        assert await eng.check("http://t/", "", (200, "", {}), "", None) is None
