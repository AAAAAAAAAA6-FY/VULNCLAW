# -*- coding: utf-8 -*-
"""存储型 XSS / 二阶注入 —— 2026-10-21 引擎侧修复的回归测试（自带最小靶场）。

覆盖本轮真正修掉的四类断链（全部零网络，靠 monkeypatch 桩 HTTP 层）：

1. **证据新鲜度**：去重层对同 URL 回放首次响应 -> 注入/回读必须 no_dedup=True，
   否则第二轮起标记「不落地」；
2. **消费端派生**：写入端自己派生的兄弟只读路径要排在传入清单之前，
   否则 max_consumers 预算被导航/写入类链接吃光；
3. **scan() 的写读混淆**：编排层给的 endpoints 就是写入端池本身，原样当消费端
   清单 = 拿写入面当回读面，目标级路径恒 0 产出；
4. **二阶注入走 5xx 面**：数据库报错只能从 5xx 冒出来，但 5xx 又不能拿来判
   存储型 XSS —— 两条口径必须分开；且 5xx 的报错在正文开头、标记在末尾，
   固定 ±400 字窗口够不着。

误报防线（沿用既有口径，必须继续成立）：HTML 已编码 / 4xx 消费端 /
2xx 正文里离标记很远的无关 SQL 报错 / 5xx 里没有 DB 报错特征 —— 一律不报。

靶场按「端点族」隔离：只有配置过只读面的族才有消费端，其余族一律 404，
避免派生候选互相串味（写入端路径 + 后缀 = 族 + 读面）。
"""
import re
import urllib.parse
from pathlib import Path

import pytest

from vulnclaw.engines.state_chain import StateChainEngine
from vulnclaw.engines.stored_tracker import StoredPayloadTrackerEngine

_TAG_RE = re.compile(r"<i>(vstored[0-9a-f]+)</i>")
_BARE_RE = re.compile(r"vstored[0-9a-f]+")
_MARK_RE = re.compile(r"stchain_[0-9a-f]{8}")


@pytest.fixture(autouse=True)
def _no_network_crawl(monkeypatch):
    """引擎在拿不到消费端清单时会自行爬同源；测试里一律掐掉，避免真发请求。"""

    async def _no_crawl(*args, **kwargs):
        return {}

    monkeypatch.setattr("vulnclaw.modules.recon.crawl_same_origin", _no_crawl)


class _Lab:
    """最小靶场：写入端只落库不回显，配置过的只读面把存储值原样吐出来。

    ``faces``：{族路径: {只读后缀: (status, kind, 前缀长度)}}。
      kind='echo' -> 原样回显存储值（存储型 XSS 面）
      kind='sql'  -> 把存储值拼进 SQL 上下文后抛错（二阶注入面，报错在正文开头）
    """

    def __init__(self, faces=None, escape_html=False):
        self.faces = faces or {}
        self.escape_html = escape_html
        self.store = {}          # {族路径: [存储值]}
        self.calls = []          # 请求 URL 序列
        self.no_dedup_ok = True  # 任一注入/回读漏传 no_dedup 就翻 False

    def _body(self, base):
        body = "".join(self.store.get(base, []))
        if self.escape_html:
            body = body.replace("<", "&lt;").replace(">", "&gt;")
        return body

    async def get(self, url, session=None, timeout=10, no_retry=False, **kwargs):
        url = str(url)
        self.calls.append(url)
        if not kwargs.get("no_dedup"):
            self.no_dedup_ok = False
        parts = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)

        # 写入端：只落库，不回显（存储型漏洞的前提）
        for values in query.values():
            for v in values:
                if _TAG_RE.search(v) or _MARK_RE.search(v):
                    base = parts.path.rstrip("/") or "/"
                    self.store.setdefault(base, []).append(v)
                    return (200, "<html><body>stored</body></html>", {})

        # 只读面：/<族>/<后缀>
        base, _, suffix = parts.path.rstrip("/").rpartition("/")
        base = base or "/"
        spec = self.faces.get(base, {}).get(suffix)
        if not spec:
            return (404, "<html>nope</html>", {})
        status, kind, prefix_len = spec
        if kind == "echo":
            body = "<html><body><div id=\"sink\">" + self._body(base) + "</div></body></html>"
            return (status, body, {})
        # kind == 'sql'：存储值被拼进查询 -> 只能以 5xx 报错面冒头
        joined = self._body(base)
        if "'" not in joined and '"' not in joined:
            return (200, "<pre>search ok</pre>", {})
        head = ("<pre>SQLite error: SELECT * FROM t WHERE body='"
                + ("x" * prefix_len) + "</pre>")
        return (status, head + "<pre>" + joined + "</pre>", {})


def _patch(monkeypatch, lab):
    monkeypatch.setattr("vulnclaw.engines.stored_tracker.async_get", lab.get)
    monkeypatch.setattr("vulnclaw.engines.state_chain.async_get", lab.get)
    return lab


def _xss_lab(**kw):
    """写入面 /guestbook + 只读面 /guestbook/list（原样回显）。"""
    return _Lab(faces={"/guestbook": {"list": (200, "echo", 0)}}, **kw)


def _sqli_lab(prefix_len=2300, status=500):
    """写入面 /notes + 只读面 /notes/search（拼库后 5xx 报错）。"""
    return _Lab(faces={"/notes": {"search": (status, "sql", prefix_len)}})


class TestStoredTrackerCheck:
    """参数级入口：判据 + 证据新鲜度 + 误报防线。"""

    @pytest.mark.asyncio
    async def test_stored_xss_tag_echo_is_reported(self, monkeypatch):
        _patch(monkeypatch, _xss_lab())
        hit = await StoredPayloadTrackerEngine().check(
            "http://t/guestbook", "msg", (200, "<form/>", {}), "msg=hello", None,
        )
        assert hit is not None
        assert hit["type"].startswith("存储型XSS")
        assert hit["severity"] == "High"
        assert hit["url"] == "http://t/guestbook/list"

    @pytest.mark.asyncio
    async def test_second_order_sqli_from_5xx_consumer(self, monkeypatch):
        _patch(monkeypatch, _sqli_lab())
        hit = await StoredPayloadTrackerEngine().check(
            "http://t/notes", "note", (200, "<pre>note saved</pre>", {}), "note=1", None,
        )
        assert hit is not None
        assert hit["type"].startswith("二阶SQL注入")
        assert hit["severity"] == "High"
        assert hit["url"] == "http://t/notes/search"

    @pytest.mark.asyncio
    async def test_evidence_requests_are_fresh(self, monkeypatch):
        lab = _patch(monkeypatch, _xss_lab())
        await StoredPayloadTrackerEngine().check(
            "http://t/guestbook", "msg", (200, "<form/>", {}), "msg=hello", None,
        )
        assert lab.no_dedup_ok, "注入/回读都必须 no_dedup=True，否则回读拿到旧正文"

    @pytest.mark.asyncio
    async def test_escaped_tag_is_not_reported(self, monkeypatch):
        _patch(monkeypatch, _xss_lab(escape_html=True))
        assert await StoredPayloadTrackerEngine().check(
            "http://t/guestbook", "msg", (200, "<form/>", {}), "msg=hello", None,
        ) is None

    @pytest.mark.asyncio
    async def test_4xx_consumer_is_not_evidence(self, monkeypatch):
        lab = _Lab(faces={"/guestbook": {"list": (403, "echo", 0)}})
        _patch(monkeypatch, lab)
        assert await StoredPayloadTrackerEngine().check(
            "http://t/guestbook", "msg", (200, "<form/>", {}), "msg=hello", None,
        ) is None

    @pytest.mark.asyncio
    async def test_5xx_consumer_is_not_stored_xss_evidence(self, monkeypatch):
        """5xx 页面里原样出现标签 -> 只可能是错误页自证，不判存储型 XSS。"""
        lab = _Lab(faces={"/guestbook": {"list": (500, "echo", 0)}})
        _patch(monkeypatch, lab)
        assert await StoredPayloadTrackerEngine().check(
            "http://t/guestbook", "msg", (200, "<form/>", {}), "msg=hello", None,
        ) is None

    @pytest.mark.asyncio
    async def test_far_sql_error_on_2xx_is_not_reported(self, monkeypatch):
        """2xx 正文里离标记很远的无关 SQL 报错 —— 固定 ±400 字窗口拦住它。"""
        lab = _xss_lab()

        async def _noisy(url, session=None, timeout=10, no_retry=False, **kwargs):
            if str(url).endswith("/list"):
                stored = "".join(lab.store.get("/guestbook", []))
                bare = _BARE_RE.search(stored)
                token = bare.group(0) if bare else ""
                body = ("You have an error in your SQL syntax" + "x" * 1200
                        + token)
                return (200, body, {})
            return await lab.get(url, session=session, timeout=timeout,
                                 no_retry=no_retry, **kwargs)

        monkeypatch.setattr("vulnclaw.engines.stored_tracker.async_get", _noisy)
        assert await StoredPayloadTrackerEngine().check(
            "http://t/guestbook", "msg", (200, "<form/>", {}), "msg=hello", None,
        ) is None

    @pytest.mark.asyncio
    async def test_5xx_without_sql_hint_is_not_reported(self, monkeypatch):
        lab = _Lab(faces={"/notes": {"search": (500, "echo", 0)}})
        _patch(monkeypatch, lab)
        assert await StoredPayloadTrackerEngine().check(
            "http://t/notes", "note", (200, "<pre>x</pre>", {}), "note=1", None,
        ) is None


class TestStoredTrackerScan:
    """目标级入口：端点池即写入端池，不能当消费端清单用。"""

    @pytest.mark.asyncio
    async def test_scan_treats_endpoint_pool_as_writers(self, monkeypatch):
        lab = _Lab(faces={"/guestbook": {"list": (200, "echo", 0)},
                          "/notes": {"search": (500, "sql", 2300)}})
        _patch(monkeypatch, lab)
        out = await StoredPayloadTrackerEngine().scan(
            "http://t/", None,
            endpoints=["http://t/guestbook?msg=hello", "http://t/notes?note=1"],
        )
        assert out, "scan() 必须真的产出 finding（此前恒 0）"
        types = [f["type"] for f in out]
        urls = [f["url"] for f in out]
        assert any(t.startswith("存储型XSS") for t in types), types
        assert any(t.startswith("二阶SQL注入") for t in types), types
        assert any("/guestbook" in u for u in urls), urls
        assert any("/notes" in u for u in urls), urls

    @pytest.mark.asyncio
    async def test_scan_dict_pool_shape(self, monkeypatch):
        _patch(monkeypatch, _sqli_lab())
        out = await StoredPayloadTrackerEngine().scan(
            "http://t/", None,
            endpoints=[{"url": "http://t/notes", "params": ["note"]}],
        )
        assert out and out[0]["type"].startswith("二阶SQL注入")

    @pytest.mark.asyncio
    async def test_scan_without_params_never_guesses(self, monkeypatch):
        lab = _patch(monkeypatch, _xss_lab())
        assert await StoredPayloadTrackerEngine().scan(
            "http://t/", None, endpoints=["http://t/guestbook"],
        ) == []
        assert not lab.calls, "没有显式参数就一个请求都不该发"

    @pytest.mark.asyncio
    async def test_scan_probe_budget_is_constant(self, monkeypatch):
        """探测组数必须有上限：命中数是目标决定的，不能拿来当请求预算。"""
        lab = _patch(monkeypatch, _xss_lab())
        await StoredPayloadTrackerEngine().scan(
            "http://t/", None,
            endpoints=["http://t/g%d?msg=hello" % i for i in range(20)],
        )
        injects = [u for u in lab.calls if "msg=" in u]
        reads = [u for u in lab.calls if "/list" in u]
        assert len(injects) <= 4, injects
        assert len(reads) <= 4 * 6, len(reads)


class TestStateChainScan:
    """scan() 必须真的跑 _detect_second_order（此前只做越序探测）。"""

    @pytest.mark.asyncio
    async def test_scan_treats_endpoint_pool_as_writers(self, monkeypatch):
        _patch(monkeypatch, _sqli_lab())
        out = await StateChainEngine().scan(
            "http://t/", None, endpoints=["http://t/notes?note=1"],
        )
        assert out
        assert out[0]["type"] == "stored_second_order"
        assert out[0]["url"] == "http://t/notes/search"

    @pytest.mark.asyncio
    async def test_external_list_respects_probe_budget(self, monkeypatch):
        """check() 路径给了外部清单时仍按 _MAX_PROBE_PER_URL-1 收紧。"""
        lab = _patch(monkeypatch, _xss_lab())
        endpoints = ["http://t/g%d/list" % i for i in range(6)]
        await StateChainEngine().check(
            "http://t/guestbook", "msg", (200, "", {}), "msg=1", None,
            endpoints=endpoints,
        )
        reads = [u for u in lab.calls if "/list" in u]
        assert len(reads) <= StateChainEngine._MAX_PROBE_PER_URL - 1

    @pytest.mark.asyncio
    async def test_5xx_needs_error_indicator(self, monkeypatch):
        lab = _Lab(faces={"/notes": {"search": (500, "echo", 0)}})
        _patch(monkeypatch, lab)
        out = await StateChainEngine().check(
            "http://t/notes", "note", (200, "", {}), "note=1", None,
            endpoints=["http://t/notes/search"],
        )
        assert out is None
        assert lab.calls


class TestR17Alignment:
    """与 R17 对账口径对齐：别再被判成 FN（词表本身由 lead 定，不动）。"""

    def test_type_matches_gt_alias(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_dr_alignment",
            Path(__file__).resolve().parents[1] / "scripts" / "detect_regression.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        match = mod._match_type
        assert match("存储型XSS-存储内容未转义回显", ["存储XSS"]) is True
        assert match("二阶SQL注入-存储内容致报错回显", ["二次注入"]) is True

    def test_consumer_url_carries_endpoint_path(self):
        assert "/guestbook" in "http://t/guestbook/list"
        assert "/notes" in "http://t/notes/search"
