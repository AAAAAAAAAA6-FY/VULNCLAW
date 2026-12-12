"""单元测试：_is_internal_domain 内网/回环/伪TLD 分类器 + SP14.1-B 参数挖掘器。"""
import json as _json
from urllib.parse import parse_qs as _parse_qs
from urllib.parse import urlparse as _urlparse

import pytest

import vulnclaw.core.utils as core_utils
import vulnclaw.modules.recon as recon_mod
from vulnclaw.modules.recon import (
    _is_internal_domain,
    append_param_candidates,
    mine_params,
    param_pool_path,
)


class TestLoopbackAndPrivate:
    def test_loopback_v4(self):
        assert _is_internal_domain("127.0.0.1") is True

    def test_loopback_range(self):
        assert _is_internal_domain("127.255.255.254") is True

    def test_private_10(self):
        assert _is_internal_domain("10.0.0.5") is True

    def test_private_172(self):
        assert _is_internal_domain("172.16.1.1") is True

    def test_private_192(self):
        assert _is_internal_domain("192.168.1.100") is True

    def test_link_local(self):
        assert _is_internal_domain("169.254.169.254") is True

    def test_loopback_v6(self):
        assert _is_internal_domain("::1") is True


class TestPseudoTld:
    def test_local(self):
        assert _is_internal_domain("myhost.local") is True

    def test_internal(self):
        assert _is_internal_domain("app.internal") is True

    def test_corp(self):
        assert _is_internal_domain("git.corp") is True

    def test_lan(self):
        assert _is_internal_domain("nas.lan") is True


class TestPublicDomains:
    def test_public_domain(self):
        assert _is_internal_domain("baidu.com") is False

    def test_public_subdomain(self):
        assert _is_internal_domain("api.stripe.com") is False

    def test_multi_tld(self):
        assert _is_internal_domain("sub.example.co.uk") is False

    def test_public_ip(self):
        assert _is_internal_domain("8.8.8.8") is False

    def test_public_ip2(self):
        assert _is_internal_domain("1.1.1.1") is False


class TestEdgeCases:
    def test_empty(self):
        assert _is_internal_domain("") is True

    def test_none_like(self):
        assert _is_internal_domain(None) is True

    def test_bare_hostname(self):
        # 无点主机名视为内网
        assert _is_internal_domain("localhost") is True

    def test_whitespace(self):
        assert _is_internal_domain("  127.0.0.1  ") is True

    def test_uppercase(self):
        assert _is_internal_domain("MYAPP.LOCAL") is True

    def test_trailing_dot_ip(self):
        assert _is_internal_domain("127.0.0.1.") is True


# ============================================================
# SP14.1-B: D3.5 参数挖掘器（词典 + 差异判定 + 入池）
# ============================================================
def _probe_value(url: str, name: str):
    """取请求 URL 里指定参数的**真实探针值**（探针值每次调用随机，绝不能写死）。"""
    try:
        return _parse_qs(_urlparse(url).query).get(name, [None])[0]
    except Exception:  # noqa: BLE001 - 桩里只做尽力解析
        return None


def _mk_get(responses):
    """responses: {"<参数名>": (status, text 或 callable(token)->text), "_base": (status, text)}。

    ⚠️ 2026-09-30 修正（关键）：探针值**已不是固定字面量** —— `recon.py` 自 2026-09-21 起
    改用 `_new_probe_token()` 每次随机（旧的固定值 `vulnclaw_p0` 自带产品名指纹，被 WAF
    一条规则打成整轮 429；见 recon.py:2421-2430，该常量已标注"已废弃"）。
    旧版本按 `"debug=vulnclaw_p0"` **子串**匹配 URL ⇒ 恒不命中，后果是：
      · 3 条正例（reflected / diff_len / status_change）恒红；
      · 3 条反例（404 / 小长度差 / 5xx）断言 `== []` ⇒ 退化成**空转断言**，代码错了也照样过。
    现改为按**参数名**识别，并从 URL 里取回真实探针值回显 ⇒ 正例真产出、反例真被判据过滤。
    """
    async def fake_async_get(url, **kw):
        for key, val in responses.items():
            if key == "_base" or not key:
                continue
            token = _probe_value(url, key)
            if token is None:
                continue
            status, text = val
            if callable(text):
                text = text(token)
            return (status, text, {})
        base = responses.get("_base", (200, "hello"))
        return (base[0], base[1], {})
    return fake_async_get


class TestParamMiner:
    # 注：每条都显式传 wordlist ⇒ 只探测目标词，避开 recon.py 的
    # 「连续 3 词与基线无差异即停发」止损（否则目标词可能压根轮不到就被短路）。
    @pytest.mark.asyncio
    async def test_reflected_signal(self, monkeypatch):
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "debug": (200, lambda tok: f"welcome home {tok}"),
        }))
        out = await mine_params("http://t.example.com/?id=1", wordlist=["debug"])
        hit = [c for c in out if c["param"] == "debug"]
        assert hit and hit[0]["signal"] == "reflected"
        assert hit[0]["base_len"] == len("welcome home")

    @pytest.mark.asyncio
    async def test_diff_len_signal(self, monkeypatch):
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "order": (200, lambda tok: "welcome home" + "x" * 200),
        }))
        out = await mine_params("http://t.example.com/", wordlist=["order"])
        hit = [c for c in out if c["param"] == "order"]
        assert hit and hit[0]["signal"] == "diff_len"

    @pytest.mark.asyncio
    async def test_status_change_signal(self, monkeypatch):
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "file": (403, lambda tok: "forbidden page" * 10),
        }))
        out = await mine_params("http://t.example.com/", wordlist=["file"])
        hit = [c for c in out if c["param"] == "file"]
        assert hit and hit[0]["signal"] == "status_change"

    @pytest.mark.asyncio
    async def test_5xx_and_0_noise_skipped(self, monkeypatch):
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "admin": (500, lambda tok: "server error" * 50),
        }))
        assert await mine_params("http://t.example.com/", wordlist=["admin"]) == []
        assert await mine_params("") == []  # 非法 URL 防御

    @pytest.mark.asyncio
    async def test_baseline_failure_returns_empty(self, monkeypatch):
        async def fail_get(url, **kw):
            raise OSError("down")
        monkeypatch.setattr(core_utils, "async_get", fail_get)
        assert await mine_params("http://t.example.com/") == []

    # ------------------------------------------------------------------
    # 2026-10-30 止损误杀回归（poc_meta_lab 8791 全漏报根因之一）：
    # 词表前段的哑响应词（debug/test/admin…）把 _same_base 烧到 3 ⇒ _stop_probing
    # ⇒ 后面的真参数词（q/file/…）全部短路，一个请求都没发。
    # 修复语义：核心簇代表词（_CORE_PARAM_PROBES）不受止损约束，逐词真发；
    # 止损只约束"常规词"阶段（省钱语义保留）。
    # ------------------------------------------------------------------
    @pytest.mark.asyncio
    async def test_early_dumb_words_do_not_burn_core_probes(self, monkeypatch):
        """哑响应词在前时，核心词 q 仍必须被探测并命中 reflected。"""
        probed = []

        async def fake_async_get(url, **kw):
            probed.append(url)
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(url).query)
            # 基线请求（无参数或空值）
            if not qs:
                return (200, "static page", {})
            word = next(iter(qs))
            token = qs[word][0]
            if word == "q":
                return (200, f"static page result for {token}", {})  # reflected
            return (200, "static page", {})  # 其余词哑响应

        monkeypatch.setattr(core_utils, "async_get", fake_async_get)
        # 模拟默认词表前缀：哑词打头，q 在第 31 位
        wl = ["debug", "debug_mode", "test", "admin", "verbose", "trace",
              "trace_id", "log", "log_level", "show_errors", "error",
              "errors", "dump", "user", "username", "uname", "userid",
              "uid", "account", "email", "login", "token", "secret", "key",
              "apikey", "api_key", "session", "redirect", "redirect_uri",
              "redirect_url", "q"]
        out = await mine_params("http://t.example.com/", wordlist=wl)
        hit = [c for c in out if c["param"] == "q"]
        assert hit and hit[0]["signal"] == "reflected", (
            f"核心词 q 被止损误杀（共发出 {len(probed)} 个请求）")

    @pytest.mark.asyncio
    async def test_dumb_endpoint_still_stops_early(self, monkeypatch):
        """省钱语义保留：常规词阶段连击止损仍然生效。"""
        calls = {"n": 0}

        async def fake_async_get(url, **kw):
            calls["n"] += 1
            return (200, "static page", {})  # 全词哑响应

        monkeypatch.setattr(core_utils, "async_get", fake_async_get)
        wl = ["q", "file", "id", "user", "url", "redirect", "token",
              "cmd", "page", "api", "name", "data", "type", "host",
              "debug", "debug_mode", "test", "admin", "verbose", "trace",
              "trace_id", "log", "log_level", "show_errors", "error",
              "errors", "dump", "username", "uname", "userid"]
        await mine_params("http://t.example.com/", wordlist=wl)
        # 核心词(~14) + 止损前若干常规词 << 全词表 30
        assert calls["n"] < 25, (
            f"止损失效：哑端点发了 {calls['n']} 个请求（应远小于词表长度）")


class TestParamPool:
    def test_append_and_dedupe(self, tmp_path, monkeypatch):
        monkeypatch.setattr(recon_mod, "param_pool_path",
                            lambda: str(tmp_path / "pool.jsonl"))
        recon_mod._PARAM_POOL_SEEN.clear()
        c = [{"param": "debug", "url": "http://t/", "base_len": 5, "signal": "reflected"}]
        assert append_param_candidates(c) == 1
        assert append_param_candidates(c) == 0  # 进程内 (url,param) 去重
        lines = (tmp_path / "pool.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert _json.loads(lines[0])["param"] == "debug"
        assert _json.loads(lines[0])["signal"] == "reflected"

    def test_append_malformed_skipped(self, tmp_path, monkeypatch):
        monkeypatch.setattr(recon_mod, "param_pool_path",
                            lambda: str(tmp_path / "pool.jsonl"))
        recon_mod._PARAM_POOL_SEEN.clear()
        assert append_param_candidates([{"no_url": True}, "junk", None]) == 0

    def test_pool_path_layout(self):
        p = param_pool_path().replace("\\", "/")
        assert p.endswith("_runtime_cache/recon/param_candidates.jsonl")


class TestMiningHook:
    @pytest.mark.asyncio
    async def test_disabled_by_default(self, monkeypatch):
        monkeypatch.setitem(recon_mod.settings.__dict__, "enable_param_mining", False)
        from vulnclaw.modules.recon import EndpointCollector
        c = EndpointCollector()
        assert await c.mine_hidden_params(["http://t.example.com/"]) == []

    @pytest.mark.asyncio
    async def test_enabled_mines_and_pools(self, tmp_path, monkeypatch):
        monkeypatch.setitem(recon_mod.settings.__dict__, "enable_param_mining", True)
        monkeypatch.setattr(recon_mod, "param_pool_path",
                            lambda: str(tmp_path / "pool.jsonl"))
        recon_mod._PARAM_POOL_SEEN.clear()

        async def fake_mine(endpoints, session=None, max_endpoints=10, per_url_words=120):
            return [{"param": "debug", "url": sorted(endpoints)[0],
                     "base_len": 5, "signal": "reflected"}]
        monkeypatch.setattr(recon_mod, "mine_params_for_endpoints", fake_mine)
        from vulnclaw.modules.recon import EndpointCollector
        c = EndpointCollector()
        out = await c.mine_hidden_params({"http://t.example.com/"})
        assert out and (tmp_path / "pool.jsonl").exists()

    @pytest.mark.asyncio
    async def test_enabled_but_mine_fails_isolated(self, monkeypatch):
        monkeypatch.setitem(recon_mod.settings.__dict__, "enable_param_mining", True)

        async def boom(*a, **k):
            raise RuntimeError("x")
        monkeypatch.setattr(recon_mod, "mine_params_for_endpoints", boom)
        from vulnclaw.modules.recon import EndpointCollector
        c = EndpointCollector()
        assert await c.mine_hidden_params(["http://t.example.com/"]) == []  # 异常隔离不上抛


# ============================================================
# SP15-B: B-SP15.2 挖掘器真扫自证（噪声反例 + 端点去重）
#          B-SP15.4 recon_brief 回灌（字段与 A 侧消费完全一致）
# ============================================================
class TestNoiseRules:
    @pytest.mark.asyncio
    async def test_404_not_counted_as_status_change(self, monkeypatch):
        """404 是全参数常态噪声 → 不计入 status_change（反例钉死）。"""
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "admin": (404, lambda tok: "not found page" * 10),
        }))
        # 探针这次**确实命中**了 admin（返回 404），判据必须把它滤掉 ⇒ 修桩后这条才真有区分力
        assert await mine_params("http://t.example.com/", wordlist=["admin"]) == []

    @pytest.mark.asyncio
    async def test_small_len_delta_ignored(self, monkeypatch):
        """长度差 <64 视为噪声 → 不收录（反例钉死）。"""
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "q": (200, lambda tok: "welcome home" + "x" * 10),
        }))
        assert await mine_params("http://t.example.com/", wordlist=["q"]) == []

    @pytest.mark.asyncio
    async def test_pool_entry_fields_complete(self, tmp_path, monkeypatch):
        """入池字段完整性：四字段齐全且类型正确。"""
        monkeypatch.setattr(core_utils, "async_get", _mk_get({
            "_base": (200, "welcome home"),
            "debug": (200, lambda tok: f"welcome home {tok}"),
        }))
        monkeypatch.setattr(recon_mod, "param_pool_path",
                            lambda: str(tmp_path / "pool.jsonl"))
        recon_mod._PARAM_POOL_SEEN.clear()
        out = await mine_params("http://t.example.com/?id=1", wordlist=["debug"])
        assert out and append_param_candidates(out) == len(out)
        rec = _json.loads((tmp_path / "pool.jsonl").read_text(encoding="utf-8").splitlines()[0])
        assert set(rec) == {"param", "url", "base_len", "signal"}
        assert isinstance(rec["param"], str) and isinstance(rec["url"], str)
        assert isinstance(rec["base_len"], int) and rec["signal"] == "reflected"


class TestEndpointDedup:
    @pytest.mark.asyncio
    async def test_duplicate_url_mined_once(self, monkeypatch):
        calls = []

        async def fake_mine(url, session=None, max_params=120, **kw):
            calls.append(url)
            return [{"param": "debug", "url": url, "base_len": 5, "signal": "reflected"}]

        monkeypatch.setattr(recon_mod, "mine_params", fake_mine)
        out = await recon_mod.mine_params_for_endpoints(
            ["http://t.example.com/a", "http://t.example.com/a",
             "http://t.example.com/b"])
        assert calls == ["http://t.example.com/a", "http://t.example.com/b"]
        assert len(out) == 2

    @pytest.mark.asyncio
    async def test_static_suffix_skipped(self, monkeypatch):
        calls = []

        async def fake_mine(url, session=None, max_params=120, **kw):
            calls.append(url)
            return []

        monkeypatch.setattr(recon_mod, "mine_params", fake_mine)
        await recon_mod.mine_params_for_endpoints(
            ["http://t.example.com/app.css", "http://t.example.com/logo.png",
             "http://t.example.com/search?id=1"])
        assert calls == ["http://t.example.com/search?id=1"]


class TestBriefParamMining:
    """B-SP15.4：回灌字段与 phases_taskgen 消费契约完全一致。"""

    def test_writes_normalized_four_fields(self):
        brief = {}
        items = [{"param": "debug", "url": "http://t/a?x=1", "base_len": 12,
                  "signal": "reflected", "extra": "junk-ignored"}]
        out = recon_mod.brief_param_mining(brief, items=items)
        assert len(out) == 1
        rec = out[0]
        assert set(rec) == {"param", "url", "base_len", "signal"}
        assert rec["param"] == "debug" and rec["url"] == "http://t/a?x=1"
        assert rec["base_len"] == 12 and rec["signal"] == "reflected"
        assert brief["param_mining"] is out

    def test_signals_ranked_reflected_first(self):
        out = recon_mod.brief_param_mining({}, items=[
            {"param": "a", "url": "http://t/1", "base_len": 1, "signal": "status_change"},
            {"param": "b", "url": "http://t/2", "base_len": 1, "signal": "reflected"},
            {"param": "c", "url": "http://t/3", "base_len": 1, "signal": "diff_len"},
        ])
        assert [d["param"] for d in out] == ["b", "c", "a"]

    def test_dirty_entries_rejected(self):
        out = recon_mod.brief_param_mining({}, items=[
            {"param": "ok", "url": "http://t/x", "base_len": 1, "signal": "reflected"},
            {"param": "no_sig", "url": "http://t/y", "base_len": 1, "signal": "weird"},
            {"param": "", "url": "http://t/z", "base_len": 1, "signal": "reflected"},
            {"param": "nourl", "url": "ftp://t/w", "base_len": 1, "signal": "reflected"},
            "junk",
        ])
        assert [d["param"] for d in out] == ["ok"]

    def test_idempotent_merge(self):
        brief = {}
        first = recon_mod.brief_param_mining(brief, items=[
            {"param": "debug", "url": "http://t/a", "base_len": 1, "signal": "reflected"}])
        second = recon_mod.brief_param_mining(brief, items=[
            {"param": "debug", "url": "http://t/a", "base_len": 1, "signal": "reflected"},
            {"param": "q", "url": "http://t/b", "base_len": 1, "signal": "diff_len"},
        ])
        assert len(first) == 1
        assert [d["param"] for d in second] == ["debug", "q"]  # 无重复

    def test_load_from_pool_and_max_items(self, tmp_path, monkeypatch):
        pool = tmp_path / "pool.jsonl"
        pool.write_text(
            _json.dumps({"param": "debug", "url": "http://t/a", "base_len": 5,
                         "signal": "reflected"}) + "\n" +
            _json.dumps({"param": "bad", "url": "http://t/b"}) + "\n" +  # 缺字段
            "not-json\n",
            encoding="utf-8")
        monkeypatch.setattr(recon_mod, "param_pool_path", lambda: str(pool))
        loaded = recon_mod.load_param_candidates()
        assert [d["param"] for d in loaded] == ["debug"]
        brief = {}
        out = recon_mod.brief_param_mining(brief)  # 缺省读池
        assert [d["param"] for d in out] == ["debug"]
        out2 = recon_mod.brief_param_mining({}, items=loaded, max_items=0)
        assert len(out2) == 1

    def test_taskgen_contract_simulation(self):
        """模拟 phases_taskgen 消费逻辑：剥 query/凭据过滤/静态过滤全兼容。"""
        import re as _re
        out = recon_mod.brief_param_mining({}, items=[
            {"param": "debug", "url": "http://t/search?q=1", "base_len": 9,
             "signal": "reflected"},
            {"param": "password", "url": "http://t/login", "base_len": 9,
             "signal": "reflected"},
            {"param": "file", "url": "http://t/style.css", "base_len": 9,
             "signal": "diff_len"},
        ])
        kept = []
        for item in out:
            url = item.get("url", "")
            param = str(item.get("param", ""))
            if url.split("?")[0].lower().endswith((".css", ".png", ".js")):
                continue  # _is_static_resource_url 等价
            if _re.fullmatch(r"(?i)(password|passwd|pwd|token|secret|api_?key)",
                             param or ""):
                continue  # _is_credential_param 等价
            kept.append((url.split("?")[0], param, item.get("signal", ""),
                         item.get("base_len", 0)))
        assert kept == [("http://t/search", "debug", "reflected", 9)]


class TestScaleReportDuringCrawl:
    """2026-10-22：预算档位自我锁死闭环修复的红测。

    缺陷：crawl_same_origin 只在**循环结束后**上报 note_target_scale
    （原 recon.py:2567），而 crawl_max_urls 默认 1500 远大于初始最小档 300
    ⇒ 真站在侦察阶段就烧光 300 请求、爬虫被静默截断，再用**被截断的**结果
    上报 ⇒「预算限制定发现、发现又定预算」自锁。
    本用例断言：爬取**进行中**至少上报过一次，且上报值随发现数增长。
    """

    @pytest.mark.asyncio
    async def test_reports_scale_while_crawl_in_progress(self, monkeypatch):
        pages = 80
        fetches = {"n": 0}
        reports = []          # [(上报值, 上报时已抓页数)]
        during = []           # 仅"最后一次抓取之前"的上报 = 爬取进行中的增量上报

        def fake_note(host, assets):
            reports.append((int(assets), fetches["n"]))

        monkeypatch.setattr(core_utils, "note_target_scale", fake_note)

        def _html(i):
            links = "".join(f'<a href="/p{j}">x</a>'
                            for j in range(i + 1, min(i + 4, pages)))
            return f"<html><body>{links}</body></html>"

        async def fake_get(url, **kw):
            fetches["n"] += 1
            path = _urlparse(url).path.strip("/") or "p0"
            try:
                i = int(path[1:])
            except Exception:  # noqa: BLE001 - 非分页路径按首页处理
                i = 0
            return (200, _html(i), {})

        monkeypatch.setattr(core_utils, "async_get", fake_get)
        out = await recon_mod.crawl_same_origin(
            "http://t.example.com/p0", max_depth=40, max_urls=200)

        # 终态上报发生在最后一次抓取之后 ⇒ 严格早于它的才是"爬取进行中"的上报
        during = [a for a, f in reports if f < fetches["n"]]
        assert len(out) > 1
        assert during, ("爬取进行中从未调用 note_target_scale（增量上报缺失）"
                        f"；全部上报记录={reports}，总抓取={fetches['n']}")
        assert max(a for a, _ in reports) > during[0], (
            f"上报值未随发现数增长：{reports}")



class TestDetectTechNormalization:
    """Round32：_detect_tech Server/X-Powered-By 原文规范化——bandit 键 tech 段宁空勿脏。"""

    @staticmethod
    def _make_orch():
        # phases_recon 是 mixin 模块（无类定义）：self 来自宿主。
        # 守卫用 SimpleNamespace 注入真实静态方法，直接调模块级 _detect_tech。
        from types import SimpleNamespace
        from vulnclaw.ai.orchestration.phases import phases_recon
        return SimpleNamespace(_normalize_tech_token=phases_recon._normalize_tech_token)

    def _det(self, headers, text=""):
        from vulnclaw.ai.orchestration.phases import phases_recon
        return phases_recon._detect_tech(self._make_orch(), headers, text)

    def test_basehttp_noise_becomes_python(self):
        # 探针自身 Server 原文不再直塞
        out = self._det({"Server": "BaseHTTP/0.6 Python/3.14.6"}, "")
        assert "BaseHTTP/0.6 Python/3.14.6" not in out
        assert "Python" in out

    def test_nginx_version_normalized(self):
        out = self._det({"Server": "nginx/1.24.0"}, "")
        assert out == ["Nginx"]

    def test_unknown_server_dropped(self):
        out = self._det({"Server": "SomeUnknown/9.9"}, "")
        assert out == []

    def test_x_powered_by_normalized(self):
        out = self._det({"X-Powered-By": "PHP/8.2.12"}, "")
        assert out == ["PHP"]

    def test_dispatcher_detect_tech_stack_same_cure(self):
        """Round32b：dispatcher._detect_tech_stack 与 recon 同病同治——Server 原文规范化。"""
        from types import SimpleNamespace
        import vulnclaw.ai.dispatcher as _d
        _cls = None
        for _name in dir(_d):
            _obj = getattr(_d, _name)
            if isinstance(_obj, type) and hasattr(_obj, "_detect_tech_stack"):
                _cls = _obj
                break
        if _cls is None:
            pytest.skip("dispatcher 技术栈检测类不可定位")
        inst = _cls.__new__(_cls)
        out = inst._detect_tech_stack({"Server": "BaseHTTP/0.6 Python/3.14.6"}, "")
        assert "BaseHTTP/0.6 Python/3.14.6" not in out
        assert "Python" in out
        out2 = inst._detect_tech_stack({"X-Powered-By": "nginx/1.24.0"}, "")
        assert out2 == ["Nginx"]
        out3 = inst._detect_tech_stack({"Server": "SomeUnknown/9.9"}, "")
        assert out3 == []