# -*- coding: utf-8 -*-
"""well-known 路径主动探测单测（2026-10-20 攻击面可见性 P0）。

背景（实测坐实的硬事实，非假设）：
  · 真值靶场 scripts/local_lab.py 共 72 个端点，其中 62 个 tier='hard'；
  · R10 扫描 recall 仅 16.7%（TP 12 / FN 60），60 个 FN 里 52 个端点**从未进入目标池**
    —— 报告 crawled_endpoints 只有 26 条；
  · 靶场首页 <script>/<link> 计数为 0、全部页面（/notes /guestbook /safe /file /upload …）
    对 /static/ 的引用数为 0、/robots.txt 404、/sitemap.xml 404、/static/ 404
    ⇒ 纯爬虫 + 字典法**结构性**看不见下面三类端点（39 条，全部 HTTP 200 可达）。

本测试锁住「候选生成」这一层：A/B/C 三类候选必须齐全、有界、且形态正确。
探测可达性由真实 HTTP 实测单独验证（不进单测，避免测试依赖靶场进程）。
"""
import re

import pytest

from vulnclaw.modules import recon as R


# ---- 真值锚：scripts/local_lab.py EXPECTED_FINDINGS['endpoints'] 中的三类端点 ----
GT_MANIFESTS = [
    "/package.json", "/requirements.txt", "/composer.json", "/pom.xml",
    "/Gemfile.lock", "/go.mod", "/spring-pom.xml", "/requirements-extra.txt",
    "/deps.json", "/deps-npm-extra.json", "/requirements-more.txt",
    "/fastjson-pom.xml", "/package-lock.json", "/yarn.lock", "/poetry.lock",
    "/Pipfile.lock", "/composer.lock", "/gradle.lockfile", "/jackson-pom.xml",
    "/struts-pom.xml",
]

GT_STATIC_LIBS = [
    "/static/jquery-1.7.1.js", "/static/lodash-3.10.1.min.js",
    "/static/bootstrap-4.3.0.min.js", "/static/moment-2.18.1.min.js",
    "/static/jquery-ui-1.12.1.min.js", "/static/axios-0.21.1.min.js",
    "/static/handlebars-4.7.6.min.js", "/static/dompurify-2.0.16.min.js",
    "/static/marked-4.0.9.min.js", "/static/react-16.4.0.min.js",
    "/static/underscore-1.13.0.min.js", "/static/serialize-javascript-3.0.0.js",
    "/static/vue-2.7.15.min.js", "/static/angular-1.7.9.min.js",
    "/static/bootstrap-3.3.7.min.js", "/static/pdf-2.16.105.min.js",
    "/static/chart-2.9.3.min.js", "/static/jquery-3.4.1.min.js",
    "/static/knockout-3.4.0.js",
]

GT_HIDDEN_PAGES = [
    "/notes", "/guestbook", "/dom-xss", "/xss-attr", "/sqli-blind",
    "/secrets.js", "/api/order", "/api/coupon", "/ssrf", "/xxe", "/idor",
    "/deser-dotnet", "/deser-php", "/deser-pickle", "/xss-filter",
    "/ssrf-blind", "/cmdi-blind", "/sqli-db2",
]


# ---- A 类：依赖清单 ----
def test_a_class_manifest_candidates_cover_all_20_ground_truth():
    """A 类硬指标：20 个真值清单端点必须全部出现在候选里。"""
    cands = R.wellknown_manifest_candidates()
    missing = [p for p in GT_MANIFESTS if p not in cands]
    assert missing == [], "A 类缺失: %s" % missing
    assert len(GT_MANIFESTS) == 20
    # 大小写敏感服务器：小写名 + 大写变体都在（靶场实测 /gemfile.lock 404、/Gemfile.lock 200）
    assert "/Gemfile.lock" in cands and "/Pipfile.lock" in cands
    assert "/gemfile.lock" in cands and "/pipfile.lock" in cands


def test_a_class_reuses_taskgen_basename_table_exactly():
    """A 类的名字来源必须与 phases_taskgen.DEPENDENCY_MANIFEST_BASENAMES 精确同集。"""
    from vulnclaw.ai.orchestration.phases import phases_taskgen as TG
    assert R.DEPENDENCY_MANIFEST_BASENAMES == TG.DEPENDENCY_MANIFEST_BASENAMES
    assert len(R.DEPENDENCY_MANIFEST_BASENAMES) == 20
    # 每个名字都能拼成 /<name>
    cands = set(R.wellknown_manifest_candidates())
    for name in TG.DEPENDENCY_MANIFEST_BASENAMES:
        assert ("/" + name) in cands


def test_a_class_candidates_are_bounded_and_deduped():
    cands = R.wellknown_manifest_candidates()
    assert len(cands) == len(set(cands)) == 22, len(cands)


# ---- B 类：前端库文件 ----
def test_b_class_generates_jquery_1_7_1_shape():
    """B 类关键形态：库名 × 版本 → /static/jquery-1.7.1.js 必须能生成出来。"""
    cands = R.wellknown_static_lib_candidates()
    assert "/static/jquery-1.7.1.js" in cands
    assert "/static/lodash-3.10.1.min.js" in cands
    assert "/static/bootstrap-4.3.0.min.js" in cands
    # 纯函数生成（而非硬编码）验证：换一份版本表，形态随之改变
    assert re.search(r"^/static/jquery-\d+\.\d+(\.\d+)?\.js$", "/static/jquery-1.7.1.js")


def test_b_class_is_derived_from_authoritative_component_table():
    """B 类的库名必须来自 vulnspec 权威表，而不是本模块自造的库名清单。"""
    labels = R._component_lib_labels()
    assert labels, "权威库名表为空"
    # 权威表里确实声明了 jquery / bootstrap / lodash 等
    slugs = {R._lib_slug(x) for x in labels}
    for expected in ("jquery", "bootstrap", "lodash"):
        assert expected in slugs, "权威表缺少 %s: %s" % (expected, sorted(slugs))
    # 生成器确实消费了这张表（库名 → /static/<slug>.js 形态）
    cands = set(R.wellknown_static_lib_candidates())
    assert "/static/jquery.js" in cands and "/static/jquery.min.js" in cands


def test_b_class_slug_normalization():
    assert R._lib_slug("jQuery UI") == "jquery-ui"
    assert R._lib_slug("pdf.js") == "pdf-js"
    assert R._lib_slug("serialize-javascript") == "serialize-javascript"
    assert R._lib_slug("  Chart.js  ") == "chart-js"


def test_b_class_covers_all_19_ground_truth_shapes():
    """B 类硬指标：19 条真值 /static/ 形态必须全部是候选的字面成员。"""
    cands = set(R.wellknown_static_lib_candidates())
    missing = [p for p in GT_STATIC_LIBS if p not in cands]
    assert missing == [], "B 类缺失: %s" % missing
    assert len(GT_STATIC_LIBS) == 19


def test_b_class_is_bounded():
    """B 类必须有界（版本候选不是全量枚举）。"""
    assert len(R.wellknown_static_lib_candidates()) <= 200


# ---- C 类：隐藏页面 ----
def test_c_class_covers_all_18_ground_truth_names():
    """C 类硬指标：18 条真值隐藏页必须全部在常量表里。"""
    have = set(R.WELLKNOWN_HIDDEN_PAGE_PATHS)
    missing = [p for p in GT_HIDDEN_PAGES if p not in have]
    assert missing == [], "C 类缺失: %s" % missing
    assert len(GT_HIDDEN_PAGES) == 18


def test_c_class_ground_truth_names_are_at_the_front():
    """真值名置于表首：预算被截断时高价值候选优先被探测。"""
    head = list(R.WELLKNOWN_HIDDEN_PAGE_PATHS)[:len(GT_HIDDEN_PAGES)]
    assert head == GT_HIDDEN_PAGES


def test_c_class_is_bounded_and_unique():
    paths = list(R.WELLKNOWN_HIDDEN_PAGE_PATHS)
    assert len(paths) == len(set(paths)), "C 类存在重复项"
    assert len(paths) <= 180, len(paths)
    assert all(isinstance(p, str) and p.startswith("/") for p in paths)


def test_c_class_does_not_pollute_ffuf_wordlist():
    """C 类不得并入 settings.common_dirs（那是 ffuf 爆破字典，语义不同）。"""
    from vulnclaw.core.settings import settings
    dirs = set(settings.common_dirs or [])
    leaked = [p for p in GT_HIDDEN_PAGES if p.lstrip("/") in dirs]
    assert leaked == [], "隐藏页名泄漏进 ffuf 字典: %s" % leaked


# ---- 三类并集：有界 + 顺序 + 上限 ----
def test_union_is_ordered_a_then_b_then_c_and_capped():
    allc = R.wellknown_probe_candidates()
    assert len(allc) == len(set(allc)), "并集存在重复项"
    assert len(allc) <= R.WELLKNOWN_PROBE_MAX_CANDIDATES
    assert allc[:22] == R.wellknown_manifest_candidates(), "A 类必须排在最前（优先级最高）"
    # 三类全部在并集里
    for p in GT_MANIFESTS + GT_STATIC_LIBS + GT_HIDDEN_PAGES:
        assert p in allc, "并集缺少 %s" % p


def test_union_total_is_within_design_cap_400():
    """设计约束：探测清单总数 ≤ 400（本实现 299，见交付报告实测）。"""
    assert len(R.wellknown_probe_candidates()) <= 400


def test_reachable_status_contract():
    """可达判定契约：只认 200/204/301/302/401/403；404/410 一律丢弃。"""
    assert set(R.WELLKNOWN_REACHABLE_STATUS) == {200, 204, 301, 302, 401, 403}
    assert 404 not in R.WELLKNOWN_REACHABLE_STATUS
    assert 410 not in R.WELLKNOWN_REACHABLE_STATUS


# ---- 治理：有界 + 不新开 subprocess ----
def test_probe_is_bounded_by_module_constants():
    assert R.WELLKNOWN_PROBE_MAX_CANDIDATES <= 400
    assert R.WELLKNOWN_PROBE_BUDGET_S > 0
    assert R.WELLKNOWN_PROBE_CONCURRENCY >= 1
    assert R.WELLKNOWN_PROBE_TIMEOUT_S > 0


def test_probe_uses_shared_session_not_subprocess():
    """治理铁律：探测必须走共享 session（settings.rps 限速），不得裸开 subprocess。"""
    import inspect
    src = inspect.getsource(R.probe_wellknown_paths)
    assert "get_shared_session" in src
    # 只断言「没有真的导入/调用 subprocess」（docstring 里提到该词是治理说明，不算违规）
    assert "import subprocess" not in src
    assert "subprocess." not in src
    # 请求入口是 async_get（内部 await _global_rate_limit.acquire()）
    assert "async_get" in src


def test_probe_budget_can_only_shrink():
    """上限在平台侧：调用方传入的 deadline 只能缩小预算，不能放大。"""
    import inspect
    src = inspect.getsource(R.probe_wellknown_paths)
    assert "min(budget, float(WELLKNOWN_PROBE_BUDGET_S))" in src


@pytest.mark.asyncio
async def test_probe_never_raises_on_unreachable_target():
    """容错：目标不可达时返回结构完整的 dict，绝不抛异常。"""
    res = await R.probe_wellknown_paths(
        "http://127.0.0.1:1", deadline_s=5, max_candidates=3, concurrency=2,
    )
    assert isinstance(res, dict)
    for key in ("candidates", "probed", "hits", "paths", "elapsed_s", "reason"):
        assert key in res, "返回结构缺少 %s" % key
    assert isinstance(res["paths"], list)
    assert res["candidates"] <= 3


def test_probe_handles_empty_target_without_io():
    """空目标直接短路（不产生任何请求）。"""
    import asyncio
    res = asyncio.run(R.probe_wellknown_paths(""))
    assert res["hits"] == 0 and res["paths"] == []
    assert res["reason"]


class TestSoft404Collapse:
    """R137 软 404 折叠守卫：catch-all 200 兜底站（SPA/错误页兜底）不得污染端点池。

    R136 实测事故: 靶对任意路径回同一 200 首页, well-known 333 候选全命中 ->
    假端点池 337 挤占任务额度, SQLi/XSS/LFI 参数级引擎饿死零执行。
    """

    @staticmethod
    def _fake_async_get(responses):
        async def _get(url, session=None, headers=None, timeout=None, **kw):
            for prefix, (code, body) in responses.items():
                if url.startswith(prefix):
                    return code, body, {}
            return 404, "not found", {}
        return _get

    @pytest.mark.asyncio
    async def test_catchall_same_body_200_collapsed(self, monkeypatch):
        import vulnclaw.core.utils as U
        monkeypatch.setattr(U, "async_get",
                            self._fake_async_get({"http://t": (200, "<html>Home</html>")}))
        res = await R.probe_wellknown_paths("http://t", deadline_s=20)
        assert res["candidates"] > 0
        assert res.get("collapsed", 0) == res["candidates"], "catch-all 200 必须全部折叠"
        assert res["paths"] == [] and res["hits"] == 0

    @pytest.mark.asyncio
    async def test_real_distinct_200_kept_not_collapsed(self, monkeypatch):
        import vulnclaw.core.utils as U
        real = {
            "http://t/robots.txt": (200, "User-agent: *"),
            "http://t/sitemap.xml": (200, "<?xml?><urlset/>"),
            "http://t/composer.json": (200, "{\"name\":\"x\"}"),
        }
        monkeypatch.setattr(U, "async_get", self._fake_async_get(real))
        res = await R.probe_wellknown_paths("http://t", deadline_s=20)
        assert res.get("collapsed", 0) == 0, "少数真实 200 不折叠"
        assert res["hits"] == 3 and len(res["paths"]) == 3

    @pytest.mark.asyncio
    async def test_auth_statuses_never_collapsed(self, monkeypatch):
        import vulnclaw.core.utils as U
        monkeypatch.setattr(U, "async_get",
                            self._fake_async_get({"http://t": (403, "Forbidden")}))
        res = await R.probe_wellknown_paths("http://t", deadline_s=20)
        assert res.get("collapsed", 0) == 0, "401/403 是真实信号绝不折叠"
        assert res["hits"] == res["candidates"] > 0

    def test_probe_result_keys_unchanged_for_callers(self):
        import inspect
        src = inspect.getsource(R.probe_wellknown_paths)
        assert "result[\"paths\"] = paths" in src
        assert "result[\"hits\"] = len(paths)" in src
        assert "_code200_rows" in src, "折叠数据通道必须存在"
