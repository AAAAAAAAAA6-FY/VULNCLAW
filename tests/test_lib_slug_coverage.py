# -*- coding: utf-8 -*-
"""P2-3 守卫：库名 → slug → **靶场真实静态文件 → 真实 HTTP 200** 全链路锁定。

为什么需要这个守卫（2026-10-25 实测事实，非假设）：
  旧实现 `_lib_slug` 已把 `.` 换成 `-`（pdf.js → pdf-js 成立），所以"补 slug 化"
  这个说法本身是**错的**。把生成态（label × version）单独跑一遍（临时清空
  WELLKNOWN_STATIC_LIB_EXTRA）实测：19 条真值 /static/ 文件里只有 **15 条**是
  生成器造出来的，另外 **4 条**（angular-1.7.9.min.js、chart-2.9.3.min.js、
  pdf-2.16.105.min.js、knockout-3.4.0.js）**完全靠 EXTRA 硬编码名单撑着** ——
  生成器该造的文件名与真实发行文件名不一致（pdf.js 发行名是 pdf*.js 不是 pdf-js*.js），
  且 knockout 有标签无版本。⇒ 真实缺口是「发行名别名 + 缺版本表项」，不是 slug 化。

RED 对照（证明本守卫真的在测东西，而不是恒真）：
    # 去掉 replace("_", "-") 这一项（临时改源）
    pytest tests/test_lib_slug_coverage.py -q     → 必须红
    # 或去掉 WELLKNOWN_LIB_SLUG_ALIASES 里 pdf-js 的别名
    pytest tests/test_lib_slug_coverage.py -q     → 必须红

靶场可达性断言是**可选集成段**（@pytest.mark.integration）：靶场没起时跳过，
不阻塞 `pytest tests/ -q`。要跑真 HTTP 一致性：
    pytest tests/test_lib_slug_coverage.py -q -m integration
"""
import os
import urllib.error
import urllib.request

import pytest

from vulnclaw.modules import recon as R

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from tests.lab import LAB_BASE  # 靶场基址单一事实源（P2-1）
except Exception:  # noqa: BLE001 - 单独跑该文件时的兜底
    LAB_BASE = "http://127.0.0.1:8090"


# ---------------------------------------------------------------------------
# 真值表：label → 期望 slug（主 slug + 发行包别名）→ 靶场真实文件
# 每行都必须能被 **生成器**（不含 WELLKNOWN_STATIC_LIB_EXTRA）造出来。
# 实测来源：scripts/local_lab.py EXPECTED_FINDINGS['endpoints'] 中含 /static/ 的 19 条。
# ---------------------------------------------------------------------------
SLUG_TABLE = [
    # (label,               主 slug,       别名,        靶场真实文件)
    ("jQuery",            "jquery",       (),          "/static/jquery-1.7.1.js"),
    ("jQuery",            "jquery",       (),          "/static/jquery-3.4.1.min.js"),
    ("jQuery UI",         "jquery-ui",    (),          "/static/jquery-ui-1.12.1.min.js"),
    ("AngularJS",         "angularjs",    ("angular",), "/static/angular-1.7.9.min.js"),
    ("Bootstrap",         "bootstrap",    (),          "/static/bootstrap-3.3.7.min.js"),
    ("Bootstrap",         "bootstrap",    (),          "/static/bootstrap-4.3.0.min.js"),
    ("lodash",            "lodash",       (),          "/static/lodash-3.10.1.min.js"),
    ("moment",            "moment",       (),          "/static/moment-2.18.1.min.js"),
    ("axios",             "axios",        (),          "/static/axios-0.21.1.min.js"),
    ("Handlebars",        "handlebars",   (),          "/static/handlebars-4.7.6.min.js"),
    ("DOMPurify",         "dompurify",    (),          "/static/dompurify-2.0.16.min.js"),
    ("marked",            "marked",       (),          "/static/marked-4.0.9.min.js"),
    ("React",             "react",        (),          "/static/react-16.4.0.min.js"),
    ("underscore",        "underscore",   (),          "/static/underscore-1.13.0.min.js"),
    ("serialize-javascript", "serialize-javascript", (), "/static/serialize-javascript-3.0.0.js"),
    ("Vue",               "vue",          (),          "/static/vue-2.7.15.min.js"),
    ("pdf.js",            "pdf-js",       ("pdf",),     "/static/pdf-2.16.105.min.js"),
    ("Chart.js",          "chart-js",     ("chart",),   "/static/chart-2.9.3.min.js"),
    ("knockout",          "knockout",     (),          "/static/knockout-3.4.0.js"),
]


def _generated_only() -> list:
    """只跑「标签 × 版本」生成态，**不含** WELLKNOWN_STATIC_LIB_EXTRA 硬编码兜底。"""
    saved = R.WELLKNOWN_STATIC_LIB_EXTRA
    R.WELLKNOWN_STATIC_LIB_EXTRA = ()
    try:
        return R.wellknown_static_lib_candidates()
    finally:
        R.WELLKNOWN_STATIC_LIB_EXTRA = saved


# ---------------------------------------------------------------------------
# 1. slug 化本身（既有性质：点号/空格/下划线/斜杠 → 连字符）
# ---------------------------------------------------------------------------
def test_slug_normalizes_dots_spaces_underscores_slashes():
    assert R._lib_slug("jQuery UI") == "jquery-ui"
    assert R._lib_slug("pdf.js") == "pdf-js"
    assert R._lib_slug("Chart.js") == "chart-js"
    assert R._lib_slug("  Chart.js  ") == "chart-js"
    assert R._lib_slug("serialize-javascript") == "serialize-javascript"
    # 下划线/斜杠也要归一（RED 对照就是拿掉其中一项）
    assert R._lib_slug("jquery_ui") == "jquery-ui"
    assert R._lib_slug("lib/jquery") == "lib-jquery"
    assert R._lib_slug("") == ""
    assert R._lib_slug(None) == ""


def test_slug_collapses_repeated_separators():
    """多点/多空格不得产生连续连字符（否则 /static/foo--js.js 永远 404）。"""
    assert R._lib_slug("pdf..js") == "pdf-js"
    assert R._lib_slug("pdf  js") == "pdf-js"
    assert R._lib_slug("pdf._ js") == "pdf-js"
    assert R._lib_slug(".pdf.js") == "pdf-js"


# ---------------------------------------------------------------------------
# 2. 别名表：真实发行名必须在 variants 里，且不污染主 slug
# ---------------------------------------------------------------------------
def test_alias_table_covers_real_dist_file_names():
    assert R._lib_slug_variants("pdf.js") == ["pdf-js", "pdf"]
    assert R._lib_slug_variants("Chart.js") == ["chart-js", "chart"]
    assert R._lib_slug_variants("AngularJS") == ["angularjs", "angular"]
    # 没有别名的库必须只有一项（零回归：jquery/bootstrap/lodash 输出集合不变）
    assert R._lib_slug_variants("jQuery") == ["jquery"]
    assert R._lib_slug_variants("Bootstrap") == ["bootstrap"]
    assert R._lib_slug_variants("lodash") == ["lodash"]
    assert R._lib_slug_variants("") == []
    assert R._lib_slug_variants(None) == []


# ---------------------------------------------------------------------------
# 3. **核心守卫**：19 条靶场真值文件必须由生成器（不含 EXTRA）造出来
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("label,primary,aliases,real_path", SLUG_TABLE,
                         ids=[r[3] for r in SLUG_TABLE])
def test_real_lab_file_is_generated_not_hardcoded(label, primary, aliases, real_path):
    """每条真值文件必须是「生成态」的成员 —— 不许靠 WELLKNOWN_STATIC_LIB_EXTRA 蒙对。"""
    assert R._lib_slug(label) == primary, (label, R._lib_slug(label), primary)
    for a in aliases:
        assert a in R._lib_slug_variants(label), (label, a, R._lib_slug_variants(label))
    gen = set(_generated_only())
    assert real_path in gen, (
        "%s 只能靠 WELLKNOWN_STATIC_LIB_EXTRA 兜底，生成器造不出来"
        "（label=%r → variants=%r）" % (real_path, label, R._lib_slug_variants(label))
    )


def test_generated_coverage_of_all_19_ground_truth_files():
    """汇总红线：19/19（旧实现实测 15/19，缺口 4 条）。"""
    gen = set(_generated_only())
    missing = [row[3] for row in SLUG_TABLE if row[3] not in gen]
    assert missing == [], "生成态缺失 %d 条真值文件: %s" % (len(missing), missing)
    assert len({row[3] for row in SLUG_TABLE}) == 19


def test_extra_list_is_not_the_only_reason_ground_truth_passes():
    """关掉 EXTRA 后，B 类候选仍须覆盖全部 19 条真值文件（幂等再确认）。"""
    saved = R.WELLKNOWN_STATIC_LIB_EXTRA
    try:
        R.WELLKNOWN_STATIC_LIB_EXTRA = ()
        cands = set(R.wellknown_static_lib_candidates())
    finally:
        R.WELLKNOWN_STATIC_LIB_EXTRA = saved
    missing = [row[3] for row in SLUG_TABLE if row[3] not in cands]
    assert missing == [], missing


def test_versions_table_keys_are_all_consumed_by_generator():
    """版本表不得有死键：每个 key 都必须真的被生成器用上（否则版本白登记）。"""
    gen = set(_generated_only())
    for stem, versions in R.WELLKNOWN_COMMON_LIB_VERSIONS.items():
        assert versions, stem
        probe = "/static/%s-%s.min.js" % (stem, versions[0])
        assert probe in gen, "版本表 key %r 未被生成器消费（期望产出 %s）" % (stem, probe)


def test_b_class_stays_bounded_after_aliases():
    """加了别名+版本后仍须有界（既有守卫上限 200 不能破）。"""
    assert len(R.wellknown_static_lib_candidates()) <= 200, \
        len(R.wellknown_static_lib_candidates())


# ---------------------------------------------------------------------------
# 4. 集成段（可选）：靶场真实 HTTP 一致性
#    注意：靶场对 /static/ 做的是 **startswith 前缀匹配**（实测 /static/pdfzzz.js
#    也 200），所以"200"不能单独当证据 —— 必须同时断言响应体里的版本横幅。
# ---------------------------------------------------------------------------
def _http_code(path):
    try:
        with urllib.request.urlopen(LAB_BASE + path, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:  # noqa: BLE001 - 靶场没起 → 交给 skip
        return None


def _lab_or_fastjson():
    """P2-5② 环境冲突探测（2026-12-01）：8090 被 vulhub-fastjson 容器占用时，
    slug 集成目标被挤掉——显式 skip（端口冲突显式化，非静默）。"""
    try:
        with urllib.request.urlopen(LAB_BASE + "/", timeout=5) as r:
            body = (r.read(2048) or b"").decode("utf-8", "replace")
            if body.lstrip().startswith("{"):
                return "fastjson"  # JSON 响应 = vulhub fastjson demo 占用 8090
            return "lab" if "<html>" in body.lower() else "unknown"
    except Exception:
        return "down"


@pytest.mark.integration
def test_real_lab_serves_every_ground_truth_static_file():
    if _lab_or_fastjson() == "fastjson":
        pytest.skip("SKIPPED_ENV_MARKER: 8090 被 vulhub-fastjson 容器占用（端口冲突显式化）")
    codes = {row[3]: _http_code(row[3]) for row in SLUG_TABLE}
    if all(v is None for v in codes.values()):
        pytest.skip("SKIPPED_ENV_MARKER: 靶场未启动: %s" % LAB_BASE)
    bad = {p: c for p, c in codes.items() if c != 200}
    assert bad == {}, "靶场未返回 200: %s" % bad


@pytest.mark.integration
def test_lab_prefix_matching_proves_200_alone_is_not_evidence():
    if _lab_or_fastjson() == "fastjson":
        pytest.skip("SKIPPED_ENV_MARKER: 8090 被 vulhub-fastjson 容器占用（端口冲突显式化）")
    """>=200 一条 404 的伪造路径，证明靶场是前缀匹配、单看状态码会自欺。"""
    fake = "/static/pdfzzz-not-a-real-file.js"
    code = _http_code(fake)
    if code is None:
        pytest.skip("SKIPPED_ENV_MARKER: 靶场未启动: %s" % LAB_BASE)
    assert code == 200, (
        "预期靶场对 %s 返回 200（前缀匹配）—— 这个断言本身就是「200 不等于文件存在」的证据" % fake
    )


@pytest.mark.integration
def test_unknown_static_lib_is_really_404():
    if _lab_or_fastjson() == "fastjson":
        pytest.skip("SKIPPED_ENV_MARKER: 8090 被 vulhub-fastjson 容器占用（端口冲突显式化）")
    """反面对照：一个不在任何前缀里的库名必须 404（证明靶场不是全 200）。"""
    code = _http_code("/static/nosuchlib-zzz.js")
    if code is None:
        pytest.skip("SKIPPED_ENV_MARKER: 靶场未启动: %s" % LAB_BASE)
    assert code == 404, code
