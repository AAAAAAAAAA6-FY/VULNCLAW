"""JsLibraryCveEngine haystack 回归测试（离线，不依赖外网 / 不依赖真实靶场）。

2026-10-20 修复背景（F2）：旧实现只对响应体做 re.search，而真实 JS 文件的
库名与版本主要在**文件名**里（/static/jquery-1.7.1.js），文件头写作
"/*! jQuery v1.7.1 */"（空格 + v），旧正则要求 "jquery-1.7.1" 形态
=> 对 20 个真实 /static/*.js 命中 0/20。
修复后 haystack = URL 路径 + "\n" + 响应体，并复用 vulnspec 权威 CVE 表
（spec id = component_version_disclosure，版本 < vulnerable_below 即脆弱）。

这些测试锁死三件事：
  1. 版本只在 URL 路径里也必须命中（回归点）；
  2. 版本只在响应体 "Lib vX.Y.Z" 里也必须命中；
  3. 不脆弱的高版本不得误报；endpoints 只扫 .js 且去重。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import pytest

import vulnclaw.engines.logic_leak_engines_2 as mod
from vulnclaw.engines.logic_leak_engines_2 import JsLibraryCveEngine


def _fake_get(body: str, status: int = 200):
    """替身 async_get：固定返回 (status, body, headers) 三元组。"""

    async def _get(url, **kwargs):  # noqa: ANN001, ANN003 - 只需兼容调用形状
        return (status, body, {})

    return _get


@pytest.fixture
def patch_get(monkeypatch):
    """把引擎模块里的 async_get 换成离线替身。"""

    def _apply(body: str, status: int = 200):
        monkeypatch.setattr(mod, "async_get", _fake_get(body, status))

    return _apply


def test_vulnspec_signatures_available():
    """vulnspec 权威表必须可用且含阈值（否则修复会静默退化为旧内置表）。"""
    sigs = JsLibraryCveEngine()._load_vulnspec_signatures()
    assert sigs, "vulnspec component_version_disclosure 签名表为空"
    assert any(s.get("vulnerable_below") for s in sigs if isinstance(s, dict))
    assert any("jquery" in str(s.get("pattern", "")).lower() for s in sigs)


@pytest.mark.asyncio
async def test_version_in_url_path_is_detected(patch_get):
    """核心回归：版本只出现在 URL 路径里（响应体无版本）也必须命中。"""
    patch_get("/*! minified bundle, version stripped */")
    findings = await JsLibraryCveEngine().scan(
        LAB_BASE + "/static/jquery-1.7.1.js", session=None
    )
    # 2026-12-07：retire.js 数据面接线后单 URL 命中多条不同 CVE——检测语义改为
    # 「至少 1 条且 (url, cve) 唯一」；核心回归点（版本只在 URL 路径也命中）保住。
    assert len(findings) >= 1, findings
    assert len({(f["url"], f["component_cve"]) for f in findings}) == len(findings), findings
    f = findings[0]
    assert "组件" in f["type"] and "CVE" in f["type"]
    assert "jQuery" in f["type"] and "1.7.1" in f["type"]


@pytest.mark.asyncio
async def test_version_in_body_with_v_prefix_is_detected(patch_get):
    """文件头 "/*! jQuery v1.7.1 */"（空格 + v）形态也必须命中。"""
    patch_get("/*! jQuery v1.7.1 - jquery.org/license */")
    findings = await JsLibraryCveEngine().scan(LAB_BASE + "/app.js", session=None)
    assert len(findings) == 1, findings
    assert "组件" in findings[0]["type"] and "CVE" in findings[0]["type"]


@pytest.mark.asyncio
async def test_safe_version_not_reported(patch_get):
    """高版本（>= vulnerable_below）不得误报。"""
    patch_get("/*! jQuery v9.9.9 */")
    findings = await JsLibraryCveEngine().scan(
        LAB_BASE + "/static/jquery-9.9.9.min.js", session=None
    )
    assert findings == []


@pytest.mark.asyncio
async def test_endpoints_only_js_and_dedup(patch_get):
    """endpoints 分支：只扫 .js、去重、忽略非 .js。"""
    patch_get("/*! jQuery v1.7.1 */")
    eps = [
        LAB_BASE + "/static/jquery-1.7.1.js",
        LAB_BASE + "/static/jquery-1.7.1.js",
        LAB_BASE + "/index.html",
        LAB_BASE + "/static/jquery-1.7.1.js?v=1",
    ]
    findings = await JsLibraryCveEngine().scan(
        LAB_BASE + "/", session=None, endpoints=eps
    )
    urls = {f["url"] for f in findings}
    # index.html 被过滤；重复的 jquery 只扫一次；带 query 的 .js 路径仍是 .js ⇒ 保留
    assert LAB_BASE + "/index.html" not in urls
    assert urls == {
        LAB_BASE + "/static/jquery-1.7.1.js",
        LAB_BASE + "/static/jquery-1.7.1.js?v=1",
    }
    # 2026-12-07：去重语义 = 每 (URL, CVE) 至多 1 条（retire.js 数据面单 URL 多 CVE）。
    pairs = {(f["url"], f["component_cve"]) for f in findings}
    assert len(pairs) == len(findings), findings


def test_parse_version_supports_short_and_long_forms():
    """版本比较要吃得下 "3.5" / "3.5.0" / "16.4.1" 三种形态。"""
    p = JsLibraryCveEngine._parse_version
    assert p("3.5") == p("3.5.0")  # 短形态补零后等价
    assert p("3.4.1") < p("3.5.0")
    assert p("16.4.0") < p("16.4.1")
    assert p("1.7.1") < p("3.5.0")
    assert not p("")


def test_severity_never_below_low_and_handles_empty_cve():
    """severity 兜底：空 cve 不得抛异常，且不得低于 Low。"""
    eng = JsLibraryCveEngine()
    for cve in ("", "CVE-2020-11022", "CVE-2024-4367", "CVE-待标注"):
        sev = eng._severity_for_cve(cve)
        assert sev in ("Low", "Medium", "High", "Critical"), sev




@pytest.mark.asyncio
async def test_no_cve_hit_downgrades_to_hardening_not_placeholder(patch_get):
    """Round113 哑数据守卫：CVE 抽不到时不得再声称命中已知 CVE（占位词）。"""
    patch_get('jquery-migrate-1.2.0.min.js')
    findings = await JsLibraryCveEngine().scan(LAB_BASE + '/static/jquery-migrate-1.2.0.min.js', session=None)
    f = [x for x in findings if str(x.get('component_library', '')).lower() == 'jquery-migrate']
    assert f, 'jquery-migrate 1.2.0 must be detected via vulnspec no-CVE signature'
    for x in f:
        assert x['severity'] == 'Info', x
        assert x.get('cvss') == 0, x
        assert '未匹配已知 CVE' in x['type'], x
        assert x['type'].startswith('前端组件版本泄露'), x
        assert '命中' not in x['evidence'], x