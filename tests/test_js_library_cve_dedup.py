"""JsLibraryCveEngine 同 CVE 重复 finding 去重回归测试（离线）。

2026-10-21 修复背景：同一份静态库文件在目标站上有多个别名副本
（lodash.js / lodash-3.10.1.js / lodash-3.10.1.min.js），引擎对每个 URL 各产一条 finding，
最终报告里“前端组件漏洞”48 条只有 18 个不同 CVE。合并层的 finding_dedup_key 含 url，
所以只能在产生端（本引擎）折叠。

锁死两件事：
  1. 同 URL + 同 CVE + 同版本 → 只能剩 1 条（别名副本也算）；
  2. 同 CVE 但版本不同（lodash 3.10.1 / 4.17.20 都中 CVE-2020-8203）→ 必须保留 2 条。

同时锁死不能回归：同一 basename 但 query 不同（?n=0..49）是不同请求实例，
必须逐条保留（否则 tests/test_js_library_cve_concurrency.py 的 50 条会变 1 条）。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
import pytest

import vulnclaw.engines.logic_leak_engines_2 as mod
from vulnclaw.engines.logic_leak_engines_2 import JsLibraryCveEngine


def _finding(url: str, cve: str, lib: str, ver: str) -> dict:
    """按引擎真实产出形状造一条组件 finding。"""
    return {
        "url": url,
        "parameter": "",
        "type": f"前端组件漏洞（组件 · {cve}）：{lib} {ver}",
        "severity": "High",
        "engine_confidence": "高",
        "confidence": "medium",
        "evidence": f"在 {url} 检出 {lib} {ver}，命中 {cve}",
        "recommendation": "升级组件",
        "remediation": "升级组件",
        "method": "GET",
        "component_library": lib,
        "component_version": ver,
        "component_safe_version": "0.0.0",
        "component_cve": cve,
        "cvss": 7.4,
    }


def test_same_cve_same_url_merges_to_one():
    """同 URL + 同 CVE + 同版本 → 5408并成 1 条。"""
    url = LAB_BASE + "/static/lodash-3.10.1.js"
    out = JsLibraryCveEngine._dedupe_component_findings(
        [
            _finding(url, "CVE-2020-8203", "lodash", "3.10.1"),
            _finding(url, "CVE-2020-8203", "lodash", "3.10.1"),
        ]
    )
    assert len(out) == 1, out
    assert out[0]["url"] == url


def test_same_cve_alias_copies_merge_to_one():
    """同内容的多个别名副本（同 CVE 同版本）折叠成 1 条。"""
    base = LAB_BASE + "/static/"
    out = JsLibraryCveEngine._dedupe_component_findings(
        [
            _finding(base + "lodash-3.10.1.js", "CVE-2020-8203", "lodash", "3.10.1"),
            _finding(base + "lodash-3.10.1.min.js", "CVE-2020-8203", "lodash", "3.10.1"),
            _finding(base + "lodash.js", "CVE-2020-8203", "lodash", "3.10.1"),
        ]
    )
    assert len(out) == 1, out
    assert out[0]["url"].endswith("lodash-3.10.1.js"), out


def test_same_cve_different_versions_are_kept():
    """同 CVE 但版本不同 → 保留 2 条（lodash 3.10.1 / 4.17.20 都中 CVE-2020-8203）。"""
    base = LAB_BASE + "/static/"
    out = JsLibraryCveEngine._dedupe_component_findings(
        [
            _finding(base + "lodash.js", "CVE-2020-8203", "lodash", "3.10.1"),
            _finding(base + "lodash-4.17.20.js", "CVE-2020-8203", "lodash", "4.17.20"),
        ]
    )
    assert len(out) == 2, out
    assert {f["component_version"] for f in out} == {"3.10.1", "4.17.20"}, out


def test_different_cves_of_same_component_are_kept():
    """同组件同版本不同 CVE 不得合并。"""
    url = LAB_BASE + "/static/jquery-1.7.1.js"
    out = JsLibraryCveEngine._dedupe_component_findings(
        [
            _finding(url, "CVE-2020-11022", "jQuery", "1.7.1"),
            _finding(url, "CVE-2019-11358", "jQuery", "1.7.1"),
        ]
    )
    assert len(out) == 2, out


def test_different_query_instances_are_kept():
    """同 basename 但 query 不同 → 逐条保留（50 条并发场景）。"""
    out = JsLibraryCveEngine._dedupe_component_findings(
        [
            _finding(
                LAB_BASE + f"/static/jquery-1.7.1.js?n={i}",
                "CVE-2020-11022",
                "jQuery",
                "1.7.1",
            )
            for i in range(50)
        ]
    )
    assert len(out) == 50, len(out)
    assert len({f["url"] for f in out}) == 50


def test_findings_without_component_fields_pass_through():
    """没有 component_* 字段的 finding 不得被误折叠。"""
    a = {"url": LAB_BASE + "/x", "type": "其他问题"}
    b = {"url": LAB_BASE + "/x", "type": "其他问题"}
    out = JsLibraryCveEngine._dedupe_component_findings([a, b])
    assert len(out) == 2, out


@pytest.mark.asyncio
async def test_engine_scan_collapses_alias_copies(monkeypatch):
    """端到端：endpoints 里的别名副本只能产出 1 条。"""

    async def _get(url, **kwargs):  # noqa: ANN001, ANN003 - 只需兼容调用形状
        return (200, "/*! lodash v3.10.1 */", {})

    monkeypatch.setattr(mod, "async_get", _get)
    eps = [
        LAB_BASE + "/static/lodash-3.10.1.js",
        LAB_BASE + "/static/lodash-3.10.1.min.js",
        LAB_BASE + "/static/lodash.js",
        LAB_BASE + "/static/lodash.min.js",
    ]
    findings = await JsLibraryCveEngine().scan(
        LAB_BASE + "/", session=None, endpoints=eps
    )
    assert findings, "lodash 3.10.1 应该命中 CVE-2020-8203"
    # 2026-12-07：retire.js 数据面接线后 lodash 3.10.1 命中多条不同 CVE——别名折叠
    # 语义从「全折叠 1 条」收敛为「每 (组件,版本,CVE) 一条」（不同 CVE 必须保留）。
    cves = [f["component_cve"] for f in findings]
    assert len(cves) == len(set(cves)), cves
    assert "CVE-2020-8203" in cves, cves
    assert all(f["component_version"] == "3.10.1" for f in findings), cves
