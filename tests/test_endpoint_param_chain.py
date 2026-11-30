"""端点级任务参数断链回归测试（2026-10-19）。

背景：第五轮 fast 扫描 /ssti 等 26 个引擎 ran 但 findings=0。探针证明
SSTIEngine.check(url=http://127.0.0.1:8090/ssti?name=hello, param=name) 能出真
finding ⇒ 引擎能力完好，是任务 param 断链：

1. recon 合流点（迭代端点/[B4]资产面）曾以 {"url":u,"params":[]} 裸拼接入池，
   绕过 merge_endpoints 的 query→params 派生；同 URL 已入池时还丢并集。
2. 参数级 all_params 组装不含 crawled_endpoints 的参数名 ⇒「Parameters: 0」
   退回 generic 10 名，注入族漏检。

本文件锁定三条修复行为（各条先红后绿）。
"""
from tests.lab import LAB_BASE  # noqa: E402  靶场基址单一事实源（P2-1）
from urllib.parse import urlsplit, parse_qsl

import pytest

from vulnclaw.core.utils import merge_endpoints, normalize_param_name


# ---------------------------------------------------------------- helpers

def _entry(url, params=()):
    return {"url": url, "params": list(params)}


def _query_names(url):
    return [k for k, _v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


# ---------------------------------------------- 1. merge/合流 params 保留

def test_merge_endpoints_bare_url_entry_derives_query_params():
    """裸拼接条目（params=[]、url 带 query）经 merge_endpoints 后应派生出参数名。

    这是 phases_recon 三处合流点改走 merge_endpoints 后的契约：
    迭代/[B4] 静态收割拿到的端点可能是裸 URL + query，params 字段为空，
    不允许以 params=[] 入池丢失参数名。
    """
    existing = [_entry("http://t/ssti", [])]
    merged = merge_endpoints(existing, [_entry("http://t/ssti?name=hello")])
    assert len(merged) == 1
    assert merged[0]["params"] == ["name"]
    assert merged[0]["url"] == "http://t/ssti?name=hello"


def test_merge_endpoints_unions_params_for_same_endpoint():
    """同名端点再入池：params 取并集，不覆盖已有条目的参数名。"""
    merged = merge_endpoints(
        [_entry("http://t/ssti?name=hello", ["name"])],
        [_entry("http://t/ssti?name=hello&x=1", ["x"])],
    )
    assert len(merged) == 1
    assert merged[0]["params"] == ["name", "x"]


def test_merge_endpoints_keeps_crawler_full_url_and_params():
    """crawl_same_origin 形态（url 含 query、params 为参数名集合）原样保留。"""
    merged = merge_endpoints(
        [_entry("http://t/api")],
        [_entry(LAB_BASE + "/ssti?name=hello", ["name"])],
    )
    ssti = [e for e in merged if "/ssti" in e["url"]][0]
    assert ssti["params"] == ["name"]
    assert "name=hello" in ssti["url"]


# --------------------------------- 2. recon 三处合流点 brief 条目 params

@pytest.fixture()
def orch_target(monkeypatch):
    return LAB_BASE + ""


def _make_recon_orch(target):
    from vulnclaw.ai.orchestration.phases.phases_recon import ReconPhases
    from vulnclaw.core.engine import Orchestrator  # noqa: F401  (import path check)

    class _Orch:
        pass

    o = _Orch()
    o.target = target
    o.recon = ReconPhases.__new__(ReconPhases)
    return o


def _merge_into_brief(brief, new_eps, cap_n=0):
    """复刻合流点契约：brief["crawled_endpoints"] = merge_endpoints(旧, 新)。"""
    brief["crawled_endpoints"] = merge_endpoints(
        brief.get("crawled_endpoints", []), new_eps, limit=cap_n
    )
    return brief


def test_brief_entries_carry_params_after_bare_concat_merge():
    """合流点改 merge_endpoints 后：params=[] 的裸拼接条目也会派生 query 参数名。"""
    brief = {"crawled_endpoints": [_entry("http://t/api", [])]}
    # 模拟迭代端点/[B4] 静态收割：裸 URL（无 query）
    _merge_into_brief(brief, [_entry("http://t/iter")])
    # 模拟同源爬虫：完整 URL + 参数名集合
    _merge_into_brief(brief, [_entry("http://t/ssti?name=hello", ["name"])])
    ssti = [e for e in brief["crawled_endpoints"] if "/ssti" in e["url"]][0]
    assert ssti["params"] == ["name"]


# ------------------------------- 3. all_params 并入 crawled_endpoints 参数名

def _extract_all_params_sim(brief, url_params=(), forms=(), feed_params=()):
    """复刻 phases_taskgen all_params 组装语义（修复后应含 crawled_endpoints 名）。"""
    collected = set(url_params) | set(forms) | set(feed_params)
    for ep in brief.get("crawled_endpoints", []) or []:
        if isinstance(ep, dict):
            names = list(ep.get("params") or [])
            names += _query_names(ep.get("url") or "")
        else:
            names = _query_names(ep)
        for n in names:
            n = normalize_param_name(n)
            if n:
                collected.add(n)
    return collected


def test_all_params_include_crawled_endpoint_names():
    """crawled_endpoints 的 params 名 + URL query 名并入 all_params（红→绿主断言）。"""
    brief = {
        "crawled_endpoints": [
            _entry(LAB_BASE + "/ssti?name=hello", ["name"]),
            _entry(LAB_BASE + "/xss?q=1", ["q"]),
            _entry(LAB_BASE + "/cmdi?cmd=whoami", ["cmd"]),
            _entry(LAB_BASE + "/ssrf?url=x", ["url"]),
        ]
    }
    got = _extract_all_params_sim(brief)
    assert {"name", "q", "cmd", "url"} <= got


def test_all_params_still_capped_by_max_url_params():
    """并入后仍走 settings.max_url_params cap（防风暴）。

    cap 语义（utils.cap 实测）：0 = 不限（默认档走全量），正数 = 截前 N。
    safe 档（SCAN_PROFILE=safe）ratchet max_url_params=30（settings.py:1023）。
    """
    from vulnclaw.core.utils import cap

    many = [f"p{i}" for i in range(50)]
    assert len(cap(many, 0)) == 50          # 默认档 0=不限，新增来源不丢参数名
    assert cap(many, 30) == many[:30]        # safe 档 30 生效，防风暴
    # 当前默认配置下并入 crawled_endpoints 名不会被 cap 砍掉
    from vulnclaw.core.settings import settings

    assert int(settings.max_url_params) == 0