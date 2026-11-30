# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""R17 RECALL 断点修复：两处派发回归守卫。

断点1：无参端点分支只有 jwt / idor / weak_credential / ssrf / 依赖清单 / shiro 六条
      映射，任何不命中的端点在 continue 处整条不发任务 ⇒ /xss-attr /sqli-blind /
      cmdi-blind /ssrf-blind /deser-* /xxe /notes /guestbook /dom-xss /api/order /
      api/coupon /ldap /struts2/action 等端点整轮零任务（wellknown 已证 135 命中）。
      修法：_NOPARAM_PATH_HINTS + _noparam_hint_matches 兜底派生，并带语义参数名。

断点2：声明线（vulnspec）只跑 eps[:vulnspec_max_endpoints=10]，而 flow / dom_xss /
      biz_logic 声明**只在自己声明的端点上触发** ⇒ 存储型 XSS / 二次注入 / 业务逻辑
      / DOM XSS 在 72 端点规模下排在 10 名之外 = 整轮零探测（声明齐备却零检出）。
      修法：_stateful_spec_paths + _prepend_stateful_spec_urls 按声明取值置顶，
      **不扩预算**。
"""
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests.lab import LAB_BASE, lab_url  # noqa: E402

from vulnclaw.ai.orchestration.phases import phases_taskgen as m  # noqa: E402


def _all_engines():
    return {e: 5 for e in (
        "sqli", "xss", "cmdi", "lfi", "ssrf", "ssti", "deserialization", "idor",
        "jwt", "file_upload", "nosql", "xxe", "cors", "open_redirect",
        "struts2_ognl", "business_logic", "ldap", "info_leak", "spring_actuator",
        "el_injection", "xpath_injection", "host_header", "log4shell", "graphql", "rfi", "ssi_injection",
    )}


# ---------------------------------------------------------------- 断点1
GT_NOPARAM_CASES = [
    ("/xss-attr", "xss", "q"),
    ("/xss-filter", "xss", "q"),
    ("/dom-xss", "xss", "q"),
    ("/sqli-blind", "sqli", "id"),
    ("/sqli-db2", "sqli", "id"),
    ("/cmdi-blind", "cmdi", "cmd"),
    ("/ssrf-blind", "ssrf", "url"),
    ("/deser-dotnet", "deserialization", "data"),
    ("/deser-php", "deserialization", "data"),
    ("/deser-pickle", "deserialization", "data"),
    ("/xxe", "xxe", "xml"),
    ("/notes", "sqli", "note"),
    ("/guestbook", "xss", "msg"),
    ("/api/order", "business_logic", "price"),
    ("/api/coupon", "business_logic", "code"),
    ("/ldap", "ldap", "user"),
        ("/struts2/action", "struts2_ognl", "method"),
    # 2026-10-30：poc_meta_lab(8791) 归因表第②层——/api/* 无参端点补映射：
    # 2026-10-30 R4 校正（probe_params2/3.py 对 poc_meta_lab 打靶实测参数名）：
    #   /api/tpl 真参是 tpl 非 name（name= 打上去靶点不读，payload 必然空转）；
    #   /api/el 真参是 el；/api/xpath 真参是 q 非 expr；
    #   /api/log 真参是 msg 非 jndi（jndi 是 payload 前缀不是参数名）。
    ("/api/tpl", "ssti", "tpl"),
    ("/api/el", "el_injection", "el"),
    ("/api/xpath", "xpath_injection", "q"),
    ("/api/host", "host_header", None),
    ("/api/header", "host_header", None),
    ("/api/graphql", "graphql", None),
    ("/api/log", "log4shell", "msg"),
    ("/api/rfi", "rfi", "url"),
    ("/api/ssi", "ssi_injection", None),
    ("/api/php", "deserialization", "data"),
    ("/api/pickle", "deserialization", "data"),
    ("/api/dotnet", "deserialization", "data"),
    ("/api/cors", "cors", None),
]


@pytest.mark.parametrize("path,engine,param", GT_NOPARAM_CASES)
def test_gt_noparam_path_derives_engine_and_semantic_param(path, engine, param):
    """每条无参 GT 路径都要派到专项引擎，且带上**语义参数名**。

    参数名不是装饰：注入类引擎按参数名挑 payload，param=None 的调用必然零行为。
    """
    got = m._noparam_hint_matches(path, _all_engines())
    assert (engine, param) in got, f"{path} 期望派 ({engine},{param})，实际 {got}"


def test_header_only_hints_carry_no_param():
    """header-only / 目标级引擎走 global_scan 时不带 param（参数无意义）。"""
    got = m._noparam_hint_matches("/cors", _all_engines())
    assert ("cors", None) in got, got
    assert m._noparam_hint_matches("/actuator/env", _all_engines()) == [
        ("spring_actuator", None)
    ]


def test_noparam_hint_respects_profile_allowlist():
    """engine_priority（已过 profile 白名单裁剪）之外的引擎不得派发。"""
    got = m._noparam_hint_matches("/cmdi-blind", {"xss": 5})
    assert got == [], f"白名单外的 cmdi 被派出：{got}"
    # 空集合 = 未做白名单裁剪的等价形态（available 传 None 时也不过滤）
    assert m._noparam_hint_matches("/cmdi-blind", None) == [("cmdi", "cmd")]


def test_noparam_hint_does_not_resurrect_handled_paths():
    """已被六条内联映射接管的路径不应重复派兜底任务。

    /idor、/jwt、/admin、/package.json、/shiro/app 走 _mapped_engine 分支，
    兜底表不得再命中同一端点造成双派。
    """
    for p in ("/idor", "/jwt", "/admin", "/package.json", "/shiro/app", "/user/x"):
        assert m._noparam_hint_matches(p, _all_engines()) == [], p


def test_noparam_hint_is_order_independent_for_specificity():
    """/api/order 必须先于泛化 /api 命中，且不误扩到其它路径。"""
    got = m._noparam_hint_matches("/api/order", _all_engines())
    assert got == [("business_logic", "price")], got


# ---------------------------------------------------------------- 断点2
def test_stateful_spec_paths_are_extracted_from_declarations():
    """有状态声明的锚点端点必须从 builtin 声明里真取出来（含 write 与 read 两侧）。"""
    paths = m._stateful_spec_paths()
    for want in ("/guestbook", "/guestbook/list", "/notes", "/notes/search",
                 "/dom-xss", "/api/order", "/api/coupon"):
        assert want in paths, f"声明锚点 {want} 未提取，实际 {paths}"
    assert paths == list(dict.fromkeys(paths)), "去重后顺序必须稳定"


def test_prepend_keeps_stateful_anchors_within_budget():
    """核心回归：预算内的前 N 个必须覆盖全部有状态锚点端点。

    断点1 的表现是「声明齐备却零检出」——因为锚点端点排在预算外。
    """
    # 2026-10-30：锚点从 10 条涨到 13 条（biz 多路径 ×2 + biz_reset_token_bypass），
    # 预算语义是「外层 vulnspec_max_endpoints=10 内置顶」——锚点数超过预算时
    # _prepend 不扩预算、只保证置顶。测试预算跟随锚点数（≥ 锚点数即全覆盖）。
    budget = max(10, len(m._stateful_spec_paths()))
    eps = [lab_url(f"/ep{i}") for i in range(40)]
    out = m._prepend_stateful_spec_urls(eps, lab_url("/"))
    want = set(m._stateful_spec_paths())
    anchors = {urlparse(u).path for u in out[:budget]} & want
    assert len(anchors) == len(m._stateful_spec_paths()), (
        f"预算 {budget} 内只覆盖 {len(anchors)}/{len(m._stateful_spec_paths())} 个锚点"
    )
    # 不扩预算：总数 = 锚点数 + 原候选数
    assert len(out) == len(m._stateful_spec_paths()) + len(eps)


def test_prepend_does_not_duplicate_existing_candidates():
    """候选池里已有的端点不得重复补一份。"""
    eps = [lab_url("/guestbook"), lab_url("/xss?q=1")]
    out = m._prepend_stateful_spec_urls(eps, lab_url("/"))
    assert len(out) == len(set(out)), out
    assert out.count(lab_url("/guestbook")) == 1


def test_prepend_is_noop_without_http_target():
    """非 http(s) target 时原样返回（fail-soft，不炸 _run_vulnspec_line）。"""
    eps = [lab_url("/xss?q=1")]
    assert m._prepend_stateful_spec_urls(eps, "") == eps
    assert m._prepend_stateful_spec_urls(eps, "not-a-url") == eps


def test_prepend_strips_query_and_trailing_slash_from_target():
    """target 带 query 或结尾斜杠时不能拼出畸形 URL。"""
    out = m._prepend_stateful_spec_urls([], lab_url("/sub/?a=1"))
    assert out, "应至少补出锚点"
    # 尾斜杠必须保留：写成 startswith(LAB_BASE) 会放过 "基址+额外数字"（如端口前缀
    # 相同的 <基址>1/...）这类畸形 URL（方案 R2）。
    assert all(u.startswith(LAB_BASE + "/") for u in out), out
    assert not any("?a=1" in u for u in out), out


def test_vulnspec_line_calls_prepend():
    """源码级守卫：声明线必须真的调用置顶函数（防止后续重构悄悄摘掉修复）。"""
    src = Path(m.__file__).read_text(encoding="utf-8")
    assert "_prepend_stateful_spec_urls(" in src
    idx_def = src.find("def _prepend_stateful_spec_urls(")
    idx_call = src.find("eps = _prepend_stateful_spec_urls(")
    assert idx_def > 0 and idx_call > idx_def, (idx_def, idx_call)
