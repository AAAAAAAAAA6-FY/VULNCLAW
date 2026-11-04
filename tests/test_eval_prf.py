# -*- coding: utf-8 -*-
"""评测闭环脚本（scripts/eval_prf.py）专项测试：声明匹配口径 + 组件/IDOR 判定。

为什么要单测这个脚本：
  它是整条声明线的"数字标尺"——标尺自身口径出错（匹配虚高/静默漏配），
  所有"改进前 vs 改进后"的评测结论都会失真。这里把口径钉死为可回归的断言：
  expect 关键词 → 声明 id 必须是**分词 token 精确相等**（v4 口径），
  NA（无声明覆盖）与误配都必须可复现。
"""
import asyncio
import json
import logging
import os
import re
import sys

import pytest

from vulnclaw.core.attack_surface import spec_from_url
from vulnclaw.core.vulnspec import (BUILTIN_SPECS, SpecRunner, from_dict, get_spec,
                                    validate)

# scripts/ 不是可导入包，按文件位置注入后直接 import
_SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)
import eval_prf  # noqa: E402

# eval_prf 模块级 logging.disable(INFO) 是全局副作用，import 后恢复，避免污染其它用例
logging.disable(logging.NOTSET)


def _fake_specs(*ids):
    return [from_dict({"id": i, "name": i, "category": "c", "payloads": ["p"],
                       "detect": {"type": "regex", "patterns": ["x"]}}) for i in ids]


def _toks(spec_id):
    return re.split(r"[_\-]", spec_id.lower())


# ---------------------------------------------------------------- 匹配口径
def test_specs_for_is_exact_token_match_not_prefix():
    """v4 口径：分词 token **精确相等**。短词 "sql" 不得命中 "sqli_time_blind"。"""
    fake = _fake_specs("sql_error", "sqli_time_blind", "nosql_injection")
    got = {s.id for s in eval_prf._specs_for(["sql"], fake)}
    assert got == {"sql_error"}, f"精确匹配应只中 sql_error，实得 {got}"


def test_specs_for_no_substring_misfire():
    """任意子串口径（v1 坑）不复存在："nosql" 不得命中 sql_error。"""
    fake = _fake_specs("sql_error", "nosql_injection")
    got = {s.id for s in eval_prf._specs_for(["nosql"], fake)}
    assert got == {"nosql_injection"}


def test_specs_for_empty_alias_means_na():
    """"信息泄露" 显式映射空列表 → 无声明覆盖（NA），绝不误配到别的声明。"""
    assert eval_prf._specs_for(["信息泄露"], BUILTIN_SPECS) == []


def test_specs_for_deserialization_full_token():
    """反序列化族：alias 用完整 token，能精确命中 java_deserialization。"""
    ids = {s.id for s in eval_prf._specs_for(["反序列化"], BUILTIN_SPECS)}
    assert "java_deserialization" in ids


@pytest.mark.parametrize("word,expect_id", [
    ("XSS", "xss_reflect"),
    ("nosql", "nosql_injection"),
    ("LDAP", "ldap_injection"),
    ("组件", "component_version_disclosure"),
    ("越权", "idor_unauthorized_access"),
    ("开放重定向", "open_redirect"),
])
def test_specs_for_expected_families(word, expect_id):
    ids = {s.id for s in eval_prf._specs_for([word], BUILTIN_SPECS)}
    assert expect_id in ids, f"{word} 应命中 {expect_id}，实得 {ids}"


def test_alias_tokens_are_complete_tokens():
    """_ALIAS 非空值必须是**完整 token**（精确可命中），否则精确口径下会静默漏配。"""
    all_toks = set()
    for d in BUILTIN_SPECS:
        all_toks.update(_toks(d.id))
    redundant = {"unauth", "env"}  # 兼词：无独立声明，保留无害
    for key, toks in eval_prf._ALIAS.items():
        for t in toks:
            assert t in all_toks or t in redundant, f"_ALIAS[{key!r}] 含非完整 token {t!r}"
    # 反序列化必须包含完整 token（v3 的 "deserial" 在精确口径下会漏配）。
    # 不能锁死成单值：java/dotnet/php/pickle 四族各自 id 分词不同，
    # 只写 ["deserialization"] 会让 php_object_injection / python_pickle_injection
    # 的命中被记为漏报（历史欠账，见 2026-10-30 评测口径修正）。
    assert "deserialization" in eval_prf._ALIAS["反序列化"]


# ---------------------------------------------------------------- 组件判定
def test_component_hits_vulnerable_vs_fixed():
    decl = get_spec("component_version_disclosure")
    assert decl.detect.component_hits("/*! jQuery v1.7.1 */")[0][0] == "jQuery"
    assert decl.detect.component_hits("/*! jQuery v3.6.0 */") == []  # 已修复版本不报
    assert decl.detect.component_hits("/*! jQuery UI - v1.12.1 */")[0][0] == "jQuery UI"
    assert decl.detect.component_hits("/*! axios v0.21.1 */")[0][0] == "axios"
    assert decl.detect.component_hits("plain page") == []


def test_jquery_ui_signature_does_not_collide_with_jquery():
    """jQuery UI 文本不应被 jQuery 签名误配（两 pattern 必须可区分）。"""
    decl = get_spec("component_version_disclosure")
    libs = {h[0] for h in decl.detect.component_hits("/*! jQuery UI - v1.12.1 */")}
    assert libs == {"jQuery UI"}


def test_component_new_libs_pdf_chartjs():
    """加厚第三批：pdf.js(任意JS执行) / Chart.js(原型污染) 的脆弱-已修复两侧都锁死。"""
    decl = get_spec("component_version_disclosure")
    assert decl.detect.component_hits("/*! pdf.js v2.16.105 */")[0][0] == "pdf.js"
    assert decl.detect.component_hits("/*! Chart.js v2.9.3 */")[0][0] == "Chart.js"
    assert decl.detect.component_hits("/*! pdf.js v4.2.67 */") == []   # 阈值版本起已修复
    assert decl.detect.component_hits("/*! Chart.js v4.4.0 */") == []


def test_component_multi_branch_must_not_over_report():
    """同库多分支：老版本只报本分支 CVE，不得被另一分支阈值二次命中（防错 CVE 假报）。"""
    decl = get_spec("component_version_disclosure")
    hits_3 = [h for h in decl.detect.component_hits("/*! Bootstrap v3.3.7 */") if h[0] == "Bootstrap"]
    assert len(hits_3) == 1 and hits_3[0][1] == "CVE-2019-8331"
    hits_4 = [h for h in decl.detect.component_hits("/*! Bootstrap v4.3.0 */") if h[0] == "Bootstrap"]
    assert len(hits_4) == 1 and hits_4[0][1] == "CVE-2018-14041"
    assert decl.detect.component_hits("/*! Bootstrap v5.3.3 */") == []   # 5.x 两分支均不适用


def test_manifest_short_package_name_boundary():
    """短包名左边界：npm "ws" 不得被子串命中。

    重要教训：负样本**不能用真实存在的包名**。aws-sdk 本身就是真包且确有公告，
    接了 KB 之后它会命中 —— 拿它当"不该命中"的样例会得到完全错误的结论。
    """
    decl = get_spec("dependency_manifest")
    assert decl.detect.component_hits('{"xwsy-not-a-real-pkg":"2.0.0"}') == []
    assert decl.detect.component_hits('{"dependencies":{"ws":"8.16.0"}}')[0][0] == "npm:ws"
    # "已修复"侧用**高于所有已知上界**的版本，别猜"某个版本就算修好"
    assert decl.detect.component_hits('{"dependencies":{"ws":"99.0.0"}}') == []


def test_manifest_new_ecosystems():
    """加厚第三批依赖生态：npm/pip/maven 三条新签名必须命中且阈值正确。"""
    decl = get_spec("dependency_manifest")
    assert decl.detect.component_hits('{"express":"4.16.0"}')[0][0] == "npm:express"
    assert decl.detect.component_hits('{"ejs":"3.1.6"}')[0][0] == "npm:ejs"
    assert decl.detect.component_hits("jinja2==3.1.2")[0][0] == "pip:jinja2"
    assert decl.detect.component_hits("setuptools==65.5.0")[0][0] == "pip:setuptools"
    maven = ('<artifactId>fastjson</artifactId><version>1.2.80</version>')
    assert decl.detect.component_hits(maven)[0][0] == "maven:fastjson"
    # 已修复侧：用**高于所有已知上界**的版本。
    # 注意 jinja2 3.1.3 曾被当成"已修复"（CVE-2024-22195 修复版），但 KB 里有
    # 更新的公告（fixed=3.1.6）→ 它其实仍受影响，不能拿来当"已修复"样本。
    assert decl.detect.component_hits("jinja2==99.0.0") == []
    assert decl.detect.component_hits("setuptools==99.0.0") == []


# ---------------------------------------------------------------- IDOR 多会话
def test_idor_decl_is_valid_multisession():
    decl = get_spec("idor_unauthorized_access")
    assert decl.detect.type == "idor_multisession"
    assert validate(decl) == []


def test_idor_validate_requires_owner_marker():
    bad = from_dict({"id": "i", "name": "i", "category": "c", "payloads": ["probe"],
                     "detect": {"type": "idor_multisession", "extra": {}}})
    assert any("owner_marker" in e for e in validate(bad))


@pytest.mark.asyncio
async def test_idor_multisession_confirms_cross_identity_read():
    """属主与非属主两种身份都读到属主数据 → 越权证实。"""
    decl = get_spec("idor_unauthorized_access")

    async def _req(spec):
        return (200, "<pre>admin: admin@corp.local / role=owner</pre>", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/user?id=1"))
    assert out and out[0]["type"] == "idor_unauthorized_access"
    assert "IDOR" in out[0]["evidence"]


@pytest.mark.asyncio
async def test_idor_multisession_rejects_when_attacker_denied():
    """非属主被拒（403）→ 不越权，不报（避免把公开数据/正常鉴权当越权）。"""
    decl = get_spec("idor_unauthorized_access")

    async def _req(spec):
        if "attacker" in str(spec.headers.get("Cookie", "")):
            return (403, "forbidden", {})
        return (200, "<pre>admin: admin@corp.local / role=owner</pre>", {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/user?id=1")) == []


@pytest.mark.asyncio
async def test_idor_multisession_rejects_when_owner_data_absent():
    """属主都读不到属主数据（数据不存在/公开）→ 无从证实，不报。"""
    decl = get_spec("idor_unauthorized_access")

    async def _req(spec):
        return (200, "<pre>public info, no owner data</pre>", {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/user?id=1")) == []


# ---------------------------------------------------------------- flow 多请求流程
def test_flow_decl_is_valid():
    assert validate(get_spec("stored_xss")) == []
    assert validate(get_spec("second_order_sqli")) == []
    assert get_spec("stored_xss").detect.type == "flow"


def test_flow_validate_requires_write_and_read():
    bad = from_dict({"id": "f", "name": "f", "category": "c", "payloads": ["p"],
                     "detect": {"type": "flow", "extra": {"flow": {}}}})
    assert any("flow" in e for e in validate(bad))


@pytest.mark.asyncio
async def test_flow_stored_xss_confirms_when_unescaped():
    """写入后回读，payload 未被转义 → 存储型 XSS 证实。"""
    decl = get_spec("stored_xss")

    async def _req(spec):
        if "/guestbook/list" in spec.url:
            return (200, '<div><script>alert(1)</script></div>', {})
        return (200, "stored", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/guestbook?msg=hello"))
    assert out and out[0]["type"] == "stored_xss"


@pytest.mark.asyncio
async def test_flow_stored_xss_rejects_when_escaped():
    """回读时 payload 已被 HTML 转义 → 不可执行，不报。"""
    decl = get_spec("stored_xss")

    async def _req(spec):
        if "/guestbook/list" in spec.url:
            return (200, '<div>&lt;script&gt;alert(1)&lt;/script&gt;</div>', {})
        return (200, "stored", {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/guestbook?msg=hello")) == []


@pytest.mark.asyncio
async def test_flow_second_order_confirms_on_sql_error():
    """写入的引号被二次拼接进查询 → 回读报 SQL 错 → 二次注入证实。"""
    decl = get_spec("second_order_sqli")

    async def _req(spec):
        if "/notes/search" in spec.url:
            return (500, "SQLite error: SELECT * FROM notes WHERE body=' near syntax error", {})
        return (200, "note saved", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/notes?note=1"))
    assert out and out[0]["type"] == "second_order_sqli"


@pytest.mark.asyncio
async def test_flow_second_order_rejects_when_clean():
    """回读无异常（参数化）→ 不报。"""
    decl = get_spec("second_order_sqli")

    async def _req(spec):
        return (200, "search ok", {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/notes?note=1")) == []


# ---------------------------------------------------------------- 依赖清单审计（SCA）
def test_component_hits_manifest_scan():
    """依赖清单：从包名+版本提取并对照脆弱阈值（复用 component oracle）。"""
    decl = get_spec("dependency_manifest")
    assert decl.detect.component_hits('{"dependencies":{"lodash":"4.17.20"}}')[0][0] == "npm:lodash"
    assert decl.detect.component_hits("Django==3.2.10\nrequests==2.25.0")[0][0] == "pip:django"
    # lodash 4.17.21 长期被视为"已修复"（CVE-2020-8203 的修复版），但 KB 里有
    # 2025 年的新公告（fixed=4.18.0）→ 以 KB 为准，它**仍受影响**。
    assert decl.detect.component_hits('{"dependencies":{"lodash":"4.17.21"}}')
    # 高于所有已知上界 → 不报
    assert decl.detect.component_hits('{"dependencies":{"lodash":"99.0.0"}}') == []
    assert decl.detect.component_hits("Django==99.0.0") == []


def test_manifest_decl_is_valid():
    assert validate(get_spec("dependency_manifest")) == []


def test_graphql_ignores_our_own_payload_echo():
    """外部实测（httpbin）踩过的假报：回显服务把我们发出去的 payload 原样返回，
    旧判据只搜 `__schema` 字样 → 把"我方载荷的回显"当成"内省开放"。
    修正后只认内省响应的 **JSON 键形态**。"""
    d = get_spec("graphql_introspection")
    echo = '{"args": {"q": "{__schema{types{name}}}"}}'          # 回显，不是内省
    real = '{"data": {"__schema": {"queryType": {"name": "Query"}}}}'  # 真内省响应
    assert not any(re.search(p, echo, re.I) for p in d.detect.patterns)
    assert any(re.search(p, real, re.I) for p in d.detect.patterns)


# ---------------------------------------------------------------- DOM XSS（浏览器执行）
def test_dom_xss_decl_is_valid():
    d = get_spec("dom_xss")
    assert d.detect.type == "dom_xss"
    assert d.detect.extra.get("path") == "/dom-xss"
    assert validate(d) == []


def test_dom_validate_requires_path():
    bad = from_dict({"id": "d", "name": "d", "category": "c", "payloads": ["p"],
                     "detect": {"type": "dom_xss", "extra": {}}})
    assert any("path" in e for e in validate(bad))


# ---------------------------------------------------------------- 业务逻辑（不变量）
def test_biz_decls_are_valid():
    assert validate(get_spec("biz_negative_amount")) == []
    assert validate(get_spec("biz_coupon_reuse")) == []


def test_biz_validate_requires_path_and_mode():
    bad = from_dict({"id": "b", "name": "b", "category": "c", "payloads": ["p"],
                     "detect": {"type": "biz_logic", "extra": {"logic": {}}}})
    assert any("biz_logic" in e for e in validate(bad))


@pytest.mark.asyncio
async def test_biz_violation_confirms_illegal_value_accepted():
    """非法金额（负数/零）被服务端接受 → 业务校验缺失。"""
    decl = get_spec("biz_negative_amount")

    async def _req(spec):
        return (200, '{"status":"created","total":-100}', {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/order?price=100"))
    assert out and out[0]["type"] == "biz_negative_amount"


@pytest.mark.asyncio
async def test_biz_violation_rejects_valid_amount():
    """金额合法（正数）→ 不变量未被破坏，不报。"""
    decl = get_spec("biz_negative_amount")

    async def _req(spec):
        return (200, '{"status":"created","total":100}', {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/order?price=100")) == []


@pytest.mark.asyncio
async def test_biz_repeatable_confirms_double_success():
    """一次性操作连发两次都成功 → 可重复使用。"""
    decl = get_spec("biz_coupon_reuse")

    async def _req(spec):
        return (200, '{"status":"applied","discount":10}', {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/coupon?code=SAVE10"))
    assert out and out[0]["type"] == "biz_coupon_reuse"


@pytest.mark.asyncio
async def test_biz_repeatable_rejects_second_time_denied():
    """第二次被拒（一次性生效）→ 不变量成立，不报。"""
    decl = get_spec("biz_coupon_reuse")
    state = {"n": 0}

    async def _req(spec):
        state["n"] += 1
        if state["n"] >= 2:
            return (200, '{"status":"rejected","reason":"already used"}', {})
        return (200, '{"status":"applied","discount":10}', {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/api/coupon?code=SAVE10")) == []


# ---------------------------------------------------------------- mega 靶场锚点（多路径 / 真实响应语义）
# mega_lab 的业务漏洞端点是 /logic/vuln/{charge,coupon,pay}，与 local_lab 的
# /api/{order,coupon} 不同族。同一 spec 必须同时服务两套靶场：锚点 path/param/value
# 允许列表；判据 patterns 必须覆盖 mega 的真实响应语义（balance=-N / coupon X ok /
# state bypass），且负样本（正确线）不得命中。
@pytest.mark.asyncio
async def test_biz_violation_supports_multiple_paths_and_mega_balance():
    """多路径锚点：mega 的 /logic/vuln/charge 也能触发 violation，balance=-N 即证据。"""
    decl = get_spec("biz_negative_amount")

    async def _req(spec):
        return (200, 'balance=-310', {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/logic/vuln/charge?amt=-310"))
    assert out and out[0]["type"] == "biz_negative_amount"
    # 正确线负数被拒 → 403 文本，不得命中
    async def _req_ok(spec):
        return (403, 'negative amount rejected', {})

    assert await SpecRunner(specs=[decl], requester=_req_ok).run(
        spec_from_url("https://x.test/logic/vuln/charge?amt=-310")) == []


@pytest.mark.asyncio
async def test_biz_repeatable_supports_mega_coupon_two_hits():
    """mega coupon 漏洞线恒 coupon X ok：两连击全中才报；正确线第二次 403 不报。"""
    decl = get_spec("biz_coupon_reuse")

    async def _req(spec):
        return (200, 'coupon PROBE ok', {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/logic/vuln/coupon?code=PROBE"))
    assert out and out[0]["type"] == "biz_coupon_reuse"

    state = {"n": 0}

    async def _req_ok(spec):
        state["n"] += 1
        if state["n"] >= 2:
            return (403, 'coupon already redeemed', {})
        return (200, 'coupon PROBE ok', {})

    assert await SpecRunner(specs=[decl], requester=_req_ok).run(
        spec_from_url("https://x.test/logic/vuln/coupon?code=PROBE")) == []


@pytest.mark.asyncio
async def test_biz_state_bypass_confirms_double_bypass():
    """新 spec biz_state_bypass：状态机连发两次均 state bypass ⇒ 跳跃证实；正确线第二次 403 不报。"""
    decl = get_spec("biz_state_bypass")
    assert decl.detect.type == "biz_logic"

    async def _req(spec):
        return (200, 'order 1 paid (state bypass)', {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/logic/vuln/pay?oid=1"))
    assert out and out[0]["type"] == "biz_state_bypass"

    state = {"n": 0}

    async def _req_ok(spec):
        state["n"] += 1
        if state["n"] >= 2:
            return (403, 'wrong state (not pending)', {})
        return (200, 'order 1 paid (state bypass)', {})

    assert await SpecRunner(specs=[decl], requester=_req_ok).run(
        spec_from_url("https://x.test/logic/vuln/pay?oid=1")) == []


def test_biz_state_bypass_decl_valid_and_not_hardcoded():
    """biz_state_bypass 声明合法；路径值只能出现在锚点候选表（两段式铁律）。"""
    from vulnclaw.core.vulnspec.builtin import _BUILTIN, _ORACLE_ANCHOR_CANDIDATES
    decl = get_spec("biz_state_bypass")
    assert validate(decl) == []
    raw = _BUILTIN[-1]
    assert raw["id"] != "biz_state_bypass" or "/logic/vuln/pay" not in json.dumps(raw, ensure_ascii=False), \
        "spec 声明里不得硬编码靶场路径（唯一入口是锚点候选表）"


# ---------------------------------------------------------------- 外部测试集 / 真实目标
# 为什么这些用例重要：自建靶场的 100% 只证明"实现没写错"，不证明"真实世界能检出"。
# 外部测试集入口一旦口径出错（把失败当干净、把类别级剧本当端点真值），
# 评测会给出"看似有据、实则无据"的数字——比没有评测更危险。
def test_manifest_load_ok(tmp_path):
    p = tmp_path / "m.json"
    p.write_text(json.dumps({
        "name": "x", "target": "http://127.0.0.1:1/",
        "endpoints": {"/a?q=": {"expect": ["XSS"]}}, "negatives": {"/": "d"},
    }), encoding="utf-8")
    m = eval_prf._load_manifest(str(p))
    assert m["target"] == "http://127.0.0.1:1/" and "/a?q=" in m["endpoints"]


def test_manifest_rejects_category_level_script(tmp_path):
    """类别级剧本（只有 expected_vulns、无端点级真值）必须被拒绝。"""
    p = tmp_path / "dvwa_like.json"
    p.write_text(json.dumps({"target": "http://x/", "endpoints": [{"name": "dvwa"}]}),
                 encoding="utf-8")
    with pytest.raises(SystemExit) as ei:
        eval_prf._load_manifest(str(p))
    assert "类别级剧本" in str(ei.value)


def test_manifest_rejects_missing_target(tmp_path):
    p = tmp_path / "n.json"
    p.write_text(json.dumps({"endpoints": {}}), encoding="utf-8")
    with pytest.raises(SystemExit):
        eval_prf._load_manifest(str(p))


def test_manifest_rejects_unknown_path():
    with pytest.raises(SystemExit):
        eval_prf._load_manifest("no_such_manifest_xyz.json")


@pytest.mark.parametrize("url,local", [
    ("http://127.0.0.1:8090/x", True),
    ("http://localhost:8090/", True),
    ("http://192.168.1.9/", True),
    ("http://10.1.2.3/", True),
    ("http://172.16.0.1/", True),
    ("http://172.32.0.1/", False),   # 172.32 不在私网段，不能被当成自有环境
    ("http://demo.testfire.net/", False),
    ("not-a-url", False),
])
def test_local_target_classification(url, local):
    assert eval_prf._is_loopback_or_local(url) is local


@pytest.mark.asyncio
async def test_manifest_fail_closed_when_preflight_fails(tmp_path, monkeypatch):
    """预检失败必须 fail-closed（返回 2），绝不产出"0 命中=干净"的结论。"""
    p = tmp_path / "m.json"
    p.write_text(json.dumps({"target": "http://demo.testfire.net",
                             "endpoints": {"/a?q=": {"expect": ["XSS"]}}}), encoding="utf-8")

    async def _fake_pre(url):
        return False, "Cannot connect to host 127.0.0.1:8080"

    monkeypatch.setattr(eval_prf, "_preflight", _fake_pre)
    rc = await eval_prf._main(False, "spec", "", [str(p)], False, True, False)
    assert rc == 2


def test_quarantined_endpoint_excluded_from_scoring(tmp_path, capsys):
    """隔离真值：**真值已失效**（目标 5xx / 下线 / 改版）的端点不得计入 TP/FN。

    否则"真值过期"会被伪装成"扫描器漏报"，污染验收结论。
    2026-09-18 实测：testasp `/search.asp?tfSearch=` 现直接返回 HTTP 500（三种编码 3/3），
    清单里 2026-09-12 记录的"原样未转义反射"已失效 —— 此时扫描器不报 XSS 是**正确**判据。
    """
    p = tmp_path / "m.json"
    p.write_text(json.dumps({
        "target": "http://demo.testfire.net",
        "endpoints": {},
        "quarantined": {"/search.asp?tfSearch=": "端点现返回 500，真值失效"},
    }, ensure_ascii=False), encoding="utf-8")

    data = eval_prf._load_manifest(str(p))
    assert data["endpoints"] == {}
    assert "/search.asp?tfSearch=" in data["quarantined"]
    out = capsys.readouterr().out
    # 必须**显式播报**，不能把"隔离"做成另一种静默失真
    assert "隔离真值" in out
    assert "/search.asp?tfSearch=" in out


def test_testasp_manifest_quarantines_the_stale_truth():
    """生产清单本身：必须仍是合法 JSON，且那条过期正样本确实进了 quarantined。"""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scripts", "benchmarks", "testasp_external.json")
    data = eval_prf._load_manifest(path)
    assert data["endpoints"] == {}, "失效真值不得留在 endpoints 里虚报 FN"
    assert "/search.asp?tfSearch=" in (data.get("quarantined") or {})


def test_reset_runtime_state_between_rounds_is_callable():
    """评测每轮重置钩子必须存在且可调用（失败静默跳过，故不抛即过）。

    它是 httpbin CORS 端点跨轮翻转的修复核心：每轮关共享会话 / 重置代理池 /
    OOB 熔断 / 基线缓存，消除"同进程重复跑同目标结果不一致"。
    """
    asyncio.run(eval_prf._reset_runtime_state_between_rounds())


@pytest.mark.asyncio
async def test_live_refuses_external_without_authorization():
    """未声明授权时外部目标必须拒绝（返回 3），且不发任何请求。"""
    assert await eval_prf._run_live("http://demo.testfire.net/", authorized=False) == 3


# ---------------------------------------------------------------- 带外回连 OOB（盲漏洞）
def test_oob_decls_are_valid():
    for sid in ("blind_ssrf", "cmd_blind"):
        d = get_spec(sid)
        assert d.detect.type == "oob" and d.detect.extra.get("path")
        assert validate(d) == []


def test_oob_validate_requires_path():
    bad = from_dict({"id": "o", "name": "o", "category": "c", "payloads": ["p"],
                     "detect": {"type": "oob", "extra": {}}})
    assert any("path" in e for e in validate(bad))


@pytest.mark.asyncio
async def test_oob_fail_closed_without_channel(monkeypatch):
    """未配置回调基址 / 命中通道时必须 **fail-closed：不注入回调地址、不产生结论**。

    注意口径：run() 无论什么 oracle 都会先发一次**基线**请求（取响应做对照），
    所以"fail-closed"指的是**不注入 OOB 回调地址**，而不是"一个请求都不发"。
    """
    from vulnclaw.core import vulnspec  # noqa: F401  (确保配置模块已加载)
    from vulnclaw.config import settings
    decl = from_dict({"id": "oob_x", "name": "x", "category": "c", "payloads": ["p"],
                      "detect": {"type": "oob", "extra": {"path": "/blind"}}})

    for base_url, hits_file in (("", "/tmp/x"), ("http://127.0.0.1:9999", "")):
        monkeypatch.setattr(settings, "oob_base_url", base_url)
        monkeypatch.setattr(settings, "oob_hits_file", hits_file)
        called = []

        async def _req(spec):
            called.append(spec.url)
            return (200, "ok", {})

        out = await SpecRunner(specs=[decl], requester=_req).run(
            spec_from_url("https://x.test/blind?url=1"))
        assert out == []
        assert not any("9999" in u for u in called), "fail-closed 时不得注入回调地址"


@pytest.mark.asyncio
async def test_oob_confirms_when_target_calls_back(tmp_path, monkeypatch):
    """目标侧回连 → 命中（盲漏洞的唯一可靠判据）。"""
    from vulnclaw.config import settings
    hits = tmp_path / "hits.txt"
    monkeypatch.setattr(settings, "oob_base_url", "http://127.0.0.1:9999")
    monkeypatch.setattr(settings, "oob_hits_file", str(hits))
    monkeypatch.setattr(settings, "oob_wait_seconds", 2.0)
    decl = from_dict({"id": "oob_x", "name": "x", "category": "c", "payloads": ["p"],
                      "detect": {"type": "oob", "extra": {"path": "/blind"}}})

    async def _req(spec):
        m = re.search(r"vlc\d+", spec.url)
        if m:  # 模拟"目标侧回连"，把 token 写进命中通道
            hits.write_text(m.group(0) + "\n", encoding="utf-8")
        return (200, "ok", {})

    out = await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/blind?url=1"))
    assert out and out[0]["type"] == "oob_x"


@pytest.mark.asyncio
async def test_oob_rejects_when_no_callback(tmp_path, monkeypatch):
    """无回连 → 不报（响应里没痕迹不等于有漏洞）。"""
    from vulnclaw.config import settings
    monkeypatch.setattr(settings, "oob_base_url", "http://127.0.0.1:9999")
    monkeypatch.setattr(settings, "oob_hits_file", str(tmp_path / "empty.txt"))
    monkeypatch.setattr(settings, "oob_wait_seconds", 1.0)
    decl = from_dict({"id": "oob_x", "name": "x", "category": "c", "payloads": ["p"],
                      "detect": {"type": "oob", "extra": {"path": "/blind"}}})

    async def _req(spec):
        return (200, "ok", {})

    assert await SpecRunner(specs=[decl], requester=_req).run(
        spec_from_url("https://x.test/blind?url=1")) == []


@pytest.mark.asyncio
async def test_runner_counts_request_errors():
    """请求失败（状态 0）必须计数——否则"网络故障"与"目标干净"在结果里无法区分。"""
    async def _boom(spec):
        return (0, "Network error: Cannot connect to host 127.0.0.1:8080", {})

    r = SpecRunner(specs=[get_spec("xss_reflect")], requester=_boom)
    await r.run(spec_from_url("https://x.test/a?q=1"))
    assert r.request_errors > 0


def _short_time_spec():
    return from_dict({"id": "t_time", "name": "t", "category": "c", "payloads": ["p"],
                      "detect": {"type": "time", "threshold": 0.05}})


def _kb_ready() -> bool:
    """组件 KB 是否可用（由 scripts/build_component_kb.py 生成，产物不入库）。"""
    try:
        from vulnclaw.core.vulnspec.model import _load_component_kb
        from vulnclaw.config import settings
        return bool(_load_component_kb(str(getattr(settings, "component_kb_path", "") or "")))
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------- 组件知识库 KB（OSV）
def test_version_in_range_semantics():
    """OSV 区间语义：[introduced, fixed)；fixed 为空 = 至今未修（无上界）。"""
    from vulnclaw.core.vulnspec.model import _version_in_range
    assert _version_in_range("2.5.12", "2.0.0", "2.5.33")
    assert not _version_in_range("2.5.33", "2.0.0", "2.5.33")   # 上界开区间
    assert _version_in_range("1.0.0", "0", "")                   # 无上界
    assert not _version_in_range("1.0.0", "2.0.0", "")           # 低于下界


@pytest.mark.skipif(not _kb_ready(), reason="KB 未生成（先跑 scripts/build_component_kb.py）")
def test_kb_matches_maven_groupid_artifactid():
    """Maven 包名是 **groupId:artifactId** —— 只取 artifactId 会查不到（实测踩过）。"""
    decl = get_spec("dependency_manifest")
    pom = ('<dependency><groupId>org.apache.struts</groupId>'
           '<artifactId>struts2-core</artifactId><version>2.5.12</version></dependency>')
    libs = {h[0] for h in decl.detect.component_hits(pom)}
    assert any("struts2-core" in l for l in libs), libs  # noqa: E741 - 沿用既有变量名


@pytest.mark.skipif(not _kb_ready(), reason="KB 未生成")
def test_kb_catches_newer_cve_than_handwritten_threshold():
    """KB 的新鲜度价值：log4j-core 2.17.1 手写阈值判"已修复"，KB 有更新公告 → 应命中。"""
    decl = get_spec("dependency_manifest")
    pom = ('<dependency><groupId>org.apache.logging.log4j</groupId>'
           '<artifactId>log4j-core</artifactId><version>2.17.1</version></dependency>')
    hits = decl.detect.component_hits(pom)
    assert any("log4j-core" in h[0] for h in hits), hits


@pytest.mark.skipif(not _kb_ready(), reason="KB 未生成")
def test_kb_no_false_positive_for_unknown_package():
    decl = get_spec("dependency_manifest")
    pom = ('<dependency><groupId>com.example</groupId>'
           '<artifactId>totally-not-a-real-pkg-xyz</artifactId><version>9.9.9</version></dependency>')
    libs = {h[0] for h in decl.detect.component_hits(pom)}
    assert not any("totally-not-a-real-pkg-xyz" in l for l in libs), libs  # noqa: E741 - 沿用既有变量名


@pytest.mark.asyncio
async def test_time_oracle_rejects_single_spike():
    """时间型 oracle 单次抖动不得判为漏洞（真实网络误报源头，必须复测确认）。"""
    n = {"i": 0}

    async def _req(spec):
        n["i"] += 1
        if n["i"] == 2:          # 1=baseline, 2=首次注入（模拟一次远端抖动）, 3=复测
            await asyncio.sleep(0.09)
        return (200, "ok", {})

    out = await SpecRunner(specs=[_short_time_spec()], requester=_req).run(
        spec_from_url("https://x.test/a?q=1"))
    assert out == []


@pytest.mark.asyncio
async def test_time_oracle_confirms_repeated_delay():
    """延时可复现（真盲注/真 RCE 是确定性的）→ 才判定命中。"""
    n = {"i": 0}

    async def _req(spec):
        n["i"] += 1
        await asyncio.sleep(0.02 if n["i"] == 1 else 0.09)
        return (200, "ok", {})

    out = await SpecRunner(specs=[_short_time_spec()], requester=_req).run(
        spec_from_url("https://x.test/a?q=1"))
    assert out and out[0]["type"] == "t_time"


# ------------------------------------------------- 引擎线映射不得指向幽灵类
def test_engine_map_paths_are_importable():
    """`_ENGINE_MAP` 里每个类路径必须真能 import 到、且是 BaseEngine 子类。

    历史事故（2026-10-31 定位）：表里 12 个键全指向不存在的
    `vulnclaw.engines.web_engines` / `auth_engines` / `net_engines` / `input_engines`。
    `_engine_any_hit` 把 import 异常吞进 `except: continue`，于是引擎线整片判 NA，
    FN 被悄悄塞进 NA 而不是出现在漏报清单里 —— 数字看着"干净"，实际是标尺坏了。
    """
    import importlib

    from vulnclaw.engines.base import BaseEngine

    bad = []
    for key, paths in eval_prf._ENGINE_MAP.items():
        for cp in paths:
            mod_name, cls_name = cp.rsplit(".", 1)
            try:
                mod = importlib.import_module(mod_name)
            except Exception as exc:  # noqa: BLE001 - 就是要抓住"导入不了"
                bad.append(f"{key} → {cp}（导入失败: {exc.__class__.__name__}）")
                continue
            cls = getattr(mod, cls_name, None)
            if cls is None:
                bad.append(f"{key} → {cp}（模块里没有 {cls_name}）")
            elif not (isinstance(cls, type) and issubclass(cls, BaseEngine)):
                bad.append(f"{key} → {cp}（{cls_name} 不是 BaseEngine 子类）")
    assert not bad, "引擎线映射指向幽灵类：\n  " + "\n  ".join(bad)


def test_engine_map_covers_every_manifest_expect_word():
    """真值清单里出现的每个 expect 词，引擎线映射都必须有明确归属（含**显式空列表**）。

    空列表 = 已确认"该族无引擎覆盖"，是有意的声明；键缺失 = 忘了登记。
    两者在数字上的差别就是：缺失会让端点在引擎线上恒判 NA，缺口从分母里消失。
    """
    import glob

    manifest_dir = os.path.join(os.path.dirname(_SCRIPTS), "_runtime_cache", "eval_manifests")
    files = sorted(glob.glob(os.path.join(manifest_dir, "*.json")))
    if not files:
        pytest.skip("真值清单尚未生成（_runtime_cache/eval_manifests 为空）")

    missing = {}
    for path in files:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        for ep, meta in (data.get("endpoints") or {}).items():
            for word in (meta or {}).get("expect") or []:
                key = str(word).lower()
                if key not in eval_prf._ENGINE_MAP:
                    missing.setdefault(os.path.basename(path), set()).add(word)
    assert not missing, (
        "以下 expect 词在 _ENGINE_MAP 里没有任何归属（缺键会让端点恒判 NA）："
        + json.dumps({k: sorted(v) for k, v in missing.items()}, ensure_ascii=False))


# ---------------------------------------------------------------- severity 通道守卫
# 背景（2026-10-31 task-5）：component_hits 返回 4 元组、_component_top_hit 取最严重、
# _finding 接受 severity/cvss override——这是 severity 通道的三个关键环节，任何一环
# 被改回去（比如 top_hit 退回 hits[0]、override 丢了 cvss 同步）都会静默拉低告警级别。
# 下面 5 条机械化守卫把口径钉死成可回归的断言。
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _rank(value) -> int:
    return _SEV_RANK.get(str(value or "").strip().lower(), -1)


def test_component_hits_fourth_element_is_severity():
    """component_hits 的第 4 元素必须是该命中所属依赖自身的 severity。

    ≥20 条签名声明了 severity（KB 生态覆盖整包，手写阈值逐条定级）；
    命中结果的第 4 元素非空；log4j-core CVE-2021-44228（JNDI RCE）那条
    必须是 Critical —— 声明级 Medium 的"取中间值"欠判正是本次改造的动因。
    """
    decl = get_spec("dependency_manifest")
    sigs = list(decl.detect.signatures) + list((decl.detect.extra or {}).get("signatures") or [])
    with_sev = [s for s in sigs if str(s.get("severity") or "").strip()]
    assert len(with_sev) >= 20, f"声明 severity 的签名只有 {len(with_sev)} 条（要求 ≥20）"

    pom = ('<dependency><groupId>org.apache.logging.log4j</groupId>'
           '<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>')
    hits = decl.detect.component_hits(pom)
    assert hits, "log4j-core 2.14.1 必须命中 CVE-2021-44228"
    log4j = [h for h in hits if "log4j-core" in h[0]]
    assert log4j, f"命中里没有 log4j-core：{[h[0] for h in hits]}"
    assert all(len(h) == 4 for h in hits), "component_hits 元组必须是 4 元（lib, cve, evidence, severity）"
    # 同一份清单里 log4j-core 会命中两条：手写阈值签名（id=CVE-2021-44228）与
    # KB/OSV 公告（id=GHSA-*）。OSV 记录的 `id` 本身是 GHSA 编号，KB 只存 `id`
    # 不存 `aliases`，所以 KB 侧的 CVE 别名拿不到 —— 那一条不该要求 id 里带 CVE。
    # 但**每一条**都必须是 Critical：2.14.1 落进 CVE-2021-44228（JNDI RCE）影响区间，
    # 而 KB 里同一包还有若干 Medium 宽区间公告；旧实现取「第一条命中的公告」，
    # 被 GHSA-3pxv-7cmr-fjr4（2.0-alpha1~2.25.4，Medium）先接住 ⇒ 把 RCE 降级成 Medium。
    # 这条守卫就是钉「多公告命中时取最严重」：任一条回落 Medium 立刻红。
    for h in log4j:
        assert h[3].strip(), f"log4j-core 命中的 severity 为空：{h}"
        assert h[3].strip().lower() == "critical", f"log4j-core 每条都应为 Critical，实际 {h[3]!r}"
    assert any("CVE-2021-44228" in h[1] for h in log4j), (
        f"没有一条 log4j-core 命中带 CVE-2021-44228：{[h[1] for h in log4j]}")

    # npm 侧同口径抽查：debug(CVE-2017-16137, Medium) 的第 4 元不能被声明级 Medium 混淆成空
    hits_debug = decl.detect.component_hits('{"dependencies":{"debug":"2.6.8"}}')
    assert hits_debug and hits_debug[0][0] == "npm:debug"
    assert hits_debug[0][3].strip().lower() == "medium", hits_debug[0][3]


def test_component_top_hit_picks_most_severe():
    """同一文本同时命中 log4j(Critical) 与 npm:debug(Medium)，top hit 必须选 Critical。

    旧实现取 hits[0]：签名书写顺序决定告警级别——把「这页最严重能被打成什么样」
    交给一个无关的排版细节。守卫点：取的是最严重那条，不是第一条。
    """
    decl = get_spec("dependency_manifest")
    text = ('<dependency><groupId>org.apache.logging.log4j</groupId>'
            '<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>\n'
            '{"dependencies":{"debug":"2.6.8"}}')
    best = SpecRunner._component_top_hit(decl.detect, text)
    assert best is not None
    assert "log4j-core" in best[0], f"top hit 应是 log4j-core（Critical），实际 {best[0]!r}"
    assert _rank(best[3]) >= _rank("Critical"), f"top hit severity 应为 Critical：{best[3]!r}"

    # 反向：只有 debug 命中时选 debug（不是把 Critical 的名字套到唯一命中上）
    only_debug = SpecRunner._component_top_hit(
        decl.detect, '{"dependencies":{"debug":"2.6.8"}}')
    assert only_debug is not None and only_debug[0] == "npm:debug"

    # 无命中 → None（不伪造）
    assert SpecRunner._component_top_hit(
        decl.detect, "nothing to see here") is None


def test_finding_severity_override_keeps_cvss_consistent():
    """severity override 必须带动 cvss 同步（报告里不能出现 Critical/6.1 自相矛盾）。"""
    from vulnclaw.core.vulnspec.runner import _SEV_CVSS
    runner = SpecRunner(specs=[get_spec("xss_reflect")])
    decl = runner.specs[0]
    point = None
    # 覆盖 Critical：cvss 必须跟到 9.8（_SEV_CVSS['critical']）
    f = SpecRunner._finding(decl, point, "p", decl, 200, "ev", "query",
                            severity="Critical")
    assert f["severity"] == "Critical"
    assert f["cvss"] == _SEV_CVSS["critical"] == 9.8, f["cvss"]
    # 覆盖 Medium：cvss 跟到 6.1，而不是声明级 8.2
    f_med = SpecRunner._finding(decl, point, "p", decl, 200, "ev", "query",
                                severity="Medium")
    assert f_med["severity"] == "Medium" and f_med["cvss"] == 6.1, f_med
    # 不传 override：沿用声明级（xss_reflect 声明级 High/8.2）
    f_decl = SpecRunner._finding(decl, point, "p", decl, 200, "ev", "query")
    assert f_decl["severity"] == decl.severity and f_decl["cvss"] == decl.cvss
    # 显式 cvss 与 severity 同传：cvss 以显式值为准
    f_both = SpecRunner._finding(decl, point, "p", decl, 200, "ev", "query",
                                 severity="Critical", cvss=9.0)
    assert f_both["cvss"] == 9.0 and f_both["severity"] == "Critical"


def test_severity_floor_for_high_impact_decls():
    """高影响声明不得低于档位下限：dotenv≥Critical、upload/xss_reflect/host_header≥High、
    graphql≥Medium。有人把档位改回去时这条守卫立刻红。"""
    floors = {
        "dotenv_exposure": "Critical",
        "file_upload_point": "High",
        "xss_reflect": "High",
        "host_header_injection": "High",
        "graphql_introspection": "Medium",
    }
    for spec_id, floor in floors.items():
        decl = get_spec(spec_id)
        assert _rank(decl.severity) >= _rank(floor), (
            f"{spec_id} severity={decl.severity!r} 低于档位下限 {floor}")
        # 且不能超出 Critical 上限（词表校验：档位必须是已知等级）
        assert _rank(decl.severity) >= 0, f"{spec_id} severity 无法识别：{decl.severity!r}"


def test_kb_builder_emits_severity():
    """KB 构建器必须把公告严重度写进区间（ast 静态守卫 + 产物键检查）。

    - scripts/build_component_kb.py 源码含 `_advisory_severity` 与 "sev"（ast 解析，
      不 eval 源码）；
    - thirdparty/osv/component_kb.json 若存在，任一生态的区间里必须有 "sev" 键
      （KB 未生成 ⇒ pytest.skip，与文件内其他 KB 用例同口径）。
    """
    import ast
    src_path = os.path.join(_SCRIPTS, "build_component_kb.py")
    with open(src_path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert "_advisory_severity" in names, "KB 构建器缺少 _advisory_severity（公告严重度提取被移除？）"
    # "sev" 键必须真的被写进区间 dict：在 ast 的字符串常量里找
    consts = {n.value for n in ast.walk(tree)
              if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert "sev" in consts, 'KB 构建器缺少 "sev" 键（区间级严重度通路被移除？）'

    kb_path = os.path.join(os.path.dirname(_SCRIPTS), "thirdparty", "osv", "component_kb.json")
    if not os.path.isfile(kb_path):
        pytest.skip("KB 未生成（thirdparty/osv/component_kb.json 不存在）")
    with open(kb_path, encoding="utf-8") as fh:
        kb = json.load(fh)
    ecos = kb.get("ecosystems") or {}
    assert ecos, "KB 的 ecosystems 为空"
    ranges_checked = 0
    for _eco, pkgs in ecos.items():
        for _pkg, ranges in pkgs.items():
            for r in ranges:
                assert "sev" in r, f"区间缺 sev 键：{_eco}/{_pkg} -> {r!r}"
                ranges_checked += 1
                if ranges_checked >= 200:
                    break
            if ranges_checked >= 200:
                break
        if ranges_checked >= 200:
            break
    assert ranges_checked > 0, "KB 里没有任何可检查的区间"
