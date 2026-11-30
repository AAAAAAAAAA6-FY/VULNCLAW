"""守卫：4 条产品级漏洞声明（struts2_ognl / shiro_rememberme / jwt_none / weak_admin）。

背景（2026-10-30）：评测脚本 scripts/eval_prf.py 的 8 条 NA 全部来自"真值表里的漏洞标签
在 _BUILTIN 里找不到对应 spec id"。补声明后 NA 归零，但**补声明这条路径历史上反复退化成
恒真判据**——把 payload 原文当成错误特征写进 patterns（典型：把 '$ne','$gt','$regex' 塞进
NOSQL_ERROR_INDICATORS），于是"请求里带了什么就命中什么"，precision 被悄悄换掉。

本文件锁三件事：
1. 4 条 spec 必须存在、字段齐全、能通过 validate()；
2. 判据**非恒真**：任何 pattern 都不得匹配"干净响应"样本（含自己的 payload 原文）；
3. 判据**真能命中**：每条 spec 至少有一个 pattern 能匹配靶场真实响应样本。

2 和 3 合起来才叫"判据有效"——只做 2 会得到一条永远不报的死声明，只做 3 会得到恒真。
"""

from __future__ import annotations

import re

import pytest

from vulnclaw.core.vulnspec import BUILTIN_SPECS, get_spec, validate

# ---------------------------------------------------------------- 4 条声明的靶场真实响应样本
# 全部取自 2026-10-30 对已运行靶场的实测（local_lab / hard_lab / mega_lab 三个端口）。
# 这些字符串是**判据的靶子**：改判据前先看这里，改靶场前先看这里。
# 注意：本文件刻意**不写 host:port**（tests/test_no_new_lab_hardcode.py 冻结新文件的
# 靶场硬编码数量），只留路径与响应体 —— 响应体才是判据的靶子，端口不是。
REAL_RESPONSES = {
    # GET <local_lab>/struts2/action?method=%24%7B1%2B2%7D → 500
    "struts2_ognl": (
        'ognl.OgnlException: Source is null for getProperty(null, "x")\n'
        " at org.apache.struts2.components.Component.getValue(Component.java:1024)"
    ),
    # GET <local_lab>/shiro/app + 请求头 Cookie: rememberMe=vulnclaw_probe
    # → 200 + 响应头 Set-Cookie: rememberMe=deleteMe; Path=/; Max-Age=0; HttpOnly
    "shiro_rememberme": "Set-Cookie: rememberMe=deleteMe; Path=/; Max-Age=0; HttpOnly",
    # GET <mega_lab>/jwt + Authorization: Bearer <alg=none token> → 200
    "jwt_none": "<pre>JWT alg=none accepted, userId=1</pre>",
    # GET <mega_lab>/admin/default + Authorization: Basic YWRtaW46YWRtaW4= → 200
    "weak_admin": "<pre>default creds accepted: admin:admin</pre>",
}

# 判据头：header 类判据匹配的是 "Set-Cookie" 这个响应头的**值**，不是整行
HEADER_TARGET = {
    # shiro 的 header_name="Set-Cookie"，runner 取到的值是 rememberMe=deleteMe; ... 之后的部分
    "shiro_rememberme": "rememberMe=deleteMe; Path=/; Max-Age=0; HttpOnly",
}

# ---------------------------------------------------------------- 干净响应样本（判据必须全部不命中）
# 取自靶场负样本路径的实测响应 + 通用正常页面。任何一条被命中 = 判据恒真/过宽。
CLEAN_RESPONSES = [
    "",  # 空响应体（401 / 204 的常见形态）
    "<html><body><h1>Safe Page</h1><p>no vulnerability here</p></body></html>",  # /safe
    '<!doctype html><html><body><div id="out">zz</div></body></html>',  # /safe-escaped?q=zz
    "<pre>1 row: id=1</pre>",  # /safe-param?id=1
    "<html>not found</html>",  # /static 404
    "<pre>token not bound to this user</pre>",  # /logic/reset 403
    "<pre>balance=-5</pre>",  # /logic/charge 200
    "<pre>already redeemed</pre>",  # /logic/coupon 403
    "<pre>order not found</pre>",  # /logic/pay 404
    "<html><body>logged in as alice</body></html>",  # /shiro/app 的**响应体**（恒定，无判据价值）
    # 靶场“未提供 Authorization”时的 /jwt 回显：正文里含示例 token 文本与 base64 里的 alg，
    # 但它只是**回显**，不代表服务端接受了 alg=none —— 这正是 jwt_none 判据必须锚到
    # "accepted" 语义的原因，也是本样本存在的意义。
    "<p>Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.</p>",
    "<pre>auth failed</pre>",  # /admin/default 用错口令 → 403
    "<pre>JWT verified (HS256)</pre>",  # 正常验签通过
    '{"status": "ok", "code": 200, "data": {"user": "alice"}}',  # 通用 JSON 200
    "ok",  # /struts2/action?method=x 的基线响应
    "value=3",  # struts2 数学水印分支（刻意不作为判据：与 payload 数字强相关，太弱）
]

# 干净响应头样本（给 header 类判据用）
CLEAN_HEADERS = [
    "",
    "sessionid=abc123; Path=/; HttpOnly",
    "PHPSESSID=deadbeef; path=/",
    "theme=dark; Max-Age=3600",
]

SPEC_IDS = ("struts2_ognl", "shiro_rememberme", "jwt_none", "weak_admin")

REQUIRED_TEXT_FIELDS = ("name", "category", "severity", "remediation", "recommendation")


def _specs_by_id():
    return {s.id: s for s in BUILTIN_SPECS}


@pytest.fixture(scope="module")
def by_id():
    return _specs_by_id()


# ---------------------------------------------------------------- 1. 存在性 + 字段齐全
@pytest.mark.parametrize("spec_id", SPEC_IDS)
def test_spec_exists_and_valid(spec_id):
    decl = get_spec(spec_id)
    assert decl is not None, f"缺少声明 {spec_id}（eval_prf 会把它记成 NA）"
    assert decl.enabled is True, f"{spec_id} 被禁用"
    assert validate(decl) == [], f"{spec_id} validate 失败：{validate(decl)}"


@pytest.mark.parametrize("spec_id", SPEC_IDS)
def test_required_fields_non_empty(spec_id):
    decl = get_spec(spec_id)
    assert decl.payloads, f"{spec_id} 缺 payloads"
    for f in REQUIRED_TEXT_FIELDS:
        assert str(getattr(decl, f, "") or "").strip(), f"{spec_id} 字段 {f} 为空"
    assert decl.detect is not None, f"{spec_id} 缺 detect"


def test_four_specs_do_not_collide_with_existing_ids():
    ids = [s.id for s in BUILTIN_SPECS]
    dup = {i for i in ids if ids.count(i) > 1}
    assert not dup, f"spec id 重复：{dup}"


def test_no_new_spec_is_disabled_by_empty_patterns():
    """patterns 为空 → 声明静默失效（secret_leak 是唯一被允许的例外）。"""
    for spec_id in SPEC_IDS:
        decl = get_spec(spec_id)
        assert decl.detect.patterns or decl.detect.header_absent, (
            f"{spec_id} 的 patterns 为空，声明永远不会命中（静默失效）"
        )


# ---------------------------------------------------------------- 2. 非恒真：干净样本零命中
@pytest.mark.parametrize("spec_id", SPEC_IDS)
def test_patterns_do_not_match_clean_bodies(spec_id):
    decl = get_spec(spec_id)
    if decl.detect.type == "header" and decl.detect.header_name:
        corpus = CLEAN_HEADERS
    else:
        corpus = CLEAN_RESPONSES
    for pat in decl.detect.compiled():
        for text in corpus:
            assert pat.search(text) is None, (
                f"{spec_id} 的 pattern {pat.pattern!r} 命中了干净样本 {text[:60]!r} —— 恒真判据"
            )


def _norm(s: str) -> str:
    """把字符串和正则"抹平"到可比较的字面形态：去转义符，非字面字符统一成空格。

    这样正则写法（转义后的美元/花括号 + 1+2）和 payload 原文 `${1+2}` 都会塌成 `1+2`，
    绕过转义写法的恒真判据照样被抓出来。
    """
    s = str(s).lower().replace("\\", " ")  # 正则转义符先抹掉：\$\{ → $ {
    s = re.sub(r"[^0-9a-z=+_.\-]+", " ", s)  # 元字符/标点统一成空格
    return re.sub(r"\s+", "", s)  # 再去掉全部空白：$ { 1+2 } → 1+2


@pytest.mark.parametrize("spec_id", SPEC_IDS)
def test_pattern_never_contains_own_payload_literal(spec_id):
    """硬性：patterns 里不得出现自己 payload 的原文（历史上 '$ne' 类恒真事故的专项守卫）。

    比对前把两边都 `_norm()` 抹平，因此 `\\$\\{1\\+2\\}` 这种"转义后写进正则"的
    变体同样会被抓到，而不是只挡住裸写。
    """
    decl = get_spec(spec_id)
    pats_norm = [_norm(p) for p in decl.detect.patterns]
    for payload in decl.payloads:
        pnorm = _norm(payload)
        if not pnorm:
            continue
        frag = pnorm if len(pnorm) < 6 else None
        pieces = [pnorm] if frag else []
        if not pieces:
            n = 6
            pieces = [pnorm[i : i + n] for i in range(0, len(pnorm) - n + 1)]
        for piece in pieces:
            for pn in pats_norm:
                assert piece not in pn, (
                    f"{spec_id} 的 pattern 里含自己的 payload 片段 {piece!r} "
                    f"（抹平后 pattern={pn!r}）—— 恒真判据"
                )


def test_patterns_are_not_match_all():
    """`.+` / `.*` / 空串之类 = 匹配一切 = 恒真。"""
    tautological = {".*", ".+", "^.*$", "^.+$", "", r"\s*", ".*?"}
    for spec_id in SPEC_IDS:
        for pat in get_spec(spec_id).detect.patterns:
            assert str(pat).strip() not in tautological, f"{spec_id} 用了恒真 pattern {pat!r}"


# ---------------------------------------------------------------- 3. 真能命中：靶场真实响应
@pytest.mark.parametrize("spec_id", SPEC_IDS)
def test_pattern_matches_real_lab_response(spec_id):
    decl = get_spec(spec_id)
    target = HEADER_TARGET.get(spec_id) or REAL_RESPONSES[spec_id]
    hits = [p for p in decl.detect.compiled() if p.search(target)]
    assert hits, (
        f"{spec_id} 没有任何 pattern 命中靶场真实响应 {target[:80]!r} —— 判据是死的"
    )


def test_real_response_fixtures_are_not_trivially_empty():
    for spec_id, text in REAL_RESPONSES.items():
        assert text.strip(), f"{spec_id} 的真实响应样本为空，守卫失去意义"


# ---------------------------------------------------------------- 4. 通道约束（靶场几何）
def test_header_only_specs_carry_request_headers():
    """/shiro/app /jwt /admin/default 无 query/body 参数 ⇒ 只有 _probe_header_only 会跑，
    声明必须自带 request_headers，否则整条声明在靶场上永远不发一个包。"""
    for spec_id in ("shiro_rememberme", "jwt_none", "weak_admin"):
        decl = get_spec(spec_id)
        assert dict(decl.request_headers or {}), (
            f"{spec_id} 面向无参数端点，必须带 request_headers 才能被 header-oracle 通道执行"
        )


def test_shiro_oracle_is_response_header_not_body():
    """shiro 判据必须是 header 类且锁定 Set-Cookie —— body 恒为 "logged in as alice"，
    拿 body 当判据就是恒真。"""
    decl = get_spec("shiro_rememberme")
    assert decl.detect.type == "header"
    assert (decl.detect.header_name or "").lower() == "set-cookie"
    for pat in decl.detect.compiled():
        assert pat.search("<html><body>logged in as alice</body></html>") is None


def test_jwt_oracle_requires_accepted_semantics():
    """只写 alg=none 会被"回显了 token 文本"骗过 —— 必须锚到 accepted 语义。"""
    decl = get_spec("jwt_none")
    echoed = "<p>Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.</p>"
    for pat in decl.detect.compiled():
        assert pat.search(echoed) is None, f"jwt_none 的 {pat.pattern!r} 被 token 回显骗过"


def test_weak_admin_oracle_excludes_the_credential_literal():
    """patterns 里不得出现 admin:admin / YWRtaW46YWRtaW4= —— 那是请求里带的字符串。"""
    decl = get_spec("weak_admin")
    for pat in decl.detect.patterns:
        low = str(pat).lower()
        assert "admin:admin" not in low, f"weak_admin 把凭证原文写进判据：{pat!r}"
        assert "ywrt" not in low and "ywrtaw46ywrt" not in low, (
            f"weak_admin 把 base64 凭证写进判据：{pat!r}"
        )
    for pat in decl.detect.compiled():
        assert pat.search("<pre>auth failed</pre>") is None


# ---------------------------------------------------------------- 5. 错误页字面量回显降级守卫（2026-11-29 vulhub 实测）
# 背景：vulhub struts2:2.3.30 / solr:8.11.0 路径注入 → Jetty 4xx/5xx 错误页同时含
# 框架栈指纹（regex 命中）与 payload 字面量（被 URL 解码后）→ struts2_ognl Critical FP
# + xss_reflect High FP。守卫：_judge 在 status>=400 且响应体含 payload 原文时降级不判。
import asyncio as _asyncio

from vulnclaw.core.vulnspec import get_spec as _get_spec
from vulnclaw.core.vulnspec.runner import SpecRunner as _SpecRunner


def _judge_err_page(spec_id: str, err_page: str, payload: str, status: int = 500):
    """直接喂 _judge：错误页（含 payload 字面量 + 框架指纹）必须不判命中。"""
    decl = _get_spec(spec_id)
    runner = _SpecRunner()
    hit, _evidence = runner._judge(
        decl, payload, (status, err_page), (200, "ok"), 0.0, {},
    )
    return hit


JETTY_STRUTS_500 = (
    "<html><head><title>Error 500 Action [3] does not match allowed action"
    " names pattern [[a-zA-Z0-9._!/\\-]*]!</title></head>"
    "<body><h2>HTTP ERROR 500</h2><pre>    Action [3] does not match allowed"
    " action names pattern [[a-zA-Z0-9._!/\\-]*]!</pre>"
    "<h3>Caused by:</h3><pre>org.apache.struts2.dispatcher.mapper.DefaultActionMapper"
    " at org.apache.struts2...</pre></body></html>"
)

JETTY_404_URI_TABLE = (
    "<html><head><title>Error 404 Not Found</title></head>"
    '<body><h2>HTTP ERROR 404</h2><table><tr><th>URI:</th><td>/%22%3E%3Cscript%3Ealert(1)%3C/script%3E</td></tr>'
    "</table></body></html>"
)


def test_error_page_literal_echo_kills_ognl_regex_hit():
    """真值锚点：OGNL 求值成功时表达式被替换成结果，错误页里不会再有 payload 字面量。"""
    assert _judge_err_page("struts2_ognl", JETTY_STRUTS_500, "3", 500) is False


def test_error_page_literal_echo_kills_reflect_hit():
    """Jetty 404 URI 表格回显 alert(1)（URL 解码后）⇒ xss_reflect 不得判 High。"""
    assert _judge_err_page("xss_reflect", JETTY_404_URI_TABLE,
                           '"><script>alert(1)</script>', 404) is False


def test_error_page_guard_keeps_true_positive_on_2xx():
    """守卫只降级 4xx/5xx：真实求值回显（200 + 求值结果、无 payload 字面量）必须仍命中。"""
    decl = _get_spec("struts2_ognl")
    runner = _SpecRunner()
    real_page = 'ognl.OgnlException: Source is null for getProperty(null, "x")'
    hit, _ = runner._judge(decl, "3", (500, real_page), (200, "ok"), 0.0, {})
    assert hit is True, "真实 OGNL 异常页（无 payload 字面量）被误杀 ⇒ 守卫过宽"


def test_error_page_guard_not_triggered_on_baseline_payload_free():
    """payload 不在错误页里（纯框架指纹）⇒ 原判据行为保持（真 OGNL 异常仍可命中）。"""
    assert _judge_err_page(
        "struts2_ognl",
        'ognl.OgnlException: ...\n at org.apache.struts2.components.Component.getValue',
        "3", 500,
    ) is True
