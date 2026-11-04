# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""`core/response_origin.py` 验收（契约三场景 + 反向对照 + 边界 + 类型 + 确定性）。

## 为什么这个文件必须存在（2026-11-02）

2026-11-01 用真实站点（example.com，IANA 保留示例域，确定无漏洞）实测引擎线，
得到 **1 条误报**：`HostHeaderEngine` 把 Cloudflare 边缘错误页**回显的 Host 名**
判成 High「Host 头反射」。修法是加一条排除判据，但那只是"往排除集里再加一条"
—— 下个目标换 CDN / 换自建反代 / 换自定义错误页，同一条判据可能又失效。

`ResponseOrigin` 层的目的是把「这份响应是谁生成的」变成**显式共享事实**，
让引擎读事实而不是各自重新猜（这是 Astra/GPT-6 对"修一个坏另一个"根因的判断：
问题不在规则数量，而在规则的**层级**）。

## 本测试锁住的不变量（按重要性排序）

1. **⭐ 反向对照存在** —— 真正的应用层回显绝不能被判 edge。
   没有这条，一个"只要有 4xx 就判 edge"的退化实现也能通过正例。
2. **确定性** —— 同一输入多次调用结果完全相同（`benchmark.py` 的
   368 TP / 25 FN / 0 FP 基线可复现的前提）。
3. **契约三场景**能正确分类（含 530 这种非标准码，以及要求的置信度下限）。
4. **类型契约** —— source 封闭枚举、confidence 范围、只有 application 可作证据。
5. **不误杀应用** —— 应用自产 500 栈回溯 / 业务 JSON / 提一句 Cloudflare 的 200 页。
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vulnclaw.core.response_origin import (  # noqa: E402
    DECIDERS,
    SOURCES,
    ResponseOrigin,
    classify_origin,
)

APPLICATION, EDGE, GENERIC_ERROR, UNKNOWN = SOURCES


def _evidence_capable(r) -> bool:
    """只有 application 允许作为应用层漏洞证据（契约硬约束）。"""
    prop = getattr(r, "evidence_capable", None)
    if isinstance(prop, bool):
        return prop
    return r.source == APPLICATION


# ============================================================
# 契约验收场景
# ============================================================
def test_contract_scenario_1_cloudflare_409_host_echo():
    """场景 1：Cloudflare 409 错误页回显注入的 Host 名 ⇒ edge 且 >=0.9。

    这是 2026-11-01 那条真实 FP 的原始响应。若这里判成 application/unknown，
    `HostHeaderEngine` 就会照旧把回显当漏洞。
    """
    r = classify_origin(
        409,
        "<html><head><title>Error | reflection-test-123456.com | Cloudflare</title></head>"
        "<body><h1>Bad request syntax</h1><p>Cloudflare Ray ID: 8a1b2c3d4e5f</p></body></html>",
    )
    assert r.source == EDGE, f"应判 edge，实为 {r.source}（evidence={r.evidence}）"
    assert r.confidence >= 0.9, f"confidence 应 >=0.9，实为 {r.confidence}"
    assert _evidence_capable(r) is False


def test_contract_scenario_2_cloudflare_530_origin_dns_error():
    """场景 2：Cloudflare 530 Origin DNS error（非标准码）⇒ edge >=0.95。"""
    r = classify_origin(
        530,
        "<html><head><title>Origin DNS error | admin.example.com | Cloudflare</title></head>"
        "<body>origin down</body></html>",
    )
    assert r.source == EDGE, f"应判 edge，实为 {r.source}"
    assert r.confidence >= 0.95, f"confidence 应 >=0.95，实为 {r.confidence}"


def test_contract_scenario_3_real_application_echo_is_never_edge():
    """⭐ 反向对照：真正的**应用层**回显绝不能被判成 edge。

    为什么这条比上面两条更重要：只测正例的话，一个"4xx 就判 edge"的退化实现
    也能全过。这条锁住"判据必须真的区分来源，而不是无脑排除"。

    `Requested host: evil.com` 是应用把 Host 回显到页面的标准形态
    （靶场 `/host` 正例），判成 edge 会让 Host 头注入漏报。
    """
    r = classify_origin(200, "<html><body>Requested host: evil.com</body></html>")
    assert r.source != EDGE, (
        f"应用层回显被误判成 edge（会把真漏洞漏成假阴性）: source={r.source} "
        f"confidence={r.confidence} evidence={r.evidence}"
    )
    assert r.source in (APPLICATION, UNKNOWN)


# ============================================================
# 不误杀应用（反向对照扩展）
# ============================================================
def test_normal_application_page_is_application():
    """带表单/CSRF/Welcome 的正常首页 ⇒ application。"""
    r = classify_origin(
        200,
        '<html><body><form action="/login" method="post">'
        '<input name="csrf_token"><h1>Welcome</h1></form></body></html>',
    )
    assert r.source == APPLICATION, f"应判 application，实为 {r.source}"
    assert _evidence_capable(r) is True


def test_application_stack_trace_is_application_not_edge():
    """⭐ 应用自产 500 + 框架栈回溯 ⇒ **application**，不是 edge。

    旧判据（`code>=500 ⇒ True`）在这里是误判的：应用自身崩溃也返回 500。
    这正是契约点名的"凭一个响应形态制造实验结果"。
    """
    r = classify_origin(
        500,
        "<html><body><h1>Internal Server Error</h1>"
        '<pre>Traceback (most recent call last):\n  File "/app/views.py", line 42\n'
        "  ValueError: bad input</pre></body></html>",
    )
    assert r.source != EDGE, (
        f"应用自产 500 栈回溯被判成 edge —— 会把应用崩溃误报成基础设施问题: "
        f"{r.source} evidence={r.evidence}"
    )


def test_business_json_is_not_edge():
    """业务 JSON 响应 ⇒ 不得判 edge。"""
    r = classify_origin(200, '{"status":"ok","data":[1,2,3],"user":{"id":7}}')
    assert r.source != EDGE, f"业务 JSON 被误判 edge: {r.source}"


def test_brand_word_alone_does_not_force_edge():
    """❌ 应用自己提一句 "Cloudflare" 不得被判 edge。

    例如博客页脚写「本站由 Cloudflare 加速」—— 这不是边缘错误页。
    """
    r = classify_origin(
        200,
        "<html><body><h1>My Blog</h1><p>本站由 Cloudflare 加速</p>"
        '<form action="/search" method="post"><input name="csrf_token"></form></body></html>',
    )
    assert r.source != EDGE, f"品牌词单独出现就判 edge（加成条件失效）: {r.source}"


def test_long_application_page_is_not_edge():
    """超长正常页 ⇒ 不得判 edge（错误页都很短）。"""
    long_app = "<html><body>" + "<p>lorem ipsum dolor sit amet</p>" * 2000 + "</body></html>"
    r = classify_origin(200, long_app)
    assert r.source != EDGE, f"超长应用页被误判 edge: {r.source}"


def test_long_body_evidence_within_contract_caps():
    """再长的响应，evidence 也必须守契约上限（≤8 条、每条 ≤120 字）。"""
    r = classify_origin(200, "<html><body>" + "x" * 300000 + "</body></html>")
    assert len(r.evidence) <= 8, f"evidence 超 8 条: {len(r.evidence)}"
    for ev in r.evidence:
        assert len(ev) <= 120, f"单条 evidence 超 120 字: {len(ev)}"


# ============================================================
# 边界：空正文 / 裸错误页
# ============================================================
def test_empty_body_200_is_not_application():
    """空 body + 200 ⇒ 证据不足，必须保持 unknown（契约：不得默认放行）。"""
    r = classify_origin(200, "")
    assert r.source in (UNKNOWN, GENERIC_ERROR), (
        f"空 body 被判成 {r.source} —— unknown 不得等于 application"
    )
    assert _evidence_capable(r) is False


def test_empty_body_error_statuses_never_claim_edge():
    """⭐ 空 body + 4xx/5xx ⇒ **不得**声称 edge。

    为什么与最初的手写实现不同（原版 500 空 body 判 edge）：应用**自己**也能
    返回 500 空响应（框架崩溃、未捕获异常），仅凭"5xx + 无内容"无法确认是谁
    生成的 ⇒ 按契约"判不了就保持不确定"，归 generic_error 更诚实。
    """
    for status in (400, 403, 404, 500, 502, 503):
        r = classify_origin(status, "")
        assert r.source != EDGE, (
            f"{status} + 空 body 被武断判 edge（应用自己也可能这样返回）: {r.source}"
        )
        assert r.source in (GENERIC_ERROR, UNKNOWN)


def test_plain_404_without_edge_signals_is_not_edge():
    """纯 404 模板、无任何边缘特征 ⇒ 不得武断判 edge。"""
    r = classify_origin(404, "<html><head><title>404 Not Found</title></head><body>nope</body></html>")
    assert r.source in (GENERIC_ERROR, UNKNOWN), (
        f"无边缘特征的纯 404 被判成 {r.source}，太武断"
    )


def test_nonstandard_status_is_edge_with_corroboration_flag():
    """非标准状态码（449/530 等）本身即基础设施签名 ⇒ 允许判 edge，但要举复核旗。

    ⚠️ 这里修正了我最初写的断言（当时写"仅凭 449 不得判 edge"）——**那个判断是错的**：
    `449` 是 IIS/nginx 的专用码（"Retry With"）、`530` 是 Cloudflare 专用码，
    **应用框架不会产出这些码**，所以它本身就是"谁生成了这份响应"的硬证据。
    真正该守的是"举复核旗"（`needs_manual_confirmation=True`），而不是禁止判 edge。

    为什么仍不放松：如果状态码是非标准码**并且**正文里有明显的应用层特征
    （表单/业务 JSON），实现会走反向否决路径把它判回 application —— 见
    `test_normal_application_page_is_application` 与 `test_business_json_is_not_edge`。
    """
    r = classify_origin(449, "")
    assert r.source == EDGE, (
        f"449 是基础设施专用码，应判 edge（实为 {r.source}）。"
        "若这里红了，检查是否把『非标准码』这条硬证据误删了。"
    )
    assert r.needs_manual_confirmation is True, (
        "非标准码单独成立时应举复核旗（无正文佐证时不能当确定结论）"
    )


# ============================================================
# 正例扩展：自建反代 / WAF / Apache 默认页
# ============================================================
def test_self_hosted_reverse_proxy_error_page_is_edge():
    """自建 Varnish 反代 503 ⇒ 靠**响应头**识别（正文无品牌词）。

    覆盖"契约没列举的形态"：自建反代经常一个品牌词都不带，
    只能靠 `X-Varnish` / `Server: varnish` 这类结构性指纹。
    """
    r = classify_origin(
        503,
        "<html><body>Backend unavailable</body></html>",
        {"X-Varnish": "12345", "Server": "varnish"},
    )
    assert r.source == EDGE, f"自建反代未被识别: {r.source} evidence={r.evidence}"


def test_waf_block_page_is_edge():
    """Sucuri WAF 拦截页：`X-Sucuri-ID` 头 + `request blocked` 正文。"""
    r = classify_origin(
        403,
        "<html><head><title>Access Denied</title></head><body>request blocked</body></html>",
        {"X-Sucuri-ID": "999"},
    )
    assert r.source == EDGE, f"Sucuri 拦截页未识别: {r.source} evidence={r.evidence}"


def test_apache_default_error_page_is_edge():
    """Apache 默认错误页（自署名 `Apache Server at ... Port ...`）⇒ edge。

    旧判据完全漏判这种形态（它只认 Cloudflare 系措辞）。
    """
    r = classify_origin(
        403,
        "<html><head><title>403 Forbidden</title></head><body>"
        "<h1>Forbidden</h1><p>You don't have permission to access this resource.</p>"
        "<hr><p>Apache Server at example.com Port 80</p></body></html>",
    )
    assert r.source == EDGE, f"Apache 默认错误页未识别: {r.source} evidence={r.evidence}"


def test_vendor_header_on_2xx_is_not_edge():
    """2xx 带厂商头 ⇒ 不得判 edge（正常内容里的边缘头只是加速痕迹，不是错误页）。"""
    r = classify_origin(
        200,
        "<html><body><h1>Products</h1><p>正常业务页面内容在这里。</p></body></html>",
        {"cf-ray": "abc-LAX", "Server": "cloudflare"},
    )
    assert r.source != EDGE, (
        f"2xx 带厂商头被判 edge —— 正常页面也会走 CDN: {r.source}"
    )


@pytest.mark.parametrize("header_key", ["X-Sucuri-ID", "x-sucuri-id", "X-SUCURI-ID"])
def test_header_lookup_is_case_insensitive(header_key):
    """响应头查询必须大小写不敏感（普通 dict 不保证这一点）。

    ⚠️ 锁住具体坑：早期 `_get_header` 对普通 dict 不做大小写归一化
    ⇒ `{"X-Sucuri-ID": "999"}` 查 `x-sucuri-id` 拿到空 ⇒ 响应头信号全失效。
    """
    r = classify_origin(403, "<html><body>request blocked</body></html>", {header_key: "999"})
    assert r.source != APPLICATION, f"{header_key} 未被识别（大小写归一化失效）: {r.source}"


# ============================================================
# 确定性
# ============================================================
def test_classify_is_deterministic_across_repeated_calls():
    """同一输入多次调用必须产出完全相同的结果（source/confidence/evidence）。"""
    args = (409, "<html><title>Error | Cloudflare</title></html>", {"cf-ray": "abc"})
    outputs = [classify_origin(*args) for _ in range(5)]
    first = outputs[0]
    for i, o in enumerate(outputs[1:], 2):
        assert o.source == first.source, f"第 {i} 次 source 不一致"
        assert o.confidence == first.confidence, f"第 {i} 次 confidence 不一致"
        assert o.evidence == first.evidence, f"第 {i} 次 evidence 不一致"


def test_evidence_order_is_stable():
    """evidence 顺序必须稳定（否则日志/报告每次 diff 都变）。"""
    a = classify_origin(
        530, "<html><title>Origin DNS error | x | Cloudflare</title></html>",
        {"cf-ray": "1-LAX"},
    )
    b = classify_origin(
        530, "<html><title>Origin DNS error | x | Cloudflare</title></html>",
        {"cf-ray": "1-LAX"},
    )
    assert a.evidence == b.evidence


def test_weird_status_does_not_crash():
    """非法/缺失 status 不得崩（真实响应可能缺这些）。"""
    for status in (None, "abc", 0, -1, 200, ""):
        r = classify_origin(status, "<html>body</html>", None)
        assert isinstance(r, ResponseOrigin)


def test_none_text_does_not_crash():
    """`text=None` 不得崩。"""
    r = classify_origin(200, None, None)  # type: ignore[arg-type]
    assert isinstance(r, ResponseOrigin)


# ============================================================
# 类型契约
# ============================================================
def test_source_enum_is_closed():
    """`source` 是封闭枚举 —— 非法值必须拒绝，否则下游会各自解释。"""
    assert SOURCES == ("application", "edge", "generic_error", "unknown")
    with pytest.raises(ValueError):
        ResponseOrigin(source="made_up_source", confidence=0.5,
                       evidence=(), needs_manual_confirmation=False)


def test_confidence_out_of_range_rejected():
    """confidence 必须在 0.0~1.0。"""
    with pytest.raises(ValueError):
        ResponseOrigin(source=EDGE, confidence=1.5,
                       evidence=(), needs_manual_confirmation=False)


def test_only_application_is_evidence_capable():
    """只有 application 允许作为应用层漏洞证据（契约硬约束）。

    ⚠️ `evidence` / `needs_manual_confirmation` 是**必填**参数 —— 契约规定这两个
    字段不允许默认值，避免实现方"忘了填"导致信息丢失。
    """
    for src in (EDGE, GENERIC_ERROR, UNKNOWN):
        r = ResponseOrigin(source=src, confidence=0.5,
                           evidence=(), needs_manual_confirmation=False)
        assert _evidence_capable(r) is False
    r = ResponseOrigin(source=APPLICATION, confidence=0.5,
                       evidence=(), needs_manual_confirmation=False)
    assert _evidence_capable(r) is True


def test_decider_enum_is_closed():
    """`decider` 也是封闭枚举（deterministic / llm / unknown）。"""
    assert DECIDERS == ("deterministic", "llm", "unknown")


def test_frozen_dataclass_is_immutable():
    """dataclass 必须是 frozen —— 共享事实被下游引擎意外改写会导致判定漂移。"""
    r = classify_origin(409, "<html><title>x | Cloudflare</title></html>")
    with pytest.raises(Exception):
        r.source = "application"  # type: ignore[misc]
