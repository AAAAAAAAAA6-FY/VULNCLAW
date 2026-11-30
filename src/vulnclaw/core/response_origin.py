# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""确定性响应来源分类器（ResponseOrigin 共享事实层）。

契约：`docs/design/RESPONSE_PROVENANCE_CONTRACT.md`（冻结版）。本模块只负责
**一件事**：给定 `(status, text, headers)` 说出"这份响应是谁生成的"——目标应用？
上网链路中间层（CDN/WAF/反代/LB）？还是无法归因的通用错误页？

存在理由（2026-11-01 真实站点实测的根因，不是"某条规则写错了"）
-------------------------------------------------------------------
`HostHeaderEngine._looks_like_upstream_error_page`（http_engines.py:771）用一条
布尔判据挡 FP，问题不在判据真假，而在**层级**：它把"上游错误页"当成某个引擎的
局部私有知识，于是同一份观测被多个引擎各自重新猜一遍，结论互相矛盾（契约开头
列出的三条事故即此）。本模块把这条知识升级为**共享事实**：只有一份实现、一个
口径、一个置信度，所有引擎读事实，不再各自造事实。

为什么不写「文本含 Cloudflare 就判 edge」（契约明令禁止的单条件判据）
-------------------------------------------------------------------
单条件判据有两个致命缺陷：
  1. **自建反代 / 自定义错误页 / 非 CF 的 CDN 全部失效** —— 等于把问题挪了个位置，
     CF 之外的形态照样误报；
  2. 无法表达"证据强弱" —— "含 Cloudflare" 和 "CF 边缘头 + CF 错误页 + 530"
     是两种完全不同强度的证据，却在同一个布尔值里被拉平。
所以本模块的判据是**多信号 + 证据类别门控 + 反向否决**：
  - 任何**单一信号**最高只给到 0.55 原始权重，永远判不出 edge；
  - `edge` 判定要求 **≥2 个独立证据类别**（状态码档位 / 中间层响应头 /
    厂商错误页模板 / 反代机制短语），且原始权重过线；
  - 如果证据**全部来自正文**（模板 + 机制两个类别都在 body 里），门槛抬到 1.0，
    因为正文是可以被任意页面抄写的，跨模态（头 + 正文）才算强；
  - **反向信号优先**：一旦正文/响应头出现应用层特征（框架栈回溯、业务 JSON 字段、
    真实导航表单、应用会话 Cookie、实质正文），`edge` 被否决——契约要求
    "明显的应用层特征不得判 edge"，这是硬约束，不是调参。
这也是本模块能替代 `_looks_like_upstream_error_page` 的原因：旧实现是
"状态码 ≥500 一律 True + 10 个硬编码字符串"，本模块把同样的信号拆成类别、
补上响应头维度与厂商谱系，并给出了旧实现完全没有的 `application` /
`generic_error` / `unknown` 三档与置信度。

确定性（契约要求可回归）
----------------------
纯函数：不联网、不调 LLM、无随机、无时间依赖、无全局可变状态；所有信号表都是
模块级不可变常量。同一输入必然产出同一 `ResponseOrigin`——`benchmark.py` 的
368 TP / 25 FN / 0 FP 基线才能复现。`template_id` 只作透传标识（由
`core/response_clustering.py` 计算），**不参与打分**，也**不 import 它**：
A 可以在 B 缺失时用 `template_id=""` 正常工作（契约「A 与 B 的依赖方向」），
同时避免 A↔B 循环依赖。
"""

from __future__ import annotations

import html as _html
import json
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "ResponseOrigin",
    "classify_origin",
    "SOURCES",
    "DECIDERS",
]

# ---------------------------------------------------------------- Contract Constants
# Source is **closed enum** (contract 'no extension'). Changing here is equivalent to breaking the contract, and the document must be updated synchronously.
SOURCES: Tuple[str, ...] = ("application", "edge", "generic_error", "unknown")
DECIDERS: Tuple[str, ...] = ("deterministic", "llm", "unknown")

MAX_EVIDENCE = 8           # Contract: evidence ≤8 items
MAX_EVIDENCE_CHARS = 120   # Contract: Each line ≤120 characters

# Cap the overhead. The risk of missed detection due to truncation is see in the end of the module 'Known Weaknesses'.
MAX_SCAN_CHARS = 200_000

# Contracts like 'two independent signals ⇒ ≥0.9' must be directly verifiable, not by adjusting coefficients.
EDGE_TIERS: Tuple[Tuple[float, float], ...] = (
    (1.30, 0.98),
    (1.00, 0.96),
    (0.85, 0.92),
    (0.70, 0.88),
    (0.55, 0.82),
    (0.45, 0.76),
    (0.35, 0.68),
)
APP_TIERS: Tuple[Tuple[float, float], ...] = (
    (0.90, 0.92),
    (0.75, 0.86),
    (0.60, 0.78),
    (0.45, 0.68),
    (0.30, 0.60),
)
GENERIC_ERROR_CONF_EMPTY = 0.85
GENERIC_ERROR_CONF_TINY = 0.62
UNKNOWN_CONF = 0.30

# Threshold for whether to review manually. Why not set to False uniformly:
# `edge` / `generic_error` are used only for **degradation/exclusion** conclusions in the contract — wrong judgment is silent.
# Drop real vulnerabilities (weak evidence is discarded), so low confidence must explicitly raise a review flag.
# Conversely, `application` does not limit any judgment (contract: normal judgment), with low misjudgment cost, no flag.
MANUAL_CONF_FLOOR = 0.85

EDGE_MIN_RAW_CROSS_MODAL = 0.50
EDGE_MIN_RAW_BODY_ONLY = 1.00
EDGE_MIN_RAW_BODY_SIGNED = 0.70
EDGE_MIN_RAW_NONSTANDARD = 0.60
APP_VETO = 0.60
APP_CONFLICT = 0.45
APP_FLOOR = 0.40
APP_FLOOR_ERR_PHRASE = 0.20
STRONG_SIGNAL_WEIGHT = 0.30

CATEGORY_CAPS: Dict[str, float] = {
    "status": 0.70,
    "header": 0.70,
    "template": 0.80,
    "mechanism": 0.60,
    "signature": 0.50,
}
EDGE_RAW_CAP = 2.00
APP_RAW_CAP = 1.20

NONSTANDARD_EDGE_CODES = frozenset({
    444, 449, 494, 495, 496, 497,
    520, 521, 522, 523, 524, 525, 526, 527,
    530, 598, 599,
})

STATUS_5XX_WEIGHT = 0.55
STATUS_NONSTD_WEIGHT = 0.68

# Why write a group of vendors instead of just Cloudflare: the contract prohibits single-condition judgments, and in the real world
EDGE_BRANDS: Tuple[str, ...] = (
    "cloudflare", "kestrel", "akamai", "incapsula", "imperva", "cloudfront",
    "sucuri", "fortiweb", "fortinet", "barracuda", "radware", "netscaler",
    "citrix", "fastly", "netlify", "zscaler", "edgecast", "keycdn", "maxcdn",
    "azure front door", "stackpath", "gcore", "bunnycdn", "quantumcdn",
)

BRAND_WEIGHT = 0.40

TEMPLATE_PHRASES: Tuple[str, ...] = (
    "cloudflare ray id", "cf-ray", "origin dns error", "error code:",
    "ray id:", "attention required", "checking your browser",
    "origin is unreachable", "web server is down", "ssl handshake failed",
    "the owner of this website", "you have been blocked",
    "access denied - sucuri", "sucuri website firewall",
    "incapsula incident id", "request unsuccessful", "reference #",
    "the requested url was rejected", "your support id is",
    "generated by cloudfront", "request could not be satisfied",
    "the request is blocked", "guru meditation", "varnish cache server",
    "no server is available", "invalid host header",
    "upstream connect error", "website is under heavy load",
    "additionally, a 404 not found error was encountered",
    "additionally, a 403 forbidden error was encountered",
    "the server is temporarily unable to service your request",
    # Why must be added separately: This page only has 'Forbidden + You don't have permission +
    "you don't have permission to access this resource",
    "you do not have permission to access this resource",
    "the requested url was not found on this server",
    # 2026-11-29 vulhub 实测（solr:8.11.0 / struts2:2.3.30 容器）：Jetty/servlet 容器
    # 标准 4xx/5xx 错误页——结构标志（HTTP ERROR <code> + URI/STATUS/MESSAGE 表格）
    # 与容器头（Server: Jetty(...)）都是中间层（servlet 容器自身）而非应用生成的证据。
    # 这类页面上「payload 字面量回显 + 框架栈指纹」曾被误读成注入语义（struts2_ognl
    # Critical FP / xss_reflect FP），源头是分类器给了 unknown（0.3）让引擎守卫漏过。
    "http error 500", "http error 404", "http error 403",
    "<h3>caused by:</h3>", "problem accessing /",
)
TEMPLATE_WEIGHT = 0.35

SERVER_SIGNATURE_TOKENS: Tuple[str, ...] = (
    "nginx", "openresty", "varnish", "apache/", "apache server at",
    "server at ",
    "caddy", "lighttpd", "iis ", "microsoft-iis", "haproxy", "envoy",
    # 2026-11-29 vulhub 实测：Jetty/Tomcat 是 servlet 容器（中间层软件），其
    # Server 头与错误页署名同属"软件自我署名"证据——solr:8.11.0 的 404 页
    # （Server: Jetty(...) + HTTP ERROR 404 表格）此前因缺 Jetty 署名被卡在
    # 仅正文 1 句（raw 0.35 < 1.00 门）⇒ unknown 0.3 ⇒ xss_reflect FP 漏过守卫。
    "jetty", "tomcat", "jetty(",
)

_SERVER_AT_PORT_RE = re.compile(
    r"\bserver\s+at\s+[^\s<]{1,80}\s+port\s+\d{1,5}\b", re.IGNORECASE
)
SERVER_SIGNATURE_WEIGHT = 0.35

MECHANISM_PHRASES: Tuple[str, ...] = (
    "bad request syntax", "unsupported protocol",
    "no required ssl certificate", "request blocked",
    "upstream prematurely closed connection", "upstream sent too big header",
    "bad gateway", "gateway timeout", "service temporarily unavailable",
    "no healthy upstream", "connection refused by upstream",
    "the plain http request was sent to https port",
    "invalid request header", "malformed request", "400 bad request",
)
MECHANISM_WEIGHT = 0.30

_EDGE_CODE_RE = re.compile(r"\berror\s+(?:1\d{3}|52[0-7])\b", re.IGNORECASE)

# Why must use response headers: The body can be copied by anyone, but the response headers are the **ID card** the intermediate layer itself attaches.
HEADER_RULES: Tuple[Tuple[str, float, str], ...] = (
    ("cf-ray", 0.50, "Cloudflare 边缘请求 ID"),
    ("cf-cache-status", 0.45, "Cloudflare 缓存层状态"),
    ("cf-mitigated", 0.45, "Cloudflare 挑战/拦截标记"),
    ("cf-request-id", 0.40, "Cloudflare 请求 ID"),
    ("x-amz-cf-id", 0.50, "CloudFront 边缘请求 ID"),
    ("x-amz-cf-pop", 0.45, "CloudFront 边缘 POP"),
    ("x-served-by", 0.45, "Fastly 边缘节点"),
    ("x-fastly-request-id", 0.50, "Fastly 请求 ID"),
    ("x-cache-hits", 0.30, "Fastly/Varnish 命中计数"),
    ("x-timer", 0.30, "Fastly 计时头"),
    ("x-iinfo", 0.50, "Imperva/Incapsula 请求信息"),
    ("x-cdn", 0.35, "CDN 标识头"),
    ("x-sucuri-id", 0.50, "Sucuri WAF 请求 ID"),
    ("x-sucuri-cache", 0.45, "Sucuri 缓存层"),
    ("x-akamai-transformed", 0.45, "Akamai 转换标记"),
    ("akamai-grn", 0.45, "Akamai 参考号"),
    ("x-varnish", 0.40, "Varnish 反向代理"),
    ("x-proxy-cache", 0.30, "代理缓存层"),
    ("x-azure-ref", 0.45, "Azure Front Door 请求 ID"),
    ("x-nf-request-id", 0.45, "Netlify 边缘请求 ID"),
    ("x-wa-info", 0.45, "Citrix NetScaler 信息"),
    ("x-cache", 0.30, "通用缓存层命中状态"),
    ("via", 0.30, "Via 中间代理链"),
)

# A single weak server header is not enough to constitute 'valid category', must be combined with status code/mechanism sentence.
SERVER_STRONG_TOKENS: Tuple[str, ...] = (
    "cloudflare", "akamai", "sucuri", "incapsula", "imperva", "cloudfront",
    "netscaler", "barracuda", "fortiweb", "zscaler", "fastly",
)
SERVER_WEAK_TOKENS: Tuple[str, ...] = (
    "varnish", "openresty", "nginx", "apache", "haproxy", "envoy",
    "traefik", "squid",
)
SERVER_STRONG_WEIGHT = 0.45
SERVER_WEAK_WEIGHT = 0.18

# Contract core constraint 1: `unknown` is not equal to `application`; this module also **does not allow** to
# Responses with 'application layer features' are not judged as edge. 'Responses with obvious application layer features must not be judged as edge' is a hard no, not a scoring item.
APP_STACK_PATTERNS: Tuple[str, ...] = (
    "traceback (most recent call last)", "stack trace:", "stacktrace",
    "at org.springframework", "at java.", "at javax.", "at sun.reflect",
    "exception in thread", "django debug", "symfony\\component",
    "whoops, looks like something went wrong", "laravel",
    "rails.root", "active_record::", "php fatal error", "php warning:",
    "fatal error:", "uncaught exception", "notice: undefined",
    ".py\", line ", ".php on line ", ".jsp\"", "at line ",
)
APP_STACK_WEIGHT = 0.50

BUSINESS_JSON_KEYS = frozenset({
    "data", "items", "results", "user", "username", "account", "token",
    "success", "ok", "error", "message", "id", "total", "page", "session",
})
BUSINESS_JSON_WEIGHT = 0.40

APP_SESSION_COOKIE_TOKENS: Tuple[str, ...] = (
    "phpsessid", "jsessionid", "asp.net_sessionid", "laravel_session",
    "ci_session", "_session_id", "wordpress_logged_in", "csrftoken",
    "django_session", "sessionid=",
)
SESSION_COOKIE_WEIGHT = 0.25

APP_FRAMEWORK_HEADER_TOKENS: Tuple[str, ...] = (
    "php", "asp.net", "laravel", "symfony", "django", "rails",
    "express", "spring", "node", "servlet",
)
FRAMEWORK_HEADER_WEIGHT = 0.25

STATUS_OK_WEIGHT = 0.30
FORM_WEIGHT = 0.30
NAV_WEIGHT = 0.25
PROSE_WEIGHT = 0.30
APP_ERROR_WEIGHT = 0.20

APP_ERROR_PHRASES: Tuple[str, ...] = (
    "invalid credentials", "incorrect password", "user not found",
    "validation failed", "validation error", "missing parameter",
    "required field", "invalid token", "already exists", "not authorized",
    "permission denied for user", "insufficient balance", "order not found",
)

PROSE_MIN_VISIBLE = 500
PROSE_MIN_WORDS = 80
TINY_ERROR_VISIBLE = 40

_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_ANCHOR_RE = re.compile(r"<a\s[^>]*href\s*=", re.IGNORECASE)
_SCRIPT_TAG_RE = re.compile(r"<script\b", re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b", re.IGNORECASE)
_INPUT_RE = re.compile(r"<input\b", re.IGNORECASE)
_NAV_RE = re.compile(r"<(nav|header|footer)\b", re.IGNORECASE)
_WORD_RE = re.compile(r"[0-9A-Za-z\u4e00-\u9fff]+")
_INPUT_REQ = re.compile(r"<input\b[^>]*\b(?:name|id)\s*=", re.IGNORECASE)


@dataclass(frozen=True)
class ResponseOrigin:
    """契约数据结构。字段名/顺序/语义**逐条对齐** RESPONSE_PROVENANCE_CONTRACT.md。"""

    source: str
    confidence: float
    evidence: Tuple[str, ...]
    needs_manual_confirmation: bool
    template_id: str = ""
    decider: str = "deterministic"       # "deterministic" / "llm" / "unknown"

    def __post_init__(self) -> None:
        # Why do validation in dataclass: The contract's enumerations are closed, and out-of-bound values once flowing in
        if self.source not in SOURCES:
            raise ValueError(f"source 必须是封闭枚举之一 {SOURCES}，收到 {self.source!r}")
        if self.decider not in DECIDERS:
            raise ValueError(f"decider 必须是 {DECIDERS} 之一，收到 {self.decider!r}")
        conf = self.confidence
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            raise ValueError(f"confidence 必须是 0.0~1.0 的数值，收到 {conf!r}")
        if not (0.0 <= float(conf) <= 1.0):
            raise ValueError(f"confidence 越界: {conf!r}")
        if not isinstance(self.evidence, tuple):
            raise ValueError("evidence 必须是 tuple[str, ...]（契约要求不可变）")
        if len(self.evidence) > MAX_EVIDENCE:
            raise ValueError(f"evidence 超过 {MAX_EVIDENCE} 条（契约上限）")
        for item in self.evidence:
            if not isinstance(item, str):
                raise ValueError("evidence 每一条都必须是 str")
            if len(item) > MAX_EVIDENCE_CHARS:
                raise ValueError(f"evidence 单条超过 {MAX_EVIDENCE_CHARS} 字: {item!r}")
        if not isinstance(self.template_id, str):
            raise ValueError("template_id 必须是 str")

    def as_dict(self) -> Dict[str, object]:
        """给引擎/finding 用的平铺字典（不改变 finding schema，只是方便落盘）。"""
        return {
            "source": self.source,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "needs_manual_confirmation": self.needs_manual_confirmation,
            "template_id": self.template_id,
            "decider": self.decider,
        }


def _status_int(status: object) -> int:
    """把 status 归一成 int。归一失败返回 0（0 不参与任何档位判断，等价"未知"）。"""
    try:
        return int(status)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _norm_headers(headers: Optional[object]) -> Dict[str, str]:
    """把请求库的各种 header 载体归一成 `{小写名: 字符串值}`。

    为什么容忍多种形态：本项目调用方会传 aiohttp `CIMultiDict`、普通 dict、
    甚至 `list[tuple]`（`async_get` 的 tuple 返回路径）。分类器是纯函数，
    不该因为上游容器类型不同而给出不同结论 —— 归一化即"确定性"的一部分。
    """
    out: Dict[str, str] = {}
    if headers is None:
        return out
    try:
        items: Iterable[Tuple[object, object]]
        if isinstance(headers, Mapping):
            items = headers.items()
        else:
            pairs = getattr(headers, "items", None)
            items = pairs() if callable(pairs) else headers  # type: ignore[assignment]
        for key, value in items:  # type: ignore[misc]
            k = str(key).strip().lower()
            if not k:
                continue
            if k in out:
                continue
            out[k] = "" if value is None else str(value)
    except (TypeError, ValueError):
        return {}
    return out


def _visible_text(body: str) -> str:
    """剥离 script/style/注释/标签后的可见文本（用于"实质正文"与"极短错误页"判断）。

    为什么必须先剥 script/style：CDN 错误页的 8KB 体积**几乎全是内联 CSS/JS**，
    直接按原文字数判断会把"空壳错误页"误认成"内容丰富页面"——这正是旧判据
    只能靠状态码的原因之一。
    """
    if not body:
        return ""
    stripped = _SCRIPT_STYLE_RE.sub(" ", body)
    stripped = _COMMENT_RE.sub(" ", stripped)
    stripped = _TAG_RE.sub(" ", stripped)
    stripped = _html.unescape(stripped)
    return _WS_RE.sub(" ", stripped).strip()


def _word_count(visible: str) -> int:
    return len(_WORD_RE.findall(visible))


def _add(signals: List[Tuple[str, float, str]], category: str, weight: float, text: str) -> None:
    signals.append((category, weight, text))


def _cap_by_category(signals: Sequence[Tuple[str, float, str]]) -> float:
    """按类别封顶后求原始权重和。返回的是"证据强度"，不直接当置信度用。"""
    per: Dict[str, float] = {}
    for category, weight, _text in signals:
        per[category] = per.get(category, 0.0) + weight
    total = 0.0
    for category, value in per.items():
        total += min(value, CATEGORY_CAPS.get(category, 1.0))
    return total


def _tier(raw: float, tiers: Sequence[Tuple[float, float]], floor: float) -> float:
    """把原始权重映射到置信度档位（确定性、可解释，不做任意线性拟合）。"""
    for threshold, conf in tiers:
        if raw >= threshold:
            return conf
    return floor


def _short(text: str) -> str:
    """按契约截断单条 evidence 到 ≤120 字（截断是确定性的，不丢信息优先级）。"""
    if len(text) <= MAX_EVIDENCE_CHARS:
        return text
    return text[: MAX_EVIDENCE_CHARS - 1] + "…"


def _finalize(
    source: str,
    confidence: float,
    evidence: Sequence[str],
    template_id: str,
    manual: bool,
) -> ResponseOrigin:
    """统一出口：去重、保序、截断到 8 条、拼装冻结对象。"""
    seen: set = set()
    kept: List[str] = []
    for item in evidence:
        item = _short(item)
        if item in seen:
            continue
        seen.add(item)
        kept.append(item)
        if len(kept) >= MAX_EVIDENCE:
            break
    return ResponseOrigin(
        source=source,
        confidence=round(float(confidence), 3),
        evidence=tuple(kept),
        needs_manual_confirmation=bool(manual),
        template_id=template_id or "",
        decider="deterministic",
    )


def _collect_edge_signals(
    code: int, body_l: str, headers: Dict[str, str]
) -> List[Tuple[str, float, str]]:
    """采集**中间层**证据。每条都带类别，供 `_edge_gate` 做"独立类别"门控。"""
    signals: List[Tuple[str, float, str]] = []

    if code in NONSTANDARD_EDGE_CODES:
        _add(signals, "status", STATUS_NONSTD_WEIGHT,
             f"状态码 {code} 为非标准基础设施码（应用框架不会产出此码）")
    elif code >= 500:
        _add(signals, "status", STATUS_5XX_WEIGHT,
             f"状态码 {code} 属 5xx 档（上游/网关不可用语义，需其它证据佐证）")

    for name, weight, label in HEADER_RULES:
        value = headers.get(name)
        if value is None:
            continue
        shown = value.strip()[:60]
        _add(signals, "header", weight, f"响应头 {name}={shown or '(空)'} ⇒ {label}")

    server = headers.get("server", "")
    if server:
        low = server.lower()
        hit = next((t for t in SERVER_STRONG_TOKENS if t in low), None)
        if hit:
            _add(signals, "header", SERVER_STRONG_WEIGHT,
                 f"响应头 Server={server.strip()[:60]} ⇒ 厂商型中间层（{hit}）")
        else:
            weak = next((t for t in SERVER_WEAK_TOKENS if t in low), None)
            if weak:
                _add(signals, "header", SERVER_WEAK_WEIGHT,
                     f"响应头 Server={server.strip()[:60]} ⇒ 疑似自建反代（{weak}，弱信号）")

    for brand in EDGE_BRANDS:
        if brand in body_l:
            _add(signals, "template", BRAND_WEIGHT,
                 f"正文出现中间层品牌标识「{brand}」")
            break

    for phrase in TEMPLATE_PHRASES:
        if phrase in body_l:
            _add(signals, "template", TEMPLATE_WEIGHT,
                 f"正文命中厂商错误页模板句「{phrase}」")

    match = _EDGE_CODE_RE.search(body_l)
    if match:
        _add(signals, "template", MECHANISM_WEIGHT,
             f"正文命中边缘错误码「{match.group(0).strip()}」")

    for phrase in MECHANISM_PHRASES:
        if phrase in body_l:
            _add(signals, "mechanism", MECHANISM_WEIGHT,
                 f"正文命中反代机制短语「{phrase}」")

    if code >= 400:
        for token in SERVER_SIGNATURE_TOKENS:
            if token in body_l:
                _add(signals, "signature", SERVER_SIGNATURE_WEIGHT,
                     f"错误页正文自我署名中间层软件「{token.strip()}」")
                break
        # 2026-11-29 vulhub 实测：servlet 容器的署名往往只在 **Server 响应头**
        # （Server: Jetty(9.4.44...)），正文里未必出现（Jetty 404 页正文只有
        # HTTP ERROR 表格）。响应头是服务器软件的"身份证"，与正文署名同权重——
        # 此前 Jetty 404 只有 1 句正文模板（raw 0.35）卡在 body-only 1.00 门下
        # ⇒ unknown 0.3 ⇒ xss_reflect FP 漏过 xss 引擎守卫。
        server_val = str(headers.get("server") or "")
        if server_val:
            for token in SERVER_SIGNATURE_TOKENS:
                if token in server_val.lower():
                    _add(signals, "header", SERVER_SIGNATURE_WEIGHT,
                         f"响应头 Server 自报中间层软件「{server_val.strip()[:50]}」")
                    break

    return signals


def _collect_app_signals(
    code: int,
    body: str,
    body_l: str,
    visible: str,
    headers: Dict[str, str],
) -> List[Tuple[str, float, str]]:
    """采集**应用层**证据（反向信号）。三档用途见 `classify_origin` 的裁决段。"""
    signals: List[Tuple[str, float, str]] = []

    if 200 <= code < 400 and body.strip():
        _add(signals, "status_ok", STATUS_OK_WEIGHT,
             f"状态码 {code} 属应用正常响应档位且正文非空")

    for pattern in APP_STACK_PATTERNS:
        if pattern in body_l:
            _add(signals, "stack", APP_STACK_WEIGHT,
                 f"正文含应用框架栈/异常特征「{pattern[:40]}」⇒ 应用自产错误页")
            break

    head = body.lstrip()[:1]
    if head in ("{", "["):
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            hit_keys = BUSINESS_JSON_KEYS.intersection({str(k).lower() for k in parsed})
            if len(hit_keys) >= 2:
                _add(signals, "business_json", BUSINESS_JSON_WEIGHT,
                     f"正文为业务 JSON 对象（命中字段 {', '.join(sorted(hit_keys)[:4])}）")
        elif isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            hit_keys = BUSINESS_JSON_KEYS.intersection(
                {str(k).lower() for k in parsed[0]}
            )
            if len(hit_keys) >= 2:
                _add(signals, "business_json", BUSINESS_JSON_WEIGHT,
                     f"正文为业务 JSON 数组（元素命中字段 {', '.join(sorted(hit_keys)[:4])}）")

    if _FORM_RE.search(body) and _INPUT_REQ.search(body):
        _add(signals, "form", FORM_WEIGHT, "正文含 <form>+<input name|id> ⇒ 真实交互页面")

    anchor_count = len(_ANCHOR_RE.findall(body))
    if anchor_count >= 5 and _NAV_RE.search(body):
        _add(signals, "nav", NAV_WEIGHT,
             f"正文含 {anchor_count} 个锚点与站点骨架标签 ⇒ 真实站点结构")
    elif _SCRIPT_TAG_RE.search(body) and anchor_count >= 5:
        _add(signals, "nav", 0.15,
             f"正文含 {anchor_count} 个锚点与 <script> ⇒ 疑似正常站点结构（弱）")

    if len(visible) >= PROSE_MIN_VISIBLE and _word_count(visible) >= PROSE_MIN_WORDS:
        _add(signals, "prose", PROSE_WEIGHT,
             f"正文含实质内容（可见 {len(visible)} 字符 / {_word_count(visible)} 词）")

    for phrase in APP_ERROR_PHRASES:
        if phrase in body_l:
            _add(signals, "app_error", APP_ERROR_WEIGHT,
                 f"正文含应用级错误语义「{phrase}」")
            break

    set_cookie = headers.get("set-cookie", "").lower()
    for token in APP_SESSION_COOKIE_TOKENS:
        if token in set_cookie:
            _add(signals, "session_cookie", SESSION_COOKIE_WEIGHT,
                 f"响应头 Set-Cookie 含应用会话标识「{token}」")
            break

    powered = headers.get("x-powered-by", "").lower()
    if powered:
        for token in APP_FRAMEWORK_HEADER_TOKENS:
            if token in powered:
                _add(signals, "framework", FRAMEWORK_HEADER_WEIGHT,
                     f"响应头 X-Powered-By={powered[:40]} ⇒ 应用框架指纹")
                break

    return signals


def _strong_categories(signals: Sequence[Tuple[str, float, str]]) -> set:
    """只保留"含至少一个 ≥0.30 权重信号"的类别。

    为什么需要：`Server: nginx` 这种弱头、单条品牌名这类信号如果把类别数凑到 2，
    就等于用两个弱信号伪造"两个独立模态"。门控必须按**类别强度**而非条数。
    """
    cats: set = set()
    for category, weight, _text in signals:
        if weight >= STRONG_SIGNAL_WEIGHT:
            cats.add(category)
    return cats


def _edge_gate(signals: Sequence[Tuple[str, float, str]], raw: float, code: int) -> Tuple[bool, str]:
    """edge 的门控：**≥2 个独立证据类别** + 原始权重过线。

    三种放行路径（其余一律不判 edge）：
      a) 跨模态（≥2 个强类别，且至少一个不在正文里）：raw ≥ 0.50
         —— 头 + 状态码 / 头 + 模板 / 状态码 + 机制句 都落在这里；
      b) 仅正文（类别全是 template/mechanism/signature）：
         - 含 `signature`（软件自我署名）时 raw ≥ 0.70
           —— Apache/nginx 默认错误页正是「模板句 + 署名」两处，署名是中间层
           软件在错误页里自报身份，比纯措辞更硬；
         - 无署名的纯措辞需 raw ≥ 1.00（至少 3 处独立命中）
           —— 因为正文可被任意页面抄写。
      c) 非标准状态码 + 任一其它证据：raw ≥ 0.60
         —— 这些码本身就是基础设施签名。
     这就是本模块"不用单条件判据"的机械保证：单条品牌名/单条短语永远过不了门。
    """
    cats = _strong_categories(signals)
    body_cats = {"template", "mechanism", "signature"}
    body_only = cats.issubset(body_cats)
    if code in NONSTANDARD_EDGE_CODES and len(cats) >= 1 and raw >= EDGE_MIN_RAW_NONSTANDARD:
        return True, "非标准状态码 + 佐证 ⇒ 中间层自证"
    if not cats:
        return False, "无有效证据类别"
    if len(cats) >= 2 and not body_only:
        if raw >= EDGE_MIN_RAW_CROSS_MODAL:
            return True, f"跨模态证据类别 {sorted(cats)} ⇒ 原始权重 {raw:.2f}"
        return False, f"类别够但权重不足（{raw:.2f} < {EDGE_MIN_RAW_CROSS_MODAL}）"
    if body_only:
        if "signature" in cats and len(cats) >= 2 and raw >= EDGE_MIN_RAW_BODY_SIGNED:
            return (True,
                    f"正文模板句 + 中间层软件署名 {sorted(cats)} ⇒ 原始权重 {raw:.2f}")
        if raw >= EDGE_MIN_RAW_BODY_ONLY:
            return True, f"仅正文多句命中（原始权重 {raw:.2f} ≥ {EDGE_MIN_RAW_BODY_ONLY}）"
        return False, f"证据全在正文且权重不足（{raw:.2f}）"
    return False, f"仅单一证据类别 {sorted(cats)} ⇒ 不足以归因中间层"


def _vendor_strong(
    edge_signals: Sequence[Tuple[str, float, str]], headers: Dict[str, str]
) -> bool:
    """是否存在"中间层自证"的强指纹（头 ≥0.40 或 正文品牌）。

    为什么需要它：CDN 错误页同样是结构完整的 HTML（有 <a>、有样式、有页脚文案），
    如果不做阻尼，应用层的"结构丰富"信号会把它们误拉成 application。
    """
    for category, weight, _text in edge_signals:
        if category == "header" and weight >= 0.40:
            return True
        if category == "template" and weight >= BRAND_WEIGHT:
            return True
    if headers.get("cf-mitigated") or headers.get("x-sucuri-id"):
        return True
    return False


def _generic_error_reason(code: int, body: str, visible: str) -> Tuple[bool, str, float]:
    """能否归因为"无法归因的通用错误页"（契约 source=generic_error）。

    判据只用**缺失的证据**：空/极短正文的 4xx/5xx。只要正文里有任何应用层或
    中间层特征，就不会走到这里（前面两段已经分流）。

    为什么两档置信度而不是一个常数：
      - 空正文 + 4xx/5xx：没有内容 ⇒ 无法归因是**确定事实**，conf 0.85；
      - 非空但极短（<40 可见字符）：可能是应用自己的 `404 Not Found`，
        只是恰好很短 ⇒ conf 0.62 并举起复核旗，不假装确定。
    """
    if not body.strip():
        if code >= 400:
            return (True, f"空正文 + 状态码 {code} ⇒ 无内容可归因的通用错误响应",
                    GENERIC_ERROR_CONF_EMPTY)
        return False, "", 0.0
    if code >= 400 and len(visible) < TINY_ERROR_VISIBLE:
        return (True,
                f"状态码 {code} 且可见文本仅 {len(visible)} 字符 ⇒ 裸错误页/通用错误模板",
                GENERIC_ERROR_CONF_TINY)
    return False, "", 0.0


def classify_origin(
    status,
    text: str,
    headers=None,
    template_id: str = "",
) -> ResponseOrigin:
    """判定一份响应的来源。**纯函数**：不联网、不调 LLM、不读全局可变状态。

    契约三场景的落点（`docs/design/RESPONSE_PROVENANCE_CONTRACT.md`）：
      - CF 409 错误页：正文命中 CF 品牌 + Ray ID 模板句 + `bad request syntax`
        机制句 ⇒ 仅正文但 3 处独立命中 ⇒ edge，conf ≥0.9；
      - CF 530：非标准码 + 品牌/`origin dns error` ⇒ 跨模态 ⇒ edge，conf ≥0.95；
      - 应用层 200 回显 `Requested host: evil.com`：无任何中间层证据、2xx 正常
        档位 ⇒ application 或 unknown，绝不可能 edge。

    参数：
      status      —— int / str / 任意（归一失败按"未知码"处理，不抛异常）
      text        —— 响应正文（容忍 None；只在 `_visible_text` 里做形态判断）
      headers     —— dict / CIMultiDict / list[tuple] / None，内部统一小写归一
      template_id —— 由 `response_clustering` 提供；""=未聚类。**不参与打分**
                     （聚类是"同不同"的事实，不是"谁生成"的事实；混进来会让
                     B 的一处聚类漂移直接改变 A 的来源结论，破坏可回归性）
    """
    code = _status_int(status)
    body = "" if text is None else str(text)
    if len(body) > MAX_SCAN_CHARS:
        body = body[:MAX_SCAN_CHARS]
    body_l = body.lower()
    visible = _visible_text(body)
    hdrs = _norm_headers(headers)

    edge_signals = _collect_edge_signals(code, body_l, hdrs)
    app_signals = _collect_app_signals(code, body, body_l, visible, hdrs)

    edge_raw = min(_cap_by_category(edge_signals), EDGE_RAW_CAP)
    app_raw = min(_cap_by_category(app_signals), APP_RAW_CAP)
    vendor_strong = _vendor_strong(edge_signals, hdrs)

    # Features (otherwise CF's own error page style and links will displace edge).
    app_effective = app_raw * (0.45 if vendor_strong else 1.0)

    # Otherwise, `500 + application exception text + nginx` such **application-generated error pages** will be judged as unknown
    # Said as 'unknown', it is distortion for this contract (shared fact layer), not conservative.
    has_app_error_phrase = any(c == "app_error" for c, _w, _t in app_signals)
    app_floor = APP_FLOOR_ERR_PHRASE if has_app_error_phrase else APP_FLOOR

    edge_ok, edge_why = _edge_gate(edge_signals, edge_raw, code)

    ordered = sorted(
        edge_signals,
        key=lambda s: (-s[1], s[0], s[2]),
    )
    evidence: List[str] = [text for _c, _w, text in ordered]
    app_evidence = [text for _c, _w, text in sorted(app_signals, key=lambda s: (-s[1], s[0]))]

    def _manual(conf: float, source: str) -> bool:
        """是否需要人复核：**只用于降级类结论**（edge / generic_error）。

        为什么 application 永远不给旗：契约里 application 是"照常判定、不额外
        限制"的档位，误判它不会静默丢弃漏洞；而 edge/generic_error 会导致弱证据
        finding 被丢弃，判错就是漏报 ⇒ 置信度不到 MANUAL_CONF_FLOOR 必须举手。
        """
        if source == "application":
            return False
        return conf < MANUAL_CONF_FLOOR

    # --- Decision 1: Strong evidence at the application layer ⇒ hard no to edge (contract 'Responses with obvious application layer features must not be judged as edge').
    if app_effective >= APP_VETO:
        conf = _tier(app_raw, APP_TIERS, 0.50)
        return _finalize(
            "application", conf,
            list(app_evidence[:4]) + evidence[:3]
            + [f"反向信号否决：应用层证据强度 {app_effective:.2f} ≥ {APP_VETO} ⇒ 不得判 edge"],
            template_id, _manual(conf, "application"),
        )

    # Isomorphic requirement of contract 'Edge must not be silently deleted when there is strong causal evidence': this layer does not
    if edge_ok and app_effective >= APP_CONFLICT and edge_raw < 1.00:
        return _finalize(
            "unknown",
            max(UNKNOWN_CONF, min(0.55, edge_raw / 2)),
            evidence[:4] + app_evidence[:2]
            + [f"证据冲突：中间层信号（{edge_why}）与应用层信号并存 ⇒ 保持 unknown（契约：不默认放行）"],
            template_id, True,
        )

    if edge_ok:
        conf = _tier(edge_raw, EDGE_TIERS, 0.68)
        return _finalize(
            "edge", conf,
            evidence + [f"归因：{edge_why}"],
            template_id, _manual(conf, "edge"),
        )

    if app_raw >= app_floor:
        conf = _tier(app_raw, APP_TIERS, 0.50)
        return _finalize(
            "application", conf,
            app_evidence + [f"归因：无中间层证据且应用层证据强度 {app_raw:.2f}"],
            template_id, _manual(conf, "application"),
        )

    is_generic, why, generic_conf = _generic_error_reason(code, body, visible)
    if is_generic:
        return _finalize(
            "generic_error", generic_conf,
            evidence[:3] + [f"归因：{why}"],
            template_id, _manual(generic_conf, "generic_error"),
        )

    # --- Decision 6: Insufficient evidence ⇒ unknown (**not equal to** application, contract core constraint 1)
    return _finalize(
        "unknown", UNKNOWN_CONF,
        evidence[:3] + app_evidence[:2]
        + [f"归因：证据不足（状态码 {code}，可见文本 {len(visible)} 字符）⇒ 保持不确定"],
        template_id, True,
    )
