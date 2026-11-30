# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""钓鱼域名判定守卫测试（对象：core/phishing_domain.py）。

纯离线判定模块的闸门测试，六组用例逐条对齐工作单：

  1. 三种仿冒手法（homoglyph / punycode / typosquat）各有真样例，每种 >= 2 条；
  2. evidence 必须给出**具体码点映射**（U+XXXX -> U+XXXX），而不是只给相似度分数；
  3. 零网络行为：源码离线的 AST import 清单校验 + 运行期 import/socket 拦截；
  4. 误报面：正品域名与常见子域一律 0 命中（含 apple.com 自己不报自己）；
  5. 坏输入一律返回 [] 且不抛异常；
  6. 品牌表真的能从 YAML 读到（证明不是硬编码空壳）。

注意：本文件不修改 src/ 下任何东西，也不发任何网络请求。
"""

from __future__ import annotations

import asyncio
import ast
import socket
import sys
from pathlib import Path

import pytest
import yaml

from vulnclaw.core import phishing_domain as pd
from vulnclaw.core.phishing_domain import (
    decode_punycode,
    detect_impersonation,
    edit_distance,
    fold_confusables,
    is_impersonation,
    load_brands,
    normalize_domain,
    to_ace,
)
from vulnclaw.engines import ENGINE_REGISTRY
from vulnclaw.engines import phishing_domain_engine as pde

MODULE_PATH = Path(pd.__file__)
DATA_PATH = MODULE_PATH.parent / "data" / "phishing_brands.yaml"


# =============================================================================
# 同形字常量：一律用 Unicode 具名转义书写，避免源文件编码被"悄悄纠正"成正品字符
# =============================================================================

_CYRILLIC_A = "\N{CYRILLIC SMALL LETTER A}"          # U+0430，冒充拉丁 a
_GREEK_OMICRON = "\N{GREEK SMALL LETTER OMICRON}"    # U+03BF，冒充拉丁 o
_CYRILLIC_O = "\N{CYRILLIC SMALL LETTER O}"          # U+043E，冒充拉丁 o
_CYRILLIC_P = "\N{CYRILLIC SMALL LETTER ER}"         # U+0440，冒充拉丁 p
_CYRILLIC_Y = "\N{CYRILLIC SMALL LETTER U}"          # U+0443，冒充拉丁 y

HOMOGLYPH_APPLE = _CYRILLIC_A + "pple.com"           # аpple.com
HOMOGLYPH_GOOGLE = "g" + _GREEK_OMICRON + "ogle.com"  # gοogle.com
HOMOGLYPH_PAYPAL = (
    _CYRILLIC_P + "a" + _CYRILLIC_Y + _CYRILLIC_P + "a" + "l.com"
)                                                     # раураl.com
HOMOGLYPH_MICROSOFT = "micr" + _CYRILLIC_O + "s" + _CYRILLIC_O + "ft.com"  # micrоsоft.com

# 写死的真实 ACE 串（不经过 to_ace 自造，防止"用被测代码喂被测代码"）
ACE_APPLE = "xn--pple-43d.com"      # 解码为 аpple
ACE_GOOGLE = "xn--gogle-rce.com"    # 解码为 gοogle


def _pick(domain, kind=None, brand=None):
    """从命中列表里挑出指定 (kind, brand) 的那一条；没有返回 None。"""
    for hit in detect_impersonation(domain):
        if kind is not None and hit["kind"] != kind:
            continue
        if brand is not None and hit["brand"] != brand:
            continue
        return hit
    return None


def _require(domain, kind=None, brand=None):
    hit = _pick(domain, kind=kind, brand=brand)
    assert hit is not None, "应为命中但为空: domain=%r kind=%r brand=%r" % (domain, kind, brand)
    return hit


# =============================================================================
# 用例注册表：后续多条守卫（质检. evidence 含 U+ / 字段 schema / 离线）复用同一份样本
# =============================================================================

# (域名, kind, 品牌词干, 期望 label, 期望编辑距离)
HOMOGLYPH_CASES = [
    (HOMOGLYPH_APPLE, "homoglyph", "apple", _CYRILLIC_A + "pple", 0),
    (HOMOGLYPH_GOOGLE, "homoglyph", "google", "g" + _GREEK_OMICRON + "ogle", 0),
    (HOMOGLYPH_PAYPAL, "homoglyph", "paypal", _CYRILLIC_P + "a" + _CYRILLIC_Y + _CYRILLIC_P + "a" + "l", 0),
    (HOMOGLYPH_MICROSOFT, "homoglyph", "microsoft", "micr" + _CYRILLIC_O + "s" + _CYRILLIC_O + "ft", 0),
]

PUNYCODE_CASES = [
    (ACE_APPLE, "punycode", "apple", "xn--pple-43d", 0),
    (ACE_GOOGLE, "punycode", "google", "xn--gogle-rce", 0),
]

TYPOSQUAT_CASES = [
    ("gogle.com", "typosquat", "google", "gogle", 1),        # 删除
    ("appple.com", "typosquat", "apple", "appple", 1),       # 插入 / 重复字符
    ("amazom.com", "typosquat", "amazon", "amazom", 1),      # 相邻键位 n<->m
    ("g00gle.com", "typosquat", "google", "g00gle", 0),      # leet 0 -> o
    ("paypa1.com", "typosquat", "paypal", "paypa1", 0),      # leet 1 -> l
]

ALL_POSITIVE_CASES = HOMOGLYPH_CASES + PUNYCODE_CASES + TYPOSQUAT_CASES


# =============================================================================
# 闸门 6：品牌表可加载（数据文件真的被读到 => 不是硬编码空壳）
# =============================================================================


def test_load_brands_returns_non_empty_strings():
    brands = load_brands()
    assert isinstance(brands, list)
    assert brands, "load_brands() 读到空列表：数据文件没被真正加载"
    assert all(isinstance(item, str) for item in brands)
    assert all(item.strip() == item and item for item in brands)
    for expected in ("apple", "google", "paypal", "amazon", "microsoft", "github"):
        assert expected in brands
    assert len(brands) >= 50, "品牌数异常偏少（%d），怀疑数据来源不对" % len(brands)


def test_load_brands_matches_yaml_source():
    """品牌清单必须与 YAML 数据文件一致 —— 证明它来自数据文件而非代码里的硬编码表。"""
    assert DATA_PATH.is_file(), "数据文件缺失: %s" % DATA_PATH
    raw = yaml.safe_load(DATA_PATH.read_text(encoding="utf-8")) or {}
    assert isinstance(raw, dict) and raw.get("brands"), "YAML 里没有 brands 段"

    expected = set()
    for item in raw["brands"]:
        if not isinstance(item, dict):
            continue
        for stem in [item.get("brand")] + list(item.get("aliases") or []):
            if isinstance(stem, str) and stem.strip():
                expected.add(stem.strip().lower())

    assert expected, "YAML 里解析不到任何品牌词干"
    assert set(load_brands()) == expected


def test_load_brands_never_raises_and_reload_is_idempotent():
    """数据层容错：reload 之后仍能读到同一份品牌（缓存逻辑不得破坏结果）。"""
    first = load_brands()
    pd.reload_brands()
    second = load_brands()
    pd.reload_brands()
    assert first == second


# =============================================================================
# 闸门 1a：同形字（homoglyph）
# =============================================================================


def test_source_glyphs_not_mangled():
    """样例本身的守卫：源里的同形字不得被编辑器/编码"纠正"成正品字符。

    一旦 Cyrillic а 被悄悄换成拉丁 a，上面的同形字用例会退化成正品域名、
    误报面依旧全绿，缺陷就永远看不出来 —— 必须先在这里炸掉。
    """
    assert _CYRILLIC_A == "а" and ord(_CYRILLIC_A) == 0x0430
    assert _GREEK_OMICRON == "ο" and ord(_GREEK_OMICRON) == 0x03BF
    assert _CYRILLIC_O == "о" and ord(_CYRILLIC_O) == 0x043E
    assert _CYRILLIC_P == "р" and ord(_CYRILLIC_P) == 0x0440
    assert _CYRILLIC_Y == "у" and ord(_CYRILLIC_Y) == 0x0443
    for fake, real in (("a", _CYRILLIC_A), ("o", _GREEK_OMICRON), ("p", _CYRILLIC_P), ("y", _CYRILLIC_Y)):
        assert real != fake
        assert real.encode("utf-8") != fake.encode("utf-8")


@pytest.mark.parametrize("domain,kind,brand,label,distance", HOMOGLYPH_CASES)
def test_homoglyph_detected(domain, kind, brand, label, distance):
    hit = _require(domain, kind=kind, brand=brand)
    assert hit["label"] == label
    assert hit["distance"] == distance
    assert hit["domain"] == domain
    assert 0.0 <= hit["confidence"] <= 1.0
    assert hit["severity"] == "High"
    assert hit["details"]["folded"] == brand
    assert is_impersonation(domain)


def test_homoglyph_evidence_has_exact_codepoints():
    """闸门 2：evidence 必须写出"哪个码点换成哪个码点"，而不是只给相似度分数。"""
    hit = _require(HOMOGLYPH_APPLE, kind="homoglyph", brand="apple")
    assert "U+0430 CYRILLIC SMALL LETTER A -> U+0061 LATIN SMALL LETTER A" in hit["evidence"]

    hit = _require(HOMOGLYPH_GOOGLE, kind="homoglyph", brand="google")
    assert "U+03BF GREEK SMALL LETTER OMICRON -> U+006F LATIN SMALL LETTER O" in hit["evidence"]


def test_homoglyph_details_substitutions_structured():
    hit = _require(HOMOGLYPH_PAYPAL, kind="homoglyph", brand="paypal")
    subs = hit["details"]["substitutions"]
    assert subs, "没有结构化替换明细，evidence 就是空口白话"
    codepoints = [(sub["from_codepoint"], sub["to_codepoint"]) for sub in subs]
    # 该标签有 3 处 Cyrillic（р / у / р），顺序必须逐一对应
    assert codepoints[0] == ("U+0440", "U+0070")
    assert codepoints[1] == ("U+0443", "U+0079")
    assert codepoints[2] == ("U+0440", "U+0070")
    for sub in subs:
        assert sub["method"] == "confusable"
        assert sub["from_name"] and sub["to_name"]
        assert len(sub["from"]) == 1 and not sub["from"].isascii()
        assert sub["to"].isascii()
    assert hit["details"]["ace_label"].startswith("xn--")


def test_homoglyph_microsoft_two_substitutions():
    hit = _require(HOMOGLYPH_MICROSOFT, kind="homoglyph", brand="microsoft")
    assert len(hit["details"]["substitutions"]) == 2
    assert all(sub["from_codepoint"] == "U+043E" for sub in hit["details"]["substitutions"])
    assert hit["evidence"].count("U+043E CYRILLIC SMALL LETTER O -> U+006F LATIN SMALL LETTER O") == 2


# =============================================================================
# 闸门 1b：punycode 伪装
# =============================================================================


@pytest.mark.parametrize("domain,kind,brand,label,distance", PUNYCODE_CASES)
def test_punycode_detected(domain, kind, brand, label, distance):
    hit = _require(domain, kind=kind, brand=brand)
    assert hit["label"] == label
    assert hit["distance"] == distance
    assert hit["severity"] == "High"
    details = hit["details"]
    assert details["ace_label"] == label
    assert not details["decoded"].isascii(), "解码结果竟是纯 ASCII，同形字证据不足"
    assert details["folded"] == brand
    assert is_impersonation(domain)


@pytest.mark.parametrize(
    "unicode_label,brand",
    [
        (_CYRILLIC_P + "a" + _CYRILLIC_Y + _CYRILLIC_P + "a" + "l", "paypal"),
        ("micr" + _CYRILLIC_O + "s" + _CYRILLIC_O + "ft", "microsoft"),
    ],
)
def test_punycode_round_trip_via_to_ace(unicode_label, brand):
    """ACE 往返：Unicode -> xn-- -> 回喂判定（覆盖真实 Torres 之外的一批标签）。"""
    ace = to_ace(unicode_label)
    assert ace and ace.lower().startswith("xn--")
    assert decode_punycode(ace) == unicode_label
    hit = _require(ace + ".com", kind="punycode", brand=brand)
    assert hit["details"]["decoded"] == unicode_label


def test_punycode_evidence_has_exact_codepoints():
    hit = _require(ACE_APPLE, kind="punycode", brand="apple")
    assert "U+0430 CYRILLIC SMALL LETTER A -> U+0061 LATIN SMALL LETTER A" in hit["evidence"]
    assert "punycode 伪装" in hit["evidence"]

    hit = _require(ACE_GOOGLE, kind="punycode", brand="google")
    assert "U+03BF GREEK SMALL LETTER OMICRON -> U+006F LATIN SMALL LETTER O" in hit["evidence"]


# =============================================================================
# 闸门 1c：打字错误 / 编辑距离（typosquat）
# =============================================================================


@pytest.mark.parametrize("domain,kind,brand,label,distance", TYPOSQUAT_CASES)
def test_typosquat_detected(domain, kind, brand, label, distance):
    hit = _require(domain, kind=kind, brand=brand)
    assert hit["label"] == label
    assert hit["distance"] == distance
    assert hit["severity"] == "Medium"
    assert is_impersonation(domain)


@pytest.mark.parametrize(
    "domain,marker",
    [
        ("gogle.com", "删除"),
        ("appple.com", "重复字符"),
        ("amazom.com", "相邻键位"),
        ("g00gle.com", "形近替换"),
        ("paypa1.com", "形近替换"),
    ],
)
def test_typosquat_explains_operation_signature(domain, marker):
    """同一距离不同成因要能说清：删除 / 重复 / 相邻键位 / 形近替换。"""
    hit = _require(domain, kind="typosquat")
    assert marker in hit["evidence"]
    assert hit["details"]["operations"] is not None


def test_typosquat_leet_codepoints_in_evidence():
    g00gle = _require("g00gle.com", kind="typosquat", brand="google")
    assert "U+0030 DIGIT ZERO -> U+006F LATIN SMALL LETTER O" in g00gle["evidence"]
    assert len(g00gle["details"]["substitutions"]) == 2
    assert g00gle["details"]["leet_folded"] is True

    paypa1 = _require("paypa1.com", kind="typosquat", brand="paypal")
    assert "U+0031 DIGIT ONE" in paypa1["evidence"]
    assert paypa1["details"]["substitutions"][0]["from_codepoint"] == "U+0031"
    assert paypa1["details"]["substitutions"][0]["to_codepoint"] == "U+006C"


def test_amazom_keyboard_substitution_has_codepoints():
    hit = _require("amazom.com", kind="typosquat", brand="amazon")
    # evidence 里连字符本体一起给出（'n' U+006E … -> 'm' U+006D …（相邻键位））
    assert "'n' U+006E LATIN SMALL LETTER N -> 'm' U+006D LATIN SMALL LETTER M（相邻键位）" in hit["evidence"]
    assert "相邻键位" in hit["evidence"]


# =============================================================================
# 闸门 2：所有命中都要带 U+ 码点证据 + 字段 schema 完整
# =============================================================================


@pytest.mark.parametrize("domain,kind,brand,label,distance", ALL_POSITIVE_CASES)
def test_every_hit_carries_codepoint_evidence(domain, kind, brand, label, distance):
    hit = _require(domain, kind=kind, brand=brand)
    assert isinstance(hit["evidence"], str)
    assert hit["evidence"].strip()
    assert "U+" in hit["evidence"], "evidence 里没有码点级的证据（只有相似度是推断，不是证据）"
    assert "U+0" in hit["evidence"]


@pytest.mark.parametrize("domain,kind,brand,label,distance", ALL_POSITIVE_CASES)
def test_hit_schema_complete(domain, kind, brand, label, distance):
    hit = _require(domain, kind=kind, brand=brand)
    for key in (
        "kind",
        "brand",
        "brand_name",
        "category",
        "domain",
        "label",
        "severity",
        "confidence",
        "distance",
        "evidence",
        "details",
    ):
        assert key in hit, "命中字段缺 %s（domain=%r）" % (key, domain)
    assert hit["kind"] in ("homoglyph", "punycode", "typosquat")
    assert isinstance(hit["distance"], int) and hit["distance"] >= 0
    assert isinstance(hit["confidence"], float)
    assert isinstance(hit["details"], dict)
    assert hit["details"].get("substitutions") is not None
    assert isinstance(hit["details"]["substitutions"], list)


# =============================================================================
# 闸门 3：零网络行为（源码 AST + 运行期拦截）
# =============================================================================

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {
        "requests",
        "httpx",
        "socket",
        "dns",
        "urllib",
        "http.client",
        "aiohttp",
        "curl_cffi",
    }
)


def _collect_imports(path):
    """用 AST 收集模块里出现的所有 import 名称（含子模块的根名）。

    注意：**不能对源码做文本搜索** —— 该模块 docstring 里本来就在讨论
    "禁止 requests/httpx/socket"，文本断言会被它自己的文档判红。
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            module_name = node.module or ""
            if module_name:
                found.add(module_name)
                found.add(module_name.split(".")[0])
            for alias in node.names:
                found.add(alias.name)
                if module_name:
                    found.add("%s.%s" % (module_name, alias.name))
    return found


def test_source_has_no_network_imports():
    assert MODULE_PATH.is_file()
    imported = _collect_imports(MODULE_PATH)
    offenders = sorted(FORBIDDEN_NETWORK_IMPORTS & imported)
    assert offenders == [], "判定模块 import 了网络库: %s" % offenders
    # 反向自检：采集器本身没坏（该模块确实 import 了标准库 unicode 运算依赖）
    assert {"unicodedata", "re", "ipaddress"} <= imported


class _NetworkImportGuard:
    """sys.meta_path 钩子：判定期间试图 import 网络库 -> 直接 ImportError。"""

    def __init__(self, forbidden):
        self.forbidden = set(forbidden)
        self.roots = {name.split(".")[0] for name in self.forbidden}

    def find_spec(self, fullname, path=None, target=None):  # noqa: D102 - pytest 钩子式命名
        if fullname in self.forbidden or fullname.split(".")[0] in self.roots:
            raise ImportError("守卫：判定期间禁止 import 网络库 %s" % fullname)
        return None


def test_detection_performs_no_network_io(monkeypatch):
    """运行期闸门：连 ssl/socket/getaddrinfo 都不许碰，import 网络库也不许。"""

    def _blocked(*_args, **_kwargs):
        raise AssertionError("守卫：判定期间不得发起任何网络/解析调用")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    monkeypatch.setattr(socket, "gethostbyname", _blocked)
    monkeypatch.setattr(sys, "meta_path", [_NetworkImportGuard(FORBIDDEN_NETWORK_IMPORTS)] + list(sys.meta_path))

    # 冷启动再跑一遍，确保"首次加载数据文件"这条路径同样不碰网络
    pd.reload_brands()
    for domain, _kind, _brand, _label, _dist in ALL_POSITIVE_CASES:
        detect_impersonation(domain)
        is_impersonation(domain)
    load_brands()


# =============================================================================
# 闸门 4：误报面（正品与常见域名必须 0 命中）
# =============================================================================

FALSE_POSITIVE_DOMAINS = [
    # 通用 / 非品牌
    "example.com",
    "test.org",
    "localhost.dev",
    "pentest-platform.io",
    # 品牌正品主体
    "apple.com",
    "google.com",
    "github.com",
    "microsoft.com",
    "amazon.com",
    "paypal.com",
    "cloudflare.com",
    "dropbox.com",
    "netflix.com",
    # 常见子域（每个 label 都在判定面上：不得误报）
    "mail.google.com",
    "accounts.google.com",
    "smtp.gmail.com",
    "docs.github.com",
    "api.github.com",
    "www.apple.com",
    "cdn.apple.com",
    "static.google.com",
    "login.paypal.com",
    "admin.paypal.com",
    "support.microsoft.com",
    "cdn.cloudflare.com",
    "api.dropbox.com",
    "static.amazon.com",
    "login.microsoftonline.com",
    "google.com.cn",
]


@pytest.mark.parametrize("domain", FALSE_POSITIVE_DOMAINS)
def test_genuine_domains_never_flagged(domain):
    hits = detect_impersonation(domain)
    assert hits == [], "正品/常见域名被误报: %s -> %r" % (domain, hits)
    assert is_impersonation(domain) is False


def test_apple_does_not_report_itself():
    """专项：apple.com 自己不报自己（含别名 / 子域 / 带尾点 / 大写变体）。"""
    for domain in ("apple.com", "apple.com.", "APPLE.COM", "www.apple.com", " apple.com "):
        assert detect_impersonation(domain) == [], "%r 把 Apple 自己报成了仿冒" % domain


def test_google_aliases_never_flagged():
    """googlemail / googleapis 这类 aliases 是正品等价词干，相等时按正品放行。"""
    for domain in ("googlemail.com", "googleapis.com", "www.googleapis.com", "mail.google.com"):
        assert detect_impersonation(domain) == [], "%r 被误报" % domain


# =============================================================================
# 闸门 5：坏输入一律 [] 且不抛
# =============================================================================

BAD_INPUTS = [
    "",
    "   ",
    None,
    123,
    ["apple.com"],
    {"a": 1},
    "127.0.0.1",
    "::1",
    "http://evil.com",
    "apple",
]


@pytest.mark.parametrize("value", BAD_INPUTS)
def test_bad_input_returns_empty_list(value):
    assert detect_impersonation(value) == []
    assert is_impersonation(value) is False


@pytest.mark.parametrize("value", BAD_INPUTS)
def test_bad_input_normalizes_to_none(value):
    assert normalize_domain(value) is None


def test_detect_never_raises_on_weird_shapes():
    """探测链路直通异步任务解析结果，坏形态不得把异常抛给主流程。"""
    weird = [
        object(),
        (b"apple.com",),
        3.14,
        True,
        "\x00evil.com",
        "xn--.com",
        "xn--zzz.com",
        "-apple.com",
        "a" * 300 + ".com",
        "apple." + "b" * 64 + ".com",
    ]
    for value in weird:
        assert isinstance(detect_impersonation(value), list)
        assert isinstance(is_impersonation(value), bool)


# =============================================================================
# 原语：public helper 的契约（签名与边界，防止后续重构悄悄变味）
# =============================================================================


def test_normalize_domain_contract():
    assert normalize_domain("Apple.Com.") == "apple.com"
    assert normalize_domain("  GITHUB.com  ") == "github.com"
    assert normalize_domain("*.cdn.apple.com") == "cdn.apple.com"
    assert normalize_domain("\u0430pple.com") == "\u0430pple.com"  # Unicode 域名保留原样
    assert normalize_domain("no-tld") is None  # 无 TLD 不是待判定域名


def test_edit_distance_contract():
    assert edit_distance("", "") == 0
    assert edit_distance("abc", "abc") == 0
    assert edit_distance("gogle", "google") == 1
    assert edit_distance("kitten", "sitting") == 3
    assert edit_distance("", "abc") == 3
    assert edit_distance("abc", "") == 3


def test_punycode_codec_helpers():
    assert to_ace(_CYRILLIC_A + "pple") == "xn--pple-43d"
    assert to_ace("apple") is None  # 纯 ASCII 标签不产生 ACE
    assert to_ace("") is None
    assert to_ace(None) is None
    assert decode_punycode("xn--pple-43d") == _CYRILLIC_A + "pple"
    assert decode_punycode("xn--not-a-real-ace!!") is None or isinstance(
        decode_punycode("xn--not-a-real-ace!!"), str
    )
    assert decode_punycode(None) is None
    assert decode_punycode("apple") is None  # 非 ACE 标签 -> None


def test_fold_confusables_contract():
    folded, subs = fold_confusables(_CYRILLIC_A + "pple")
    assert folded == "apple"
    assert len(subs) == 1
    assert subs[0]["from_codepoint"] == "U+0430"
    assert subs[0]["to_codepoint"] == "U+0061"
    assert subs[0]["method"] == "confusable"

    folded, subs = fold_confusables("google")
    assert folded == "google"
    assert subs == []

    # 折叠不了的字符原样保留（绝不"猜着丢掉"）
    folded, subs = fold_confusables("\u4e2d\u6587")
    assert folded == "\u4e2d\u6587"
    assert subs == []


def test_custom_brands_parameter():
    """自定义品牌清单：收窄判定范围，未列入的品牌不再命中。"""
    hits = detect_impersonation("g00gle.com", brands=["google"])
    assert [hit["brand"] for hit in hits] == ["google"]
    assert detect_impersonation("amazom.com", brands=["google"]) == []
    assert detect_impersonation("amazom.com", brands=[]) == []
    assert detect_impersonation("amazom.com", brands=None)


# =============================================================================
# 闸门 7：生产接线 —— "模块是孤岛" 的回归钉（2026-10-10）
#
# 背景：`core/phishing_domain.py` 判定逻辑齐全、数据文件齐全，但**全仓零 import**
# （AST 实测）—— 单元级的 6 组闸门全绿，生产上一行都不会跑。修法是给它接上
# **一条真实调度链**：
#
#   phases_taskgen `global_engines`（静态池）
#     -> 发 {"type": "global_scan", "engine": "phishing_domain"}
#     -> phases_executor `_execute_global_scan`
#     -> `engine.scan(target, session, **kwargs)`   <- engines/phishing_domain_engine.py
#
# 下面把接线上的**四个独立必须条件**分别钉住（缺任何一个都变红，且不是靠
# 文本子串匹配 —— 池成员一律用 AST 读，不做字符串搜）：
#   ① 类进 `ENGINE_REGISTRY`（`engines/__init__.py` 不 import = 不存在）；
#   ② 静态落进 `global_engines`（否则只靠运行时兜底，兜底被 except 吞掉即静默不调度）；
#   ③ 登记进 `scan_profiles`（否则档位白名单裁掉它 / 预算第一个裁掉它）；
#   ④ 真跑一次 `scan()` 必须产出**带码点证据**的 finding，且**一次都不碰 session**。
#
# ⛔ 反面教材（本仓库反复出现、这里刻意避开）：只塞 `__all__`（转发不是调用）、
#    `if False:`、造一个"只有测试会调"的函数。本文件从不直接依赖 `__all__`，
#    而是断言注册表 + 静态池 + 档位三者都对得上。
# =============================================================================

ENGINE_NAME = "phishing_domain"
FINDING_PREFIX = "钓鱼域名仿冒"
_TASKGEN_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "ai" / "orchestration"
    / "phases" / "phases_taskgen.py"
)


def _taskgen_static_pool(name):
    """用 AST 读出 `phases_taskgen` 里某个静态调度池的字符串成员。"""
    tree = ast.parse(_TASKGEN_PATH.read_text(encoding="utf-8", errors="replace"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if getattr(node.targets[0], "id", None) != name:
            continue
        if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
            return {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
    return set()


def _engine_scan(target, session=None):
    return asyncio.run(pde.PhishingDomainEngine().scan(target, session))


# ---- ① 注册表 ----
def test_engine_is_registered_in_registry():
    assert ENGINE_NAME in ENGINE_REGISTRY, (
        "phishing_domain 不在 ENGINE_REGISTRY 里 —— `engines/__init__.py` 不 import "
        "就等于不存在（注册表由 globals() 汇总本文件 import 过的类）"
    )
    assert ENGINE_REGISTRY[ENGINE_NAME] is pde.PhishingDomainEngine
    assert pde.PhishingDomainEngine.name == ENGINE_NAME
    assert pde.PhishingDomainEngine.requires_artifact is False, (
        "本引擎吃扫描 target（主机名），是**目标型**引擎；误置 True 会把它踢出兜底池"
    )


# ---- ② 目标级静态池 ----
def test_engine_is_statically_scheduled_and_not_orphaned():
    glob = _taskgen_static_pool("global_engines")
    known = _taskgen_static_pool("_known_unscheduled")
    assert glob, "前置条件失效：AST 读不出 global_engines（口径变了？）"
    assert ENGINE_NAME in glob, (
        "phishing_domain 未静态进入目标级池 ⇒ 只靠运行时兜底（兜底被 except 吞掉"
        "即静默不调度）—— 这正是「注册 ≠ 接线」的复发形态"
    )
    assert ENGINE_NAME not in known, "本引擎有真实调用点，不属于「有意不独立调度」"


# ---- ③ 档位可见性 ----
def test_engine_is_registered_in_a_scan_profile():
    from vulnclaw.core.scan_profiles import PROFILES, engine_priority

    assert engine_priority(ENGINE_NAME) == 1, (
        "未登记优先级的引擎 = 0，`apply_budget` 会按「低优先级优先」**第一个裁掉它**"
    )
    # 反向对照：未登记的名字确实是 0（证明上面的 1 来自真实登记而不是函数恒真）
    assert engine_priority("__definitely_not_a_registered_engine__") == 0

    visible = sorted(p.name for p in PROFILES.values() if ENGINE_NAME in p.engines)
    assert visible, (
        "没有任何档位的 engines 清单包含 phishing_domain ⇒ 一旦启用档位，"
        "`engine_allowlist_for` 就会把它从目标级池里裁掉（= 零调度）"
    )
    assert "standard" in visible


# ---- ④ 真跑一次 scan ----
def test_engine_scan_reports_impersonation_with_codepoint_evidence():
    target = "https://" + HOMOGLYPH_PAYPAL + "/login?next=/home"
    findings = _engine_scan(target)
    assert findings, "引擎对已知同形字域名零产出（接线没生效 或 引擎判错了）"

    hit = next((f for f in findings if f["match_kind"] == "homoglyph"), None)
    assert hit is not None, [f["type"] for f in findings]
    assert hit["type"] == "%s-homoglyph-paypal" % FINDING_PREFIX
    assert hit["parameter"] == "paypal"
    assert hit["url"] == target
    assert hit["severity"] == "High"
    assert hit["confidence"] == "high"
    # 闸门 2 在引擎出口处同样成立：evidence 必须写清"哪个码点换成哪个码点"
    assert "U+0440" in hit["evidence"] and "U+0070" in hit["evidence"]
    assert "-> U+0070 LATIN SMALL LETTER P" in hit["evidence"]
    assert hit["substitutions"], "结构化替换明细被引擎丢了"


@pytest.mark.parametrize("domain,kind,brand,label,distance", ALL_POSITIVE_CASES)
def test_engine_findings_always_carry_codepoint_evidence(domain, kind, brand, label, distance):
    """复用本文件既有的三大类正样例：**经引擎出口**仍必须带 U+ 码点证据。"""
    findings = _engine_scan("https://" + domain + "/")
    assert findings, "引擎对已知仿冒域名零产出: %s" % domain
    matched = [f for f in findings if f["match_kind"] == kind and f["parameter"] == brand]
    assert matched, "引擎产出里没有 %s/%s：%r" % (kind, brand, [f["type"] for f in findings])
    for f in matched:
        assert f["type"] == "%s-%s-%s" % (FINDING_PREFIX, kind, brand)
        assert "U+" in str(f["evidence"]), "evidence 里没有码点级证据: %r" % f["evidence"]


@pytest.mark.parametrize(
    "target",
    [
        "https://paypal.com/",
        "https://www.google.com/search?q=x",
        "http://example.com/",
        "https://127.0.0.1:8443/admin",   # IP 不是域名
        "",
        None,
    ],
)
def test_engine_scan_no_finding_on_genuine_or_bad_target(target):
    assert _engine_scan(target) == []


def test_engine_check_is_an_inert_stub():
    """scan 型引擎的契约：`check()` 必须是协程且恒返回 None（不产出、不发请求）。"""
    assert asyncio.iscoroutinefunction(pde.PhishingDomainEngine.check)
    assert asyncio.run(
        pde.PhishingDomainEngine().check("https://x.test/", "q", (200, "", {}), "", None)
    ) is None


def test_engine_scan_never_uses_session_or_network(monkeypatch):
    """运行期闸门：`session` 一次都不许碰，socket / DNS 一次都不许调。

    这是本能力最硬的一条：判定**只做字符串/Unicode 运算**。
    """
    def _blocked(*_args, **_kwargs):
        raise AssertionError("守卫：判定期间不得发起任何网络/解析调用")

    class _ExplodingSession:
        def __getattr__(self, name):
            raise AssertionError(
                "守卫：引擎触碰了 session.%s —— 本引擎零请求，session 只是契约形参" % name
            )

    # ⚠️ 事件循环**必须先于封网建立**。踩过的坑（两次实测）：
    #   CPython 在 Windows 上建 ProactorEventLoop 时自己会用 `socket.socketpair()`
    #   造 self-pipe，而其回退实现内部就要调 `socket()` 与 `connect()`；
    #   先封网再 `asyncio.run()`，炸的是守卫自己（报"判定期间不得发起网络调用"），
    #   与引擎毫无关系 —— 那是**假阳性**，不是证据。
    loop = asyncio.new_event_loop()
    try:
        # 封的是**真正出网 / 域名解析**的入口（构造与 close 留给事件循环自用）
        monkeypatch.setattr(socket.socket, "connect", _blocked)
        monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
        monkeypatch.setattr(socket, "create_connection", _blocked)
        monkeypatch.setattr(socket, "getaddrinfo", _blocked)
        monkeypatch.setattr(socket, "gethostbyname", _blocked)
        monkeypatch.setattr(socket, "gethostbyname_ex", _blocked)
        monkeypatch.setattr(
            sys, "meta_path",
            [_NetworkImportGuard(FORBIDDEN_NETWORK_IMPORTS)] + list(sys.meta_path),
        )
        # 2026-11-24 Top5-接线二：live DNS 维度显式关闸 —— 本测试口径是 scan() 零网络不变；
        # dnspython UDP 走 sendto 不经 connect 闸门，已缓存的 dnstwist 在封网下仍可能真出网，
        # 故显式关闭（live 维度的降级/富化行为由闸门 8 独立用例覆盖）。
        monkeypatch.setattr(pde, "_LIVE_DNS_ENABLED", False)
        findings = loop.run_until_complete(
            pde.PhishingDomainEngine().scan(
                "https://" + HOMOGLYPH_PAYPAL + "/login", _ExplodingSession()
            )
        )
    finally:
        loop.close()

    assert findings, "前置条件失效：该域名本应命中（否则这条守卫什么都没测）"


def test_engine_module_has_no_network_imports():
    """源码闸门：引擎模块的 import 清单里不得出现任何网络库（AST 口径）。"""
    engine_path = Path(pde.__file__)
    assert engine_path.is_file(), "引擎模块路径取不到: %s" % engine_path
    imported = _collect_imports(engine_path)
    offenders = sorted(FORBIDDEN_NETWORK_IMPORTS & imported)
    assert offenders == [], "引擎模块 import 了网络库: %s" % offenders
    # 反向自检：采集器与模块本身都真的被读到了
    assert {"unicodedata"} <= imported
    assert "vulnclaw.core.phishing_domain" in imported, (
        "引擎必须真的 import 判定模块（否则就是又一个孤岛）"
    )


# =============================================================================
# 闸门 8（2026-11-24 Top5-接线二）：dnstwist live 维度 —— DNS 注册态/MX/NS 富化
# 口径：schema 不变（不加键、不加发射点）；dnstwist 缺失 / DNS 不可达 / 开关关闭
# ⇒ 优雅降级回纯静态（evidence 原样）。全部离线：_live_dns_state 一律 monkeypatch。
# =============================================================================

EXPECTED_ENGINE_FINDING_KEYS = frozenset({
    "url", "method", "type", "parameter", "severity", "confidence", "evidence",
    "host", "impersonated_brand", "brand_name", "brand_category", "match_kind",
    "match_label", "match_domain", "match_distance", "match_confidence",
    "substitutions", "recommendation",
})


def _fake_live(registered, mx=(), ns=()):
    return {"registered": registered, "mx": list(mx), "ns": list(ns), "source": "dnstwist"}


def test_engine_finding_schema_unchanged_with_live_dimension(monkeypatch):
    """发现 schema 不变：live 维度只富化 evidence 文本，键集合必须与纯静态一致。"""
    monkeypatch.setattr(pde, "_live_dns_state", lambda domains: {})
    findings = _engine_scan("https://" + HOMOGLYPH_PAYPAL + "/login")
    assert findings, "前置条件失效：同形字域名应有静态命中"
    for f in findings:
        assert set(f.keys()) == EXPECTED_ENGINE_FINDING_KEYS, (
            "live 维度改动了 finding schema: %s"
            % sorted(set(f.keys()) ^ EXPECTED_ENGINE_FINDING_KEYS)
        )


def test_live_annotation_registered_with_mx_enriches_evidence(monkeypatch):
    state = {"gogle.com": _fake_live(True, mx=["mx1.evil.example."], ns=["ns1.evil.example."])}
    monkeypatch.setattr(pde, "_live_dns_state", lambda domains: state)
    findings = _engine_scan("https://gogle.com/")
    hit = next(f for f in findings if f["match_kind"] == "typosquat")
    assert "DNS live（dnstwist）：已注册" in hit["evidence"]
    assert "MX=mx1.evil.example" in hit["evidence"]
    assert "U+" in hit["evidence"], "live 富化不得替换掉原有码点证据"


def test_live_annotation_unregistered_marks_nxdomain(monkeypatch):
    state = {"appple.com": _fake_live(False)}
    monkeypatch.setattr(pde, "_live_dns_state", lambda domains: state)
    findings = _engine_scan("https://appple.com/")
    hit = next(f for f in findings if f["match_kind"] == "typosquat")
    assert "未注册（NXDOMAIN）" in hit["evidence"]


def test_live_unknown_state_keeps_evidence_untouched(monkeypatch):
    """registered=None（解析器不可达等）⇒ evidence 原样，不追加任何 live 文本。"""
    monkeypatch.setattr(pde, "_live_dns_state", lambda domains: {})
    plain = _engine_scan("https://appple.com/")
    monkeypatch.setattr(pde, "_live_dns_state", lambda domains: {"appple.com": {"registered": None}})
    enriched = _engine_scan("https://appple.com/")
    assert [f["evidence"] for f in plain] == [f["evidence"] for f in enriched]


def test_live_annotation_ignores_unknown_shapes():
    assert pde._live_annotation(None) == ""
    assert pde._live_annotation("gogle.com") == ""
    assert pde._live_annotation({"registered": None}) == ""


def test_live_env_switch_disables_dimension(monkeypatch):
    monkeypatch.setenv("VULNCLAW_PHISHING_DNS_LIVE", "0")
    assert pde._live_dns_state(["gogle.com"]) == {}


def test_probe_degrades_when_dnstwist_missing(monkeypatch):
    """dnstwist 缺失（sys.modules 占位 None）⇒ 探测返回 {} 且不抛异常。"""
    monkeypatch.setitem(sys.modules, "dnstwist", None)
    assert pde._probe_via_dnstwist(["gogle.com"]) == {}


def test_probe_degrades_when_scanner_explodes(monkeypatch):
    import types as _types

    def _boom(_queue):
        raise RuntimeError("boom")

    monkeypatch.setitem(sys.modules, "dnstwist", _types.SimpleNamespace(Scanner=_boom, REQUEST_TIMEOUT_DNS=2.5))
    assert pde._probe_via_dnstwist(["gogle.com"]) == {}


class _FakeDnstwistScanner:
    """替身 Scanner：start() 同步消费队列并按场景写入任务 dict（离线，零网络）。"""

    scenario = "servfail"  # servfail / nxdomain / registered

    def __init__(self, queue):
        self._queue = queue

    def start(self):
        while True:
            try:
                task = self._queue.get_nowait()
            except Exception:
                break
            if _FakeDnstwistScanner.scenario == "servfail":
                task["dns_ns"] = ["!ServFail"]
            elif _FakeDnstwistScanner.scenario == "registered":
                task["dns_a"] = ["93.184.216.34"]
                task["dns_mx"] = ["mx1.example.com."]
                task["dns_ns"] = ["ns1.example.com."]

    def join(self, timeout=None):
        return None

    def stop(self):
        return None


def _fake_dnstwist_module(monkeypatch, scenario):
    import types as _types

    _FakeDnstwistScanner.scenario = scenario
    monkeypatch.setitem(sys.modules, "dnstwist", _types.SimpleNamespace(Scanner=_FakeDnstwistScanner, REQUEST_TIMEOUT_DNS=2.5))


def test_probe_servfail_maps_to_unknown(monkeypatch):
    """解析器不可达（!ServFail）≠ 未注册：判定 registered=None（不硬说）。"""
    _fake_dnstwist_module(monkeypatch, "servfail")
    out = pde._probe_via_dnstwist(["appple.com"])
    assert out["appple.com"]["registered"] is None


def test_probe_nxdomain_maps_to_unregistered(monkeypatch):
    _fake_dnstwist_module(monkeypatch, "nxdomain")
    out = pde._probe_via_dnstwist(["appple.com"])
    assert out["appple.com"]["registered"] is False


def test_probe_registered_maps_ns_mx_fields(monkeypatch):
    _fake_dnstwist_module(monkeypatch, "registered")
    out = pde._probe_via_dnstwist(["gogle.com"])
    st = out["gogle.com"]
    assert st["registered"] is True
    assert st["mx"] == ["mx1.example.com"]      # 尾点被剥掉
    assert st["ns"] == ["ns1.example.com"]
    assert "93.184.216.34" in st["a"]

