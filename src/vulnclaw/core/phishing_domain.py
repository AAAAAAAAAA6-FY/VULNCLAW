# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/phishing_domain.py
"""
钓鱼域名（同形字 / punycode 伪装 / 打字错误）判定 —— **纯判定，零网络行为**。

铁律（改动前先读，破一条即作废）：
  1. **只做判定**：不注册域名、不发任何网络报文、不做域名解析、不外传数据。
     本模块全部运算都是字符串 / Unicode 运算，依赖仅限标准库
     （unicodedata / re / difflib / ipaddress / 标准 codecs 的 punycode、idna）+ PyYAML。
     **源码里不得出现任何第三方网络库**（闸门按关键字扫本文件，必须 0 命中）。
  2. **判定必须可解释**：输出的 evidence 写清**哪个码点被换成了哪个码点**
     （`U+0430 CYRILLIC SMALL LETTER A -> U+0061 LATIN SMALL LETTER A`），
     而不是只给一个相似度分数 —— 分数是推断，码点是证据。
  3. **品牌清单不进代码**：品牌词干 / 同形字表 / 相邻键位 / 阈值全在
     `core/data/phishing_brands.yaml`，本模块只做加载与运算。

三种仿冒手法：
  homoglyph  同形字：西里尔 а(U+0430) 冒充拉丁 a(U+0061)、希腊 ο(U+03BF) 冒充拉丁 o(U+006F)…
             —— 折叠路径：显式同形字表 -> NFKD 兼容分解（全角/带音符/圈字自动折叠）。
  punycode   `xn--` ACE 标签：解码为 Unicode 后与品牌词干一致/近似，且至少有一处非 ASCII 折叠。
  typosquat  打字错误：编辑距离（Levenshtein）+ 差异操作签名（增/删/重复/相邻键位/换位/
             形近替换），并要求品牌词干首字母不变以压低通用英文单词的误报。

API 一览：
    detect_impersonation(domain[, brands]) -> list[dict]   主入口（永不抛异常）
    is_impersonation(domain[, brands])     -> bool         只要命中就 True
    load_brands()                          -> list[str]    品牌词干（读不到 -> [] + 记日志）
    reload_brands()                        -> None         清缓存
    normalize_domain(domain)               -> str | None   规范化 / 坏输入 -> None
    decode_punycode(label)                 -> str | None   ACE 标签解码
    to_ace(label)                          -> str | None   Unicode 标签 -> ACE
    fold_confusables(text[, table])        -> (str, list)  同形字折叠 + 替换明细
    edit_distance(a, b)                    -> int          Levenshtein 距离

返回的每条命中（dict）字段：
    kind        "homoglyph" | "punycode" | "typosquat"
    brand       命中的品牌词干（小写）
    brand_name  品牌显示名
    category    行业分类
    domain      规范化后的输入域名
    label       命中的标签（域名里被判定为仿冒的那一段）
    severity    High/Medium/…（取自数据文件）
    confidence  0~1 置信度
    distance    与品牌词干的编辑距离
    evidence    可解释证据串，**内含具体 U+ 码点映射**
    details     结构化明细（substitutions / operations / ace …）
"""

from __future__ import annotations

import ipaddress
import re
import threading
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

import yaml

from vulnclaw.core.logger import logger

__all__ = [
    "detect_impersonation",
    "is_impersonation",
    "load_brands",
    "reload_brands",
    "normalize_domain",
    "decode_punycode",
    "to_ace",
    "fold_confusables",
    "edit_distance",
]

# =============================================================================
# =============================================================================

_DATA_PATH = Path(__file__).parent / "data" / "phishing_brands.yaml"
_ACE_PREFIX = "xn--"
_KIND_ORDER = {"punycode": 0, "homoglyph": 1, "typosquat": 2}

_LOCK = threading.Lock()
_CACHE: Dict[str, Any] = {}

# Note: This is a **configuration skeleton** and does not contain any brand data (brands all come from YAML, hardcoding into code is prohibited).
_EMPTY_CONFIG: Dict[str, Any] = {
    "defaults": {},
    "brands": [],
    "confusables": [],
    "leet": [],
    "keyboard": [],
}

_STEM_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,62}$")
_CODEPOINT_RE = re.compile(r"^(?:U\+|0x|\\u)?([0-9A-Fa-f]{2,6})$")


def _load_config() -> Dict[str, Any]:
    """加载并缓存数据文件；任何异常 -> 空骨架 + warning（不抛）。"""
    global _CACHE
    with _LOCK:
        if _CACHE:
            return _CACHE
        cfg: Dict[str, Any] = {k: (list(v) if isinstance(v, list) else v) for k, v in _EMPTY_CONFIG.items()}
        try:
            with open(_DATA_PATH, "r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            if isinstance(loaded, dict):
                for key in _EMPTY_CONFIG:
                    val = loaded.get(key)
                    if val:
                        cfg[key] = val
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning("钓鱼品牌数据加载失败 %s: %s", _DATA_PATH.name, exc)
        _CACHE = cfg
        return cfg


def reload_brands() -> None:
    """清空缓存，下次访问重新读取 YAML（运维热更新用）。"""
    global _CACHE
    with _LOCK:
        _CACHE = {}


def load_brands() -> List[str]:
    """品牌词干列表（小写、去重、保序）。读不到数据文件 -> [] + 记日志，**不抛**。"""
    out: List[str] = []
    seen = set()
    for rec in _brand_records(_load_config()):
        stem = rec["brand"]
        if stem not in seen:
            seen.add(stem)
            out.append(stem)
    return out


def _brand_stem(item: Any) -> str:
    if isinstance(item, dict):
        raw = item.get("brand")
    else:
        raw = item
    stem = str(raw or "").strip().lower()
    return stem if _STEM_RE.match(stem) else ""


def _brand_records(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    """把 YAML 的 brands 展开成判定记录：品牌词干 + 每个 alias 各自一条（alias 相等时按正品放行）。"""
    recs: List[Dict[str, Any]] = []
    for item in cfg.get("brands") or []:
        if not isinstance(item, dict):
            continue
        stem = _brand_stem(item)
        if not stem:
            continue
        base = {
            "brand": stem,
            "name": str(item.get("name") or stem),
            "category": str(item.get("category") or ""),
            "severity": str(item.get("severity") or "").strip(),
            "genuine": {stem},
        }
        for alias in item.get("aliases") or []:
            alias_stem = _brand_stem({"brand": alias})
            if alias_stem:
                base["genuine"].add(alias_stem)
        for target in sorted(base["genuine"]):
            rec = dict(base)
            rec["brand"] = target
            rec["genuine"] = set(base["genuine"])
            recs.append(rec)
    return recs


def _confusable_table(cfg: Dict[str, Any]) -> Dict[str, str]:
    """同形字表：Unicode 字符 -> ASCII 串。"""
    table: Dict[str, str] = {}
    for item in cfg.get("confusables") or []:
        if not isinstance(item, dict):
            continue
        code = _parse_codepoint(item.get("from"))
        target = str(item.get("to") or "").strip().lower()
        if code is None or not target:
            continue
        table.setdefault(chr(code), target)
    return table


def _leet_table(cfg: Dict[str, Any]) -> Dict[str, str]:
    """形近替换表：单字符 -> 候选串（多字符 = 多个候选都试）。"""
    table: Dict[str, str] = {}
    for item in cfg.get("leet") or []:
        if not isinstance(item, dict):
            continue
        src = str(item.get("from") or "")
        dst = str(item.get("to") or "").strip().lower()
        if len(src) == 1 and dst:
            table.setdefault(src, dst)
    return table


def _keyboard_pairs(cfg: Dict[str, Any]) -> FrozenSet[FrozenSet[str]]:
    """相邻键位对（集合语义，方向无关）。"""
    pairs = set()
    for item in cfg.get("keyboard") or []:
        pair = str(item or "").strip().lower()
        if len(pair) == 2:
            pairs.add(frozenset(pair))
    return frozenset(pairs)


def _parse_codepoint(value: Any) -> Optional[int]:
    """接受 `U+0430` / `0x430` / `430` / 单字符，返回码点整数。"""
    if isinstance(value, str) and len(value) == 1:
        return ord(value)
    text = str(value or "").strip()
    if not text:
        return None
    matched = _CODEPOINT_RE.match(text)
    if not matched:
        return None
    code = int(matched.group(1), 16)
    return code if 0 < code <= 0x10FFFF else None


def _defaults(cfg: Dict[str, Any]) -> Dict[str, Any]:
    raw = cfg.get("defaults")
    return raw if isinstance(raw, dict) else {}


def _as_int(value: Any, fallback: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def _as_bool(value: Any, fallback: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "on")
    return fallback


# =============================================================================
# =============================================================================


def edit_distance(a: str, b: str) -> int:
    """Levenshtein 编辑距离（插入 / 删除 / 替换各计 1）。"""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalize_domain(domain: Any) -> Optional[str]:
    """规范化域名；坏输入（None / 非字符串 / 空串 / IP / 非法字符）-> None。"""
    if not isinstance(domain, str):
        return None
    host = domain.strip().lower()
    if not host or len(host) > 253:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    host = host.rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    labels = host.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not label or len(label) > 63:
            return None
        for ch in label:
            if ch == "-" or ch.isalnum():
                continue
            return None
    return host


def _candidate_labels(host: str) -> List[str]:
    """待判定标签 = 除最后一级（TLD）外的所有标签（子域同样在判定面内）。"""
    labels = host.split(".")
    return labels[:-1] if len(labels) >= 2 else []


def decode_punycode(label: Any) -> Optional[str]:
    """ACE 标签（xn--…）-> Unicode；纯字符串运算，失败返回 None。"""
    if not isinstance(label, str):
        return None
    low = label.strip().lower()
    if not low.startswith(_ACE_PREFIX):
        return None
    body = low[len(_ACE_PREFIX):]
    if not body:
        return None
    try:
        return body.encode("ascii").decode("punycode")
    except Exception:  # noqa: BLE001 - Illegal ACE is considered undecodable
        return None


def to_ace(label: Any) -> Optional[str]:
    """Unicode 标签 -> ACE（xn--…）；已是 ASCII 或编码失败返回 None。"""
    if not isinstance(label, str) or not label:
        return None
    try:
        ace = label.encode("idna").decode("ascii")
    except Exception:  # noqa: BLE001 - idna encoder errors on long/invalid labels
        return None
    return ace if ace.lower().startswith(_ACE_PREFIX) else None


def _char_text(ch: Optional[str]) -> str:
    """单个字符的可解释文本：`'o' U+006F LATIN SMALL LETTER O`。"""
    if not ch:
        return "(无)"
    return "'%s' U+%04X %s" % (ch, ord(ch), unicodedata.name(ch, "UNKNOWN"))


def _chars_text(text: str) -> str:
    return " + ".join(_char_text(ch) for ch in text)


def _substitution(index: int, src: str, dst: str, method: str) -> Dict[str, Any]:
    """构造一条"码点 -> 码点"的替换证据（evidence 的最小可解释单元）。"""
    text = "U+%04X %s -> %s" % (
        ord(src),
        unicodedata.name(src, "UNKNOWN"),
        " + ".join("U+%04X %s" % (ord(c), unicodedata.name(c, "UNKNOWN")) for c in dst),
    )
    if method == "nfkd":
        text += "（NFKD 兼容分解）"
    elif method == "leet":
        text += "（形近替换）"
    return {
        "index": index,
        "from": src,
        "to": dst,
        "method": method,
        "from_codepoint": "U+%04X" % ord(src),
        "from_name": unicodedata.name(src, "UNKNOWN"),
        "to_codepoint": " + ".join("U+%04X" % ord(c) for c in dst),
        "to_name": " + ".join(unicodedata.name(c, "UNKNOWN") for c in dst),
        "text": text,
    }


def _fold_char(ch: str, table: Dict[str, str]) -> Tuple[Optional[str], str]:
    """单字符折叠：显式同形字表优先，其次 NFKD 兼容分解去音符。"""
    target = table.get(ch)
    if target:
        return target, "confusable"
    decomposed = unicodedata.normalize("NFKD", ch)
    if decomposed != ch:
        stripped = "".join(c for c in decomposed if not unicodedata.combining(c))
        if stripped and len(stripped) <= 2 and stripped.isascii() and stripped.isalnum():
            return stripped, "nfkd"
    return None, ""


def fold_confusables(text: str, table: Optional[Dict[str, str]] = None) -> Tuple[str, List[Dict[str, Any]]]:
    """把 Unicode 文本折叠为"拉丁可见形态"，返回 (折叠串, 替换明细)。

    折叠不了的非 ASCII 字符**原样保留**（会破坏等号 => 天然抑制误报），
    绝不做"猜着丢掉"的替换。
    """
    if table is None:
        table = _confusable_table(_load_config())
    out: List[str] = []
    subs: List[Dict[str, Any]] = []
    for index, ch in enumerate(text):
        if ch.isascii():
            out.append(ch)
            continue
        target, method = _fold_char(ch, table)
        if not target:
            out.append(ch)
            continue
        out.append(target)
        subs.append(_substitution(index, ch, target, method))
    return "".join(out), subs


def _leet_variants(label: str, table: Dict[str, str], limit: int) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """形近替换的所有候选（组合数由 limit 截断）。"""
    variants: List[Tuple[str, List[Dict[str, Any]]]] = [(label, [])]
    changed = False
    for index, ch in enumerate(label):
        alternatives = table.get(ch)
        if not alternatives:
            continue
        changed = True
        nxt: List[Tuple[str, List[Dict[str, Any]]]] = []
        for text, subs in variants:
            for alt in alternatives:
                nxt.append((text[:index] + alt + text[index + 1:], subs + [_substitution(index, ch, alt, "leet")]))
        variants = nxt[:limit]
    return variants if changed else []


def _diff_ops(brand: str, label: str) -> List[Tuple[str, int, int, int, int]]:
    """品牌词干与标签的差异操作（difflib opcode，去掉 equal）。"""
    matcher = SequenceMatcher(a=brand, b=label, autojunk=False)
    return [op for op in matcher.get_opcodes() if op[0] != "equal"]


def _explain_ops(
    brand: str,
    label: str,
    ops: Sequence[Tuple[str, int, int, int, int]],
    keyboard: FrozenSet[FrozenSet[str]],
) -> Tuple[List[str], bool]:
    """把差异操作解释成人话 + 判断"是否具备打字错误签名"。

    返回 (reasons, has_signature)。签名不成立 => 不报（例如通用英文单词
    `ample` 与品牌 `apple` 仅差一个非相邻键位替换，属正常域名）。
    """
    reasons: List[str] = []
    signature = False
    for tag, i1, i2, j1, j2 in ops:
        if tag == "delete":
            signature = True
            reasons.append("缺失字符 %s @品牌位置 %d（删除）" % (_chars_text(brand[i1:i2]), i1))
        elif tag == "insert":
            signature = True
            extra = ""
            if (j2 < len(label) and label[j2] in label[j1:j2]) or (j1 > 0 and label[j1 - 1] in label[j1:j2]):
                extra = "（重复字符）"
            reasons.append("多出字符 %s @位置 %d（插入）%s" % (_chars_text(label[j1:j2]), j1, extra))
        else:  # replace
            src, dst = brand[i1:i2], label[j1:j2]
            if len(src) == len(dst) and len(src) >= 2 and src == dst[::-1]:
                signature = True
                reasons.append("相邻字符换位 %s -> %s @品牌位置 %d" % (_chars_text(src), _chars_text(dst), i1))
                continue
            pairs: List[str] = []
            for k in range(max(len(src), len(dst))):
                ca = src[k] if k < len(src) else None
                cb = dst[k] if k < len(dst) else None
                if ca is None or cb is None:
                    signature = True
                    extra = "（增删）"
                elif frozenset((ca.lower(), cb.lower())) in keyboard:
                    signature = True
                    extra = "（相邻键位）"
                else:
                    extra = ""
                pairs.append("%s -> %s%s" % (_char_text(ca), _char_text(cb), extra))
            reasons.append("替换 @品牌位置 %d: %s" % (i1, "，".join(pairs)))
    return reasons, signature


def _typo_limit(label: str, brand: str, defaults: Dict[str, Any]) -> int:
    """该 (标签, 品牌) 组合允许的编辑距离上限；0 = 不做编辑距离判定。"""
    length_diff = abs(len(label) - len(brand))
    if length_diff > 1:
        return 0
    short_limit = _as_int(defaults.get("typo_max_distance"), 1)
    if length_diff == 1:
        return min(1, short_limit)
    long_min = _as_int(defaults.get("long_brand_min_length"), 8)
    if len(brand) >= long_min:
        return _as_int(defaults.get("typo_max_distance_long"), 2)
    return short_limit


# =============================================================================
# =============================================================================


def _severity_of(kind: str, rec: Dict[str, Any], defaults: Dict[str, Any]) -> str:
    if rec.get("severity"):
        return rec["severity"]
    by_kind = defaults.get("severity_by_kind")
    if isinstance(by_kind, dict) and by_kind.get(kind):
        return str(by_kind[kind])
    return {"homoglyph": "High", "punycode": "High", "typosquat": "Medium"}.get(kind, "Medium")


def _make_hit(
    kind: str,
    rec: Dict[str, Any],
    label: str,
    distance: int,
    confidence: float,
    evidence_parts: Sequence[str],
    details: Dict[str, Any],
    defaults: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "kind": kind,
        "brand": rec["brand"],
        "brand_name": rec.get("name") or rec["brand"],
        "category": rec.get("category") or "",
        "domain": "",
        "label": label,
        "severity": _severity_of(kind, rec, defaults),
        "confidence": round(max(0.0, min(1.0, confidence)), 2),
        "distance": distance,
        "evidence": "；".join([p for p in evidence_parts if p]),
        "details": details,
    }


def _match_punycode(
    label: str,
    rec: Dict[str, Any],
    table: Dict[str, str],
    defaults: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """punycode 伪装：ACE 标签解码后与品牌词干一致 / 近似。"""
    decoded = decode_punycode(label)
    if not decoded:
        return None
    brand = rec["brand"]
    folded, subs = fold_confusables(decoded, table)
    distance = edit_distance(folded, brand)
    if distance > _as_int(defaults.get("homoglyph_max_distance"), 1):
        return None
    if not subs and decoded.isascii():
        return None
    parts = ["punycode 伪装：ACE 标签 `%s` 解码为 `%s`" % (label, decoded)]
    parts.extend(sub["text"] for sub in subs)
    if not subs:
        parts.append("解码后与品牌词干 `%s` 一致（无同形字，仅 ACE 编码）" % brand)
    else:
        parts.append("折叠后 `%s` 与品牌词干 `%s` 编辑距离 %d" % (folded, brand, distance))
    return _make_hit(
        "punycode",
        rec,
        label,
        distance,
        0.9 if distance == 0 and subs else 0.75,
        parts,
        {
            "ace_label": label,
            "decoded": decoded,
            "folded": folded,
            "substitutions": subs,
        },
        defaults,
    )


def _match_homoglyph(
    label: str,
    rec: Dict[str, Any],
    table: Dict[str, str],
    defaults: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """同形字：非 ASCII 标签折叠后与品牌词干一致 / 近似。"""
    if label.isascii():
        return None
    brand = rec["brand"]
    folded, subs = fold_confusables(label, table)
    if not subs:
        return None
    distance = edit_distance(folded, brand)
    if distance > _as_int(defaults.get("homoglyph_max_distance"), 1):
        return None
    parts = [
        "同形字仿冒：标签 `%s` 折叠后 `%s`，与品牌词干 `%s` 编辑距离 %d；共 %d 处字符替换"
        % (label, folded, brand, distance, len(subs))
    ]
    parts.extend(sub["text"] for sub in subs)
    ace = to_ace(label)
    if ace:
        parts.append("该标签的 ACE 形式为 `%s`" % ace)
    return _make_hit(
        "homoglyph",
        rec,
        label,
        distance,
        0.9 if distance == 0 else 0.7,
        parts,
        {
            "folded": folded,
            "substitutions": subs,
            "ace_label": ace or "",
        },
        defaults,
    )


def _match_typosquat(
    label: str,
    rec: Dict[str, Any],
    leet: Dict[str, str],
    keyboard: FrozenSet[FrozenSet[str]],
    defaults: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """打字错误：先试形近替换（leet）折叠，再走编辑距离 + 差异签名。"""
    brand = rec["brand"]
    if len(brand) < _as_int(defaults.get("min_brand_length"), 4):
        return None
    if any(ch in leet for ch in label):
        limit = _as_int(defaults.get("leet_max_variants"), 16)
        for folded, subs in _leet_variants(label, leet, limit):
            hit = _typosquat_core(folded, rec, keyboard, defaults, subs=subs, source=label)
            if hit is not None:
                return hit
    return _typosquat_core(label, rec, keyboard, defaults)


def _typosquat_core(
    label: str,
    rec: Dict[str, Any],
    keyboard: FrozenSet[FrozenSet[str]],
    defaults: Dict[str, Any],
    subs: Optional[List[Dict[str, Any]]] = None,
    source: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    brand = rec["brand"]
    subs = subs or []
    raw = source or label
    if label == brand and not subs:
        return None
    if _as_bool(defaults.get("require_same_initial"), True) and label[:1] != brand[:1]:
        return None
    distance = edit_distance(label, brand)
    reasons: List[str] = []
    if distance == 0:
        if not subs:
            return None
    else:
        limit = _typo_limit(label, brand, defaults)
        if limit <= 0 or distance > limit:
            return None
        reasons, signature = _explain_ops(brand, label, _diff_ops(brand, label), keyboard)
        if not signature:
            return None
    if subs and label != raw:
        head = "打字错误仿冒：标签 `%s` 与品牌词干 `%s` 原始编辑距离 %d" % (raw, brand, edit_distance(raw, brand))
    else:
        head = "打字错误仿冒：标签 `%s` 与品牌词干 `%s` 编辑距离 %d" % (raw, brand, distance)
    parts = [head]
    if subs:
        parts.append("形近替换 %d 处：%s" % (len(subs), "；".join(s["text"] for s in subs)))
        parts.append("折叠后 `%s` 与品牌词干 `%s` 编辑距离 %d" % (label, brand, distance))
    if reasons:
        parts.append("差异：%s" % "；".join(reasons))
    confidence = {0: 0.8, 1: 0.7}.get(distance, 0.55)
    if subs:
        confidence = min(0.95, confidence + 0.05)
    return _make_hit(
        "typosquat",
        rec,
        raw,
        distance,
        confidence,
        parts,
        {
            "folded": label,
            "operations": reasons,
            "substitutions": subs,
            "leet_folded": bool(subs),
        },
        defaults,
    )


def _match_label(
    label: str,
    rec: Dict[str, Any],
    table: Dict[str, str],
    leet: Dict[str, str],
    keyboard: FrozenSet[FrozenSet[str]],
    defaults: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    if label in rec["genuine"]:
        return None  # Exact equality = genuine product (do not report own brand as counterfeit)
    if label.startswith(_ACE_PREFIX):
        return _match_punycode(label, rec, table, defaults)
    if not label.isascii():
        return _match_homoglyph(label, rec, table, defaults)
    return _match_typosquat(label, rec, leet, keyboard, defaults)


# =============================================================================
# =============================================================================


def detect_impersonation(domain: str, brands: Iterable[str] | None = None) -> List[Dict[str, Any]]:
    """判定域名是否仿冒受保护品牌。

    :param domain: 待判定域名（也可以是 Unicode 域名或含 punycode 标签的域名）
    :param brands: 自定义品牌词干；为 None 时从 `core/data/phishing_brands.yaml` 加载
    :return: 命中列表，每条含 kind/brand/domain/label/severity/confidence/distance/evidence/details；
             evidence 内含具体 U+ 码点映射。坏输入（空 / None / 非字符串 / IP）-> []，**不抛异常**。
    """
    try:
        return _detect(domain, brands)
    except Exception as exc:  # noqa: BLE001 - Anomaly judgment does not throw exception to main chain
        logger.debug("detect_impersonation 异常，按不命中处理: %s", exc)
        return []


def _detect(domain: Any, brands: Iterable[str] | None) -> List[Dict[str, Any]]:
    host = normalize_domain(domain)
    if not host:
        return []
    cfg = _load_config()
    defaults = _defaults(cfg)
    if brands is None:
        records = _brand_records(cfg)
    else:
        records = []
        for item in brands or []:
            stem = _brand_stem(item)
            if stem:
                records.append({"brand": stem, "name": stem, "category": "", "severity": "", "genuine": {stem}})
    if not records:
        return []
    table = _confusable_table(cfg)
    leet = _leet_table(cfg)
    keyboard = _keyboard_pairs(cfg)

    hits: List[Dict[str, Any]] = []
    seen = set()
    for label in _candidate_labels(host):
        for rec in records:
            hit = _match_label(label, rec, table, leet, keyboard, defaults)
            if hit is None:
                continue
            key = (label, rec["brand"], hit["kind"])
            if key in seen:
                continue
            seen.add(key)
            hit["domain"] = host
            hits.append(hit)
    hits.sort(key=lambda h: (_KIND_ORDER.get(h["kind"], 9), -h["confidence"], h["brand"]))
    return hits


def is_impersonation(domain: str, brands: Iterable[str] | None = None) -> bool:
    """只要命中任一仿冒手法就返回 True（其余语义同 detect_impersonation）。"""
    return bool(detect_impersonation(domain, brands))
