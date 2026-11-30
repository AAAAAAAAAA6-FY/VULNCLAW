# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""声明式漏洞知识库：数据模型与校验。"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple


DETECT_REGEX = "regex"
DETECT_REFLECT = "reflect"
DETECT_TIME = "time"
DETECT_DIFF = "diff"
DETECT_HEADER = "header"
DETECT_COMPONENT = "component"
DETECT_IDOR = "idor_multisession"
DETECT_FLOW = "flow"
DETECT_DOM = "dom_xss"
DETECT_BIZ = "biz_logic"  # Business invariable assertion (illegal business values accepted / one-time operation can be repeated) → Business logic vulnerability
DETECT_OOB = "oob"

_DETECT_TYPES = (DETECT_REGEX, DETECT_REFLECT, DETECT_TIME, DETECT_DIFF, DETECT_HEADER,
                 DETECT_COMPONENT, DETECT_IDOR, DETECT_FLOW, DETECT_DOM, DETECT_BIZ, DETECT_OOB)


def _version_nums(s: str) -> Tuple[int, ...]:
    """版本号 → 整数元组（逐段取前导数字段，非数字段处停止）。

    2026-10-17：剥掉 Go 的 v 前缀。Go module 版本规范是语义化版本带 v
    （v0.7.0 / v1.2.3），而 OSV 影响区间的 introduced/fixed 是不带 v 的裸版本
    （0 / 0.13.0）。不剥前缀时 re.split 首段是 v0（非纯数字）⇒ 立即 break ⇒
    返回空元组 ⇒ 与任何阈值比较都失真，整个 Go 生态静默永不命中。
    Maven/PyPI/npm 版本不带 v，故本改动对它们零影响。
    """
    _s = str(s or '').strip()
    if len(_s) >= 2 and _s[0] in ('v', 'V') and _s[1].isdigit():
        _s = _s[1:]
    parts = re.split(r"[.\-_]", _s)
    out: List[int] = []
    for p in parts:
        if str(p).isdigit():
            out.append(int(p))
        else:
            break
    return tuple(out)


def _version_lt(a: str, b: str) -> bool:
    """语义化版本比较：a < b ?"""
    return _version_nums(a) < _version_nums(b)


def _version_ge(a: str, b: str) -> bool:
    """语义化版本比较：a >= b ?"""
    return _version_nums(a) >= _version_nums(b)


def _version_in_range(ver: str, introduced: str, fixed: str, last_affected: str = "") -> bool:
    """OSV 区间语义判定。

    两种上界都要支持，否则会误报：
      - fixed: X          → 开区间 [introduced, X)，X 已修复
      - last_affected: X  → 闭区间 [introduced, X]，X 仍受影响（**含 X**）
    introduced 为空视为 0；两者都空视为无上界（至今未修）。
    """
    if introduced and not _version_ge(ver, introduced):
        return False
    if fixed and not _version_lt(ver, fixed):
        return False
    if last_affected and _version_nums(ver) > _version_nums(last_affected):
        return False
    return bool(introduced or fixed or last_affected)


# ------------------------------------------------------------------
_MISS = object()
_RE_CACHE: Dict[str, Any] = {}

# ------------------------------------------------------------------
# ------------------------------------------------------------------
# Why translation is necessary: External rule sets (gitleaks, etc.) are in **Go/PCRE syntax** using POSIX character classes;
# Character class for # ⇒ **No error, no exception, but silent mismatch** (only gives a FutureWarning in 3.12+);
_POSIX_CLASSES: Dict[str, str] = {
    "alnum": "[A-Za-z0-9]", "alpha": "[A-Za-z]", "digit": "[0-9]",
    "xdigit": "[0-9A-Fa-f]", "space": r"\s", "blank": r"[ \t]",
    "upper": "[A-Z]", "lower": "[a-z]", "word": r"\w", "ascii": r"[\x00-\x7F]",
}
# Must consume the outer layer as well, otherwise it will produce nested class `[[A-Za-z0-9]]` (semantics are wrong again).
_POSIX_RE = re.compile(r"\[\[:([a-z]+):\]\]")


def _translate_posix_classes(pattern: str) -> str:
    """把 POSIX 字符类翻译成 Python 等价写法（未知类原样保留，绝不猜）。"""
    if "[[:" not in (pattern or ""):
        return pattern
    return _POSIX_RE.sub(
        lambda m: _POSIX_CLASSES.get(m.group(1), m.group(0)), pattern
    )

# ------------------------------------------------------------------
# ------------------------------------------------------------------
_KB_CACHE: Dict[str, Any] = {"path": "", "data": None}


def _load_component_kb(path: str) -> Dict[str, Any]:
    if not path:
        return {}
    try:
        if _KB_CACHE["path"] == path and _KB_CACHE["data"] is not None:
            return _KB_CACHE["data"]
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:  # noqa: BLE001
        return {}
    _KB_CACHE["path"], _KB_CACHE["data"] = path, data
    return data


def _kb_lookup(eco: str, pkg: str) -> List[Dict[str, str]]:
    """查 KB：生态 + 包名 → 影响区间列表。"""
    try:
        from vulnclaw.core.settings import settings
        path = str(settings.component_kb_path or "")
    except Exception:  # noqa: BLE001
        return []
    kb = _load_component_kb(path)
    return ((kb.get("ecosystems") or {}).get(eco) or {}).get(pkg) or []

ALL_LOCATIONS = ("query", "path", "header", "cookie", "body_form", "body_json")


_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class DetectRule:
    """判定规则（oracle）。"""

    type: str
    patterns: Tuple[str, ...] = ()
    negative: bool = False
    threshold: float = 0.0
    header_name: str = ""
    header_absent: bool = False
    require_content_type: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)
    signatures: Tuple[Dict[str, Any], ...] = ()

    def compiled(self) -> List[re.Pattern]:
        """编译后的正则（**带缓存**）。

        为什么必须缓存：接入外部数据源后单条声明可能有上百个 pattern，
        而本方法每次判定都会被调用；逐次重编译会让扫描慢一个数量级。
        """
        out = []
        for p in self.patterns:
            p = _translate_posix_classes(p)
            rx = _RE_CACHE.get(p, _MISS)
            if rx is _MISS:
                try:
                    rx = re.compile(p, re.IGNORECASE)
                except re.error:
                    rx = None
                _RE_CACHE[p] = rx
            if rx is not None:
                out.append(rx)
        return out

    def component_hits(self, text: str) -> List[Tuple[str, str, str, str]]:
        """component 型判定：返回命中列表 [(lib, cve, evidence, severity)]，空=未命中。
        逐签名：正则取版本号 → 与 vulnerable_below 阈值比较，低于阈值即脆弱（已修复则不报）。

        第 4 元素 severity：**该命中所属依赖自身**的严重度，取签名级 `severity` 键。
        为什么按签名而不是按声明 —— 同一条 `dependency_manifest` 声明要同时覆盖
        "log4j-core CVE-2021-44228（Critical，JNDI RCE）"与"npm:debug（Low，正则 ReDoS）"。
        声明级只有一个 severity，取中间值就是前者欠判、后者过判（local_lab 实测 9 条
        依赖端点全部 BELOW）。空串表示该签名未定级，调用方回落到声明级 severity。

        KB（OSV）型命中另有一层：公告自身的严重度（KB 里的 `sev` 键）**优先于**签名级。
        签名一条覆盖整个生态，而 KB 是逐公告的 —— 同一份 Maven 清单里
        jackson-databind 是 CRITICAL、另一个包可能只是 MODERATE。有数据就不用签名级近似。
        """
        out: List[Tuple[str, str, str, str]] = []
        low = text or ""
        for sig in self.signatures:
            pat = sig.get("pattern")
            if not pat:
                continue
            try:
                rx = re.compile(pat, re.IGNORECASE)
            except re.error:
                continue
            # 2026-10-17 (Go Dependency Table): search -> finditer.
            # Record, only checking the first match treats the rest as non-existent (silent false reporting).
            for m in rx.finditer(low):
                kb_eco = str(sig.get("kb") or "")
                if kb_eco:
                    pg = int(sig.get("kb_pkg_group") or 0)
                    vg = int(sig.get("kb_ver_group") or 0)
                    gg = int(sig.get("kb_groupid_group") or 0)
                    # Note: m.groups() is a **tuple** (not a count), do not compare it with integers
                    if len(m.groups()) < max(pg, vg, gg or 0):
                        continue
                    pkg, ver = m.group(pg), m.group(vg)
                    gid = m.group(gg) if gg else ""
                    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
                    names = [f"{gid}:{pkg}", pkg] if gid else [pkg]
                    for nm in names:
                        # Now scan all hits, take the most severe one by sev (retain the first if at the same level).
                        hit_adv = None
                        _best_rank = -1
                        for adv in _kb_lookup(kb_eco, nm):
                            intro = str(adv.get("i") or "")
                            fixed = str(adv.get("f") or "")
                            last_aff = str(adv.get("la") or "")
                            if not _version_in_range(ver, intro, fixed, last_aff):
                                continue
                            _adv_sev = str(adv.get("sev") or "")
                            _rank = _SEV_ORDER.get(_adv_sev.strip().lower(), -1)
                            if hit_adv is None or _rank > _best_rank:
                                _best_rank = _rank
                                hit_adv = (nm, ver, intro, fixed or last_aff,
                                           str(adv.get("id") or ""), _adv_sev)
                        if hit_adv:
                            nm, ver, intro, fixed, aid, adv_sev = hit_adv
                            lib = f"{kb_eco}:{nm}"
                            out.append((
                                lib, aid,
                                f"{lib} {ver} 落在 KB 影响区间 [ {intro or '0'} , {fixed or '未修复'} )"
                                + (f" [{aid}]" if aid else ""),
                                adv_sev or str(sig.get("severity") or "")))
                            break
                    continue
                ver = m.group(1) if m.groups() else ""
                below = str(sig.get("vulnerable_below") or "")
                if below and ver and not _version_lt(ver, below):
                    continue
                lib = str(sig.get("lib") or "component")
                cve = str(sig.get("cve") or "")
                snippet = low[max(0, m.start() - 20): m.end() + 20].replace("\n", " ")
                ev = f"{lib} {ver} 落在脆弱区间(<{below})"
                if cve:
                    ev += f" [{cve}]"
                ev += f": ...{snippet}..."
                out.append((lib, cve, ev, str(sig.get("severity") or "")))
        return out


@dataclass(frozen=True)
class VulnSpec:
    """一条漏洞声明。"""

    id: str
    name: str
    category: str
    payloads: Tuple[str, ...]
    detect: DetectRule
    locations: Tuple[str, ...] = ALL_LOCATIONS
    param_hints: Tuple[str, ...] = ()
    severity: str = "medium"
    cvss: float = 5.0
    confidence: str = "medium"
    remediation: str = ""
    recommendation: str = ""
    max_payloads: int = 5
    enabled: bool = True
    request_headers: Tuple[Tuple[str, str], ...] = ()

    def applies_to(self, location: str, param_name: str) -> bool:
        if location not in self.locations:
            return False
        if not self.param_hints:
            return True
        low = str(param_name or "").lower()
        return any(h.lower() in low for h in self.param_hints)


def from_dict(d: Dict[str, Any]) -> VulnSpec:
    """从字典构造（便于未来接 YAML/JSON 声明文件）。"""
    det = d.get("detect") or {}
    rule = DetectRule(
        type=str(det.get("type") or DETECT_REGEX),
        patterns=tuple(det.get("patterns") or ()),
        negative=bool(det.get("negative", False)),
        threshold=float(det.get("threshold", 0.0) or 0.0),
        header_name=str(det.get("header_name") or ""),
        header_absent=bool(det.get("header_absent", False)),
        require_content_type=str(det.get("require_content_type") or ""),
        extra=dict(det.get("extra") or {}),
        signatures=tuple(det.get("signatures") or ()),
    )
    return VulnSpec(
        id=str(d.get("id") or ""),
        name=str(d.get("name") or d.get("id") or ""),
        category=str(d.get("category") or "generic"),
        payloads=tuple(d.get("payloads") or ()),
        detect=rule,
        locations=tuple(d.get("locations") or ALL_LOCATIONS),
        param_hints=tuple(d.get("param_hints") or ()),
        severity=str(d.get("severity") or "medium"),
        cvss=float(d.get("cvss", 5.0) or 5.0),
        confidence=str(d.get("confidence") or "medium"),
        remediation=str(d.get("remediation") or ""),
        recommendation=str(d.get("recommendation") or ""),
        max_payloads=int(d.get("max_payloads", 5) or 5),
        enabled=bool(d.get("enabled", True)),
        request_headers=tuple((str(k), str(v))
                              for k, v in (d.get("request_headers") or {}).items()),
    )


def validate(spec: VulnSpec) -> List[str]:
    """返回问题列表（空 = 合法）。声明质量保障的基础（后续可配靶场回归）。"""
    errs: List[str] = []
    if not spec.id:
        errs.append("缺少 id")
    if spec.detect.type not in _DETECT_TYPES:
        errs.append(f"未知 detect.type: {spec.detect.type}")
    if spec.detect.type in (DETECT_REGEX,) and not spec.detect.patterns:
        errs.append("regex 型 detect 必须提供 patterns")
    if spec.detect.type == DETECT_HEADER:
        if not spec.detect.patterns and not spec.detect.header_absent:
            errs.append("header 型 detect 需提供 patterns 或 header_absent=True")
    if spec.detect.type == DETECT_COMPONENT and not spec.detect.signatures:
        errs.append("component 型 detect 必须提供 signatures")
    if spec.detect.type == DETECT_IDOR and not (spec.detect.extra or {}).get("owner_marker"):
        errs.append("idor_multisession 型 detect 需在 extra 提供 owner_marker")
    if spec.detect.type == DETECT_FLOW:
        _fl = (spec.detect.extra or {}).get("flow") or {}
        if not (_fl.get("write") or {}).get("path") or not (_fl.get("read") or {}).get("path"):
            errs.append("flow 型 detect 需在 extra.flow 提供 write.path 与 read.path")
    if spec.detect.type == DETECT_DOM and not (spec.detect.extra or {}).get("path"):
        errs.append("dom_xss 型 detect 需在 extra 提供 path（DOM sink 所在端点）")
    if spec.detect.type == DETECT_OOB and not (spec.detect.extra or {}).get("path"):
        errs.append("oob 型 detect 需在 extra 提供 path（盲漏洞所在端点）")
    if spec.detect.type == DETECT_BIZ:
        _lg = (spec.detect.extra or {}).get("logic") or {}
        if not _lg.get("path") or not (_lg.get("mode") or "violation"):
            errs.append("biz_logic 型 detect 需在 extra.logic 提供 path 与 mode")
    if spec.detect.type == DETECT_TIME and spec.detect.threshold <= 0:
        errs.append("time 型 detect 必须提供正的 threshold")
    if not spec.payloads:
        errs.append("缺少 payloads")
    for loc in spec.locations:
        if loc not in ALL_LOCATIONS:
            errs.append(f"未知 location: {loc}")
    return errs
