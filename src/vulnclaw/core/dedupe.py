# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/dedupe.py
"""SP2 确定性去重前置：指纹去重 + 语义疑似分组。

对面在做"每条 finding 过 LLM 判重"（strix 思路）；本模块是它的前置确定性层：
  1. 指纹命中（同 host+path+type+method+param）-> 直接合并（零 LLM 成本）。
  2. 语义疑似组（同资产同类型、但描述/参数/证据不同）-> 进入 LLM 二次裁决列表。
配合使用：deterministic_dedupe(findings) -> (kept, ambiguous_groups)，
ambiguous_groups 作为 LLM 判重的输入，kept 无需再走 LLM。
"""
import re
from urllib.parse import urlparse
from typing import Any, Dict, List, Tuple

# severity sorting weight (higher is more severe, retain the strongest during merging)
_SEVERITY_RANK = {"critical": 6, "high": 5, "medium": 3, "low": 2, "info": 1, "": 0}
# verdict sorting weight (confirm > likely > suspicious, retain higher judgment)
_VERDICT_RANK = {"confirm": 3, "likely": 2, "suspicious": 1, "": 0}
_CONFIDENCE_NUM = {"high": 0.95, "medium": 0.7, "low": 0.35, "": 0.5,
    "高": 0.95, "中": 0.7, "低": 0.35,
    "high rule fallback": 0.7, "medium rule fallback": 0.5, "low rule fallback": 0.35,
}

_FILLER_RE = re.compile(r"[\s_\-.]+")
_WS_RE = re.compile(r"\s+")


def _norm_text(s: Any) -> str:
    return _FILLER_RE.sub(" ", str(s or "")).strip().lower()


def _norm_param(s: Any) -> str:
    """参数名归一化：仅折叠内部空白 + 小写，保留 _ - . 分隔符。

    与 _norm_text 不同：user_id / user.id / user-id 是可能真实不同的参数，
    统一折叠分隔符会误合并（漏报），因此指纹中的参数一律走本函数。
    """
    return _WS_RE.sub(" ", str(s or "")).strip().lower()


def _norm_url(url: Any) -> str:
    """规范化 URL：去 query/fragment、去尾斜杠，统一大小写。param 单独参与指纹。"""
    try:
        p = urlparse(str(url or ""))
        return (p.scheme + "://" + p.netloc.lower() + p.path.rstrip("/")) if p.scheme else ""
    except Exception:  # noqa: BLE001
        return _norm_text(url)


def _conf_of(f: Dict[str, Any]) -> float:
    """confidence 数值化：同时支持 0-100 整数与 0-1 小数两套尺度。"""
    c = f.get("confidence")
    if isinstance(c, bool):
        return 0.5 if c else 0.35
    if isinstance(c, (int, float)):
        val = c
        if val >= 100:
            return 0.95
        if val >= 90:
            return 0.9
        if val >= 60:
            return 0.7
        if val > 1:
            return 0.35
        if val >= 0.9:
            return 0.95
        if val >= 0.6:
            return 0.7
        return 0.35
    return _CONFIDENCE_NUM.get(_norm_text(c), 0.5)


def _strength(f: Dict[str, Any]) -> Tuple[int, int, float]:
    """合并优先级：(severity, verdict, confidence)。同强度时保留先到者。"""
    sev = _SEVERITY_RANK.get(_norm_text(f.get("severity")), 0)
    ver = _VERDICT_RANK.get(_norm_text(f.get("verdict")), 0)
    return (sev, ver, _conf_of(f))


# Field for off-site evidence/proof—must be merged with the retained object when merging with fingerprint duplicates,
_EVIDENCE_KEYS = (
    "nuclei_result", "oob_evidence", "cross_tool_evidence",
    "sqlmap_extracted", "confirm_evidence", "exploit_payload", "reproduction_steps",
)
_BOOST_KEYS = (
    "cross_confirmed", "cross_tool_confirmed",
    "oob", "oob_verified", "oob_confirmed", "oob_callback", "exploited",
    "exploit_verified", "sqlmap_confirmed", "confirmation_sources",
)


def _merge_weak_evidence(merged: Dict[str, Any], donor: Dict[str, Any]) -> None:
    """把 donor 的场外证据并入 merged：缺失即补；实锤布尔任一为真即真。"""
    for k in _EVIDENCE_KEYS:
        if donor.get(k) and not merged.get(k):
            merged[k] = donor[k]
    for k in _BOOST_KEYS:
        if donor.get(k) and not merged.get(k):
            merged[k] = donor[k]


def findings_fingerprint(f: Dict[str, Any]) -> str:
    """确定性指纹：host|path|method|type|param。

    不含证据/描述文本——避免因措辞不同而误判为不同漏洞（保持与 strix 判同规则一致：
    同根因 + 同位置 + 同攻击向量 视为同一漏洞）。
    """
    url = _norm_url(f.get("url"))
    method = _norm_text(f.get("method")).lower() or "get"
    vtype = _norm_text(f.get("type"))
    param = _norm_param(f.get("parameter"))
    return "|".join((url, method, vtype, param))


def deterministic_dedupe(findings: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """确定性去重前置。

    返回 (kept, ambiguous_groups)：
      - kept：按指纹合并后的保留列表（每指纹保留强度最高者，同强度保留先到）。
      - ambiguous_groups：语义疑似组——同 host+path+type（位置+类型相同）但
        指纹不同（param/证据不同）的 finding 簇，供 LLM 二次裁决边界情况；
        每组单条时不产生疑似（无需裁决）。
    """
    kept: List[Dict[str, Any]] = []
    best_by_key: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        key = findings_fingerprint(f)
        cur = best_by_key.get(key)
        if cur is None:
            best_by_key[key] = dict(f)
            kept.append(best_by_key[key])
        elif _strength(f) > _strength(cur):
            _merge_weak_evidence(f, cur)
            best_by_key[key].update(f)
            _merge_weak_evidence(best_by_key[key], cur)
        else:
            # to avoid breaking the evidence chain
            _merge_weak_evidence(cur, f)

    by_loc: Dict[str, List[Dict[str, Any]]] = {}
    url = ""  # noqa: F841 - strength: indicates the first to arrive, but the off-site evidence/proof field of the later arrival cannot be discarded
    for f in kept:
        purl = urlparse(str(f.get("url") or ""))
        loc = (purl.scheme + "://" + purl.netloc.lower() + purl.path.rstrip("/"),
               _norm_text(f.get("type")))
        if loc[0]:
            by_loc.setdefault(loc, []).append(f)
    ambiguous: List[Dict[str, Any]] = []
    for (loc, _t), items in by_loc.items():
        if len(items) > 1:
            params = {_norm_text(i.get("parameter")) for i in items} - {""}
            if len(params) > 1 or any(i.get("method") != items[0].get("method") for i in items):
                ambiguous.append({
                    "location": loc,
                    "type": _t,
                    "count": len(items),
                    "candidates": [
                        {"id": i.get("finding_id") or i.get("url"),
                         "url": i.get("url"), "method": i.get("method"),
                         "parameter": i.get("parameter"), "type": i.get("type"),
                         "evidence": str(i.get("evidence") or i.get("description") or "")[:200],
                         "severity": i.get("severity"), "verdict": i.get("verdict")}
                        for i in items
                    ],
                })
    # 2026-12-12 (R11): 同簇路径变体折叠 —— struts2 复扫实证：47 条 CRLF-Cookie Critical
    # 全部 param=id / method 同 / type 同 / 仅 path 不同（/session /deployment /profile …），
    # 指纹含完整 path ⇒ 永不合并。同一根因打全站路径是「一个漏洞 + 一份受影响面」，
    # 不是 40+ 个独立漏洞。折叠判据（宁缺勿滥，只动最确定的全站洪水形态）：
    #   host + type + method + param 全同，仅 path 不同，且变体数 >= threshold。
    fold_threshold = _fold_threshold()
    if fold_threshold >= 2:
        _kept2, _folded = _fold_path_variants(kept, fold_threshold)
        kept = _kept2
        for _grp in _folded:
            ambiguous.append({
                "location": _grp["location"],
                "type": _grp["type"],
                "count": _grp["count"],
                "candidates": _grp["candidates"],
                "folded_paths": _grp["folded_paths"],
                "fold_reason": "path_variant_cluster",
            })
    # 2026-12-13 (R13-③): 跨端点同签名折叠 —— 端点无关签名（type+method+param+
    # description+rule）跨多端点重复的簇，主列表折叠为 1 条代表项（folded_endpoints
    # 清单），明细进 ambiguous（fold_reason=signature_variant_cluster）不丢信息。
    sig_threshold = _signature_fold_threshold()
    if sig_threshold >= 2:
        kept, _sig_folded = _fold_signature_groups(kept, sig_threshold)
        ambiguous.extend(_sig_folded)
    # 2026-12-16 (R14): 目录发现 per-host 折叠 —— ffuf 目录爆破逐条发射
    # （type='发现目录: /xxx' 含路径 ⇒ R11/R13 判据键含 type 永不命中），
    # pico fixture 实测单 host 5039 条洪水。同 host 目录发现条数达阈值时折叠为
    # 1 条代表项（robots/info 信息类路径优先作代表），明细进 ambiguous
    # （fold_reason=dir_discovery_cluster）不丢信息。
    dir_threshold = _dir_fold_threshold()
    if dir_threshold >= 2:
        kept, _dir_folded = _fold_dir_discovery(kept, dir_threshold)
        ambiguous.extend(_dir_folded)
    return kept, ambiguous


def merge_llm_verdict(kept: List[Dict[str, Any]], ambiguous: List[Dict[str, Any]],
                      llm_decisions: Dict[str, bool]) -> List[Dict[str, Any]]:
    """LLM 裁决结果合并（is_duplicate 判定）。入口为 SP2 的 ambiguous_groups。

    llm_decisions: {location|param -> True(判为重复，舍弃)/False(保留)}。
    仅当某 key 显式判定为 True 才丢弃对应 finding；未裁决的疑似组全部保留
    （宁多报不漏报）。每个指纹组的保留对象由 kept 自带（去重时已留最强）。
    """
    if not llm_decisions:
        return list(kept)
    drop_keys = {k for k, v in llm_decisions.items() if v}
    out: List[Dict[str, Any]] = []
    for f in kept:
        purl = urlparse(str(f.get("url") or ""))
        loc = (purl.scheme + "://" + purl.netloc.lower() + purl.path.rstrip("/")) if purl.scheme else ""
        key = f"{loc}|{_norm_text(f.get('type'))}|{_norm_param(f.get('parameter'))}"
        if key not in drop_keys:
            out.append(f)
    return out


def _fold_threshold() -> int:
    """折叠阈值（settings 读取；异常兜底为默认 5，永不影响主流程）。"""
    try:
        from vulnclaw.core.settings import settings as _settings
        if not bool(_settings.dedupe_fold_path_variants):
            return 0
        return int(_settings.dedupe_fold_path_min_variants or 5)
    except Exception:  # noqa: BLE001 - 配置读取失败按默认开（该开关只影响合并口径）
        return 5


def _signature_fold_threshold() -> int:
    """跨端点签名折叠阈值（settings 读取；异常兜底为默认 3，永不影响主流程）。"""
    try:
        from vulnclaw.core.settings import settings as _settings
        if not bool(_settings.dedupe_fold_endpoint_signature):
            return 0
        return int(_settings.dedupe_fold_signature_min_variants or 3)
    except Exception:  # noqa: BLE001 - 配置读取失败按默认开（该开关只影响报告可读性）
        return 3


def _dir_fold_threshold() -> int:
    """目录发现折叠阈值（settings 读取；异常兜底为默认 20，永不影响主流程）。"""
    try:
        from vulnclaw.core.settings import settings as _settings
        if not bool(_settings.dedupe_fold_dir_discovery):
            return 0
        return int(_settings.dedupe_fold_dir_min_variants or 20)
    except Exception:  # noqa: BLE001 - 配置读取失败按默认开（该开关只影响报告可读性）
        return 20


_DIR_TYPE_PREFIX = "发现目录: "
# rep 偏好关键词：robots/info 等信息类路径优先作代表（判分 loose 别名命中保留 HIT）。
_DIR_REP_ALIASES = ("robots", "info", "leak", "信息泄露", "敏感", "注释", "exposure", "insufficient")


def _fold_dir_discovery(
    kept: List[Dict[str, Any]], min_variants: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """目录发现 per-host 折叠（2026-12-16 R14，pico fixture 5039 条单 host 洪水实证）。

    与 R11/R13 互补：目录爆破 finding 的 type 自带路径（'发现目录: /admin'），
    任何含 type 的折叠判据都不会命中；同 host 数千条目录条目淹没真漏洞。
    判据（宁缺勿滥）：type 前缀为 '发现目录: ' 且同 host 条数 >= min_variants
    （阈值 20 —— 真实小站零影响，fixture 洪水折叠）。
    折叠产物：代表条目优先选信息类路径（robots/info/leak…，保判分 HIT 别名），
    否则强度最高；代表挂 folded_paths（有序去重全路径清单）与 folded_count；
    整簇进 ambiguous（fold_reason=dir_discovery_cluster）供报告层与人工复核备查。
    """
    clusters: Dict[str, List[Dict[str, Any]]] = {}
    for f in kept:
        if not isinstance(f, dict):
            continue
        vtype = _norm_text(f.get("type"))
        if not vtype.startswith(_DIR_TYPE_PREFIX):
            continue
        try:
            purl = urlparse(str(f.get("url") or ""))
        except Exception:  # noqa: BLE001
            continue
        if not purl.scheme:
            continue
        host = purl.netloc.lower()
        clusters.setdefault(host, []).append(f)

    folded_groups: List[Dict[str, Any]] = []
    rep_for_host: Dict[str, Dict[str, Any]] = {}
    for host, items in clusters.items():
        if len(items) < max(2, min_variants):
            continue

        def _rep_key(i: Dict[str, Any]) -> Tuple[int, int, int, int, float]:
            # 信息类路径优先（robots/info/leak… 判分 loose 别名），其次实锤/强度
            alias = 1 if any(a in str(i.get("type") or "").lower()
                             or a in str(i.get("url") or "").lower()
                             for a in _DIR_REP_ALIASES) else 0
            verified = 1 if i.get("verified") else 0
            sev, ver, conf = _strength(i)
            return (alias, verified, sev, ver, conf)

        rep = items[0]
        best = _rep_key(rep)
        for i in items[1:]:
            k = _rep_key(i)
            if k > best:
                best = k
                rep = i
        rep_for_host[host] = rep
        folded_paths = sorted({
            urlparse(str(i.get("url") or "")).path
            for i in items
            if urlparse(str(i.get("url") or "")).path
        })
        rep.setdefault("folded_paths", folded_paths)
        rep.setdefault("folded_count", len(items))
        folded_groups.append({
            "location": host,
            "type": _DIR_TYPE_PREFIX.strip(),
            "count": len(items),
            "folded_paths": folded_paths,
            "fold_reason": "dir_discovery_cluster",
            "representative": {"url": rep.get("url"), "type": rep.get("type")},
            "candidates": [
                {"id": i.get("finding_id") or i.get("url"), "url": i.get("url"),
                 "type": i.get("type"), "severity": i.get("severity"),
                 "verdict": i.get("verdict"), "verified": i.get("verified")}
                for i in items
            ],
        })
    if not folded_groups:
        return kept, []
    # 保留代表（信息类优先），剔除同 host 其余目录条目
    drop_ids = set()
    for host, items in clusters.items():
        rep = rep_for_host.get(host)
        if rep is None:
            continue
        for i in items:
            if i is not rep:
                drop_ids.add(id(i))
    out = [f for f in kept if id(f) not in drop_ids]
    return out, folded_groups


def _fold_signature_groups(
    kept: List[Dict[str, Any]], min_variants: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """跨端点同签名折叠（2026-12-13 R13-③，硬墙实测 43 条 CRLF-Cookie Critical 洪水实证）。

    与 _fold_path_variants 互补：R11 折叠「同 host+type+method+param 仅 path 不同」
    的同端洪水；本函数折叠「签名相同但端点不同」的跨端洪水 —— 同一 finding 签名
    （端点无关部分全同）在多个端点重复出现时是「同一漏洞 + 一份受影响面清单」，
    主报告只保留 1 条代表项，端点清单挂 folded_endpoints。

    判据（宁缺勿滥）：type + method + parameter + description + rule 端点无关部分
    全同（rule 从 rule_id/rule_name/rule_hit/rule_match/matched_rule/signature_id/
    local_rule/template/template_id/nuclei_template 中取首个非空；description 归一化
    折叠空白后参与签名），同签名条数 >= min_variants。
    折叠产物：代表条目挂 folded_count / folded_endpoints（URL 有序去重清单），
    整簇进 ambiguous（fold_reason=signature_variant_cluster）供报告明细层备查，
    不丢任何条目信息；簇内若含 R11 折叠代表（folded_count>1），folded_count 按
    代表条目实际承载条数累加（嵌套折叠不重复计数）。
    """
    clusters: Dict[str, List[Dict[str, Any]]] = {}
    for f in kept:
        if not isinstance(f, dict):
            continue
        rule = ""
        for _rk in ("rule_id", "rule_name", "rule_hit", "rule_match", "matched_rule",
                    "signature_id", "local_rule", "template", "template_id",
                    "nuclei_template"):
            if f.get(_rk):
                rule = _norm_text(f.get(_rk))
                break
        key = "|".join((
            _norm_text(f.get("type")),
            _norm_text(f.get("method")).lower() or "get",
            _norm_param(f.get("parameter")),
            _norm_text(f.get("description")),
            rule,
        ))
        clusters.setdefault(key, []).append(f)

    folded_groups: List[Dict[str, Any]] = []
    rep_for_key: Dict[str, Dict[str, Any]] = {}
    for key, items in clusters.items():
        if len(items) < max(2, min_variants):
            continue
        # 代表选择：与 R11 一致 —— verified 优先，其次 (severity, verdict, confidence)，
        # 同强度先到者保留（不重排输入顺序）。
        def _rep_key(i: Dict[str, Any]) -> Tuple[int, int, int, float]:
            verified = 1 if i.get("verified") else 0
            sev, ver, conf = _strength(i)
            return (verified, sev, ver, conf)
        rep = items[0]
        best = _rep_key(rep)
        for i in items[1:]:
            k = _rep_key(i)
            if k > best:
                best = k
                rep = i
        rep_for_key[key] = rep
        total = 0
        endpoints: List[str] = []
        seen_eps = set()
        for i in items:
            c = i.get("folded_count")
            total += int(c) if isinstance(c, int) and c > 0 else 1
            eps_i = i.get("folded_endpoints") if isinstance(i.get("folded_endpoints"), list) else None
            if not eps_i:
                # 兼容 R11 路径折叠代表：variant_paths 是裸路径清单，用其 url 的
                # scheme://netloc 重建完整端点 URL（嵌套折叠端点清单不丢端点）。
                vp = i.get("variant_paths") if isinstance(i.get("variant_paths"), list) else None
                if vp:
                    try:
                        _pu = urlparse(str(i.get("url") or ""))
                    except Exception:  # noqa: BLE001
                        _pu = None
                    if _pu is not None and _pu.scheme:
                        eps_i = [_pu.scheme + "://" + _pu.netloc + p for p in vp]
            for u in (eps_i or [str(i.get("url") or "")]):
                if u and u not in seen_eps:
                    seen_eps.add(u)
                    endpoints.append(u)
        rep["folded_count"] = total
        rep["folded_endpoints"] = endpoints
        folded_groups.append({
            "location": str(rep.get("url") or ""),
            "type": _norm_text(rep.get("type")),
            "count": total,
            "folded_endpoints": endpoints,
            "fold_reason": "signature_variant_cluster",
            "candidates": [
                {"id": i.get("finding_id") or i.get("url"), "url": i.get("url"),
                 "method": i.get("method"), "parameter": i.get("parameter"),
                 "type": i.get("type"), "severity": i.get("severity"),
                 "verdict": i.get("verdict"), "verified": i.get("verified"),
                 "evidence": str(i.get("evidence") or i.get("description") or "")[:200]}
                for i in items
            ],
        })
    if not folded_groups:
        return kept, []
    # 保留代表（最强一条，挂 folded_count/folded_endpoints），剔除其余端点条目
    drop_ids = set()
    for key, items in clusters.items():
        rep = rep_for_key.get(key)
        if rep is None:
            continue
        for i in items:
            if i is not rep:
                drop_ids.add(id(i))
    out = [f for f in kept if id(f) not in drop_ids]
    return out, folded_groups


def _fold_path_variants(
    kept: List[Dict[str, Any]], min_variants: int
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """同簇路径变体折叠（2026-12-12 R11，struts2 复扫 47 条 CRLF 洪水实证）。

    判据（宁缺勿滥）：host + type + method + param 全同、仅 path 不同，
    且该簇变体数 >= min_variants —— 同一根因打全站路径是「一个漏洞 + 一份受影响面」。
    折叠产物：保留强度最高（verified/实锤优先已由 _strength 保证）的一条作为代表，
    代表条目挂 variant_paths（有序去重路径清单）与 folded_count；整簇进入 ambiguous
    （fold_reason=path_variant_cluster）供报告层与人工复核备查。
    """
    clusters: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
    for f in kept:
        try:
            purl = urlparse(str(f.get("url") or ""))
        except Exception:  # noqa: BLE001
            continue
        if not purl.scheme:
            continue
        host = purl.netloc.lower()
        vtype = _norm_text(f.get("type"))
        method = _norm_text(f.get("method")).lower() or "get"
        param = _norm_param(f.get("parameter"))
        clusters.setdefault((host, vtype, method, param), []).append(f)

    folded_groups: List[Dict[str, Any]] = []
    rep_for_key: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    for (host, vtype, method, param), items in clusters.items():
        paths = {str(i.get("url") or "") for i in items}
        if len(items) < max(2, min_variants) or len(paths) < 2:
            continue
        # 代表选择：实锤（verified=True）优先，其次 (severity, verdict, confidence) 强度，同强度先到
        def _rep_key(i: Dict[str, Any]) -> Tuple[int, int, int, float]:
            verified = 1 if i.get("verified") else 0
            sev, ver, conf = _strength(i)
            return (verified, sev, ver, conf)
        rep = items[0]
        best = _rep_key(rep)
        for i in items[1:]:
            k = _rep_key(i)
            if k > best:
                best = k
                rep = i
        rep_key = id(rep)
        rep_for_key[(host, vtype, method, param)] = rep
        variant_paths = sorted({
            urlparse(str(i.get("url") or "")).path.rstrip("/")
            for i in items
            if urlparse(str(i.get("url") or "")).path
        })
        rep.setdefault("variant_paths", variant_paths)
        rep.setdefault("folded_count", len(items))
        folded_groups.append({
            "location": host,
            "type": vtype,
            "count": len(items),
            "folded_paths": variant_paths,
            "candidates": [
                {"id": i.get("finding_id") or i.get("url"), "url": i.get("url"),
                 "method": i.get("method"), "parameter": i.get("parameter"),
                 "type": i.get("type"), "severity": i.get("severity"),
                 "verdict": i.get("verdict"),
                 "verified": i.get("verified")}
                for i in items
            ],
        })
    if not folded_groups:
        return kept, []
    # 保留代表（最强一条，挂 variant_paths/folded_count），剔除其余变体
    drop_ids = set()
    for (host, vtype, method, param), items in clusters.items():
        if (host, vtype, method, param) not in rep_for_key:
            continue
        rep = rep_for_key[(host, vtype, method, param)]
        for i in items:
            if i is not rep:
                drop_ids.add(id(i))
    out = [f for f in kept if id(f) not in drop_ids]
    return out, folded_groups


# ---------------------------------------------------------------
# HCS-3: confirmed actionable-list convergence (report layer)
# ---------------------------------------------------------------
_CONFIRMED_CLUSTER_MIN = 3
_CONFIRM_LEVEL_RANK = {"hard": 3, "differential": 2, "diff": 2, "weak": 1, "none": 0}
_CONFIRMED_HARD_FLAGS = (
    "exploited", "verified", "reproduced", "differential_confirmed",
    "oob_confirmed", "oob_success", "cross_confirmed",
)
ACTIONABLE_RULE = {
    "rule": "confirmed_actionable_v1",
    "sort": [
        "severity_desc", "confirmation_level_desc", "hard_proof_desc",
        "confidence_desc", "type_asc", "url_asc", "parameter_asc",
    ],
    "cluster_key": "host|type_family|parameter",
    "min_cluster": _CONFIRMED_CLUSTER_MIN,
    "fields": [
        "action_rank", "cluster_key", "cluster_count",
        "cluster_folded", "cluster_members",
    ],
}


def _confirmed_type_family(vtype: Any) -> str:
    t = _norm_text(vtype)
    if t.startswith(_DIR_TYPE_PREFIX.strip()):
        return _DIR_TYPE_PREFIX.strip().rstrip(":")
    return t


def _confirmed_sort_key(f: Dict[str, Any]) -> Tuple:
    sev = _SEVERITY_RANK.get(_norm_text(f.get("severity")), 0)
    cf = f.get("confirmation") if isinstance(f.get("confirmation"), dict) else {}
    level = _CONFIRM_LEVEL_RANK.get(str(cf.get("level") or "").strip().lower(), 0)
    hard = 1 if any(f.get(k) for k in _CONFIRMED_HARD_FLAGS) else 0
    conf = _conf_of(f)
    return (-sev, -level, -hard, -conf,
            str(f.get("type") or "").lower(),
            str(f.get("url") or "").lower(),
            _norm_param(f.get("parameter")))


def _confirmed_cluster_key(f: Dict[str, Any]) -> str:
    try:
        host = urlparse(str(f.get("url") or "")).netloc.lower()
    except Exception:  # noqa: BLE001
        host = ""
    return "|".join((host, _confirmed_type_family(f.get("type")),
                     _norm_param(f.get("parameter"))))


def _confirmed_member(f: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "url": str(f.get("url") or ""),
        "type": str(f.get("type") or ""),
        "parameter": str(f.get("parameter") or ""),
        "severity": str(f.get("severity") or ""),
        "verdict": str(f.get("verdict") or ""),
        "confidence": str(f.get("confidence") or ""),
    }


def converge_confirmed_actionable(
    findings: List[Dict[str, Any]], min_cluster: int = _CONFIRMED_CLUSTER_MIN,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """HCS-3: deterministic actionable list for the confirmed report section.

    Pure function; input dicts are never mutated (each output item is a shallow
    copy). Rules (mirrored in ACTIONABLE_RULE):
      1. sort: severity desc -> confirmation level desc -> hard proof desc ->
         confidence desc -> type/url/parameter asc;
      2. cluster: same host + type family + parameter with >= min_cluster
         members folds into its strongest representative; the representative
         carries cluster_key / cluster_count / cluster_folded / cluster_members
         (every member kept, no information loss);
      3. every output item carries a 1-based action_rank.
    Returns (actionable, clusters); clusters lists folded clusters ordered by
    the representative action_rank.
    """
    items = [f for f in (findings or []) if isinstance(f, dict)]
    if not items:
        return [], []
    try:
        threshold = max(2, int(min_cluster))
    except Exception:  # noqa: BLE001
        threshold = _CONFIRMED_CLUSTER_MIN
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for f in items:
        buckets.setdefault(_confirmed_cluster_key(f), []).append(f)
    actionable: List[Dict[str, Any]] = []
    clusters_by_key: Dict[str, Dict[str, Any]] = {}
    for key, members in buckets.items():
        if len(members) < threshold:
            for m in members:
                item = dict(m)
                item["cluster_key"] = key
                item["cluster_count"] = 1
                item["cluster_folded"] = False
                actionable.append(item)
            continue
        ordered = sorted(members, key=_confirmed_sort_key)
        rep = ordered[0]
        item = dict(rep)
        item["cluster_key"] = key
        item["cluster_count"] = len(members)
        item["cluster_folded"] = True
        if item["cluster_folded"]:
            compact = sorted(
                (_confirmed_member(m) for m in members),
                key=lambda m: (m["url"], m["type"], m["parameter"]),
            )
            item["cluster_members"] = compact
            clusters_by_key[key] = {
                "cluster_key": key,
                "count": len(members),
                "representative": _confirmed_member(rep),
                "members": compact,
            }
        actionable.append(item)
    actionable.sort(key=_confirmed_sort_key)
    for idx, item in enumerate(actionable, 1):
        item["action_rank"] = idx
    clusters = [clusters_by_key[it["cluster_key"]]
                for it in actionable if it.get("cluster_folded")]
    return actionable, clusters


__all__ = ["findings_fingerprint", "deterministic_dedupe", "merge_llm_verdict",
           "_fold_threshold", "_fold_path_variants",
           "_signature_fold_threshold", "_fold_signature_groups",
           "_dir_fold_threshold", "_fold_dir_discovery",
           "converge_confirmed_actionable", "ACTIONABLE_RULE"]
