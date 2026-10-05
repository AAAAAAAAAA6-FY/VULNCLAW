# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""老手模拟器（veteran digest）：把「老手翻 Burp history」自动化。

方法论对齐（2026-09-24 与用户定案）：真人猎手挖洞的核心不是撒 payload，而是
「读请求 → 出假设 → 单变量实验验证」。本模块把这套手艺拆成三层：

1. digest  —— 从桥 history 提取**语义请求清单**（对象 ID / 权限语义 / 可控参数），
              自身流量（项目 UA）与静态资源一律剔除，scope 外 fail-closed 丢弃；
2. cards   —— 规则生成**假设卡**：{kind, url, 变量, 预期差异, 判定判据}；
3. execute —— 按卡做**单变量差分实验**（登录态 vs 匿名），复用 catch_all 壳检测。

判定纪律（fail-closed，宁可漏报不误报）：
- 匿名响应与登录态**内容一致** ⇒ 公开资源 ⇒ **不是洞**（天然滤掉公开内容页）；
- 匿名 200 且非兜底壳，且路径带私有语义（order/invoice/payment/account…）⇒ 才出候选；
- 所有产出都是**候选**（verified=False），复核链路照走；
- 请求量硬上限（卡数 × 2），全部走 core.utils（并入全局 RPS 限速）。

响应止损（StopLoss）：同 key 响应指纹连续相同 ≥ N 次即停——治「参数探测对忽略未知参数的
端点打满 120 词全同页」的浪费（见 docs/records/incidents/2026-09-24-veteran-digest-waste.md，
pornbox 实测 99 次 200）。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import PROJECT_CACHE_DIR, settings

__all__ = [
    "StopLoss",
    "load_bridge_history",
    "digest_requests",
    "build_cards",
    "execute_card",
    "run_veteran_lane",
]

_BRIDGE_HISTORY = os.path.join(PROJECT_CACHE_DIR, "burp_bridge", "proxy_history.jsonl")

#: 对象 ID 形态：纯数字(≥2位) / UUID / 长 hex
_ID_VALUE_RE = re.compile(
    r"^(?:\d{2,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$"
)
#: 私有/管理语义路径词（authz 与"应私有"判定都用它）
_PRIVATE_PATH_HINTS = (
    "admin", "manage", "internal", "debug", "console", "dashboard",
    "order", "invoice", "payment", "billing", "subscription", "license",
    "account", "profile", "message", "ticket", "coupon", "wallet", "upload",
)
#: 参数名可控语义（redirect/SSRF/LFI 候选）
_CONTROLLABLE_PARAM_HINTS = (
    "url", "callback", "redirect", "next", "target", "dest", "continue",
    "return", "link", "file", "path", "template", "include", "load",
    "doc", "host", "feed", "proxy", "fetch", "remote",
)
_STATIC_SUFFIXES = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".map",
    ".woff", ".woff2", ".ttf", ".mp4", ".webm", ".webp", ".pdf", ".zip",
)


class StopLoss:
    """响应止损：同 key 响应指纹连续相同 ≥ limit 次 ⇒ 判定"改不动了"，停发剩余请求。"""

    def __init__(self, limit: int = 3):
        self.limit = max(2, int(limit))
        self._streak: Dict[str, int] = {}
        self._stopped: set = set()

    def record(self, key: str, fingerprint: str) -> bool:
        """记录一次响应指纹；返回 True = 该 key 已触停（调用方应跳过后续请求）。"""
        if key in self._stopped:
            return True
        streak = self._streak.get(key, 0) + 1 if fingerprint else 0
        self._streak[key] = streak
        if streak >= self.limit:
            self._stopped.add(key)
            return True
        return False

    def reset_streak(self, key: str) -> None:
        """响应与基线**不同**时调用：打断连续相同计数。"""
        self._streak[key] = 0

    @property
    def stopped_keys(self) -> int:
        return len(self._stopped)


def _headers_get(headers: Any, name: str) -> str:
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == name:
                return str(v or "")
    elif isinstance(headers, list):
        for it in headers:
            if isinstance(it, dict) and str(it.get("name") or "").lower() == name:
                return str(it.get("value") or "")
            if isinstance(it, (list, tuple)) and len(it) >= 2 and str(it[0]).lower() == name:
                return str(it[1])
    return ""


def _looks_static(url: str) -> bool:
    path = (urlsplit(url).path or "").lower()
    return any(path.endswith(sfx) for sfx in _STATIC_SUFFIXES)


def _scope_ok(url: str) -> bool:
    """scope 判定：fail-closed——校验器不可用/异常一律按越界丢弃。"""
    try:
        from vulnclaw.core.http_client import url_in_scope
        return bool(url_in_scope(url))
    except Exception:  # noqa: BLE001
        return False


def load_bridge_history(path: str = "", limit: int = 4000) -> List[Dict[str, Any]]:
    """读桥 history → 过滤自身 UA/静态资源/越界 → 语义分类所需的最小记录集。"""
    own_ua = str(settings.user_agent or "").strip().lower()
    p = path or _BRIDGE_HISTORY
    if not os.path.isfile(p):
        logger.info(f"ℹ️ [老手线] 桥历史不存在（{p}），跳过")
        return []
    out: List[Dict[str, Any]] = []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                url = str(rec.get("url") or "")
                if not url.startswith(("http://", "https://")) or _looks_static(url):
                    continue
                if own_ua and own_ua in _headers_get(rec.get("request_headers"), "user-agent").lower():
                    continue  # 自身扫描流量：自产自销，剔除
                if not _scope_ok(url):
                    continue
                out.append({
                    "ts": str(rec.get("ts") or ""),
                    "url": url,
                    "method": str(rec.get("method") or "GET"),
                    "status": rec.get("status"),
                    "has_auth_cookie": bool(_headers_get(rec.get("request_headers"), "cookie")),
                })
                if len(out) >= limit:
                    break
    except OSError as exc:
        logger.debug(f"[老手线] 桥历史读取失败（忽略）: {exc}")
        return []
    logger.info(f"🧠 [老手线] 桥历史语义筛选：{len(out)} 条候选请求（已剔自身/静态/越界）")
    return out


def digest_requests(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """语义清单：按 (method, host, path) 折叠，汇总对象 ID / 可控参数 / 权限语义。"""
    grouped: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for rec in records or []:
        try:
            sp = urlsplit(rec["url"])
        except Exception:  # noqa: BLE001
            continue
        key = (rec.get("method") or "GET", sp.netloc.lower(), sp.path or "/")
        entry = grouped.setdefault(key, {
            "method": key[0], "host": key[1], "path": key[2],
            "example_url": rec["url"], "query_params": {},
            "path_ids": [], "only_with_auth": True, "seen": 0,
        })
        entry["seen"] += 1
        if not rec.get("has_auth_cookie"):
            entry["only_with_auth"] = False
        for part in (sp.query or "").split("&"):
            if "=" in part:
                n, _, v = part.partition("=")
                entry["query_params"][n.strip()] = v.strip()
        for seg in sp.path.split("/"):
            if _ID_VALUE_RE.match(seg or ""):
                if seg not in entry["path_ids"]:
                    entry["path_ids"].append(seg)

    digest: List[Dict[str, Any]] = []
    for e in grouped.values():
        params = e["query_params"]
        controllable = [n for n in params if any(h in n.lower() for h in _CONTROLLABLE_PARAM_HINTS)]
        id_params = [n for n, v in params.items() if _ID_VALUE_RE.match(v or "")]
        private_path = any(h in e["path"].lower() for h in _PRIVATE_PATH_HINTS)
        digest.append({
            **e,
            "controllable": controllable,
            "id_params": id_params,
            "path_id": (e["path_ids"] or [""])[0],
            "private_path": private_path,
            "id_hint_word": next((h for h in _PRIVATE_PATH_HINTS if h in e["path"].lower()), ""),
        })
    digest.sort(key=lambda d: (-int(d["private_path"]), -len(d["id_params"]) - len(d["path_ids"]), d["path"]))
    return digest


def build_cards(digest: List[Dict[str, Any]], max_cards: int = 30) -> List[Dict[str, Any]]:
    """假设卡：每张 = {kind, url, variable, expectation, judge}。单变量、可判据化。"""
    cards: List[Dict[str, Any]] = []
    seen: set = set()

    def _add(kind: str, d: Dict[str, Any], variable: str) -> None:
        k = (kind, d["method"], d["host"], d["path"], variable)
        if k in seen or len(cards) >= max_cards:
            return
        seen.add(k)
        cards.append({
            "kind": kind, "method": d["method"], "url": d["example_url"],
            "variable": variable, "private_path": d["private_path"],
            "path_id": d["path_id"], "id_hint_word": d["id_hint_word"],
            "only_with_auth": d["only_with_auth"],
            "expectation": {
                "idor": "匿名会话访问同一资源应被拒；若 200 且与登录态同内容=公开资源=非洞",
                "authz": "匿名访问管理/私有语义路径应 401/403/跳登录；200 且非壳=候选越权",
                "redirect": "可控参数注入外部 canary ⇒ 3xx Location 出现 canary",
            }[kind],
        })

    # 优先级：私有语义路径 > 带对象 ID 的端点 > 可控参数
    for d in digest:
        if d["private_path"]:
            _add("authz", d, "session:anonymous")
    for d in digest:
        if d["path_id"] and d["private_path"]:
            _add("idor", d, f"path:{d['path_id']}")
    for d in digest:
        if d["id_params"] and d["private_path"]:
            _add("idor", d, f"query:{d['id_params'][0]}")
    for d in digest:
        for pn in d["controllable"][:2]:
            _add("redirect", d, f"query:{pn}")
    logger.info(f"🧠 [老手线] 假设卡生成：{len(cards)} 张（上限 {max_cards}）")
    return cards


def _body_fp(status: Any, body: str) -> str:
    return f"{status}:{hashlib.sha1((body or '').encode('utf-8', 'replace')).hexdigest()[:12]}:{len(body or '')}"


async def execute_card(card: Dict[str, Any], target: str) -> Optional[Dict[str, Any]]:
    """单变量实验（登录态 vs 匿名）；判据不齐返回 None（fail-closed）。"""
    import aiohttp
    from vulnclaw.core.catch_all import is_catch_all
    from vulnclaw.core.utils import async_get, get_shared_session

    url = str(card.get("url") or "")
    kind = str(card.get("kind") or "")
    if not url.startswith(("http://", "https://")):
        return None
    try:
        session = await get_shared_session(target)
        if kind == "redirect":
            canary = f"veteran.{urlsplit(target).netloc or 'canary.invalid'}"
            sep = "&" if "?" in url else "?"
            pname = str(card.get("variable") or "query:url").split(":", 1)[-1]
            # ⚠️ 必须关掉跟随重定向：否则 302 被自动跟随到 canary 主机（不存在/不可达），
            # 拿到的将是最终响应而非 3xx ⇒ Location 判据永不成立 ⇒ redirect 卡恒不命中。
            st_o, txt_o, hdr_o = await async_get(
                f"{url}{sep}{pname}={canary}", session=session, no_retry=True,
                allow_redirects=False)
            loc = _headers_get(hdr_o, "location").lower()
            if st_o and int(st_o or 0) in (301, 302, 303, 307, 308) and canary in loc:
                return {"kind": kind, "url": url, "parameter": pname,
                        "evidence": f"3xx Location 含外部 canary: {loc[:120]}"}
            return None
        # idor / authz：登录态 vs 匿名 差分
        # ⚠️ 匿名侧必须是**全新且无任何 Cookie 的独立会话**。
        # 见 docs/records/incidents/2026-09-24-veteran-digest-waste.md —— async_get(session=None)
        #   会复用共享会话（带着登录 Cookie）⇒ 两侧响应恒等 ⇒ 判据"内容一致=公开资源=非洞"
        #   **永远成立** ⇒ 老手线恒 0 候选（实测：共享会话带 Cookie、session=None 也带 Cookie、
        #   全新 aiohttp 会话才不带）。基线请求同样必须匿名。
        st_own, txt_own, _ = await async_get(url, session=session, no_retry=True)
        anon = aiohttp.ClientSession()
        try:
            st_ano, txt_ano, _ = await async_get(url, session=anon, no_retry=True)
            if not st_own or not st_ano:
                return None
            if int(st_own) != 200 or int(st_ano) != 200:
                return None  # 匿名被拒 = 访问控制有效（好），非洞
            if _body_fp(st_own, txt_own) == _body_fp(st_ano, txt_ano):
                return None  # 匿名与登录态同内容 ⇒ 公开资源，非洞
            if await is_catch_all(target, st_ano, txt_ano, session=anon):
                return None  # 匿名拿到的是兜底壳 ⇒ 路径不存在，非洞
        finally:
            if not anon.closed:
                await anon.close()
        if kind == "authz" and card.get("private_path"):
            return {"kind": kind, "url": url, "parameter": "",
                    "evidence": f"匿名 200 且非壳（登录态内容不同）：len_own={len(txt_own)} len_ano={len(txt_ano)}"}
        if kind == "idor":
            vid = str(card.get("path_id") or "")
            if vid and vid in txt_ano:
                return {"kind": kind, "url": url, "parameter": str(card.get("variable")),
                        "evidence": f"匿名 200 非壳且包含对象 ID {vid}（与登录态内容不同）"}
        return None
    except Exception as exc:  # noqa: BLE001 - 单卡失败不阻断整线
        audit_suppressed()
        logger.debug(f"[老手线] 卡执行失败（{kind} {url[:60]}）: {exc}")
        return None


async def run_veteran_lane(target: str, max_cards: Optional[int] = None,
                           history_path: str = "") -> Tuple[int, List[Dict[str, Any]]]:
    """老手线入口：digest → cards → 差分实验。返回 (卡数, 候选 finding 列表)。

    finding 形态对齐引擎契约（type/url/parameter/severity/evidence），verified=False，
    走既有复核链路；任何异常向上抛由调用方决定降级。
    """
    cap_n = int(max_cards if max_cards is not None
                 else settings.veteran_max_cards or 30)
    records = load_bridge_history(path=history_path or "")
    if not records:
        return 0, []
    digest = digest_requests(records)
    cards = build_cards(digest, max_cards=cap_n)
    if not cards:
        return 0, []

    sem = asyncio.Semaphore(3)
    findings: List[Dict[str, Any]] = []

    async def _run(card: Dict[str, Any]) -> None:
        async with sem:
            f = await execute_card(card, target)
        if f:
            findings.append({
                "type": f"veteran_{f['kind']}",
                "title": {"idor": "未授权访问私有资源（老手线差分）",
                          "authz": "匿名可访问管理/私有语义路径（老手线差分）",
                          "redirect": "可控参数开放重定向（老手线 canary）"}[f["kind"]],
                "url": f["url"], "parameter": f.get("parameter") or "",
                "severity": "high" if f["kind"] in ("idor", "authz") else "medium",
                "evidence": f["evidence"], "verified": False,
                "source": "veteran_digest",
            })

    await asyncio.gather(*(_run(c) for c in cards))
    logger.info(f"🧠 [老手线] 完成：{len(cards)} 卡 → 候选 {len(findings)} 条（均为未验证候选，走复核）")
    return len(cards), findings


if __name__ == "__main__":  # 独立演练入口：python -m vulnclaw.core.veteran_digest -t <url>
    import sys

    _t = sys.argv[sys.argv.index("-t") + 1] if "-t" in sys.argv else ""
    _cards, _fs = asyncio.run(run_veteran_lane(_t))
    print(json.dumps({"cards": _cards, "findings": _fs}, ensure_ascii=False, indent=2))
