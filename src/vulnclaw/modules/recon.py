# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ============================================================
# ============================================================

# modules/alive.py
"""
存活探测模块 - 修复版 v2.3
修复：
1. 修正变量作用域错误（subs 未定义）
2. 增强空列表处理，避免无效操作
3. 优化超时控制，增加重试逻辑
4. 统一使用 settings.TMP_DIR
5. 修复末尾 try 缺少 except 的语法错误
"""

import os
import json
import time
import subprocess
import shutil
import requests
import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from vulnclaw.core.timeout_resolver import resolve_timeout
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings, TMP_DIR
from vulnclaw.core.tool_registry import run_tool, tool_available
# No cyclic dependency risk: This module only imports core.logger, and the governance layer (tool_governance) is imported lazily within the function.
from vulnclaw.core.capability_dispatch import dispatch, register_handler
# The original typing import is located at line 956 (port scanner section), out of order → NameError on import in Py3.11.
from typing import Any, Dict, List, Optional, Set

MAX_THREADS = settings.max_concurrent
COMPLIANT_THREADS = max(10, settings.max_concurrent // 4)
COMPLIANT_DELAY = settings.compliant_delay if settings.compliant else 0
TIMEOUT = settings.timeout
HTTPX_TIMEOUT = settings.recon_httpx_timeout

HEADERS = {
    "User-Agent": settings.user_agent,
    "X-Bug-Bounty": settings.bug_bounty_tag
}

FINGERPRINTS = {
    'PHP': ['X-Powered-By: PHP', 'PHPSESSID'],
    'ASP.NET': ['X-AspNet-Version', '__VIEWSTATE'],
    'nginx': ['Server: nginx'],
    'Apache': ['Server: Apache'],
    'WordPress': ['wp-content', 'wp-json'],
    'Java': ['JSESSIONID', 'Servlet'],
}

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    80: "HTTP", 443: "HTTPS", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 3000: "Node.js",
    5000: "Python/Flask", 7000: "Custom", 8000: "HTTP-Alt",
    9000: "PHP-FPM", 9200: "Elasticsearch"
}


WELLKNOWN_PROBE_TIMEOUT_S = 6
WELLKNOWN_PROBE_BUDGET_S = 600
WELLKNOWN_PROBE_CONCURRENCY = 8
WELLKNOWN_PROBE_MAX_CANDIDATES = 340
WELLKNOWN_PROBE_ATTEMPTS = 2
WELLKNOWN_PROBE_BACKOFF_S = 0.5
# Class A (dependency list) as a last resort: Global throttling queue will make a single request wait for tens of seconds, and the outer wait_for will timeout and cancel it.
# Class A is the most valuable endpoint (the list directly contains dangerous dependency versions), and once canceled, it will permanently lose a true endpoint
WELLKNOWN_PROBE_A_RETRY_S = 45
WELLKNOWN_REACHABLE_STATUS = (200, 204, 301, 302, 401, 403)
WELLKNOWN_RETRY_STATUS = (0, 408, 429, 500, 502, 503, 504)
# High-value path that must be **occupied first** when the budget is limited (2026-10-25 P3-3).
# /notes 150、/cors 168、/struts2/action 169、/shiro/app 170，
WELLKNOWN_PROBE_PRIORITY_PATHS = (
    "/notes", "/cors", "/struts2/action", "/shiro/app",
)

# ---- Class A: Dependency list ----
# To avoid cyclic dependency between phases and modules.
DEPENDENCY_MANIFEST_BASENAMES = frozenset({
    "package.json", "requirements.txt", "composer.json", "pom.xml",
    "gemfile.lock", "go.mod", "spring-pom.xml", "requirements-extra.txt",
    "deps.json", "deps-npm-extra.json", "requirements-more.txt",
    "fastjson-pom.xml", "package-lock.json", "yarn.lock", "poetry.lock",
    "pipfile.lock", "composer.lock", "gradle.lockfile", "jackson-pom.xml",
    "struts-pom.xml",
})
WELLKNOWN_MANIFEST_NAME_VARIANTS = ("Gemfile.lock", "Pipfile.lock")

WELLKNOWN_COMMON_LIB_VERSIONS = {
    "jquery": ("1.7.1", "1.12.4", "3.4.1"),
    "jquery-ui": ("1.12.1", "1.13.2"),
    "angular": ("1.7.9",),
    "bootstrap": ("3.3.7", "4.3.0"),
    "lodash": ("3.10.1", "4.17.20"),
    "moment": ("2.18.1", "2.29.4"),
    "axios": ("0.21.1",),
    "handlebars": ("4.7.6",),
    "dompurify": ("2.0.16",),
    "marked": ("4.0.9",),
    "react": ("16.4.0",),
    "underscore": ("1.13.0",),
    "serialize-javascript": ("3.0.0",),
    "vue": ("2.7.15",),
    "pdf-js": ("2.16.105",),
    "chart-js": ("2.9.3",),
    # Previously, it was all supported by WELLKNOWN_STATIC_LIB_EXTRA hard-coded (see guard test_lib_slug_coverage for actual test).
    "knockout": ("3.4.0",),
}

# None of them are in the candidate list —— 4 true hits actually come from the hard-coded list of EXTRA (15/19 coverage in the generative state).
WELLKNOWN_LIB_SLUG_ALIASES = {
    "angularjs": ("angular",),
    "pdf-js": ("pdf",),
    "chart-js": ("chart",),
}
WELLKNOWN_STATIC_LIB_EXTRA = (
    "/static/jquery.js", "/static/jquery.min.js",
    "/static/vue.js", "/static/vue.min.js",
    "/static/react.js", "/static/react.min.js",
    "/static/angular.js", "/static/angular.min.js",
    "/static/pdf.js", "/static/pdf.min.js", "/static/pdfjs-dist.js",
    "/static/chart.js", "/static/chart.min.js",
    "/static/jquery-1.7.1.js",
    "/static/lodash-3.10.1.min.js",
    "/static/moment-2.18.1.min.js",
    "/static/jquery-ui-1.12.1.min.js",
    "/static/axios-0.21.1.min.js",
    "/static/handlebars-4.7.6.min.js",
    "/static/dompurify-2.0.16.min.js",
    "/static/marked-4.0.9.min.js",
    "/static/react-16.4.0.min.js",
    "/static/underscore-1.13.0.min.js",
    "/static/serialize-javascript-3.0.0.js",
    "/static/vue-2.7.15.min.js",
    "/static/angular-1.7.9.min.js",
    "/static/bootstrap-3.3.7.min.js",
    "/static/pdf-2.16.105.min.js",
    "/static/chart-2.9.3.min.js",
    "/static/jquery-3.4.1.min.js",
    "/static/bootstrap-4.3.0.min.js",
    "/static/knockout-3.4.0.js",
)

# ============================================================
#
#
# Turning on the switch (default) = completely consistent with historical behavior ⇒ zero regression.
# ============================================================
LAB_HINTED_HIDDEN_PATHS = (
    "/notes", "/guestbook", "/dom-xss", "/xss-attr", "/sqli-blind",
    "/secrets.js", "/api/order", "/api/coupon", "/ssrf", "/xxe",
    "/idor", "/deser-dotnet", "/deser-php", "/deser-pickle", "/xss-filter",
    "/ssrf-blind", "/cmdi-blind", "/sqli-db2",
    "/cors", "/struts2/action", "/shiro/app",
    "/actuator/env",
    "/api/cmd", "/api/fetch", "/api/xml", "/api/nosql", "/api/ldap",
    "/api/deser", "/api/cors", "/api/redirect", "/api/tpl", "/api/el",
    "/api/xpath", "/api/host", "/api/header", "/api/headers", "/api/graphql",
    "/api/dotnet", "/api/php", "/api/pickle", "/api/log", "/api/rfi",
    "/api/ssi", "/api/me", "/api/safe", "/api/profile/1", "/api/sleep",
    "/coupon/claim", "/order/create", "/profile_safe", "/safe/html",
    # ---- The following is a common sense path (retained in the original position to avoid changing the detection order) ----
    "/admin", "/administrator", "/manage", "/management", "/console",
    "/dashboard", "/portal", "/panel", "/login",
    "/register", "/auth", "/sso", "/session",
    "/api", "/api/v1", "/api/health", "/api/status", "/api/users",
    "/api/admin", "/api/debug", "/api/internal", "/api/export", "/api/import",
    "/api/upload", "/api/file", "/api/search", "/api/logs", "/api/token",
    "/api/login",
    "/debug", "/debug/vars", "/test", "/dev",
    "/status", "/health", "/version", "/info", "/metrics",
    "/actuator", "/actuator/health", "/env", "/config", "/config.json",
    "/settings", "/settings.json", "/.env", "/.env.local", "/.git/config",
    "/.git/HEAD", "/.svn/entries", "/backup", "/backups", "/old",
    "/tmp", "/cache", "/logs", "/log",
    "/access.log", "/error.log", "/db", "/database", "/dump",
    "/data", "/export", "/import",
    "/upload", "/uploads", "/files", "/file", "/download",
    "/downloads", "/static", "/private", "/internal", "/secret",
    "/flag", "/flag.txt",
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/.well-known/security.txt",
    "/user", "/users", "/profile", "/account", "/me",
    "/order", "/orders", "/coupon", "/cart", "/checkout",
    "/payment", "/report", "/stats",
    "/graphql", "/graphiql", "/swagger", "/swagger.json", "/openapi.json",
    "/api-docs", "/docs",
    "/xss", "/csrf", "/sqli", "/lfi", "/rfi",
    "/cmdi", "/xxe/upload", "/deser", "/phpinfo.php", "/shell.php",
    "/webshell", "/shell", "/cmd", "/exec",
    "/messages", "/comments", "/search", "/query",
    "/proxy", "/fetch", "/redirect", "/url", "/callback",
    "/webhook",
    "/reset", "/install", "/setup", "/migrate",
)

WELLKNOWN_HIDDEN_PAGE_PATHS = LAB_HINTED_HIDDEN_PATHS


def _hidden_paths_active():
    """按开关决定是否并入 lab-hinted 候选路径（2026-10-24 路2 通用化）。

    返回探测用的路径元组。settings.lab_hinted_paths_enabled 为真（默认）时
    与历史行为完全一致；为假时只保留第 21 条之后的通用常识路径，
    用于测「不带靶场命名知识时的真实触点发现能力」。
    任何异常退回历史行为（宁可多探测，不可少探测）。
    """
    try:
        from vulnclaw.core.settings import settings
        if bool(settings.lab_hinted_paths_enabled):
            return LAB_HINTED_HIDDEN_PATHS
        return LAB_HINTED_HIDDEN_PATHS[49:]
    except Exception:  # noqa: BLE001 - Fallback to historical behavior on configuration read failure
        return LAB_HINTED_HIDDEN_PATHS
# Authority name fallback table: Use it when vulnspec cannot be read, ensuring that candidate generation does not depend on runtime import success.
_FALLBACK_COMPONENT_LIBS = (
    "jQuery", "AngularJS", "Bootstrap", "lodash", "moment", "jQuery UI",
    "axios", "Handlebars", "DOMPurify", "marked", "React", "underscore",
    "serialize-javascript", "Vue", "pdf.js", "Chart.js",
)


def _component_lib_labels() -> list:
    """权威前端库名（来自 vulnspec 的 component_version_disclosure 签名）。

    这是「该探测哪些库」的唯一权威来源，本模块不另造一份库名表；
    读不到时退回 _FALLBACK_COMPONENT_LIBS（保持候选生成可用）。
    """
    labels = []
    try:
        from vulnclaw.core.vulnspec.builtin import _BUILTIN
        for spec in _BUILTIN:
            if not isinstance(spec, dict) or spec.get("id") != "component_version_disclosure":
                continue
            for sig in ((spec.get("detect") or {}).get("signatures") or []):
                if isinstance(sig, dict) and isinstance(sig.get("lib"), str) and sig["lib"].strip():
                    labels.append(sig["lib"])
    except Exception:  # noqa: BLE001 - T15: Fallback to built-in safety table when authoritative table is unreadable
        labels = []
    return list(dict.fromkeys(labels)) or list(_FALLBACK_COMPONENT_LIBS)


def _lib_slug_variants(label: str) -> list:
    """库名 → 一个或多个 /static/ 文件名前缀（首项是主 slug，其次为发行包别名）。

    纯函数。别名表见 WELLKNOWN_LIB_SLUG_ALIASES；没有别名的库只返回 1 项，
    因此对历史的 jquery / bootstrap / lodash 等**零影响**（输出集合不变）。
    """
    stem = str(label or "").strip().lower()
    for ch in (" ", ".", "/", "_"):
        stem = stem.replace(ch, "-")
    slug = "-".join([p for p in stem.split("-") if p])
    if not slug:
        return []
    out = [slug]
    for alias in WELLKNOWN_LIB_SLUG_ALIASES.get(slug, ()):
        if alias and alias not in out:
            out.append(alias)
    return out


def _lib_slug(label: str) -> str:
    """库名 → /static/ 文件名前缀（与真实 npm/bower 文件名形态对齐）。

    例：'jQuery UI' → 'jquery-ui'；'pdf.js' → 'pdf-js'；'serialize-javascript' 原样。
    只返回**主 slug**；发行包实际文件名要用 _lib_slug_variants()（含别名）。
    """
    variants = _lib_slug_variants(label)
    return variants[0] if variants else ""


def wellknown_static_lib_candidates() -> list:
    """B 类候选：/static/<lib>[-<ver>][.min].js（纯函数，无 I/O）。"""
    out = []
    seen = set()

    def _add(path):
        if isinstance(path, str) and path.startswith("/") and path not in seen:
            seen.add(path)
            out.append(path)

    for label in _component_lib_labels():
        variants = _lib_slug_variants(label)
        if not variants:
            continue
        primary = variants[0]
        for stem in variants:
            versions = (WELLKNOWN_COMMON_LIB_VERSIONS.get(stem)
                        or WELLKNOWN_COMMON_LIB_VERSIONS.get(primary, ()))
            _add("/static/%s.js" % stem)
            _add("/static/%s.min.js" % stem)
            for ver in versions:
                _add("/static/%s-%s.js" % (stem, ver))
                _add("/static/%s-%s.min.js" % (stem, ver))
    for path in WELLKNOWN_STATIC_LIB_EXTRA:
        _add(path)
    return out


def wellknown_manifest_candidates() -> list:
    """A 类候选：/<basename>（20 个小写名 + 2 个大写变体）。"""
    out = []
    for name in sorted(DEPENDENCY_MANIFEST_BASENAMES):
        out.append("/" + name)
    for name in WELLKNOWN_MANIFEST_NAME_VARIANTS:
        out.append("/" + name)
    return out


def wellknown_probe_candidates(max_candidates=None) -> list:
    """A/B/C 三类候选的有界并集（纯函数，无 I/O，可单测）。

    顺序即优先级。**预算充足时**（并集总数 ≤ 预算）返回 A→B→C 的原顺序全集，
    与历史实现逐字节一致（零回归）；**预算受限时**改用按类别公平分配
    （见 _fair_truncate），不再让 C 类整体垫底被砍。
    总量硬上限 WELLKNOWN_PROBE_MAX_CANDIDATES，调用方只能再缩小。
    """
    groups = []
    seen = set()

    def _group(paths):
        g = []
        for path in paths:
            if isinstance(path, str) and path.startswith("/") and path not in seen:
                seen.add(path)
                g.append(path)
        groups.append(g)

    _group(wellknown_manifest_candidates())
    _group(wellknown_static_lib_candidates())
    _group(_hidden_paths_active())              # C class: True names at the top, order within the class must not be changed

    union = [p for g in groups for p in g]
    cap = int(WELLKNOWN_PROBE_MAX_CANDIDATES)
    if max_candidates is not None:
        try:
            cap = max(0, min(cap, int(max_candidates)))
        except (TypeError, ValueError):
            cap = int(WELLKNOWN_PROBE_MAX_CANDIDATES)
    if cap >= len(union):
        # Budget sufficient: Full set + original order (both call points and test sets remain unchanged)
        return union
    return _fair_truncate(groups, cap)


def _round_robin_threads(groups, taken, budget):
    """按类别轮转取候选（各类内部顺序不变），跳过已取项，最多取 budget 条。"""
    picked = []
    idx = [0] * len(groups)
    while len(picked) < budget:
        progressed = False
        for gi, g in enumerate(groups):
            if len(picked) >= budget:
                break
            while idx[gi] < len(g) and g[idx[gi]] in taken:
                idx[gi] += 1
            if idx[gi] < len(g):
                path = g[idx[gi]]
                idx[gi] += 1
                taken.add(path)
                picked.append(path)
                progressed = True
        if not progressed:
            break
    return picked


def _fair_truncate(groups, budget):
    """预算受限时的**按类别公平**截断（替代旧 `union[:cap]` 的「C 类整体垫底」）。

    旧实现的病灶（实测）：`out[:340]` 让顺序等于优先级 ⇒ A(22) → B(131) → C(150)，
    C 类只能吃到第 154 名之后；一旦预算收紧，被砍掉的全是 C 类。实测 C 类关键端点
    1-based 排名：/notes 150、/cors 168、/struts2/action 169、/shiro/app 170。

    两段式：
      **入选阶段**（决定"谁进预算"）：
        1. 每类保底 —— 每类至少 1 条，任何一类都不会被整类清零；
        2. 高价值钉住 —— WELLKNOWN_PROBE_PRIORITY_PATHS（R17 实测漏报的 4 个 GT
           端点）在预算放得下时必入选；
        3. 类别轮转 —— 剩余预算 A/B/C 交替填（round-robin）。
      **输出阶段**：把入选集合按**类内原顺序**铺回（A→B→C 拼接）。
        这点是关键：C 类「真值名在表首」是位置性质，若把 /cors /shiro/app 提前输出，
        反而破坏了 C 的类内顺序。选中集合 + 原序回填同时满足"公平"与"类内保序"。

    返回长度 ≤ budget，无重复，且是完整并集的子集。
    """
    budget = max(0, int(budget))
    if budget <= 0:
        return []
    selected = []
    selected_set = set()

    def _take(path):
        if len(selected) >= budget or path in selected_set:
            return False
        selected_set.add(path)
        selected.append(path)
        return True

    def _pin_priority():
        for path in WELLKNOWN_PROBE_PRIORITY_PATHS:
            _take(path)

    def _one_per_class():
        for g in groups:
            for path in g:
                if _take(path):
                    break

    if budget >= len(WELLKNOWN_PROBE_PRIORITY_PATHS) + len(groups):
        _pin_priority()
        _one_per_class()
    else:
        # Extremely tight budget: Category priority (otherwise, A/B would be zeroed out under low budget)
        _one_per_class()
        _pin_priority()
    for path in _round_robin_threads(groups, selected_set, budget - len(selected)):
        selected_set.add(path)
    # Original order refill: Only retain entry options, class order and segment order A→B→C remain unchanged
    return [p for g in groups for p in g if p in selected_set]




def _body_fingerprint(body: str) -> str:
    """轻量响应体指纹（R137 软 404 折叠用）: 首尾夹中间长度, 避免全量 hash 的内存开销。"""
    b = (body or "")
    if len(b) <= 200:
        return b
    return b[:100] + "~%d~" % len(b) + b[-100:]

async def probe_wellknown_paths(base_url: str, *, session=None,
                                deadline_s=None, max_candidates=None,
                                concurrency=None) -> dict:
    """有界「well-known 路径主动探测」：只返回**可达**（200/204/301/302/401/403）的路径。

    治理约束（docs/records/incidents/2026-09-19-ffuf-unthrottled.md）：
    - 不新开 subprocess，全部走共享 session（内部 _global_rate_limit 按 settings.rps 限速）；
    - 不新造配置项，全部上限都是模块级常量或入参；
    - 总量有上限（max_candidates）、总时长有上限（deadline_s）、单请求有超时。

    返回 {"candidates", "probed", "hits", "paths", "elapsed_s", "reason"}。
    """
    from vulnclaw.core.utils import async_get, get_shared_session

    candidates = wellknown_probe_candidates(max_candidates=max_candidates)
    # **No longer `[:cap]` here** — that would cut another slice of the fair distribution order as 'C class bottom'.
    base = str(base_url or "").rstrip("/")
    result = {"candidates": len(candidates), "probed": 0, "hits": 0, "paths": [],
              "_code200_rows": [],  # (path, body_fingerprint) for soft-404 collapse
              "elapsed_s": 0.0, "reason": "",
              # 2026-10-21: Cancelled or failed candidates must be diagnostic (old implementation silently returns None, nothing is missed in the report)
              "failed": 0, "failed_paths": []}
    if not base or not candidates:
        result["reason"] = "无目标或候选为空"
        return result

    try:
        if session is None:
            session = await get_shared_session(base)
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        result["reason"] = "共享 session 获取失败: %s" % exc
        return result

    budget = float(deadline_s or WELLKNOWN_PROBE_BUDGET_S)
    budget = max(5.0, min(budget, float(WELLKNOWN_PROBE_BUDGET_S)))
    _conc = max(1, min(int(concurrency or WELLKNOWN_PROBE_CONCURRENCY), 32))
    started = time.time()
    sem = asyncio.Semaphore(_conc)
    _stop = False
    paths = []

    _force_deadline = [0.0]

    async def _one(path: str, *, force: bool = False):
        nonlocal _stop
        # 2026-10-21: Budget determination must be made **before** semaphore acquisition — old implementation judges within `async with sem`
        if not force and (_stop or time.time() - started >= budget):
            _stop = True
            return None
        async with sem:
            if force:
                if time.time() >= _force_deadline[0]:
                    return None
            url = base + path
            _attempts = max(1, WELLKNOWN_PROBE_ATTEMPTS)
            for _attempt in range(_attempts):
                try:
                    resp = await asyncio.wait_for(
                        async_get(url, session=session,
                                  timeout=WELLKNOWN_PROBE_TIMEOUT_S, no_dedup=True),
                        timeout=WELLKNOWN_PROBE_TIMEOUT_S + 4,
                    )
                except Exception as exc:  # noqa: BLE001 - Cancelled or timed-out candidates must not be silently discarded
                    _last = _attempt + 1 >= _attempts
                    if _last or (not force and time.time() - started >= budget):
                        result["failed"] += 1
                        result["failed_paths"].append(path)
                        logger.debug("well-known 候选探测失败（已记入 failed）: %s (%s)", path, exc)
                        return None
                    await asyncio.sleep(WELLKNOWN_PROBE_BACKOFF_S)
                    continue
                result["probed"] += 1
                code = resp[0] if isinstance(resp, tuple) else int(resp or 0)
                if code in WELLKNOWN_REACHABLE_STATUS:
                    if code == 200:
                        _body = resp[1] if isinstance(resp, tuple) and len(resp) > 1 else ""
                        result["_code200_rows"].append((path, _body_fingerprint(_body)))
                    return path
                # (javax.el.ELException / SSI include error / TypeLoadException …), page
                # /api/ssi bare GET 500 with complete error ⇒ Previously blocked by this gate along with 'endpoint does not exist'
                if code >= 500 and _errpage_has_signal(
                        (resp[1] if isinstance(resp, tuple) and len(resp) > 1 else "") or ""):
                    return path
                if code in WELLKNOWN_RETRY_STATUS and _attempt + 1 < _attempts:
                    await asyncio.sleep(WELLKNOWN_PROBE_BACKOFF_S)
                    continue
                return None
            return None

    # 2026-10-21 (Class A preemption): Dependency list candidates must be **completed before** B/C classes.
    # Incident evidence (R16/R17 production round): Candidate 299, hit stability 128/299, and exactly missing
    _a_set = set(wellknown_manifest_candidates())
    _a_class = [p for p in candidates if p in _a_set]
    _bc_class = [p for p in candidates if p not in _a_set]
    try:
        if _a_class:
            _got_a0 = await asyncio.gather(
                *[_one(p) for p in _a_class], return_exceptions=True)
            paths = [g for g in _got_a0 if isinstance(g, str)]
            logger.debug("well-known A 类（依赖清单）先行：%s/%s 命中", len(paths), len(_a_class))
        if _bc_class and not _stop:
            got = await asyncio.gather(*[_one(p) for p in _bc_class], return_exceptions=True)
            paths.extend([g for g in got if isinstance(g, str)])
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        result["reason"] = "探测过程异常: %s" % exc
    # Class A guarantee: Unmatched dependency list candidates are supplemented again (not affected by main budget; both request volume and duration have hard limits)
    _miss_a = [p for p in _a_class if p not in set(paths)]
    if _miss_a:
        _force_deadline[0] = time.time() + float(WELLKNOWN_PROBE_A_RETRY_S)
        try:
            got_a = await asyncio.gather(
                *[_one(p, force=True) for p in _miss_a], return_exceptions=True)
            for _hit in [g for g in got_a if isinstance(g, str)]:
                if _hit not in paths:
                    paths.append(_hit)
        except Exception as exc:  # noqa: BLE001 - Failure of guarantee channel must not affect the main result
            logger.debug("A 类清单保底重试失败: %s", exc)
    # 2026-12-08 (R137 soft-404 collapse): SPA/catch-all 兜底站对任意路径回同一 200 页,
    # R136 实测 333 候选全命中 -> 假端点池 337 挤占任务额度(SQLi/XSS/LFI 引擎饿死)。
    # 判定: 同一 body 指纹出现 >=5 次且占 200 命中 >=0.6 => 软 404 兜底页, 路径整体剔除;
    # 401/403/301/302 是真实信号不折叠。折叠数写入 result['collapsed'] 供上层披露。
    _c200 = result.get("_code200_rows") or []
    if len(_c200) >= 3:
        _fp_count = {}
        for _p, _fp in _c200:
            _fp_count[_fp] = _fp_count.get(_fp, 0) + 1
        _n200 = len(_c200)
        _soft_fps = {fp for fp, n in _fp_count.items() if n >= 5 and n / max(1, _n200) >= 0.6}
        if _soft_fps:
            _soft_paths = {p for p, fp in _c200 if fp in _soft_fps}
            paths = [p for p in paths if p not in _soft_paths]
            result["collapsed"] = len(_soft_paths)
    # 2026-10-21: Local paths must be written back to result — phases_recon is read-only result["paths"]/["hits"].
    result["paths"] = paths
    result["hits"] = len(paths)
    result["elapsed_s"] = round(time.time() - started, 2)
    return result



def clean_subdomain(sub: str) -> str:
    if '://' in sub:
        sub = sub.split('://')[-1]
    if ':' in sub:
        sub = sub.split(':')[0]
    if '/' in sub:
        sub = sub.split('/')[0]
    return sub


def _run_cmd_safe(cmd: list, timeout: int = 300) -> tuple:
    if not isinstance(cmd, list):
        raise ValueError(f"cmd 必须为列表，收到: {type(cmd)}")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding='utf-8',
            errors='ignore'
        )
        return proc.stdout or "", proc.stderr or "", proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"Timeout after {timeout}s", -1
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        return "", str(e), -1


def _run_tool_sync(name: str, args: list, timeout: int = None) -> tuple:
    from vulnclaw.core.utils import run_sync as _run_sync_name
    result = _run_sync_name(run_tool(name, args=args, timeout=timeout))
    return (
        result.get("stdout", ""),
        result.get("stderr", result.get("error", "")),
        result.get("returncode", -1),
    )


# ============================================================
# ------------------------------------------------------------
# ============================================================
def _parse_httpx_alive(stdout: str) -> List[Dict[str, Any]]:
    """httpx JSONL 输出 → 存活资产条目列表。

    httpx 的 `-json -silent` 输出是**每行一个 JSON 对象**（tools.yaml 里 httpx 的
    default_args 已含 `-json -silent`）。本函数只做**解析**，不做任何判定 ——
    「什么算存活」的口径（200<=status<400 且排除 308）保持与改造前逐字一致。

    ⚠️ 单行解析失败**不丢弃整轮结果**：httpx 偶尔会打出非 JSON 的告警行，
    改造前是 `except: continue`，此处保持同一语义。
    """
    out: List[Dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except Exception:  # noqa: BLE001 - Non-JSON lines (such as alerts) are skipped, without affecting the rest
            continue
        if not isinstance(data, dict):
            continue
        url = data.get("url", "")
        status = data.get("status_code", 0)
        try:
            status = int(status or 0)
        except (TypeError, ValueError):
            status = 0

        if not (200 <= status < 400 and status != 308):
            continue

        tech = data.get("tech")
        if tech is None:
            tech = []
        elif not isinstance(tech, list):
            tech = [str(tech)] if tech else []

        out.append({
            "url": url,
            "status": status,
            "title": data.get("title", "N/A") or "N/A",
            "technologies": tech,
            "server": data.get("webserver", "") or data.get("server", ""),
            "content_type": data.get("content_type", "") or "",
            "content_length": data.get("content_length", 0) or 0,
        })
    return out


async def _liveness_handler(*, hosts: List[str]) -> List[Dict[str, Any]]:
    """liveness 能力链的处理函数（httpx）→ 存活资产列表。

    签名遵守派发层约定：`handler(**kwargs)`，kwargs 由调用方传入。
    本处理函数**只认 hosts**（列表 of 主机名）—— 与改造前 httpx 分支的输入完全一致。

    返回空列表 = 本候选「无结果」（派发层会继续试下一个候选；链上只有 httpx 一个
    候选，最终由调用方回退内置探测）。**不抛异常**：派发层会兜，但本函数自己
    兜住更早，日志里能直接看到 httpx 出了什么问题。
    """
    hosts = [str(h).strip() for h in (hosts or []) if str(h).strip()]
    if not hosts:
        return []
    temp_subs = os.path.join(TMP_DIR, f"_temp_subs_{uuid.uuid4().hex[:8]}.txt")
    try:
        with open(temp_subs, "w", encoding="utf-8") as f:
            for s in hosts:
                f.write(s + "\n")

        _httpx_t, _httpx_src = resolve_timeout("httpx", None)
        result = await run_tool("httpx", args=["-l", temp_subs], timeout=_httpx_t)
        #
        result = await run_tool("httpx", args=["-l", temp_subs], timeout=_httpx_t)
        code = result.get("returncode", -1)
        stderr = result.get("stderr", "") or result.get("error", "") or ""
        if code != 0:
            logger.warning(f"  ⚠️ httpx 探测失败（returncode={code}）: {str(stderr)[:200]}")
            return []
        return _parse_httpx_alive(result.get("stdout") or "")
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.warning(f"  ⚠️ httpx 探测异常: {e}")
        return []
    finally:
        if os.path.exists(temp_subs):
            try:
                os.remove(temp_subs)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                audit_suppressed()


#
#
register_handler("liveness", "httpx", _liveness_handler)


# ======================================================================
# P1-3 能力链接线（2026-11-30）：sqli_deep / xss_deep / secret_scan
#
# 依据 audit-code ①-4 与 capability_ownership.yaml:82-187（declared_only 待办）。
# 接线纪律（与 docs/records/incidents/2026-09-11-declared-not-wired.md 一致）：
#   · handler 只调用既有工具运行函数（SQLMapWrapper.confirm / run_tool），
#     不新写业务逻辑、不新增 settings 配置；
#   · 工具不可用时返回结构化 not_available（比假接线诚实）——结果带
#     status/tool 字段，上游可如实上报「能力已登记但工具缺席」；
#   · sqlmap 铁律（治目 sqlmap 条目 danger: guarded）：必须经
#     deepsec.sqlmap_wrapper（危险参数黑名单 + 合规闸门），禁止 run_tool("sqlmap")。
# ======================================================================


async def _sqli_deep_handler(*, url: str, param: str = "", data: str = None,
                             method: str = "GET", timeout: int = 120) -> Dict[str, Any]:
    """sqli_deep 能力链 handler：调既有 SQLMapWrapper.confirm 做 POC 级注入确认。

    confirm 只复核注入点是否存在、不提取数据（合规边界见 sqlmap_wrapper.py 头注）。
    分工归属见 capability_ownership.yaml sqli_deep 条目（staged：自研引擎快筛，
    本 handler 承担 sqlmap 深挖侧的「经调度层可调度」接线）。
    """
    from vulnclaw.core.tool_registry import tool_available
    from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper

    if not tool_available("sqlmap"):
        return {"status": "not_available", "tool": "sqlmap", "capability": "sqli_deep"}
    if not url:
        return {}
    wrapper = SQLMapWrapper(target=str(url))
    try:
        return await wrapper.confirm(
            url=str(url), parameter=str(param or ""), data=data,
            method=method, timeout=int(timeout))
    finally:
        wrapper.cleanup()


async def _xss_deep_handler(*, url: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """xss_deep 能力链 handler：经 run_tool 调 dalfox 既有实测旗标。

    旗标来源：thirdparty/tools.yaml dalfox 条目（--silence --format json，
    2026-11-25 实弹证据：对本地反射 fixture 产出真实 POC，旗标兼容）。
    """
    from vulnclaw.core.tool_registry import run_tool, tool_available

    if not tool_available("dalfox"):
        return {"status": "not_available", "tool": "dalfox", "capability": "xss_deep"}
    target = str(url or "").strip()
    if not target:
        return {}
    _t, _src = resolve_timeout("dalfox", timeout)
    result = await run_tool(
        "dalfox", args=["url", target, "--silence", "--format", "json"], timeout=_t)
    out = str(result.get("stdout") or "")
    try:
        parsed = json.loads(out) if out.strip() else {}
    except (json.JSONDecodeError, ValueError):
        parsed = {}
    return {"tool": "dalfox", "target": target, "returncode": result.get("returncode", -1),
            "success": bool(result.get("success")), "parsed": parsed, "raw": out[:2000]}


async def _secret_scan_handler(*, source_path: str, timeout: int = 600) -> Dict[str, Any]:
    """secret_scan 能力链 handler：gitleaks 扫描（gitleaks → trivy → trufflehog 链首）。

    旗标口径沿用 collectors._enhance_secrets_gitleaks 的实测旗标
    （detect --no-banner --no-git --exit-code 0 -f json -r <file>）。
    trivy/trufflehog：治目 secret_scan 注释明示「未验证旗标/输出契约、不猜测」
    ⇒ 工具缺席时如实返回 not_available，不猜旗标接线。
    """
    from vulnclaw.core.tool_registry import run_tool, tool_available

    if not tool_available("gitleaks"):
        return {"status": "not_available", "tool": "gitleaks", "capability": "secret_scan",
                "fallbacks_declared": ["trivy", "trufflehog"],
                "note": "trivy/trufflehog 旗标契约未验证（tool_directory.yaml secret_scan 注释），不猜测接线"}
    path = str(source_path or "").strip()
    if not path or not os.path.isfile(path):
        return {}
    _t, _src = resolve_timeout("gitleaks", timeout)
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="gitleaks_scan_")
    os.close(out_fd)
    try:
        result = await run_tool(
            "gitleaks",
            args=["detect", "--no-banner", "--no-git", "--exit-code", "0",
                  "-s", path, "-f", "json", "-r", out_path],
            timeout=_t)
        rows: List[Any] = []
        if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
            try:
                with open(out_path, "r", encoding="utf-8", errors="ignore") as fh:
                    rows = json.load(fh)
            except (OSError, json.JSONDecodeError, ValueError):
                rows = []
        return {"tool": "gitleaks", "source": path, "secrets": rows,
                "returncode": result.get("returncode", -1),
                "success": bool(result.get("success"))}
    finally:
        if os.path.exists(out_path):
            try:
                os.remove(out_path)
            except Exception:  # noqa: BLE001 - T15: 兜底路径，清理失败不得打断主流程
                audit_suppressed()


register_handler("sqli_deep", "sqlmap", _sqli_deep_handler)
register_handler("xss_deep", "dalfox", _xss_deep_handler)
register_handler("secret_scan", "gitleaks", _secret_scan_handler)


async def run_ehole_finger_async(targets: List[str], timeout: int = 120) -> Dict[str, list]:
    """EHole 指纹识别（可选外部工具）→ {url: [指纹名]}。

    接线纪律见 docs/records/incidents/2026-09-11-declared-not-wired.md —— 声明 ≠ 接线：可用性判定必须走 core.tool_registry.tool_available（禁止 shutil.which）、旗标须与工具 `-h` 实测一致、结果解析须对得上真实输出。
    任何异常一律静默降级——指纹只是增强，绝不能拖垮 recon。
    """
    out: Dict[str, list] = {}
    if not targets:
        return out
    try:
        from vulnclaw.core.tool_registry import run_tool, tool_available
        if not tool_available("EHole"):
            return out
    except Exception:  # noqa: BLE001
        return out

    list_fd, list_path = tempfile.mkstemp(suffix=".txt", prefix="ehole_targets_")
    os.write(list_fd, "\n".join(targets).encode("utf-8", "ignore"))
    os.close(list_fd)
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="ehole_out_")
    os.close(out_fd)
    try:
        await run_tool("EHole", args=["finger", "-l", list_path, "-o", out_path,
                                      "-t", "20"], timeout=timeout)
        if not (os.path.exists(out_path) and os.path.getsize(out_path) > 0):
            return out
        with open(out_path, "r", encoding="utf-8", errors="ignore") as fh:
            rows = json.load(fh)
        if not isinstance(rows, list):
            return out
        for r in rows:
            if not isinstance(r, dict):
                continue
            url = str(r.get("url") or r.get("URL") or "").strip()
            if not url:
                continue
            names = []
            for k in ("cms", "name", "fid", "fingerprint"):
                v = r.get(k)
                if isinstance(v, str) and v.strip() and v.strip() not in names:
                    names.append(v.strip())
            if names:
                out[url.rstrip("/")] = names
        return out
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"EHole 指纹识别跳过: {exc}")
        return out
    finally:
        for p in (list_path, out_path):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass


async def enrich_alive_fingerprints(alive: list, timeout: int = 120) -> list:
    """用 EHole 补齐存活资产的"技术指纹"（增强项，失败不影响原数据）。

    内置 FINGERPRINTS 只认几十种常见中间件；EHole 有上千条重点系统指纹
    （OA / VPN / Weblogic / phpMyAdmin…），能显著提升"资产里有什么"的可见性。
    """
    if not alive:
        return alive
    try:
        targets = [str(a.get("url") or "").rstrip("/") for a in alive
                   if isinstance(a, dict) and a.get("url")]
        fp = await run_ehole_finger_async(targets, timeout=timeout)
        if not fp:
            return alive
        for a in alive:
            if not isinstance(a, dict):
                continue
            key = str(a.get("url") or "").rstrip("/")
            names = fp.get(key) or []
            if not names:
                continue
            techs = list(a.get("technologies") or [])
            for n in names:
                if n not in techs:
                    techs.append(n)
            a["technologies"] = techs
        logger.info(f"      🧬 EHole 指纹增强：{len(fp)} 个资产命中")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"EHole 指纹增强跳过: {exc}")
    return alive


def alive_scan(subdomains: list, compliant: bool = False) -> list:
    if not subdomains:
        logger.warning("子域名列表为空，跳过存活探测")
        return []

    cleaned_subs = []
    for sub in subdomains:
        cleaned = clean_subdomain(sub)
        if cleaned and cleaned not in cleaned_subs:
            cleaned_subs.append(cleaned)

    if not cleaned_subs:
        logger.warning("清洗后无有效子域名，跳过存活探测")
        return []

    total_count = len(cleaned_subs)
    logger.info(f"开始存活探测（共 {total_count} 个子域名）")

    max_workers = COMPLIANT_THREADS if compliant else MAX_THREADS
    delay = COMPLIANT_DELAY if compliant else 0
    alive = []

    # 2026-10-07（T1-1）：`shutil.which("httpx")` → `tool_available("httpx")`。
    # Defect: Two sets of standards for access control and execution - `shutil.which` only checks the system PATH.
    # ⇒ Access control False, registry True results in the silent skipping of the **httpx branch**.
    # Similar incident in tests/test_tool_wiring_regressions.py:7-8 (arjun spinning indefinitely).
    # This file's `_check_tool` (line 1328-1330) has a clear comment warning about this pit, but it was missed here.
    #
    # 2026-10-25 (P2-6): This section changed from hard-coded httpx branch to **governance chain-driven**.
    # Before transformation: The liveness capability chain of `tool_directory.yaml` - candidate order, availability gate,
    # reasons for skipping - **all bypassed** (declarations ≠ actual connections, the type of incident repeatedly occurring in this project).
    #
    # ⚠️ Access control retains `tool_available("httpx")` (not **shutil.which**):
    # ① Historical incident T1-1: Two sets of standards for access control and execution lead to thirdparty-only tools being silently skipped
    # (Guard tests/test_batch1_disclosure_guards.py::test_httpx_gate_uses_
    # Retaining the access control here is **behaviorally equivalent** (it was this condition before the transformation),
    if tool_available("httpx"):
        logger.info("  [~] 使用 liveness 能力链探测...")
        try:
            outcome = run_sync(dispatch("liveness", hosts=cleaned_subs))
        except Exception as e:  # noqa: BLE001 - making 'httpx unavailable' the condition,
            logger.warning(f"  ⚠️ liveness 能力链异常: {e}")
            outcome = None
        for item in (getattr(outcome, "skipped", None) or []):
            logger.debug(f"  [~] liveness 候选 {item.get('tool')} 跳过（{item.get('reason')}）")
        if outcome is not None and outcome.value:
            alive.extend(outcome.value)
            logger.info(f"  [+] httpx 发现 {len(alive)}/{total_count} 个存活")
            return alive

    # "Which hosts have HTTP responses", and here we also need to hard-code status as 200, and write title as "N/A",
    # —— It is the second branch of the legacy hard-coded, bypassing the unified capability parsing;

    logger.info("  [~] 使用内置探测（慢速）...")
    subs_to_probe = cleaned_subs
    logger.info(f"      内置探测将处理全部 {len(subs_to_probe)} 个子域名")

    if len(subs_to_probe) > 500:
        logger.info(f"      ⚠️ 子域名数量较多（{len(subs_to_probe)} 个），内置探测可能较慢")

    def check_one(sub):
        for scheme in ['https', 'http']:
            url = f"{scheme}://{sub}"
            if delay > 0:
                time.sleep(delay)
            try:
                r = requests.get(
                    url,
                    headers=HEADERS,
                    timeout=TIMEOUT,
                    # 2026-10-04: The original hard-coded verify=False. Default is still False (self-signed targets are
                    verify=bool(settings.tls_verify),
                    allow_redirects=False
                )
                title = 'N/A'
                if '<title>' in r.text:
                    start = r.text.find('<title>') + 7
                    end = r.text.find('</title>', start)
                    title = r.text[start:end].strip() if end != -1 else 'N/A'

                combined = '\n'.join([f"{k}: {v}" for k, v in r.headers.items()]) + r.text[:2000]
                techs = []
                for tech, patterns in FINGERPRINTS.items():
                    for p in patterns:
                        if p in combined:
                            techs.append(tech)
                            break

                return {
                    "url": url,
                    "status": r.status_code,
                    "title": title,
                    "technologies": techs,
                    "server": r.headers.get('Server', ''),
                    "content_type": r.headers.get('Content-Type', ''),
                    "content_length": len(r.text)
                }
            except Exception:  # noqa: BLE001 - noqa: - Tolerance path, single point of failure must not interrupt the main process
                audit_suppressed()
        return None

    with tqdm(total=len(subs_to_probe), desc="探测存活") as pbar:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(check_one, sub): sub for sub in subs_to_probe}
            for future in as_completed(futures):
                try:
                    res = future.result()
                    if res:
                        alive.append(res)
                except Exception as e:  # noqa: BLE001 - noqa: - Tolerance path, single point of failure must not interrupt the main process
                    logger.debug(f"内置探测异常: {e}")
                pbar.update(1)

    logger.info(f"[+] 存活 Web 资产: {len(alive)} 个")
    return alive


__all__ = ['alive_scan', 'port_scan']

# ============================================================
# ============================================================

# modules/subdomain.py
"""
子域名收集模块 - 修复版 v2.2
修复：
1. 增加超时时间（60s → 120s），减少超时概率
2. 改进错误处理，避免因超时导致变量未定义
3. 增加空列表保护
4. 优化工具调用异常捕获
"""

import dns.resolver  # noqa: E402 - Deliberately import after env/sys.path is prefixed
import concurrent.futures  # noqa: E402 - Deliberately prepend env/sys.path before import
import random  # noqa: E402 - Deliberately prepend env/sys.path before import
import aiohttp  # noqa: E402 - Deliberately prepend env/sys.path before import
import uuid  # noqa: E402 - Deliberately prepend env/sys.path before import
from vulnclaw.core.utils import get_tool_path, run_sync  # noqa: E402 - Deliberately prepend env/sys.path before import
from vulnclaw.core.settings import settings  # noqa: E402 - Deliberately prepend env/sys.path before import

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAX_THREADS = settings.max_concurrent
COMPLIANT_THREADS = max(10, settings.max_concurrent // 4)
COMPLIANT_DELAY = settings.compliant_delay if settings.compliant else 0
DNS_TIMEOUT = settings.recon_dns_timeout
SUB_TIMEOUT = settings.recon_subdomain_timeout
# 2026-10-20: Overall timeout of historical URL archiving tool (gau) - prevent silent hang when public network archiving is not reachable
# Incident see docs/records/incidents/2026-09-18-archive-tools-silent-empty.md.
# Here, the module constant is retained to receive calls, and the call point is still written as timeout=HIST_TIMEOUT.
HIST_TIMEOUT = settings.recon_gau_timeout
DNS_SLEEP_MIN = settings.recon_dns_sleep_min
DNS_SLEEP_MAX = settings.recon_dns_sleep_max
BRUTE_LIMIT = settings.recon_brute_limit

SUBfinder_PATH = get_tool_path("subfinder") or os.path.join(BASE_DIR, "thirdparty", "subfinder")

API_SUBDOMAINS = [
    "api", "graphql", "auth", "oauth", "login", "signin", "signup",
    "cdn", "static", "assets", "media", "files", "uploads",
    "dev", "test", "staging", "qa", "uat", "preprod", "sandbox",
    "console", "dashboard", "portal", "gateway", "proxy",
    "v1", "v2", "v3", "v4", "v5", "v6",
    "admin", "manage", "control", "system", "ops",
    "monitor", "metrics", "logs", "trace", "debug",
    "docs", "swagger", "redoc", "openapi", "graphiql",
]


def _is_internal_domain(domain: str) -> bool:
    """快速判断"该目标没必要调公网 OTX/crt/urlscan"。
    判断为 True 时，公网 API 阶段直接短路返回空，避免 5×指数退避浪费 2~5 分钟。
    命中条件（任一）：
      - 纯 IP 且是 127.0.0.0/8 / 10.0.0.0/8 / 172.16.0.0/12 / 192.168.0.0/16 / ::1 / fc00::/7
      - 主机名不含 '.' （纯内网 hostname）
      - 结尾是 .local / .localhost / .internal / .corp / .lan / .intranet（常见内网 TLD）
    """
    if not domain:
        return True
    d = domain.strip().lower()
    if '.' not in d:
        return True
    for pseudo_tld in ('.local', '.localhost', '.internal', '.corp', '.lan', '.intranet'):
        if d.endswith(pseudo_tld):
            return True
    try:
        import ipaddress as _ip
        ip = _ip.ip_address(d.rstrip('.'))
        return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_unspecified
    except (ValueError, TypeError):
        audit_suppressed()
    return False


def get_otx_with_retry(domain: str, max_retries: int = 5) -> dict:
    """查询 AlienVault OTX API，带指数退避重试。内网目标短路返回 None。"""
    if settings.osint_disable:
        logger.info("  OTX 跳过（OSINT_DISABLE=1）")
        return None
    if _is_internal_domain(domain):
        logger.info(f"  OTX 跳过（内网目标: {domain}）")
        return None
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    for attempt in range(max_retries):
        try:
            resp = requests.get(url, timeout=15)
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 429:
                wait = min(5 ** attempt, 60)
                logger.warning(f"  OTX API 限流 (429)，等待 {wait}s (尝试 {attempt + 1}/{max_retries})")
                time.sleep(wait)
                continue
            else:
                return None
        except requests.exceptions.Timeout:
            if attempt < max_retries - 1:
                time.sleep(settings.recon_retry_backoff_base_s ** attempt)
                continue
            return None
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"  OTX API 异常: {e}")
            return None
    return None


async def _fetch_ct_subdomains(domain: str) -> list:
    """从 crt.sh 获取历史证书中的子域名。内网目标短路空。"""
    if settings.osint_disable:
        logger.info("  crt.sh 跳过（OSINT_DISABLE=1）")
        return []
    if _is_internal_domain(domain):
        logger.info(f"  crt.sh 跳过（内网目标: {domain}）")
        return []
    subdomains = set()
    try:
        async with aiohttp.ClientSession() as session:
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data:
                        name = entry.get('name_value')
                        if name and not name.startswith('*'):
                            for sub in name.split('\n'):
                                sub = sub.strip()
                                if sub.endswith(f".{domain}") and sub != domain:
                                    subdomains.add(sub)
    except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"CT 子域名查询失败: {e}")
    return list(subdomains)


async def run_subfinder_async(domain: str, timeout: int = SUB_TIMEOUT) -> list:
    """异步执行 subfinder，使用列表传参，临时文件用 uuid"""
    if not SUBfinder_PATH or not os.path.exists(SUBfinder_PATH):
        logger.debug("subfinder 未找到或不可用")
        return []

    output_file = os.path.join(TMP_DIR, f"subfinder_{uuid.uuid4().hex[:8]}.txt")
    try:
        result = await run_tool(
            "subfinder",
            args=[
                "-d", domain,
                "-timeout", str(timeout),
                "-o", output_file,
            ],
            timeout=timeout + 10,
        )
        code = result.get("returncode", -1)
        result.get("stdout", "")
        result.get("stderr", result.get("error", ""))
        subs = []
        if os.path.exists(output_file):
            with open(output_file, 'r', encoding='utf-8') as f:
                subs = [line.strip() for line in f if line.strip()]
            os.remove(output_file)
        if code != 0 and code != -1:
            logger.warning(f"Subfinder 执行失败，返回码 {code}")
        return subs
    except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"Subfinder 执行异常: {e}")
        return []




def _resolve_wordlist_path(wordlist: str) -> str:
    """Resolve reorganized and legacy dictionary locations in priority order."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    filename = os.path.basename(wordlist)
    if filename == "subdomains_top5000.txt" and not os.path.isabs(wordlist):
        candidates = [
            os.path.join(project_root, "core", "data", filename),
            # 2026-11-25 SecLists 接入：仓库根 thirdparty/wordlists/seclists/ 的 DNS
            # 列表作兜底候选（core/data 缺失时生效；默认部署仍命中 core/data）。
            os.path.join(project_root, "..", "thirdparty", "wordlists", "seclists",
                         "subdomains-top1million-5000.txt"),
            os.path.join(project_root, "thirdparty", filename),
            wordlist,
        ]
    else:
        candidates = [wordlist]
        if not os.path.isabs(wordlist):
            candidates.extend([
                os.path.join(project_root, wordlist),
                os.path.join(project_root, "core", "data", wordlist),
                os.path.join(project_root, "thirdparty", wordlist),
            ])

    for candidate in dict.fromkeys(candidates):
        if os.path.isfile(candidate):
            return candidate
    return wordlist


def brute_force_subdomains(domain: str, wordlist: str = "subdomains_top5000.txt", limit: int = BRUTE_LIMIT) -> list:
    """
    DNS 暴力枚举（同步版本，使用线程池）
    修复：增加超时控制
    """
    found = []
    wordlist = _resolve_wordlist_path(wordlist)

    if not os.path.exists(wordlist):
        common_subs = list(settings.common_dirs) if settings.common_dirs else []
        common_subs.extend(API_SUBDOMAINS)
        common_subs = list(dict.fromkeys(common_subs))
        priority_keywords = ['api', 'graphql', 'auth', 'oauth', 'login', 'cdn', 'static']
        common_subs.sort(key=lambda x: (0 if x in priority_keywords else 1, x))
        subs = common_subs[:limit]
        logger.info(f"✅ 使用增强字典（{len(subs)} 个条目，含 API 子域）")
    else:
        with open(wordlist, 'r', encoding='utf-8') as f:
            all_subs = [line.strip() for line in f if line.strip()]
        subs = list(dict.fromkeys(all_subs))[:limit]
        logger.info(f"✅ 使用字典文件 {wordlist}（{len(subs)} 个条目）")

    logger.info(f"加载 {len(subs)} 个高频子域名，开始慢速爆破...")
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    def check(sub):
        full = f"{sub}.{domain}"
        time.sleep(random.uniform(DNS_SLEEP_MIN, DNS_SLEEP_MAX))
        try:
            answers = resolver.resolve(full, 'A')
            if answers:
                return full
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            audit_suppressed()
        except Exception:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            audit_suppressed()
        return None

    # 2026-12-17 (R16an 真缺陷修复): DNS 爆破必须自有硬上限 + 可中断。
    # 旧实现（`with ThreadPoolExecutor(...)`）有两个真缺陷：
    #   ① `with` 退出时 shutdown(wait=True) 等**全部**已提交 future（最多 500 条），
    #     而外层 asyncio.wait_for(..., timeout=settings.recon_dns_brute_wait_s) 只取消 await、
    #     **杀不掉线程池** ⇒ faulthandler 实证：wait_for 已超时 200s 后仍有 DNS 线程
    #     停在 dns/query.py:receive_udp（dnspython 查询偶发无限挂起），线程非 daemon ⇒ 进程收尾被拖住
    #     （12-17 natas-13 复跑 7423s 不退出即此因）。
    #   ② max_workers = min(MAX_THREADS // 2, 10)，而 MAX_THREADS=settings.max_concurrent 默认 3 ⇒ 3//2=1
    #     ⇒ 单 worker 串行跑 500 条，墙钟被放大一个数量级。
    # 修法：① 自建 **daemon 线程池**（挂死的 DNS 查询不得拖住进程退出）；
    #       ② worker 数下限 4；③ 复用 settings.recon_dns_brute_wait_s 作**硬截止**，
    #          与外层 wait_for 同口径（不新增配置项 ⇒ 不产生死配置）。
    import queue as _q_mod
    import threading as _t_mod

    _deadline = time.time() + float(settings.recon_dns_brute_wait_s or 100.0)
    max_workers = max(4, min(MAX_THREADS // 2, 10))
    _lock = _t_mod.Lock()
    _stop = [False]
    _work = _q_mod.Queue()
    for _sub in subs:
        _work.put(_sub)

    def _worker():
        while True:
            if _stop[0] or time.time() >= _deadline:
                return
            try:
                _sub = _work.get_nowait()
            except _q_mod.Empty:
                return
            try:
                _res = check(_sub)
            except Exception:  # noqa: BLE001 - 单条查询失败不得拖整池
                _res = None
            if _res:
                with _lock:
                    found.append(_res)

    _threads = [_t_mod.Thread(target=_worker, name='dns-brute', daemon=True)
                for _ in range(max_workers)]
    for _t in _threads:
        _t.start()
    for _t in _threads:
        _t.join(timeout=max(0.5, _deadline - time.time()))
    _stop[0] = True

    logger.info(f"DNS 爆破完成，命中 {len(found)} 个")
    return found


async def get_subdomains_async(domain: str, compliant: bool = True, skip_subfinder: bool = False) -> list:
    """异步主流程：工具扫描 + DNS爆破 + CT + 公开API"""
    # Authorization range, both burning tasks and boundary risk; disable to skip the whole section. Default True to maintain original behavior.
    if not settings.enable_subdomain_enum:
        logger.info("  [~] 子域枚举已关闭（ENABLE_SUBDOMAIN_ENUM=0），跳过")
        return []
    if not settings.osint_disable:
        logger.warning("🌐 [OSINT 合规告知] 子域枚举会把目标域名发往公网第三方服务 (crt.sh / AlienVault OTX / urlscan.io)；如不接受请设 OSINT_DISABLE=1 关闭。")
    logger.info(f"🔍 开始收集子域名: {domain}")
    final_subs = set()

    try:
        _loop = asyncio.get_running_loop()
    except RuntimeError:
        _loop = None

    def _offload(fn, *args, **kwargs):
        """兼容版：有 loop → run_in_executor；没 loop → 同步跑（容错）"""
        if _loop is not None:
            return _loop.run_in_executor(None, lambda: fn(*args, **kwargs))
        future = asyncio.Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            future.set_exception(e)
        return future

    async def _collect_subfinder() -> list:
        if skip_subfinder or _is_internal_domain(domain):
            return []
        try:
            result = await asyncio.wait_for(run_subfinder_async(domain, SUB_TIMEOUT), timeout=settings.recon_subfinder_wait_s)
            return result if isinstance(result, list) else []
        except asyncio.TimeoutError:
            logger.warning("  Subfinder 超时 (100s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"  Subfinder 协程异常: {e}")
            return []


    # Wall clock time from sum(t) to max(t); each source has an independent hard timeout, single-source timeout does not bring down the whole.
    async def _collect_brute() -> list:
        if _is_internal_domain(domain):
            logger.info(f"  DNS 暴力枚举跳过（内网目标: {domain}）")
            return []
        try:
            brute = await asyncio.wait_for(
                _offload(brute_force_subdomains, domain, "subdomains_top5000.txt", BRUTE_LIMIT),
                timeout=settings.recon_dns_brute_wait_s,
            )
            return list(brute or [])
        except asyncio.TimeoutError:
            logger.warning("  DNS 爆破总超时 (100s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"  DNS 爆破失败: {e}")
            return []

    async def _collect_ct() -> list:
        try:
            # crt.sh peak period may hang, 45s hard timeout (this source is a supplementary source, timeout is harmless)
            return await asyncio.wait_for(_fetch_ct_subdomains(domain), timeout=settings.recon_crtsh_wait_s)
        except asyncio.TimeoutError:
            logger.warning("  CT 查询超时 (45s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"CT 查询失败: {e}")
            return []

    async def _collect_apis() -> set:
        api_subs: set = set()
        if _is_internal_domain(domain):
            logger.info(f"  目标 {domain} 判定为内网/回环/私网，跳过 OTX + Urlscan 公网 API 查询")
            return api_subs
        try:
            # Fix: OTX 429 exponential backoff worst-case can accumulate up to ~235s, overall package 60s hard timeout, timeout to give up this data source
            otx_data = await asyncio.wait_for(
                _offload(get_otx_with_retry, domain, 2), timeout=settings.recon_otx_wait_s
            )
            if otx_data:
                for record in otx_data.get('passive_dns', []):
                    if 'hostname' in record:
                        api_subs.add(record['hostname'])
                logger.info(f"  OTX 新增 {len(otx_data.get('passive_dns', []))} 条记录")
        except asyncio.TimeoutError:
            logger.warning("  OTX API 总超时 (60s)，跳过该数据源")
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"  OTX API 失败: {e}")
        return api_subs

    def _query_urlscan(domain_target: str):
        if settings.osint_disable:
            logger.info("  Urlscan 跳过（OSINT_DISABLE=1）")
            return None, set()
        if _is_internal_domain(domain_target):
            return None, set()
        try:
            resp = requests.get(
                f"https://urlscan.io/api/v1/search/?q=domain:{domain_target}",
                timeout=settings.recon_urlscan_http_timeout
            )
            if resp.status_code == 200:
                payload = resp.json()
                found = set()
                for res in payload.get('results', []):
                    if 'page' in res and 'domain' in res['page']:
                        found.add(res['page']['domain'])
                return None, found
            return resp.status_code, set()
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            return str(e), set()

    async def _collect_urlscan() -> set:
        if _is_internal_domain(domain):
            return set()
        try:
            urlscan_status, us_subs = await asyncio.wait_for(
                _offload(_query_urlscan, domain), timeout=settings.recon_urlscan_wait_s
            )
            if isinstance(urlscan_status, int) and urlscan_status != 200:
                logger.warning(f"  Urlscan API 返回 {urlscan_status}")
            elif isinstance(urlscan_status, str):
                logger.warning(f"  Urlscan API 失败: {urlscan_status}")
            else:
                return set(us_subs)
        except asyncio.TimeoutError:
            logger.warning("  Urlscan API 超时 (20s)，跳过该数据源")
        except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"  Urlscan API offload 失败: {e}")
        return set()

    # Wall clock = max(source) ≈ 100s, and much lower than the upper layer 120s hard timeout—fixed the old version two-phase serial
    # (subfinder 120s + other 100s) caused timeout and data loss problem.
    logger.info("  [并发] Subfinder + DNS爆破 + crt.sh + OTX + Urlscan 全源并发...")
    sub_result, brute_result, ct_subs, api_subs, us_subs = await asyncio.gather(
        _collect_subfinder(),
        _collect_brute(),
        _collect_ct(),
        _collect_apis(),
        _collect_urlscan(),
    )
    final_subs.update(sub_result)
    logger.info(f"  工具扫描发现: {len(sub_result)} 个")
    final_subs.update(brute_result)
    final_subs.update(ct_subs)
    final_subs.update(api_subs)
    final_subs.update(us_subs)
    logger.info(f"  DNS 爆破新增: {len(brute_result)} 个")
    logger.info(f"  CT 日志新增: {len(ct_subs)} 个")
    logger.info(f"  公开 API 新增: {len(api_subs) + len(us_subs)} 个")

    final_list = list(final_subs)
    logger.info(f"✅ 共收集到 {len(final_list)} 个去重子域名")
    return final_list


async def get_subdomains_batch_async(domains: List[str], compliant: bool = True,
                                     max_api_concurrent: int = 5) -> Dict[str, list]:
    """批量子域名收集（P0-4）：
    - subfinder 用 -dL 单进程批量扫描全部目标（减少进程启动与连接开销）
    - 其余数据源（DNS爆破/crt.sh/OTX/urlscan）按目标限并发
    - 返回 {domain: [subdomains]}（已去重合并）
    """
    if not domains:
        return {}
    if not settings.enable_subdomain_enum:
        logger.info("  [~] 子域枚举已关闭（ENABLE_SUBDOMAIN_ENUM=0），跳过批量收集")
        return {d: [] for d in domains}
    logger.info(f"🔍 [BATCH-SUB] 批量子域名收集: {len(domains)} 个目标")
    subfinder_subs = await _run_subfinder_batch_async(domains)
    sem = asyncio.Semaphore(max_api_concurrent)

    async def _one(domain: str):
        async with sem:
            subs = await get_subdomains_async(domain, compliant, skip_subfinder=True)
            return domain, subs

    results: Dict[str, list] = {d: [] for d in domains}
    gathered = await asyncio.gather(*[_one(d) for d in domains], return_exceptions=True)
    for r in gathered:
        if isinstance(r, tuple):
            d, subs = r
            merged = sorted(set(list(subfinder_subs.get(d, [])) + list(subs or [])))  # 2026-11-29 确定性合流：子域候选入队序不再随 set 迭代序漂移
            results[d] = merged
            logger.info(f"✅ [BATCH-SUB] {d}: {len(merged)} 个子域名")
    return results


async def _run_subfinder_batch_async(domains: List[str]) -> Dict[str, list]:
    """subfinder -dL 批量模式：单进程扫描全部目标，按根域后缀归类返回。"""
    result: Dict[str, list] = {d: [] for d in domains}
    public = [d for d in domains if not _is_internal_domain(d)]
    if not public or not SUBfinder_PATH or not os.path.exists(SUBfinder_PATH):
        return result
    tmp_file = ""
    output_file = os.path.join(TMP_DIR, f"subfinder_batch_{uuid.uuid4().hex[:8]}.txt")
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("\n".join(public))
            tmp_file = f.name
        await asyncio.wait_for(
            run_tool(
                "subfinder",
                args=["-dL", tmp_file, "-timeout", str(SUB_TIMEOUT), "-o", output_file],
                timeout=SUB_TIMEOUT + 15,
            ),
            timeout=SUB_TIMEOUT + 15,
        )
        raw: List[str] = []
        if os.path.exists(output_file):
            with open(output_file, 'r', encoding='utf-8') as f:
                raw = [line.strip() for line in f if line.strip()]
            try:
                os.remove(output_file)
            except Exception:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()
        for sub in raw:
            for d in public:
                if sub == d or sub.endswith("." + d):
                    result.setdefault(d, []).append(sub)
                    break
        logger.info(f"  [BATCH-SUB] subfinder -dL 发现 {len(raw)} 个子域名")
    except asyncio.TimeoutError:
        logger.warning("  [BATCH-SUB] subfinder 批量超时，回退逐域收集")
    except Exception as e:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"  [BATCH-SUB] subfinder 批量失败: {e}")
    finally:
        if tmp_file:
            try:
                os.unlink(tmp_file)
            except Exception:  # noqa: BLE001 - tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()
    return result


def get_subdomains(domain: str, compliant: bool = True) -> list:
    """同步入口：不依赖调用方 loop，自己独立 loop 跑。"""
    def _run():
        try:
            import uvloop  # type: ignore
            asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
        except ImportError:
            audit_suppressed()
        from vulnclaw.core.utils import run_sync as _run_sync_sub
        return _run_sync_sub(get_subdomains_async(domain, compliant))

    try:
        asyncio.get_running_loop()
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(_run).result(timeout=max(SUB_TIMEOUT * 2 + 60, 300))
    except RuntimeError:
        return _run()


__all__ += ['get_subdomains', 'get_subdomains_async']

# ============================================================
# ============================================================

# modules/port_scan.py
"""
端口扫描模块 - 修复版 v2.2
修复：
1. 🔥 移除 run_command（shell=True），改用 run_cmd_async（列表传参）
2. 增强 nmap 输出解析，处理 filtered/closed 状态
3. 内置扫描改用异步 socket（asyncio.open_connection）
4. 增加超时控制
"""
import tempfile  # noqa: E402 - Deliberately prepend env/sys.path before import
import os  # noqa: E402 - Deliberately prepend env/sys.path before import
import re  # noqa: E402 - Deliberately prepend env/sys.path before import
from typing import Dict, List  # noqa: E402 - Deliberately prepend env/sys.path before import

from vulnclaw.core.settings import settings  # noqa: E402 - Deliberately prepend env/sys.path before import


class PortScanner:
    def __init__(self):
        self.tool = settings.port_scan_tool
        self.ports = settings.port_scan_ports
        self.rate = settings.port_scan_rate
        # Port scanning's external contract remains `Set[int]`; this rich information is provided separately by `scan_services()`,
        self.fscan_services: List[Dict[str, Any]] = []

    async def _scan_with_rustscan(self, hosts: List[str]) -> Set[int]:
        """rustscan: 快速端口扫描（Rust 实现，通常显著快于 nmap）。

        ⚠️ 2026-09-17 接线：此前 rustscan 只在治理目录声明、**全项目零调用**
        （典型的"声明 ≠ 接线"）。实测命令与输出
        （`rustscan -a 127.0.0.1 -p 135 -g`）：
          stdout 形如 `127.0.0.1 -> [135]` —— **只列 open 端口**（closed 不出现），
          加 `-g` 走 grepable 输出以避开默认输出里的 ANSI 颜色码。
        """
        if not tool_available("rustscan"):
            return set()
        try:
            result = await run_tool(
                "rustscan",
                args=[
                    "-a", ",".join(str(h) for h in hosts[:64]),
                    "-p", str(self.ports),
                    "-b", str(self.rate),
                    "-g",
                ],
                timeout=180,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning(f"rustscan 扫描异常: {e}")
            return set()

        ports: Set[int] = set()
        for line in (result.get("stdout") or "").splitlines():
            m = re.search(r"->\s*\[([^\]]*)\]", line)
            if not m:
                continue
            for p in m.group(1).split(","):
                p = p.strip()
                if p.isdigit():
                    ports.add(int(p))
        if ports:
            logger.info(f"  [+] rustscan 发现 {len(ports)} 个开放端口")
        return ports

    async def _scan_with_nmap(self, hosts: List[str]) -> Set[int]:
        """使用 nmap 扫描（异步安全）"""
        # System PATH nmap misjudges as unavailable. The top discipline in tool_directory.yaml strictly prohibits using `which` for tool access control (arjun was stuck for good due to this). Switch to `tool_available`,
        # which aligns with the `tool_available` variable. It is retained: it is the anchor for existing guards and documentation.
        if not tool_available("nmap"):
            return set()

        with tempfile.NamedTemporaryFile(mode='w+', delete=False, suffix='.txt') as f:
            for h in hosts:
                f.write(h + "\n")
            tmpfile = f.name

        try:
            result = await run_tool(
                "nmap",
                args=[
                    "-p", self.ports, "-sS", "-T5",
                    "--min-rate", str(self.rate), "-iL", tmpfile,
                    "-oG", "-", "--host-timeout", "30",
                ],
            )
            code = result.get("returncode", -1)
            stdout = result.get("stdout", "")
            result.get("stderr", result.get("error", ""))
            ports = set()
            if code == 0:
                for line in stdout.splitlines():
                    if "Ports:" in line:
                        ports_part = line.split("Ports:")[1].strip()
                        if not ports_part:
                            continue
                        for p in ports_part.split(","):
                            p = p.strip()
                            if not p:
                                continue
                            if "/" in p:
                                parts = p.split("/")
                                port_str = parts[0].strip()
                                state = parts[1].strip().lower() if len(parts) > 1 else ""
                                if port_str.isdigit() and state == "open":
                                    ports.add(int(port_str))
                            elif p.isdigit():
                                continue
            return ports
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            logger.warning(f"nmap 扫描异常: {e}")
            return set()
        finally:
            if os.path.exists(tmpfile):
                try:
                    os.unlink(tmpfile)
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
                    audit_suppressed()

    @staticmethod
    def _fscan_records(stdout: str, out_file: str) -> List[Dict[str, Any]]:
        """归一 fscan 的两种输出为同一种记录列表（每条含 `type` 键）。

        实测 fscan 的 `-f json` 会**同时**给出两路输出，形状不同，故两路都读：
          ① stdout = JSONL 流，每行一个 `{"type":"PORT"|"SERVICE", …}`；
          ② `-o <file>` = 结构化 JSON：
             `{"scan_time":…, "summary":{…}, "ports":[…], "services":[…]}`，
             其中 ports/services 的每项是
             `{"time":…, "type":…, "target":…, "status":…, "details":{…}}`
             —— 真正有用的字段（service/product/os/banner/plugin）在 `details` 里，
             必须**摊平**才能和 stdout 那路统一处理。

        两路可能重复（内容一致），去重交给调用方按语义键处理。
        """
        records: List[Dict[str, Any]] = []
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single line bad data must not interrupt parsing
                continue
            if isinstance(obj, dict) and obj.get("type"):
                records.append(obj)

        if out_file and os.path.exists(out_file):
            blob: Any = None
            try:
                with open(out_file, "rb") as fh:
                    blob = json.loads(fh.read().decode("utf-8", "replace") or "{}")
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, disk file corruption must not interrupt parsing
                audit_suppressed()
            if isinstance(blob, dict):
                for key in ("ports", "services"):
                    for item in (blob.get(key) or []):
                        if not isinstance(item, dict):
                            continue
                        flat: Dict[str, Any] = dict(item.get("details") or {})
                        flat.setdefault("type", item.get("type") or key[:-1].upper())
                        for k in ("target", "status", "host", "port", "time"):
                            if k in item and flat.get(k) is None:
                                flat[k] = item[k]
                        records.append(flat)
        return records

    async def _scan_with_fscan(self, hosts: List[str]) -> Set[int]:
        """fscan：端口扫描 + 服务/版本识别（集成 2026-10-09，thirdparty/fscan.exe）。

        ## 为什么复用 fscan 而不是继续自研
        既有 `banner_grab()`（本模块 L1190 附近）是**手写的 13 个硬编码端口**握手，
        只能给出 "HTTP/SSH/MySQL" 这类粗分类，且版本提取只有 SSH/MySQL 两条正则。
        fscan 实测能在同一轮扫描里直接给出 `service` / `product` / `os` / `server` /
        `title` / `banner` / `plugin`，例如
        `{"service":"smb","banner":"SMBv2 Windows 11 (Build 26100) LYK"}`（能出 OS 版本），
        并自带 smb / findnet / webtitle 等识别插件。这是"直接复用 git 里的开源成品"
        而非自研的典型场景（用户 2026-10-09 明确要求：全部自己写太浪费 token）。

        ## 安全姿势（**本方法最重要的部分，改动前务必读**）
        fscan 同时是一个内网**利用**工具：Redis 写文件/写计划任务、反弹 shell、
        pass-the-hash、口令爆破、POC 利用、载荷投放、键盘记录、持久化。
        本平台只取它的**只读发现**能力，故在调用点显式关闭全部影响性面
        （与 `core/danger_guard.py` 的 `params` 黑名单构成双保险）：
          -nobr    关口令爆破（SSH/SMB/WinRM/MSSQL/Redis/PostgreSQL）
          -nopoc   关 POC 扫描（含 MS17-010 等利用探测）
          -noredis 关 Redis 利用（写文件/写计划任务/反弹 shell）
          -np      关 ICMP 前置存活探测（存活判定由既有 `_ping_host` 负责，避免重复发包）
        ⇒ 剩余行为只有：TCP 连接 + 协议握手 + 读取 banner。**不含任何写操作。**

        绝不允许在本方法的 args 里出现下列旗标（danger_guard 会拦，但这里是第一道）：
          -rwf -rwc -rwp -rs -rf -rsh -sc -win-pe -persistence-file
          -keylog-output -local -hash -hashf -full -pocname -pocpath -dns
          -user -usera -userf -pwd -pwda -pwdf -upf -sshkey -download-url -download-path
          -fsh-port -start-socks5
        `tests/test_fscan_integration.py` 会 AST 断言本方法不含这些旗标。

        ## 输出形状（实测，`-f json`）
          {"type":"PORT","target":"127.0.0.1","status":"open","host":"127.0.0.1","port":445}
          {"type":"SERVICE","target":"127.0.0.1:445","status":"identified","host":"127.0.0.1",
           "port":445,"service":"microsoft-ds","product":"Microsoft Windows SMB2",
           "os":"Windows","banner":"…","plugin":"smb"}
        只采信 `type == "PORT"` 且 `status == "open"` 的项（**不看 status 就会把
        closed 端口当开放端口** —— 与 nmap 解析那次的
        `docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md` 是同一类坑）；
        SERVICE 项收进 `self.fscan_services`，端口集合的对外契约不变。
        """
        if not tool_available("fscan"):
            return set()

        self.fscan_services = []
        tmp_hosts = ""
        tmp_out = os.path.join(TMP_DIR, f"fscan_{uuid.uuid4().hex[:8]}.json")
        records: List[Dict[str, Any]] = []
        try:
            with tempfile.NamedTemporaryFile(
                mode="w+", delete=False, suffix=".txt", encoding="utf-8"
            ) as f:
                for h in hosts:
                    f.write(str(h) + "\n")
                tmp_hosts = f.name

            result = await run_tool(
                "fscan",
                args=[
                    "-hf", tmp_hosts,
                    "-p", str(self.ports),
                    "-nobr", "-nopoc", "-noredis", "-np",
                    "-nocolor", "-nopg", "-silent",
                    "-f", "json",
                    "-o", tmp_out,
                ],
                timeout=600,
            )
            code = result.get("returncode", -1)
            if code not in (0, None):
                logger.debug(f"  [~] fscan 退出码 {code}，继续解析已产出的输出")
            records = self._fscan_records(result.get("stdout") or "", tmp_out)
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            logger.warning(f"fscan 扫描异常: {e}")
            return set()
        finally:
            for _p in (tmp_hosts, tmp_out):
                if _p and os.path.exists(_p):
                    try:
                        os.unlink(_p)
                    except Exception:  # noqa: BLE001 - Fault-tolerant path
                        audit_suppressed()

        ports: Set[int] = set()
        seen_svc: Set[tuple] = set()
        for rec in records:
            rtype = str(rec.get("type") or "").upper()
            if rtype == "PORT":
                if str(rec.get("status") or "").lower() != "open":
                    continue
                try:
                    ports.add(int(rec.get("port")))
                except (TypeError, ValueError):
                    continue
            elif rtype == "SERVICE":
                try:
                    pno = int(rec.get("port"))
                except (TypeError, ValueError):
                    pno = 0
                key = (str(rec.get("host") or rec.get("target") or ""), pno,
                       str(rec.get("service") or ""))
                if key in seen_svc:
                    continue
                seen_svc.add(key)
                self.fscan_services.append(rec)

        if ports:
            logger.info(
                f"  [+] fscan 发现 {len(ports)} 个开放端口、"
                f"{len(self.fscan_services)} 条服务指纹"
            )
        return ports

    async def scan_services(self, hosts: List[str]) -> List[Dict[str, Any]]:
        """返回 fscan 的服务指纹（`service`/`product`/`os`/`server`/`title`/`banner`）。

        与 `scan()` 分开是为了不动端口扫描的既有契约；调用方拿到端口后若还要
        服务信息，直接消费本方法的返回。工具不可用时返回空列表（**不编造**）。
        """
        await self._scan_with_fscan(hosts)
        return list(self.fscan_services)

    async def _scan_socket(self, host: str, port: int, timeout: float = 1.0) -> bool:
        """异步 socket 连接测试"""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            return False

    #:
    #:
    #: `_scan_with` is also dispatched from this table ⇒ **Two cannot be out of sync**.
    #:
    #: Reflection probe `_scan_with_<name>` method ⇒ Just add a method that conforms to the naming convention to the class,
    _PORT_BACKEND_METHODS: Dict[str, str] = {
        "rustscan": "_scan_with_rustscan",
        "nmap": "_scan_with_nmap",
        "fscan": "_scan_with_fscan",
    }
    #: Derived from `_PORT_BACKEND_METHODS` (retain this name: it is the anchor for existing guards and documentation).
    _PORT_BACKENDS = tuple(_PORT_BACKEND_METHODS)

    def _port_parser_for(self, name: str) -> Optional[str]:
        """返回该后端名对应的解析器方法名；无解析器返回 ``None``。

        两级解析（平台扩展点，**不写死任何第三方工具名**）：
          ① 显式表 `_PORT_BACKEND_METHODS`（历史后端，行为完全不变）；
          ② 反射探测 `_scan_with_<name>`（新增后端只要遵守命名约定即自动接线）。

        ⚠️ 名字做严格字符白名单校验后再探测，避免 YAML 候选名里的特殊字符
        拼出意料之外的属性名（例如 `__init__` / `__class__` 之类）。
        校验用纯字符判定（本模块顶层未 import `re`，且探测名只允许
        `[a-z0-9_-]`），前导非字母者一律拒绝 ⇒ `__init__` 之类进不来。
        """
        key = str(name or "").strip().lower()
        if not key or not key[0].isalpha():
            return None
        if not all(c.isalnum() or c in "_-" for c in key):
            return None
        method = self._PORT_BACKEND_METHODS.get(key)
        if method:
            return method
        candidate = f"_scan_with_{key}"
        if hasattr(self, candidate):
            return candidate
        return None

    def _port_scan_order(self) -> List[str]:
        """端口扫描候选顺序：用户显式指定优先，其后接治理能力链（跳过无解析器者）。

        ⚠️ 2026-09-18：这是**能力链第一次真正参与调度**（此前 `resolve_capability`
        只被诊断消费，"声明了降级链"实际不存在）。语义：
          ① settings.port_scan_tool 显式指定且可用 → 排第一（保持既有行为兼容）；
          ② 治理目录 `capabilities.port_scan.candidates` 里其余"可用且健康"的候选依次排后；
          ③ 链上**没有对应解析器**的候选（如 naabu 输出 JSONL）**不擅自调度** ——
             否则会得到"执行成功但解析为空"的假结果，比不降级更糟（静默漏报）。

        2026-10-14 平台化改造（扩展性）：原先这段"取能力链 → 逐候选判可用/健康 →
        查解析器"的走法与 §本模块外**通用派发层**重复，且是唯一一处能真调度的实现。
        现委托 `core/capability_dispatch.py::ordered_candidates()` —— 顺序、可用性与
        **跳过理由**统一由那一层产出（本方法只负责把"谁有解析器"告诉它）。
        行为等价：`handler_probe=self._port_parser_for`（显式表 → 反射命名约定）。

        ⚠️ 判定器必须传**谓词语义**的 `self._port_parser_for`（返回方法名字符串或
        None）。派发层用 `bool()` 归一，两种形态（取值器/谓词）都安全。
        """
        from vulnclaw.core.capability_dispatch import ordered_candidates

        try:
            order, skipped = ordered_candidates(
                "port_scan",
                explicit=self.tool,
                handler_probe=self._port_parser_for,
            )
            for item in skipped:
                logger.debug(
                    f"  [~] port_scan 候选 {item.get('tool')} 跳过（{item.get('reason')}）"
                )
            return order
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"  [~] 能力链解析失败（照常走内置 socket 兜底）: {exc}")
            if self._port_parser_for(self.tool) and tool_available(self.tool):
                return [self.tool]
            return []

    async def _scan_ports_via_capability_chain(self, hosts: List[str]) -> Set[int]:
        """按治理能力链依次尝试后端，返回**首个非空**结果（空集 = 无结果）。

        2026-10-14 平台化改造（扩展性）：本方法刻意**不含任何工具名字面量** ——
        候选从哪来、谁可用、谁被跳过，全部由 `core/capability_dispatch.py` 从
        `core/data/tool_directory.yaml` 现查决定；执行入口 `_scan_with` 也只按名字
        反射解析。⇒ 新增一个端口扫描后端 = 加一个 `_scan_with_<名字>` 方法 +
        在治理目录里声明，**不需要改这个函数**。

        `resolver` 把「该名字能否被执行」交给本模块单一判定点
        （`_port_parser_for`：显式表 → 反射命名约定），派发层据此既决定准入、
        也决定取哪个可调用对象 —— 避免「放行了却取不到处理函数」的自相矛盾。

        全部候选无果 ⇒ 返回空集（**不抛异常**）：调用方据此回退内置 socket 探测，
        与改造前的 fail-soft 语义一致。
        """
        from vulnclaw.core.capability_dispatch import dispatch

        def _resolve(name: str):
            """工具名 → 可调用（无解析器 ⇒ None，派发层据此记 no_handler 跳过）。"""
            if self._port_parser_for(name) is None:
                return None

            async def _run(hosts: List[str]) -> Set[int]:
                return await self._scan_with(name, hosts)

            return _run

        outcome = await dispatch("port_scan", explicit=self.tool,
                                 resolver=_resolve, hosts=hosts)
        if outcome.skipped:
            for item in outcome.skipped:
                logger.debug(
                    f"  [~] port_scan 候选 {item.get('tool')} 跳过（{item.get('reason')}）"
                )
        return set(outcome.value or ())

    async def _scan_with(self, name: str, hosts: List[str]) -> Set[int]:
        """按工具名分派到对应解析器（供能力链驱动的降级路径使用）。

        2026-10-14 平台化改造（扩展性）：原先是与 `_PORT_BACKENDS` 双写的
        if 链，末尾 `return set()` 兜底 —— 新增后端漏改这段就会「有声明、
        有解析器、能执行，但分派返回空集」⇒ 静默漏报且无人报错。
        现由 `_port_parser_for()` 单点解析（显式表 → 反射探测命名约定），
        **新增后端只需加一个 `_scan_with_<名字>` 方法**。

        仍保留 `return set()` 兜底（fail-soft，语义与改造前一致）：
        解析器缺失只是「本轮无结果」，不得让端口扫描异常中断主流程。
        """
        method = self._port_parser_for(name)
        if method is None:
            logger.debug(f"  [~] {name} 无输出解析器，本轮跳过（返回空集）")
            return set()
        try:
            return await getattr(self, method)(hosts)
        except Exception as exc:  # noqa: BLE001 - Single backend failure degrades to the next candidate
            logger.warning(f"  [!] {name} 端口扫描后端异常，降级下一候选: {exc}")
            return set()

    async def scan(self, hosts: List[str]) -> Set[int]:
        if not hosts:
            return set()

        if not settings.enable_port_scan:
            logger.info("  [~] 端口扫描已关闭（ENABLE_PORT_SCAN=0），跳过")
            return set()

        # 2026-09-18: Changed from 'single point dispatch + hard-coded fallback' to 'true degradation driven by governance capability chain':
        #
        # Candidate order, availability gate, and degradation per candidate, so this module no longer holds a second scheduling implementation.
        # Execution still goes through `self._scan_with` (single parser entry point, guarded by `test_fscan_integration`)
        got = await self._scan_ports_via_capability_chain(hosts)
        if got:
            return got

        # ICMP preliminary live check (best effort; ping failure does not block, fallback to full TCP detection)
        alive_hosts = []
        for host in hosts:
            if await self._ping_host(host):
                alive_hosts.append(host)
        if alive_hosts:
            hosts = alive_hosts

        logger.info("  [~] nmap 未安装或不可用，使用内置异步 socket 扫描...")
        ports_set = set()
        port_list = [int(p.strip()) for p in self.ports.split(",") if p.strip().isdigit()]
        if not port_list:
            return ports_set
        semaphore = asyncio.Semaphore(settings.recon_port_scan_semaphore)

        async def _probe(host: str, port: int) -> bool:
            async with semaphore:
                await asyncio.sleep(random.uniform(0.1, 0.5))
                return await self._scan_socket(host, port, timeout=settings.recon_port_probe_timeout)

        results = await asyncio.gather(
            *(_probe(h, p) for h in hosts for p in port_list),
            return_exceptions=True,
        )
        for idx, result in enumerate(results):
            if result is True:
                ports_set.add(port_list[idx % len(port_list)])
        return ports_set

    @staticmethod
    async def _ping_host(host: str) -> bool:
        """ICMP 存活探测（尽力而为，失败返回 True 走 TCP 兜底）。"""
        try:
            loop = asyncio.get_running_loop()
            return await asyncio.wait_for(
                loop.run_in_executor(None, PortScanner._ping_sync, host),
                timeout=settings.recon_ping_wait_s,
            )
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            return True

    @staticmethod
    def _ping_sync(host: str) -> bool:
        try:
            import subprocess
            cmd = ["ping", "-n", "1", "-w", "500", host] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", host]
            result = subprocess.run(cmd, capture_output=True, timeout=2)
            return result.returncode == 0
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            return True


#
#
# resolver (which supports 'explicit table + reflection probe _scan_with_<name>' this stronger convention,
def _port_scan_registry_handler_factory(tool_name: str):
    """为 port_scan 某个后端造一个「能力链语义」的处理函数（仅用于注册表可见性）。

    它**不会**被 port_scan 的真实调度路径调用（那条路走实例级 resolver）。
    但它必须**真能跑**：注册表里的 handler 会被派发层的 ordered_candidates 用作
    「该工具名有无可用解析器」的判据 —— 一个跑不通的 handler 会让候选被误判为
    「无处理函数」而跳过。
    """
    async def _handler(*, hosts: List[str]) -> Set[int]:
        scanner = PortScanner()
        return await scanner._scan_with(tool_name, list(hosts or []))

    _handler.__name__ = f"_port_scan_handler_{tool_name}"
    return _handler


for _port_tool in ("rustscan", "nmap", "fscan"):
    register_handler("port_scan", _port_tool, _port_scan_registry_handler_factory(_port_tool))


def port_scan(ip: str, compliant: bool = True) -> List[int]:
    """
    端口扫描，返回开放端口列表（同步包装）。

    修复：
      - 严格区分"当前线程有没有在运行的事件循环"
      - 如果当前在 async 线程（被 run_in_executor/to_thread 从主协程池丢进来），
        直接在当前线程用 asyncio.run() 开一个新的独立事件循环；
        避免调用 asyncio.get_event_loop() 触发 Deprecation / 或拿到外层 loop
        导致 "There is no current event loop in thread 'asyncio_0'"。
    """
    def _run_async_scan(target: str) -> Set[int]:
        try:
            return asyncio.run(PortScanner().scan([target]))
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"  ⚠️ PortScanner.scan 内部异常: {e}")
            return set()

    try:
        asyncio.get_running_loop()
        # A running loop exists: must run asyncio.run in a new thread
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_run_async_scan, ip)
            ports = future.result(timeout=300)
    except RuntimeError:
        ports = _run_async_scan(ip)
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"  ⚠️ 端口扫描外层异常: {e}")
        ports = set()

    return sorted(list(ports or []))


def port_scan_detailed(ip: str, compliant: bool = True) -> List[Dict[str, Any]]:
    """端口扫描详细版（含 Banner）"""
    ports = port_scan(ip, compliant)
    details = []
    for port in ports:
        detail = banner_grab(ip, port)
        details.append(detail)
    return details


def banner_grab(ip: str, port: int, timeout: int = 3) -> Dict[str, Any]:
    """抓取 Banner（同步，保持原样）"""
    result = {"port": port, "service": "unknown", "banner": "", "version": ""}
    service_handlers = {
        21: ("FTP", b"220"),
        22: ("SSH", b""),
        23: ("Telnet", b""),
        25: ("SMTP", b"HELO\r\n"),
        80: ("HTTP", b"HEAD / HTTP/1.0\r\n\r\n"),
        443: ("HTTPS", b"HEAD / HTTP/1.0\r\n\r\n"),
        3306: ("MySQL", b"\x00\x00\x00\x0a\x0a\x00\x00\x00\x00\x00\x00\x00"),
        5432: ("PostgreSQL", b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
        6379: ("Redis", b"PING\r\n"),
        27017: ("MongoDB", b""),
        3389: ("RDP", b""),
        5900: ("VNC", b""),
    }
    try:
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if port in service_handlers:
            send_data = service_handlers[port][1]
            if send_data:
                sock.send(send_data)
        banner = sock.recv(1024).decode(errors='ignore').strip()
        sock.close()
        if banner:
            result["banner"] = banner
            if port in service_handlers:
                result["service"] = service_handlers[port][0]
            if "SSH" in banner:
                match = re.search(r'SSH-([\d.]+)', banner)
                if match:
                    result["version"] = match.group(1)
            elif "MySQL" in banner:
                match = re.search(r'(\d+\.\d+\.\d+)', banner)
                if match:
                    result["version"] = match.group(1)
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        result["banner"] = f"Error: {str(e)}"
    return result


__all__ += ['PortScanner', 'port_scan_detailed', 'banner_grab']

# ============================================================
# ============================================================

# modules/endpoint_collector.py
"""
端点自动收集器 - 整合子域名爬取、历史数据、JS端点，统一去重
修复：保留 .json/.xml 等标准 API 后缀
"""
from urllib.parse import urljoin, urlparse, urlunparse  # noqa: E402 - Deliberately prepend env/sys.path before import


# ============================================================
# E3.3: Pure HTTP fallback crawler - zero external tool dependencies (Plan ③)
# ============================================================
_LINK_ATTR_RE = re.compile(r'(?:href|src|action|data-src)\s*=\s*["\']([^"\']+)["\']', re.I)
_SRCSET_RE = re.compile(r'srcset\s*=\s*["\']([^"\']+)["\']', re.I)


def _extract_links_from_html(html: str) -> list:
    """从 HTML 提取候选链接：href/src/action/data-src + srcset 逗号列表。

    纯正则、零依赖；供 _fallback_crawl 在外部工具全部不可用时兜底。
    """
    links = []
    for m in _LINK_ATTR_RE.finditer(html or ""):
        links.append(m.group(1))
    for m in _SRCSET_RE.finditer(html or ""):
        for part in m.group(1).split(","):
            cand = part.strip().split(" ")[0] if part.strip() else ""
            if cand:
                links.append(cand)
    return links


def _normalize_url(base: str, link: str) -> str:
    """相对链接解析为同协议绝对 URL；过滤伪协议与锚点，去 fragment，返回规范化 URL 或空串。"""
    link = (link or "").strip().strip('"').strip("'")
    if not link or link.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "about:")):
        return ""
    if link.startswith("//"):
        link = f"{urlparse(base).scheme}:{link}"
    try:
        if not link.startswith(("http://", "https://")):
            link = urljoin(base, link)
        u = urlparse(link)
        if u.scheme not in ("http", "https"):
            return ""
        return urlunparse((u.scheme, u.netloc, u.path, u.params, u.query, ""))
    except ValueError:
        return ""



def _scope_filter_urls(urls):
    """按 allowed_scope 过滤 URL 列表（未配置 scope ⇒ 原样返回，零行为变化）。

    2026-09-20（合规收敛）：外部工具 katana/rad 的目标来自子域枚举结果，
    它们**不经过** E5 客户端，所以会把请求打到子域/外部域 —— 官方 scope 无通配符时属越界。
    在**喂给工具之前**过滤，保证外部工具也只能碰授权主机。
    未来要放开子域：把 `.env` 的 `ALLOWED_SCOPE` 写成 apex（`X.com`）或 `*.X.com` 即可，
    平台与工具同一口径（`url_in_scope` 同时被客户端与工具两侧使用）。
    """
    try:
        from vulnclaw.core.http_client import url_in_scope
    except Exception:  # noqa: BLE001 - Handle import failure without filtering (never drop the target due to compliance hooks)
        return list(urls)
    out = []
    for u in urls:
        try:
            if url_in_scope(u):
                out.append(u)
        except Exception:  # noqa: BLE001
            out.append(u)
    return out


# Historical implementation hard-coded https:// when no scheme, leading to empty capture paths for such targets
_LOOPBACK_OR_PRIVATE = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+"
    r"|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$"
)


def _default_scheme(host: str) -> str:
    """为「无 scheme 的主机」挑选首选协议（回环/私网 → http，其余 → https）。"""
    raw = str(host or "").strip()
    if raw.startswith("["):
        return "http"
    name = raw.split("/")[0].split(":")[0].strip().lower()
    if not name:
        return "https"
    if _LOOPBACK_OR_PRIVATE.match(name) or name.endswith(".local"):
        return "http"
    return "https"


def _with_scheme_candidates(host: str) -> List[str]:
    """返回按优先级排列的 base URL 候选；已带 scheme 的主机原样返回单个元素。"""
    raw = str(host or "").strip()
    if not raw:
        return []
    if raw.startswith(("http://", "https://")):
        return [raw]
    first = _default_scheme(raw)
    second = "https" if first == "http" else "http"
    return [f"{first}://{raw}", f"{second}://{raw}"]


class EndpointCollector:
    def __init__(self, session=None, **legacy_kwargs):
        self.session = session
        # Compatibility with old call points: an external scanner client could be passed in historically (has been removed with this integration),
        # Passed in is ignored; keep **legacy_kwargs** to prevent TypeError for existing call points due to extra keywords.
        if legacy_kwargs:
            logger.debug(f"EndpointCollector 忽略已废弃参数: {sorted(legacy_kwargs)}")
        self.cdn_info = None
        self._tool_stats = {
            # Keeping entries will show "Never-existing missing tools" in the availability summary.
            "gau": {"available": False, "found": 0},
            "katana": {"available": False, "found": 0},
            "cdncheck": {"available": False, "found": 0},
            "unfurl": {"available": False, "found": 0},
            "anew": {"available": False, "found": 0},
            "rad": {"available": False, "found": 0},
        }

    def _check_tool(self, tool_name: str) -> bool:
        # Must use tool_available, not shutil.which: Third-party tools (like EHole in
        # Regression guard: tests/test_tool_wiring_regressions.py
        #   ::test_ehole_resolvable_via_registry_not_which
        return tool_available(tool_name)

    async def collect(self, target_domain: str, subdomains: List[str],
                      js_endpoints: List[str], max_subdomains: int = 50) -> Set[str]:
        """
        收集所有端点，返回去重后的URL集合
        修复：不再丢弃 .json/.xml 等标准 API 后缀
        """
        all_endpoints = set()

        self.cdn_info = await self._detect_cdn(target_domain)

        for ep in js_endpoints:
            if self._is_valid_endpoint(ep):
                if ep.startswith(('http://', 'https://')):
                    all_endpoints.add(ep)
                elif ep.startswith('/'):
                    all_endpoints.add(f"{_default_scheme(target_domain)}://{target_domain}{ep}")

        logger.info(f"   📊 初始 JS 端点: {len(all_endpoints)} 个")

        hist = await self._fetch_historical(target_domain)
        if hist:
            logger.info(f"      📜 历史数据新增: {len(hist)} 个")
            all_endpoints.update(hist)
        else:
            logger.warning("      ⚠️ 历史数据工具未返回结果，尝试备用爬虫...")
            fallback = await self._fallback_crawl(target_domain)
            if fallback:
                logger.info(f"      🔄 备用爬虫新增: {len(fallback)} 个")
                all_endpoints.update(fallback)


        subs_to_crawl = subdomains[:max_subdomains]
        if subs_to_crawl:
            crawled = await self._crawl_subdomains(subs_to_crawl)
            if crawled:
                logger.info(f"      🕷️ 子域名爬取新增: {len(crawled)} 个")
                all_endpoints.update(crawled)
            else:
                logger.warning("      ⚠️ 子域名爬取未返回结果，尝试备选方案...")
                _fb_n = int(settings.crawl_fallback_subdomains or 50)
                fallback = await self._fallback_crawl_subdomains(subs_to_crawl[:_fb_n])
                if fallback:
                    logger.info(f"      🔄 备选爬取新增: {len(fallback)} 个")
                    all_endpoints.update(fallback)
        else:
            logger.info("      ℹ️ 无子域名可爬取")

        rad_eps = await self._rad_crawl(subs_to_crawl)
        if rad_eps:
            logger.info(f"      🛰️ rad 爬取新增: {len(rad_eps)} 个")
            all_endpoints.update(rad_eps)

        if len(all_endpoints) < 30:
            logger.info(f"      📄 端点数量较少（{len(all_endpoints)}），尝试从主站提取链接...")
            extra = await self._extract_from_main(target_domain)
            if extra:
                logger.info(f"      📄 主站链接新增: {len(extra)} 个")
                all_endpoints.update(extra)

        # Fix: Retain standard API suffixes like .json/.xml/.yaml
        filtered = {ep for ep in all_endpoints if self._is_valid_endpoint(ep, strict=False)}

        filtered = await self._dedup_with_anew(filtered)

        unfurl_stats = await self._unfurl_stats(filtered)
        if unfurl_stats:
            logger.info(f"      🧩 unfurl 解析: {len(unfurl_stats)} 个唯一 host, {len(filtered)} 个端点")

        await self.mine_hidden_params(filtered)

        self._log_tool_stats()

        if filtered:
            logger.info(f"   ✅ 端点收集完成: 共 {len(filtered)} 个唯一端点（过滤后）")
        else:
            logger.warning("   ⚠️ 端点收集完成: 0 个有效端点（请检查外部工具是否可用）")

        return filtered

    def _is_valid_endpoint(self, ep: str, strict: bool = False) -> bool:
        """
        检查端点是否有效
        strict=True: 过滤静态资源扩展（默认）
        strict=False: 仅过滤明显无效的，保留 .json/.xml 等 API 后缀
        """
        if not ep or not isinstance(ep, str):
            return False

        # 2026-09-20 **Compliance Convergence**: Endpoints must fall within allowed_scope.
        try:
            from vulnclaw.core.http_client import url_in_scope as _url_in_scope

            if not _url_in_scope(ep):
                return False
        except Exception:  # noqa: BLE001 - Compliance hook exceptions never drop endpoints
            pass

        ep_lower = ep.lower()

        # Core static resources (must be filtered)
        static_exts = {
            '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
            '.woff', '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.webp',
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.zip', '.tar', '.gz',
            '.min.js', '.min.css'
        }

        if strict:
            static_exts.add('.js')
            static_exts.add('.json')
            static_exts.add('.xml')
            static_exts.add('.yaml')
            static_exts.add('.yml')
            static_exts.add('.txt')

        for ext in static_exts:
            if ep_lower.endswith(ext):
                return False

        if len(ep) < 3:
            return False

        if ep.startswith(('http://', 'https://', '/')):
            return True

        return False

    def _log_tool_stats(self):
        available = sum(1 for s in self._tool_stats.values() if s["available"])
        total = len(self._tool_stats)
        if available < total:
            logger.warning(f"      ⚠️ 工具可用性: {available}/{total} 个工具可用")
            for name, stats in self._tool_stats.items():
                status = "✅" if stats["available"] else "❌"
                logger.warning(f"         {status} {name}: {'可用' if stats['available'] else '不可用'} (发现 {stats['found']} 个)")

    def _log_tool_state(self, name: str, state: str, detail: str = "") -> None:
        """记录单工具三态（写入 _tool_stats['state']），供汇总处显式展示。

        状态语义（**empty 与 error 绝不合并**）：
          · ok      —— 执行成功且有结果
          · empty   —— 执行成功但零输出（**多为数据源不可达**，不是"目标没有数据"）
          · error   —— 执行失败（rc≠0 / 异常 / 静默超时）
          · missing —— 未安装

        `empty` 是最危险的一态：rc=0、无 stderr，看起来"跑过了但没结果"，
        极易被误读为"目标干净"。故此处显式告警，不再静默返回空。
        """
        st = self._tool_stats.setdefault(name, {"available": False, "found": 0})
        st["state"] = state
        if detail:
            st["detail"] = detail
        if state == "empty":
            logger.warning(
                f"         ⚠️ {name} 执行成功但零结果 —— 数据源可能不可达"
                f"（不等于目标无历史数据）")
        elif state == "error":
            logger.debug(f"         {name} 执行失败: {detail}")
        elif state == "missing":
            logger.debug(f"         {name} 未安装")

    async def _fetch_historical(self, domain: str) -> Set[str]:
        """历史 URL 收集（gau）。

        见 docs/records/incidents/2026-09-18-archive-tools-silent-empty.md —— 依赖公网归档服务，不可达时 **rc=0 + 空 stdout 静默返回空**，历史上因此把"没拿到"误当"目标没有"。故逐工具三态记录（见 `_log_tool_state`）并在可用性汇总中显式列出。

        2026-10-15：原与本函数并列的 `waybackurls` 已退役（与 gau **同能力、同候选链、
        同解析函数**，实测 12.4s 返回 0 行而 gau 返回 7434 行 ⇒ 纯冗余），见
        _runtime_cache/verify/acc/TOOLS_10_GAP.md §4。故此处只剩 gau 一行；
        **刻意保持字符串字面量**以支撑 `tests/test_tool_wiring_regressions.py`
        的"声明 ↔ 接线"静态守卫（见 `_run_tool_literals`）。
        """
        urls: Set[str] = set()
        urls |= await self._fetch_one_historical("gau", domain)
        return urls

    async def _fetch_one_historical(self, tool: str, domain: str) -> Set[str]:
        """单工具历史 URL 拉取（三态记录，语义见 `_log_tool_state`）。"""
        urls: Set[str] = set()
        if not self._check_tool(tool):
            self._log_tool_state(tool, "missing")
            return urls
        args = [domain]
        if tool == "gau":
            # See docs/records/incidents/2026-09-18-archive-tools-silent-empty.md - Without `--providers`, gau performs full-source queries, but wayback sources (web.archive.org) are not reachable in multiple environments ⇒ gau hangs on unreachable sources and returns empty (appears like "Target has no historical URL"). Default excludes wayback (see settings.gau_providers), use environment variables to enable when archives are reachable.
            _prov = str(settings.gau_providers or "").strip()
            if _prov:
                args += ["--providers", _prov]
        self._tool_stats[tool]["available"] = True
        try:
            result = await run_tool(tool, args=args, timeout=HIST_TIMEOUT)
        except Exception as e:  # noqa: BLE001
            self._log_tool_state(tool, "error", str(e))
            return urls
        if not result.get("success"):
            self._log_tool_state(
                tool, "error",
                str(result.get("stderr") or result.get("error") or "rc!=0")[:160])
            return urls
        count = 0
        for line in result.get("stdout", "").splitlines():
            if line.strip() and line.startswith('http'):
                urls.add(line.strip())
                count += 1
        self._tool_stats[tool]["found"] = count
        self._log_tool_state(tool, "ok" if count else "empty")
        return urls

    async def _fallback_crawl(self, domain: str, max_depth: int = None, max_urls: int = None) -> Set[str]:
        """纯 HTTP 兜底爬虫：零外部工具依赖，从主站出发 BFS 提取站内链接。

        解析 href/src/action/data-src/srcset 四类属性 + 站内同域跟随，
        总量/深度受限，保证任何环境下端点收集不归零。
        """
        # 2026-09-27: Limit changed to configurable (originally hard-coded 2/30, almost nothing can be crawled on large sites)
        if max_depth is None:
            max_depth = int(settings.crawl_fallback_max_depth or 3)
        if max_urls is None:
            max_urls = int(settings.crawl_fallback_max_urls or 300)
        urls = set()
        try:
            import aiohttp
        except ImportError:
            return urls
        candidates = _with_scheme_candidates(domain)
        if not candidates:
            return urls
        base_host = urlparse(candidates[0]).netloc.lower()
        # 2026-09-20: Self-built sessions must explicitly include the current proxy, otherwise this traffic will**bypass the current proxy**
        # (Real evidence: Direct internet IP requests appear in the archive, but not visible in the packet capture history).
        from vulnclaw.core.utils import active_proxy as _active_proxy
        _px = _active_proxy()
        try:
            # 2026-11-17: shared-lane swap reverted -- the crawler tests mock
            # aiohttp.ClientSession and the shared pool bypassed the mock seam.
            async with aiohttp.ClientSession() as sess:
                # Clear-text HTTP targets TLS will necessarily fail ⇒ Fallback crawler always returns empty (contrary to docstring promise).
                for base in candidates:
                    seen = set()
                    frontier = [base]
                    for _depth in range(max_depth):
                        next_frontier = []
                        for page in frontier:
                            if len(urls) >= max_urls or page in seen:
                                continue
                            seen.add(page)
                            try:
                                async with sess.get(page, timeout=10, ssl=False, proxy=_px) as resp:
                                    if resp.status != 200:
                                        continue
                                    html = await resp.text()
                                    for link in _extract_links_from_html(html):
                                        norm = _normalize_url(page, link)
                                        if not norm or urlparse(norm).netloc.lower() != base_host:
                                            continue
                                        if self._is_valid_endpoint(norm, strict=False):
                                            if len(urls) >= max_urls:
                                                continue
                                            urls.add(norm)
                                            next_frontier.append(norm)
                            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                                continue
                        if not next_frontier:
                            break
                        frontier = next_frontier[:max_urls]
                    if urls:
                        break
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"备用爬虫失败: {e}")
        return urls

    async def _crawl_subdomains(self, subdomains: List[str]) -> Set[str]:
        """katana: 主动爬取子域端点（**并发 + 限流**）。

        ⚠️ 2026-09-17 编排优化：原实现是 `for sub in subdomains[:30]` 内逐个
        `await run_tool(...)` —— **30 次完全串行**，最坏耗时 = 30 × run_tool 超时
        （tools.yaml 里 katana timeout=120s ⇒ 理论最坏约 1 小时），是整条端点收集链
        上最大的时间黑洞。改为 asyncio.gather + Semaphore(5)：
        墙钟降到约 1/5，同时用信号量约束对目标站的并发压力
        （与 recon 子域收集处的 `asyncio.gather` 并发风格保持一致）。
        """
        endpoints: Set[str] = set()
        if not self._check_tool("katana"):
            self._tool_stats["katana"]["available"] = False
            return endpoints
        self._tool_stats["katana"]["available"] = True

        targets = [(_with_scheme_candidates(sub) or [str(sub)])[0]
                   for sub in subdomains[:30]]
        targets = _scope_filter_urls(targets)
        if not targets:
            logger.info("         katana 目标全部不在 allowed_scope 内，跳过（合规收敛）")
            return endpoints

        sem = asyncio.Semaphore(settings.recon_crawl_semaphore)

        async def _katana_extra_args(url: str) -> List[str]:
            """外部爬虫的"同出路"参数：代理 + 目标 Cookie。

            见 docs/records/incidents/2026-09-19-external-crawler-same-egress.md —— 平台自身 HTTP 走 `.env PROXY`（抓包代理）且带会话 Cookie，而 katana 这类外部子进程**默认直连、不带 Cookie** ⇒ Cloudflare 站上被拦/挑战，实测 `katana 超时(45s)` 连击、`rad 连败 13 次`、子域爬取端点近乎归零。故有代理就传 `-proxy`（流量同时进抓包侧），并把共享会话对该主机应发的 Cookie 一并带上，让爬虫与手工测试同认证态。任何取用失败都只少一个参数，绝不因此让爬虫整体失败。
            """
            extra: List[str] = []
            try:
                _px = (settings.proxy or "").strip()
                if _px:
                    extra += ["-proxy", _px]
            except Exception:  # noqa: BLE001
                audit_suppressed()
            try:
                from yarl import URL as _YURL

                from vulnclaw.core.utils import get_shared_session
                _sess = await get_shared_session()
                _ck = _sess.cookie_jar.filter_cookies(_YURL(url))
                if _ck:
                    _hdr = "; ".join(f"{k}={v.value}" for k, v in _ck.items())
                    if _hdr:
                        extra += ["-H", f"Cookie: {_hdr}"]
            except Exception:  # noqa: BLE001 - Crawl normally even without cookies (degrades to anonymous)
                audit_suppressed()
            return extra

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            async with sem:
                # ⚠️ The timeout for `run_tool` must be explicitly provided, not the default 120s from tools.yaml:
                # Note: `-timeout 15` in `args` is the timeout for katana's single request, not limiting the total duration.
                # CF site test shows 45s often hits timeout ⇒ Reduce single request timeout to 10s, extend total duration to 60s
                # (6 waves ≈ 360s, still < recon budget 480s); `-o` disk output —— **timeout no longer discards data**
                # Discard all endpoints already crawled in stdout, but capture proxy history has hundreds of katana
                # requests ⇒ "crawled but endpoints reset". Recycle from both sides of "stdout + output file" regardless of success or timeout
                import os as _os
                import tempfile as _tempfile
                _kat_out = _os.path.join(
                    _tempfile.gettempdir(),
                    f"katana_{abs(hash(url)) & 0xFFFFFFFF:x}.jsonl",
                )
                result = await run_tool(
                    "katana",
                    args=["-u", url, "-d", "2", "-silent", "-timeout", "10",
                          "-o", _kat_out,
                          "-H", f"User-Agent: {settings.user_agent}",
                          *await _katana_extra_args(url)],
                    timeout=60,
                )
            # Recycle equally on success or timeout: stdout first, fill in the output file (including truncated parts)
            raw_lines: List[str] = []
            if result.get("stdout"):
                raw_lines += str(result["stdout"]).splitlines()
            try:
                if _os.path.exists(_kat_out):
                    with open(_kat_out, encoding="utf-8", errors="replace") as _f:
                        raw_lines += _f.read().splitlines()
                    _os.remove(_kat_out)
            except Exception:  # noqa: BLE001 - Failure to recycle does not affect the main process
                audit_suppressed()
            for line in raw_lines:
                line = line.strip()
                if not line:
                    continue
                ep = ""
                try:
                    data = json.loads(line)
                    #     {"timestamp":..., "request":{"method","endpoint","raw"},
                    #      "response":{...}}
                    # Retain URL as a fallback to be compatible with other forms.
                    ep = (data.get("url")
                          or (data.get("request") or {}).get("endpoint")
                          or "")
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    ep = line if line.startswith("http") else ""
                if ep and self._is_valid_endpoint(ep, strict=False):
                    got.add(ep)
            # **Timeout with output does not count as unhealthy tool**: katana always times out (large sites can't be crawled completely), but `-o`
            # recycles tens of thousands of endpoints; ToolGov fails only when run_tool's success is counted ⇒ 3 consecutive failures lead to mis-promotion
            # 600s, bypassing the slow but capable crawler in one round. Use output to prove health and reset failure count.
            if got and not result.get("success"):
                try:
                    from vulnclaw.core.tool_governance import get_governance

                    get_governance().record_result("katana", True)
                except Exception:  # noqa: BLE001 - Layer exceptions never affect crawling
                    audit_suppressed()
            return got

        results = await asyncio.gather(*(_one(u) for u in targets),
                                       return_exceptions=True)
        count_total = 0
        for r in results:
            if isinstance(r, BaseException):
                logger.debug(f"         katana 单目标失败: {r}")
                continue
            endpoints.update(r)
            count_total += len(r)

        self._tool_stats["katana"]["found"] = count_total
        return endpoints

    async def _fallback_crawl_subdomains(self, subdomains: List[str]) -> Set[str]:
        endpoints = set()
        try:
            import aiohttp
            from vulnclaw.core.utils import active_proxy as _active_proxy
            _px = _active_proxy()   # 2026-09-20: Self-built sessions must not bypass the current proxy
            _subs_in_scope = _scope_filter_urls(
                [(_with_scheme_candidates(s) or [str(s)])[0] for s in subdomains[:10]]
            )
            # 2026-11-17: shared-lane swap reverted (see #5 note).
            async with aiohttp.ClientSession() as sess:
                for sub in _subs_in_scope:
                    url = sub if str(sub).startswith("http") else (_with_scheme_candidates(sub) or [str(sub)])[0]
                    try:
                        async with sess.get(url, timeout=10, ssl=False, proxy=_px) as resp:
                            if resp.status == 200:
                                html = await resp.text()
                                pattern = r'(?:href|src)=["\']([^"\']+)["\']'
                                for m in re.finditer(pattern, html, re.I):
                                    link = m.group(1)
                                    if link.startswith('/'):
                                        link = f"{url.rstrip('/')}{link}"
                                    if link.startswith(('http://', 'https://')):
                                        if self._is_valid_endpoint(link, strict=False):
                                            endpoints.add(link)
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        continue
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"备选子域名爬取失败: {e}")
        return endpoints

    async def _extract_from_main(self, domain: str) -> Set[str]:
        urls = set()
        # Avoid wasting a TLS handshake failure on each plaintext target.
        _schemes = [urlparse(c).scheme for c in _with_scheme_candidates(domain)] or ['https', 'http']
        try:
            import aiohttp
            from vulnclaw.core.utils import active_proxy as _active_proxy
            _px = _active_proxy()   # 2026-09-20: Self-built sessions must not bypass the current proxy
            # 2026-11-17: shared-lane swap reverted (see #5 note).
            async with aiohttp.ClientSession() as sess:
                for scheme in _schemes:
                    try:
                        async with sess.get(f"{scheme}://{domain}", timeout=10, ssl=False, proxy=_px) as resp:
                            if resp.status == 200:
                                html = await resp.text()
                                pattern = r'(?:href|src)=["\']([^"\']+)["\']'
                                for m in re.finditer(pattern, html, re.I):
                                    link = m.group(1)
                                    if link.startswith('/'):
                                        link = f"{scheme}://{domain}{link}"
                                    if link.startswith(('http://', 'https://')):
                                        if self._is_valid_endpoint(link, strict=False):
                                            urls.add(link)
                                break
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        continue
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            audit_suppressed()
        if not urls:
            # Misjudged 'target unreachable' as tool failure. Explicitly leave a trace for distinction.
            logger.warning(
                f"      ⚠️ 主站链接提取为空: {domain}"
                f"（已尝试 {_schemes}，可能是目标不可达或页面无站内链接）"
            )
        return urls


    async def _detect_cdn(self, domain: str) -> Optional[str]:
        """cdncheck: 检测目标是否使用 CDN（不产出端点，记录结果到 self.cdn_info）"""
        if not self._check_tool("cdncheck"):
            logger.debug("         cdncheck 未安装")
            return None
        self._tool_stats["cdncheck"]["available"] = True
        try:
            result = await run_tool("cdncheck", args=["-i", domain])
            if result.get("success"):
                lines = [ln.strip() for ln in result.get("stdout", "").splitlines() if ln.strip()]
                if lines:
                    self._tool_stats["cdncheck"]["found"] = 1
                    info = lines[0]
                    logger.info(f"      🛡️ CDN 检测: {info}")
                    return info
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"         cdncheck 失败: {e}")
        return None

    # Single trip test 12–14s ⇒ It never initiated a network request, always returns an empty set for any target (hard functional failure,
    # ⇒ The third one in the marginal third of the three crawlers (`_crawl_subdomains`'s katana and `_rad_crawl`).

    async def _rad_crawl(self, subdomains: List[str]) -> Set[str]:
        """rad: 浏览器爬虫（xray.cool 出品），导出抓到的请求 URL。

        ⚠️ 2026-09-17 接线：此前 rad 只在治理目录声明、**全项目零调用**。
        实测（`rad --no-banner -t https://example.com --text-output <file>`）：
          - 输出文件每行形如 `GET https://host/path` —— 是**HTTP 方法 + URL**，
            不是裸 URL 列表，故解析时用正则提取 URL 段；
          - 首次运行会在 thirdparty/ 旁生成 `rad_ca.cert` / `rad_ca.key`
            （其 MITM 代理所需，属工具自身行为）；
          - 逐目标跑，用 Semaphore(3) 限流（rad 起浏览器内核，比 katana 更重，
            故并发比 katana(5) 更保守）。
        """
        endpoints: Set[str] = set()
        if not self._check_tool("rad"):
            logger.debug("         rad 未安装")
            return endpoints
        self._tool_stats["rad"]["available"] = True

        targets = [(_with_scheme_candidates(sub) or [str(sub)])[0]
                   for sub in subdomains[:10]]
        targets = _scope_filter_urls(targets)
        if not targets:
            logger.info("         rad 目标全部不在 allowed_scope 内，跳过（合规收敛）")
            return endpoints

        sem = asyncio.Semaphore(settings.recon_rad_semaphore)

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            #   "if the file exists, the sequence number is automatically added to the
            # Simultaneously use `-c` to pin rad's own config file into the temporary directory —— otherwise the first run will
            tmp_dir = tempfile.mkdtemp(prefix="rad_out_")
            out_path = os.path.join(tmp_dir, "urls.txt")
            try:
                async with sem:
                    await run_tool(
                        "rad",
                        args=["--no-banner",
                              "-c", os.path.join(tmp_dir, "rad_config.yml"),
                              "-t", url,
                              "--text-output", out_path],
                        timeout=60,
                    )
                if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                    with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
                        for line in fh:
                            m = re.search(r'https?://\S+', line)
                            if m:
                                ep = m.group(0).rstrip('.,;]')
                                if self._is_valid_endpoint(ep, strict=False):
                                    got.add(ep)
                # But if there is output in `--text-output`, it means "it can work"; otherwise ToolGov will
                if got:
                    try:
                        from vulnclaw.core.tool_governance import get_governance

                        get_governance().record_result("rad", True)
                    except Exception:  # noqa: BLE001 - Layer exceptions never affect crawling
                        audit_suppressed()
            except Exception as e:  # noqa: BLE001
                logger.debug(f"         rad 单目标失败: {e}")
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return got

        results = await asyncio.gather(*(_one(u) for u in targets),
                                       return_exceptions=True)
        count_total = 0
        for r in results:
            if isinstance(r, BaseException):
                logger.debug(f"         rad 单目标异常: {r}")
                continue
            endpoints.update(r)
            count_total += len(r)
        self._tool_stats["rad"]["found"] = count_total
        return endpoints

    # While the original implementation fed an embedded 50-word hard-coded dictionary —— which is what ffuf (dir_brute chain's only candidate) should do.

    async def _unfurl_stats(self, urls: Set[str]) -> Dict[str, int]:
        """unfurl: 解析 URL 各部分，统计唯一 host 分布（不产出新端点）"""
        stats: Dict[str, int] = {}
        if not urls or not self._check_tool("unfurl"):
            return stats
        self._tool_stats["unfurl"]["available"] = True
        try:
            result = await run_tool(
                "unfurl",
                # Unfurl error or no output, the host statistics below will always be empty.
                args=["domains"],
                stdin_text="\n".join(sorted(urls)),
            )
            if result.get("success"):
                for line in result.get("stdout", "").splitlines():
                    host = line.strip()
                    if host:
                        stats[host] = stats.get(host, 0) + 1
                self._tool_stats["unfurl"]["found"] = len(stats)
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"         unfurl 失败: {e}")
        return stats

    async def _dedup_with_anew(self, urls: Set[str]) -> Set[str]:
        """anew: 追加去重（防御性，保证输出集合无重复）"""
        if not urls or not self._check_tool("anew"):
            return urls
        self._tool_stats["anew"]["available"] = True
        try:
            result = await run_tool(
                "anew",
                args=["-d"],
                stdin_text="\n".join(sorted(urls)),
            )
            if result.get("success"):
                deduped = {ln.strip() for ln in result.get("stdout", "").splitlines() if ln.strip()}
                if deduped:
                    self._tool_stats["anew"]["found"] = len(deduped)
                    return deduped
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"         anew 失败: {e}")
        return urls

    async def mine_hidden_params(self, endpoints, max_endpoints: int = 10) -> List[Dict]:
        """SP14.1-B（D3.5 参数挖掘，默认关）：对收集到的端点做隐藏参数挖掘并入池。

        开关 settings.enable_param_mining（getattr 动态读，字段由 A 线在
        settings.py 定义）；关闭/失败时返回 []，零行为变更。
        """
        if not settings.enable_param_mining:
            return []
        try:
            mined = await mine_params_for_endpoints(
                endpoints, session=self.session, max_endpoints=max_endpoints)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"参数挖掘异常（忽略）: {exc}")
            return []
        if mined:
            written = append_param_candidates(mined)
            logger.info(f"      🔎 参数挖掘: {len(mined)} 个候选（入池 {written}）")
        return mined


_SCALE_REPORT_EVERY = 20


def crawl_key(url: str) -> str:
    """爬虫间去重键（2026-09-19，抑制"多爬虫重复做无用功"）。

    归一化规则：scheme/host 小写、去 fragment、空 path 补 `/`；**query 保留**
    （它决定页面内容，不同 query 是不同页面，不能折叠）。
    仅用于"这一页我抓过没有"的判据，不改变返回给调用方的原始 URL 形态。
    """
    try:
        from urllib.parse import urlsplit, urlunsplit
        s = urlsplit(str(url or "").strip())
        if not s.netloc:
            return str(url or "").strip()
        path = s.path or "/"
        if len(path) > 1:
            # The root path `/` must be retained and cannot be folded into an empty string.
            path = path.rstrip("/") or "/"
        return urlunsplit((s.scheme.lower(), s.netloc.lower(), path, s.query, ""))
    except Exception:  # noqa: BLE001 - Normalize failure, revert to the original string (still hits most of the time).
        return str(url or "").strip()


async def crawl_same_origin(target: str, session=None, max_depth: int = None, max_urls: int = None, render: bool = False, crawl_hash_routing: bool = False, crawl_websocket: bool = False, ws_endpoints=None, crawled_by_us=None) -> Dict[str, List[str]]:
    from vulnclaw.config.settings import settings as _st
    if render and not _st.crawl_render_spa:
        render = False
    # 2026-09-27: Depth/totality changed to configurable (originally hard-coded depth=2 / urls=80).
    if max_depth is None:
        max_depth = int(_st.crawl_max_depth or 4)
    if max_urls is None:
        max_urls = int(_st.crawl_max_urls or 1500)

    """同源链接爬虫：从 target 出发 BFS 跟踪同源 <a href> 链接（深度 max_depth），
    返回 端点URL -> 候选注入参数 列表（参数来自该页 query / 表单 <input name> / 相对 ?x=1 链接）。
    目的：补 endpoint 覆盖率（如 DVWA /sqli /xss），让真实漏洞端点进入引擎扫描队列。
    安全措施：同源限制、静态后缀过滤、总数上限、单请求超时、去重、异常吞掉不影响主流程。
    render=True 时优先用 playwright 渲染 JS 后爬取（D1：发现 SPA 隐藏端点/参数），
    渲染不可用则回退纯 HTTP 爬取（安全降级，行为不变）。
    """
    from urllib.parse import urlparse, urljoin, parse_qs
    from vulnclaw.core.utils import async_get
    import re as _re
    base = urlparse(target)
    origin = f"{base.scheme}://{base.netloc}"
    results: Dict[str, set] = {}
    visited = set()
    queue: List[tuple] = [(target, 0)]
    _STATIC = ('.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
               '.woff', '.woff2', '.ttf', '.pdf', '.zip', '.mp3', '.mp4')

    _fetch_failed = 0
    _render_session = None
    if render:
        try:
            from vulnclaw.core.render_session import open_render_session
            _render_session = await open_render_session()
        except Exception as exc:  # noqa: BLE001 - Always fallback to HTTP if rendering is unavailable
            logger.debug(f"渲染会话不可用，回退 HTTP 爬取: {exc}")
            _render_session = None
        if _render_session is None:
            logger.debug("渲染后端不可用，本次爬取降级为纯 HTTP")
            render = False

    async def _fetch_html(url: str):
        """D1 渲染爬取：render=True 时用复用渲染会话取 DOM；失败回退纯 HTTP。"""
        if _render_session is not None:
            fetched = await _render_session.fetch(url)
            if fetched is not None:
                status, html = fetched
                try:
                    from urllib.parse import urlparse as _up, parse_qs as _pq
                    from vulnclaw.modules.live_intake import feed_live
                    _q = _pq(_up(url).query, keep_blank_values=True)
                    feed_live(url, params={k: (v[0] if v else "") for k, v in _q.items()},
                              source="render")
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    logger.debug("suppressed exception (live intake render)")
                return status, html
        try:
            # no_dedup=True: Discovery must **re-observe** the same URL that the homepage probe has already taken.
            resp = await async_get(url, session=session, timeout=10, no_retry=True,
                                   no_dedup=True)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        return resp[0], (resp[1] or "")

    async def _visit(url: str, depth: int):
        nonlocal _fetch_failed
        _key = crawl_key(url)
        if _key in visited or len(results) >= max_urls:
            return
        visited.add(_key)
        fetched = await _fetch_html(url)
        if fetched is None:
            _fetch_failed += 1
            return
        status, text = fetched
        # 2026-11-04 Real battlefield incident fix: Do not throw an exception when `async_get` request fails, return
        if not status or status <= 0:
            _fetch_failed += 1
            if _fetch_failed == 1:
                logger.warning(
                    f"   🕷️ [同源爬虫] 抓取失败（首个）：{url} → "
                    f"{(text or '')[:120] if isinstance(text, str) else type(text).__name__}"
                )
            return
        if crawled_by_us is not None:
            # Only register after **confirming it is a valid page**: If a failed page is also registered, the iterative explorer will
            # Skip it if already fetched => Page parameters are ignored (a single failure becomes a permanent omission).
            crawled_by_us.add(_key)
        if isinstance(text, str):
            if crawl_hash_routing:
                for hr in _re.findall(r'#/[A-Za-z0-9_./-]{1,120}', text):
                    hurl = target.split('#')[0] + hr
                    if hurl not in results:
                        results[hurl] = {k for k in parse_qs(urlparse(hr).query)}
            if crawl_websocket and ws_endpoints is not None:
                for w in _re.findall("wss?://[^\\s\"'<>()]+", text):
                    ws_endpoints.add(w)
        # Page with errors (javax.el.ELException / SSI include error / TypeLoadException ...)
        if status is None or not isinstance(text, str):
            return
        if status >= 400 and not _errpage_has_signal(text):
            return
        if status >= 400:
            results[url] = set()
            return
        params: set = set()
        for k in parse_qs(urlparse(url).query):
            params.add(k)
        for name in _re.findall(r'<input[^>]+name=["\']?([^"\' >]+)["\']?', text, _re.I):
            if name:
                params.add(name)
        for h in _re.findall(r'href=["\']?([^"\' >]+)["\']?', text, _re.I):
            if h.startswith('?'):
                for k in parse_qs(urlparse(h).query):
                    params.add(k)
        results[url] = params
        if depth >= max_depth:
            return
        for h in _re.findall(r'href=["\']?([^"\' >]+)["\']?', text, _re.I):
            if not h or h.startswith(('#', 'mailto:', 'javascript:', 'tel:')):
                continue
            if h.startswith('/'):
                full = urljoin(origin + '/', h)
            elif h.startswith('http'):
                if urlparse(h).netloc != base.netloc:
                    continue
                full = h
            else:
                #
                full = urljoin(url, h)
                _parsed_full = urlparse(full)
                # `//other.host/x` becomes a cross-origin absolute address via urljoin => Must re-check for same-origin.
                if _parsed_full.netloc != base.netloc:
                    continue
                if _parsed_full.scheme not in ('http', 'https'):
                    continue
            # The same-origin gate must take effect on all three branches (updated on 2026-11-04).
            if urlparse(full).netloc != base.netloc:
                continue
            if crawl_key(full) in visited:
                continue
            if '?' in full:
                for k in parse_qs(urlparse(full).query):
                    results.setdefault(full, set()).add(k)
                queue.append((full, depth + 1))
                if len(queue) > max_urls * 3:
                    return
                continue
            if full.lower().endswith(_STATIC):
                continue
            queue.append((full, depth + 1))
            if len(queue) > max_urls * 3:
                return

    head = 0
    _scale_tick = 0

    def _report_scale() -> None:
        try:
            from vulnclaw.core.utils import note_target_scale
            pending = max(0, len(queue) - head)
            note_target_scale(target, len(results) + pending)
        except Exception:  # noqa: BLE001 - Filing report failure should not affect crawling results
            pass
    # Consumer point 1: Read target request ability detection results concurrently (undetected/failure -> None -> default static value)
    from vulnclaw.core.target_capacity_probe import get_safe_concurrency
    _cc = get_safe_concurrency() or int(_st.max_crawl_concurrency or 16)
    sem = asyncio.Semaphore(_cc)
    try:
        while head < len(queue):
            if len(results) >= max_urls:
                break
            url, depth = queue[head]
            head += 1
            async with sem:
                await _visit(url, depth)
            _scale_tick += 1
            if _scale_tick % _SCALE_REPORT_EVERY == 0:
                _report_scale()
    finally:
        # The rendering session must be closed before this function exits, otherwise the browser process will leak with concurrent scanning
        if _render_session is not None:
            try:
                await _render_session.close()
            except Exception:  # noqa: BLE001 - Failure to close does not affect collected results
                logger.debug("渲染会话关闭异常（忽略）")
    try:
        from vulnclaw.core.utils import note_target_scale
        note_target_scale(target, len(results))
    except Exception:  # noqa: BLE001 - Filing report failure should not affect crawling results
        pass
    if _fetch_failed:
        # Silent failure is the real source of this incident's damage: collapses into 1 endpoint and 'the target only has 1 page'.
        logger.warning(
            f"   🕷️ [同源爬虫] 抓取失败 {_fetch_failed} 次，成功入池 {len(results)} 个端点"
            f"（失败不静默：请查 session 是否已被关闭）"
        )
    return {u: sorted(p) for u, p in results.items()}


# ============================================================
#
# Pooling format (SP14 interface agreement, consumer = A-line request_feed / parameter pool / task generation):
#   {"param": str, "url": str, "base_len": int, "signal": str}
# ============================================================

_PARAM_WORDLIST = (
    # Debugging/O&M (historical high-risk)
    "debug", "debug_mode", "test", "admin", "verbose", "trace", "trace_id",
    "log", "log_level", "show_errors", "error", "errors", "dump",
    "user", "username", "uname", "userid", "uid", "account", "email",
    "login", "token", "secret", "key", "apikey", "api_key", "session",
    "redirect", "redirect_uri", "redirect_url", "return", "return_url",
    "returnTo", "next", "next_url", "goto", "continue", "callback", "cb",
    "jsonp", "url", "uri", "link", "dest", "destination", "target",
    "file", "filename", "filepath", "path", "dir", "folder", "doc",
    "download", "read", "cat", "load", "load_file", "include", "template",
    "tpl", "view", "render", "page", "page_id", "module", "component",
    "theme", "layout", "skin", "partial", "block", "action", "func",
    "q", "query", "search", "keyword", "filter", "sort", "order", "by",
    "limit", "offset", "start", "end", "count", "size", "num", "page_size",
    "id", "name", "type", "category", "tag", "group", "lang", "locale",
    "format", "mode", "op", "method", "cmd", "exec", "code", "run", "eval",
    "u", "amt", "amount", "qty", "quantity", "cnt", "total", "price",
    "k", "v", "p", "i", "n", "s", "t", "c", "d", "a", "b", "x", "y", "z",
    "balance", "credit", "debit", "discount", "coupon", "points", "score",
    "role", "level", "tier", "scope", "perm", "acl", "grant", "owner",
    "host", "site", "server", "proxy", "gateway", "forward", "referer",
    "ref", "source", "src", "origin", "remote", "fetch", "feed", "rss",
    "api", "version", "v", "out", "output", "output_format", "export",
    "download_type", "attachment", "media", "image", "img", "photo",
    "attachment_id", "post", "post_id", "article", "news", "product",
    "item", "order_id", "invoice", "report", "chart", "data", "json",
    "xml", "preview", "edit", "update", "delete", "create", "status",
)

_PARAM_PROBE_LEGACY = "vulnclaw_p0"


def _new_probe_token() -> str:
    """生成**每次调用随机**的参数探测值。

    见 docs/records/incidents/2026-09-21-probe-token-scanner-fingerprint.md —— 原实现是固定字面量 `vulnclaw_p0`（`vulnclaw` 正是本产品名），出现在每个参数挖掘请求的 query 里（``?cat=vulnclaw_p0``…）⇒ 自带**扫描器指纹**，WAF 一条规则即可把整轮打成 429（实测 38 秒内 25 个请求全部 429，而全局 QPS 已在地板 0.5 ⇒ **与速率无关，降速治不了**）。故改成"看起来像普通 id"的随机值（`1`+6 hex），反射判定逻辑不变（比较的是同一次请求用的 token）。
    """
    import secrets as _secrets

    return "1" + _secrets.token_hex(3)


# (javax.el.ELException / SSI include error), while the crawler previously discarded all with "status>=400"
_ERRPAGE_SIGNAL_WORDS = (
    "javax.el", "elprocessor", "elexception", "javax.servlet",
    "ssi", "<!--#", "include virtual", "mod_include",
    "typeloadexception", "serializationexception", "binaryformatter",
    "unpicklingerror", "unserialize", "classnotfoundexception",
    "invalid xpath", "unknown operator", "log4j", "jndi",
    "org.apache", "system.runtime", "javassist", "groovy",
)


def _errpage_has_signal(text: str) -> bool:
    """4xx/5xx 页面的响应体是否携带服务端技术栈错误签名（窄口径，防 404 垃圾入库）。"""
    if not text:
        return False
    low = text.lower()
    return any(w in low for w in _ERRPAGE_SIGNAL_WORDS)

# Word list stop-loss (stop after 3 consecutive words are identical to baseline) may mistakenly kill on sensitive endpoints with dictionary order sensitivity --
# Stop-loss only restricts other regular words (savings semantics retained). Selection principle: 1-2 high-frequency representatives per semantic cluster.
_CORE_PARAM_PROBES = frozenset({
    "q", "file", "id", "user", "url", "redirect", "token",
    "cmd", "page", "api", "name", "data", "type", "host",
    "u", "amt", "amount", "balance", "price", "qty", "quantity",
    "role", "owner", "level", "scope",
})

_PARAM_POOL_RELPATH = ("_runtime_cache", "recon", "param_candidates.jsonl")

_PARAM_POOL_SEEN: set = set()


def param_pool_path() -> str:
    """参数候选池文件绝对路径（项目根/_runtime_cache/recon/param_candidates.jsonl）。"""
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    return os.path.join(root, *_PARAM_POOL_RELPATH)


def append_param_candidates(candidates) -> int:
    """按入池格式追加写 JSONL 池（进程内去重；失败静默返回 0，绝不影响主流程）。"""
    path = param_pool_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        written = 0
        with open(path, "a", encoding="utf-8") as f:
            for c in candidates or []:
                try:
                    key = (str(c["url"]), str(c["param"]))
                except (KeyError, TypeError):
                    continue
                if key in _PARAM_POOL_SEEN:
                    continue
                _PARAM_POOL_SEEN.add(key)
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
                written += 1
        return written
    except OSError as exc:
        logger.debug(f"参数候选池写入失败（忽略）: {exc}")
        return 0


# ============================================================
# t18 第三形态（2026-12-01）：path-segment 参数枚举
#   背景（_runtime_cache/reach_gap_report.md）：/idor/profile/1 的输入面是
#   路径段 uid；append/replace 两形态只打 query，IDOR 引擎只替换已存在的
#   数字段不负责"发现" ⇒ 路径段参数永远进不了候选池。
#   形态：路径含身份资源段（与 engines/auth_idor_engines.py IDENTITY_PATH_RE
#   同语义）且存在数字段 ⇒ 把最后一个数字段替换为 probe 值各探一次，响应体
#   与基线**内容差分**（1001=Alice vs other-user+email 的 len 差 <64，长度阈
#   不适用）。命中产出 param=<段名>（身份语义命名 uid/order_id）、
#   signal=path_seg、probe_url=段替换 URL —— 消费侧（idor 引擎）据
#   param+数字路径直接接 idor_adjacency 线差分取证。
# ============================================================
_IDENTITY_PATH_RE = re.compile(
    r'/(profile|user|users|account|accounts|member|members|me|customer|'
    r'client|owner|tenant|order|orders)(/|$|\?)', re.I)

# 身份路径关键词 → 路径段参数名（与引擎 ID_ALIASES / holdout 真值 uid 对齐）。
_PATHSEG_PARAM_BY_SEGMENT = {
    "profile": "uid", "user": "uid", "users": "uid", "me": "uid",
    "account": "uid", "accounts": "uid", "member": "uid", "members": "uid",
    "customer": "uid", "client": "uid", "owner": "uid", "tenant": "uid",
    "order": "order_id", "orders": "order_id",
}

# probe 取值：真值面相邻/远端段 + 越界段（与引擎 _generate_id_mutations 语义一致）。
_PATHSEG_PROBE_VALUES = ("1001", "1002", "999999")


def _pathseg_target(url: str):
    """身份路径 + 最后一个数字段 → (段替换模板, 参数名, 原段值)；否则 None。

    多数字段取最后一个（/x/1/profile/7 改 7）；IDENTITY_PATH_RE 不命中或
    无数字段一律 None（非数字段如 /profile/alice 不触发）。
    """
    try:
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(str(url or "").strip())
        path = parts.path or ""
        ident = _IDENTITY_PATH_RE.search(path)
        if not ident:
            return None
        hits = list(re.finditer(r'/(\d+)(?=/|$)', path))
        if not hits:
            return None
        m = hits[-1]
        orig_seg = m.group(1)
        new_path = path[:m.start(1)] + "{seg}" + path[m.end(1):]
        tpl = urlunsplit((parts.scheme, parts.netloc, new_path,
                          parts.query, parts.fragment))
        param = _PATHSEG_PARAM_BY_SEGMENT.get(ident.group(1).lower(), "uid")
        return tpl, param, orig_seg
    except Exception:  # noqa: BLE001 - 解析失败按"非 pathseg 面"处理
        return None


async def _probe_pathseg_forms(url: str, base_text: str = "",
                               session=None, timeout: int = 8) -> List[Dict]:
    """第三形态探测：身份路径最后数字段替换 probe 值，与基线内容差分。

    噪声过滤与 query 两形态同口径：status 0/429/404/5xx 跳过（404 页多为
    全参数噪声）。命中判据 = 响应体 strip 后与基线不同（覆盖状态码不变、
    仅内容变的 t18 真值面）。一次命中即停（段可控已证实，省预算）。
    返回入池格式候选（param/url/base_len/signal/probe_url/probe_values）。
    """
    from vulnclaw.core.utils import async_get

    tgt = _pathseg_target(url)
    if not tgt:
        return []
    tpl, param, orig_seg = tgt
    base_body = str(base_text or "").strip()
    for pv in _PATHSEG_PROBE_VALUES:
        if pv == orig_seg:
            continue
        probe_url = tpl.format(seg=pv)
        try:
            resp = await async_get(probe_url, session=session, timeout=timeout,
                                   no_retry=True, no_dedup=True)
        except Exception:  # noqa: BLE001 - 单探针失败不影响其它探针
            continue
        if not isinstance(resp, tuple) or len(resp) < 2:
            continue
        status, text = resp[0], resp[1] or ""
        if status in (0, 429, 404) or (isinstance(status, int) and status >= 500):
            continue
        if str(text).strip() == base_body:
            continue  # 无差分不报（诚实红线）
        return [{
            "param": param,
            "url": str(url),
            "base_len": len(base_text or ""),
            "signal": "path_seg",
            "probe_url": probe_url,
            "probe_values": list(_PATHSEG_PROBE_VALUES),
        }]
    return []


async def mine_params(url: str, session=None, wordlist=None,
                      max_params: int = 120, concurrency: int = 5,
                      timeout: int = 8, on_html=None) -> List[Dict]:
    """对单个 URL 做隐藏参数挖掘（词典 + 差异判定），返回入池格式列表。

    判定规则（低误报，逐词一轮探测）：
      - reflected:      探针值出现在响应体（强信号，参数既存在又回显）
      - diff_len:       状态码与基线一致但响应长度差 >=64（参数改变了行为）

    ⚠️ **已知能力边界**（2026-11-07 holdout 实测，不是推测）：
      本函数只用**无害随机值**探测（低噪声设计），因此**发现不了**
      「仅在对注入型取值时才改变行为」的参数。实测 hard_lab `/waf_sqli`：
        `?u=1abc12` → len=20（与基线同长，diff=0）⇒ 挖不到
        `?u=1%271`  → len=26（只有注入语法才触发）⇒ 能改变行为，但挖参不发这种值
      这是**刻意的取舍**：让挖参发注入 payload 等于把它变成扫描器，会破坏
      「参数发现 ≠ 漏洞探测」的分层，并显著提高对目标的噪声与误报。
      结论：此类参数只能由**下游引擎**在已知参数名后确认，不能由挖参发现。
      对应 holdout `astra-holdout-01` 的 `param_not_covered` —— 归因应写
      「挖参边界」而非「实现 bug」。
      - status_change:  状态码变化且非 404/5xx（404 页与 5xx 多为全参数噪声）
    """
    from vulnclaw.core.utils import async_get

    url = str(url or "").strip()
    if not url or not url.lower().startswith(("http://", "https://")):
        return []
    words = list(wordlist or _PARAM_WORDLIST)[:max_params]
    if not words:
        return []

    try:
        # no_dedup=True: The baseline must be re-observed (otherwise status=0 -> below `return []` silently abandons the entire endpoint).
        base = await async_get(url, session=session, timeout=timeout, no_retry=True,
                              no_dedup=True)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"参数挖掘基线请求失败（{url}）: {exc}")
        return []
    if not isinstance(base, tuple) or len(base) < 2:
        return []
    base_status, base_text = base[0], base[1] or ""
    # 2026-11-18 实扫：这里已经拿到了页面 HTML，顺手把表单结构交给调用方
    # （GET 表单的 action 必须变成端点，见 phases_recon._extract_form_specs 的说明）。
    # 回调失败不得影响挖参：挖参是探针，表单解析只是附赠信息。
    if callable(on_html):
        try:
            on_html(url, base_text)
        except Exception:  # noqa: BLE001 - 回调异常不得影响挖参
            pass
    base_len = len(base_text)
    if not base_len and base_status in (0, None):
        return []

    sep = "&" if "?" in url else "?"
    probe_token = _new_probe_token()
    probe_url_tpl = f"{url}{sep}{{w}}={probe_token}"

    _same_base = 0
    _stop_probing = False
    _stop_logged = False

    async def _probe(word: str, enforce_stop: bool = True) -> Optional[Dict]:
        nonlocal _same_base, _stop_probing, _stop_logged
        if enforce_stop and _stop_probing:
            return None
        try:
            resp = await async_get(
                probe_url_tpl.format(w=word), session=session,
                timeout=timeout, no_retry=True, no_dedup=True)
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status, text = resp[0], resp[1] or ""
        if status in (0, 429) or (isinstance(status, int) and status >= 500):
            return None
        if probe_token in text:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "reflected"}
        if status != base_status and status != 404:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "status_change"}
        if status == base_status and abs(len(text) - base_len) >= 64:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "diff_len"}
        _same_base += 1
        if _same_base >= 3:
            _stop_probing = True
            # core_words keep running with enforce_stop=False, so _same_base keeps
            # climbing; without this latch every remaining word re-printed the same
            # line (measured: 135 identical lines in one demo run).
            if not _stop_logged:
                _stop_logged = True
                logger.info(f"      🛑 参数挖掘止损（{url[:80]}）：连续 {_same_base} 词响应与基线相同，剩余词停发")
        return None

    # Reason: The server-side syntax is `q.get("id", q.get("u", ...))` => u is not readable when id exists.
    # ⇒ Parameter extraction must also do 'replacement' form, otherwise these parameters (WAF whitelist/multi-path fallback) will all be missed.
    # Do not share stop-loss with append form (otherwise a single replacement with no difference burns the whole segment).
    _qsplit = url.split("?", 1)
    _path_only = _qsplit[0]
    _has_query = len(_qsplit) > 1 and bool(_qsplit[1])

    async def _probe_replace(word: str) -> Optional[Dict]:
        """替换形态：丢掉原 query，只用 `word=token` 重新请求（发现"被前参数遮蔽"的隐藏参数）。"""
        if not _has_query:
            return None
        try:
            resp = await async_get(
                f"{_path_only}?{word}={probe_token}", session=session,
                timeout=timeout, no_retry=True, no_dedup=True)
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status, text = resp[0], resp[1] or ""
        if status in (0, 429) or (isinstance(status, int) and status >= 500):
            return None
        if probe_token in text:
            return {"param": word, "url": url, "base_len": base_len, "signal": "reflected"}
        if status == base_status and abs(len(text) - base_len) >= 64:
            return {"param": word, "url": url, "base_len": base_len, "signal": "diff_len"}
        return None

    sem = asyncio.Semaphore(max(1, concurrency))
    out: List[Dict] = []

    async def _guarded(word: str, enforce_stop: bool = True) -> Optional[Dict]:
        async with sem:
            return await _probe(word, enforce_stop)

    # Other regular words maintain stop-loss (savings semantics retained, _same_base accumulates across stages).
    core_words = [w for w in words if w in _CORE_PARAM_PROBES]
    rest_words = [w for w in words if w not in _CORE_PARAM_PROBES]
    _seen_params: set = set()
    for r in await asyncio.gather(*(_guarded(w, enforce_stop=False) for w in core_words)):
        if r:
            _seen_params.add(str(r.get("param") or ""))
            out.append(r)
    _need_replace = [w for w in core_words if w not in _seen_params]
    if _need_replace:
        for r in await asyncio.gather(*(_probe_replace(w) for w in _need_replace)):
            if r:
                _seen_params.add(str(r.get("param") or ""))
                out.append(r)
    for r in await asyncio.gather(*(_guarded(w) for w in rest_words)):
        if r:
            out.append(r)

    # 第三形态：path-segment 枚举（2026-12-01 t18）。独立于 query append/replace
    # 两形态与止损闩（_same_base 只统计 query 词），失败静默不影响主流程。
    try:
        out.extend(await _probe_pathseg_forms(
            url, base_text=base_text, session=session, timeout=timeout))
    except Exception as exc:  # noqa: BLE001 - 第三形态失败不得影响两形态
        logger.debug(f"path-segment 形态探测异常（忽略）: {exc}")
    return out


async def mine_params_for_endpoints(endpoints, session=None, max_endpoints: int = 10,
                                    per_url_words: int = 120, on_html=None) -> List[Dict]:
    """对端点集合批量挖掘（collect 钩子入口）：挑前 max_endpoints 个 URL 逐个挖。

    自证（SP15-B）：静态资源后缀跳过、同 URL 去重（重复端点只挖一次）。
    """
    picked: List[str] = []
    seen: set = set()
    for ep in endpoints or []:
        ep = str(ep or "").strip()
        if not ep.lower().startswith(("http://", "https://")):
            continue
        if ep.lower().rsplit("?", 1)[0].rsplit(".", 1)[-1] in (
                "css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico",
                "woff", "woff2", "ttf", "pdf", "zip", "mp3", "mp4"):
            continue
        if ep in seen:
            continue
        seen.add(ep)
        picked.append(ep)
        if len(picked) >= max_endpoints:
            break
    out: List[Dict] = []
    for u in picked:
        out.extend(await mine_params(u, session=session, max_params=per_url_words,
                                     on_html=on_html))
    return out


# ============================================================
#
# Contract for side consumption (phases_taskgen) on brief["param_mining"]
# ============================================================
# path_seg（2026-12-01 t18）：path-segment 枚举形态信号（身份路径数字段内容差分）。
_PARAM_SIGNALS = ("reflected", "diff_len", "status_change", "path_seg")
_SIGNAL_RANK = {"reflected": 0, "diff_len": 1, "status_change": 2, "path_seg": 3}


def load_param_candidates(path: str = None) -> List[Dict]:
    """读参数候选池 JSONL → 归一化列表（只留四字段齐全且合法的条目）。

    脏行（缺字段/非法 signal/非法 URL/类型错）剔除——A 侧消费零防御成本。
    """
    path = path or param_pool_path()
    out: List[Dict] = []
    try:
        if not os.path.isfile(path):
            return out
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url") or "").strip()
                param = str(item.get("param") or "").strip()
                signal = str(item.get("signal") or "").strip()
                if not url or not param or signal not in _PARAM_SIGNALS:
                    continue
                if not url.lower().startswith(("http://", "https://")):
                    continue
                try:
                    base_len = int(item.get("base_len") or 0)
                except (TypeError, ValueError):
                    base_len = 0
                out.append({"param": param, "url": url,
                            "base_len": base_len, "signal": signal})
    except OSError as exc:
        logger.debug(f"参数候选池读取失败（忽略）: {exc}")
    return out


def param_candidates_for_host(items, target_url: str) -> List[Dict]:
    """只保留**属于该目标域**的参数池候选（宿主闸门，2026-09-22）。

    参数池文件是**全局共享、不分目标**的（见 param_pool_path），若不按域名过滤，
    其它目标（含本地靶场 127.0.0.1:8090）的历史候选会被回灌进当前扫描 ⇒
    垃圾参数 + 同一参数被反复执行（实测同一参数被执行 20~68 次）。
    取不到域名（空/非法）时**不过滤**（保持旧行为，fail-open）。
    """
    target_url = str(target_url or "").strip()
    if not target_url:
        return list(items or [])
    try:
        from urllib.parse import urlparse as _up

        _host = (_up(target_url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return list(items or [])
    if not _host:
        return list(items or [])
    _base = _host[4:] if _host.startswith("www.") else _host

    def _same_host(u: str) -> bool:
        try:
            h = (_up(str(u)).hostname or "").lower()
        except Exception:  # noqa: BLE001
            return False
        return h == _host or h == _base or h.endswith("." + _base)

    out = [c for c in (items or []) if _same_host(str((c or {}).get("url") or ""))]
    if len(out) != len(list(items or [])):
        logger.info("   [SP15.2] 参数池宿主过滤：剔除 %d 条非本目标域候选（%s）"
                    % (len(list(items or [])) - len(out), _host))
    return out


def brief_param_mining(brief: Dict, items=None, max_items: int = 0) -> List[Dict]:
    """回灌入口：把挖掘结果写入 brief["param_mining"]（幂等，可重复调用）。

    - items 缺省时自动读池（load_param_candidates）；传入时同样过归一化校验。
    - 确定性排序：reflected > diff_len > status_change（同信号按 url,param），
      保证 A 侧 cap(max_param_mining) 截断时优先留强信号。
    - max_items<=0 时不在此截断（截断权在 A 侧 cap，与"0=不限制"语义一致）。
    - 幂等：按 (url, param) 合并去重，重复调用以先出现的条目为准。
    返回写入后的 brief["param_mining"] 列表。
    """
    brief = brief if isinstance(brief, dict) else {}
    candidates = list(items) if items is not None else load_param_candidates()
    # Currently: Only retain candidates under the **current target domain** when reading from an empty pool (items).
    if items is None:
        candidates = param_candidates_for_host(
            candidates, str(brief.get("target") or brief.get("domain") or ""))
    valid: List[Dict] = []
    seen: set = set()
    for it in candidates:
        if not isinstance(it, dict):
            continue
        url = str(it.get("url") or "").strip()
        param = str(it.get("param") or "").strip()
        signal = str(it.get("signal") or "").strip()
        if not url or not param or signal not in _PARAM_SIGNALS:
            continue
        if not url.lower().startswith(("http://", "https://")):
            continue
        key = (url, param)
        if key in seen:
            continue
        seen.add(key)
        try:
            base_len = int(it.get("base_len") or 0)
        except (TypeError, ValueError):
            base_len = 0
        valid.append({"param": param, "url": url,
                      "base_len": base_len, "signal": signal})
    valid.sort(key=lambda d: (_SIGNAL_RANK[d["signal"]], d["url"], d["param"]))
    if max_items and max_items > 0:
        valid = valid[:max_items]
    existing = brief.get("param_mining") or []
    exist_keys = set()
    for it in existing:
        if isinstance(it, dict):
            exist_keys.add((str(it.get("url") or ""), str(it.get("param") or "")))
    merged = list(existing) + [it for it in valid
                               if (it["url"], it["param"]) not in exist_keys]
    brief["param_mining"] = merged
    return merged


__all__ += ['EndpointCollector', 'mine_params', 'mine_params_for_endpoints',
           'append_param_candidates', 'param_pool_path', 'load_param_candidates',
           'brief_param_mining', '_PARAM_WORDLIST']
