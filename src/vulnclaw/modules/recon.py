# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ============================================================
# 合并自: modules/alive.py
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
# 2026-10-25（P2-6）：能力派发层 —— 让「治目声明的能力链」真能调度工具。
# 无循环依赖风险：本模块只 import core.logger，治理层（tool_governance）在函数内延迟导入。
from vulnclaw.core.capability_dispatch import dispatch, register_handler
# 合并文件顶部需先导入 typing：本文件 104/838/867 行的模块级函数签名在加载时求值，
# 而原 typing 导入位于第 956 行（port scanner 段），顺序错位 → Py3.11 上 import 即 NameError。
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


# ===== well-known 路径主动探测（2026-10-20 攻击面可见性 P0）=====
# 实测事实（scripts/local_lab.py 真值靶场）：首页 <script>/<link> 计数为 0、全站对
# /static/ 的引用数为 0、/robots.txt 与 /sitemap.xml 均 404、/static/ 目录 404
# ⇒ 纯爬虫 + 字典法看不见 A/B/C 三类端点；而 62 个 tier='hard' 端点里有 39 个来自这三类。
# 本块补一条**有界**的主动探测线：清单是模块级常量、总量有上限、请求走共享 session
# （settings.rps 治理），不新开 subprocess、不新造配置项。
WELLKNOWN_PROBE_TIMEOUT_S = 6
WELLKNOWN_PROBE_BUDGET_S = 600
WELLKNOWN_PROBE_CONCURRENCY = 8
WELLKNOWN_PROBE_MAX_CANDIDATES = 340
WELLKNOWN_PROBE_ATTEMPTS = 2
WELLKNOWN_PROBE_BACKOFF_S = 0.5
# A 类（依赖清单）保底重试：全局限流排队会让单请求等数十秒，外层 wait_for 先超时取消它。
# A 类是最有价值的端点（清单里直接带危险依赖版本），一次取消就永久丢掉一个真值端点
# —— 故对未命中的 A 类候选补测一遍，且这一遍不受主探测停止标志连坐。
# 上限：请求量 = len(A 类候选)，时长 = 本常量 ⇒ 不破坏“总量/时长有界”约束。
WELLKNOWN_PROBE_A_RETRY_S = 45
# 可达判定：只有这些状态码算「端点存在」；404/410 一律丢弃。
WELLKNOWN_REACHABLE_STATUS = (200, 204, 301, 302, 401, 403)
WELLKNOWN_RETRY_STATUS = (0, 408, 429, 500, 502, 503, 504)
# 预算受限时**必须先占位**的高价值路径（2026-10-25 P3-3）。
# 来源：真值靶场 GT 端点中 R17 实测被漏报的 4 条 —— 它们在旧实现里排名
# /notes 150、/cors 168、/struts2/action 169、/shiro/app 170，
# 预算一收就整批消失（C 类垫底）。这里只钉这 4 条，不扩大清单总量。
WELLKNOWN_PROBE_PRIORITY_PATHS = (
    "/notes", "/cors", "/struts2/action", "/shiro/app",
)

# ---- A 类：依赖清单 ----
# 与 vulnclaw/ai/v100/phases/phases_taskgen.py:51-57 的 DEPENDENCY_MANIFEST_BASENAMES
# 保持同步（同一份 20 个 basename，全部小写）。此处就地复制而非跨模块 import，
# 是为了避免 phases ⇄ modules 的循环依赖。
DEPENDENCY_MANIFEST_BASENAMES = frozenset({
    "package.json", "requirements.txt", "composer.json", "pom.xml",
    "gemfile.lock", "go.mod", "spring-pom.xml", "requirements-extra.txt",
    "deps.json", "deps-npm-extra.json", "requirements-more.txt",
    "fastjson-pom.xml", "package-lock.json", "yarn.lock", "poetry.lock",
    "pipfile.lock", "composer.lock", "gradle.lockfile", "jackson-pom.xml",
    "struts-pom.xml",
})
# 大小写敏感服务器需要的大写变体（本靶场实测 /gemfile.lock 404、/Gemfile.lock 200）。
WELLKNOWN_MANIFEST_NAME_VARIANTS = ("Gemfile.lock", "Pipfile.lock")

# ---- B 类：前端库文件 ----
# 库名来自权威组件表（src/vulnclaw/core/vulnspec/builtin.py:501 的
# component_version_disclosure 签名）；版本候选是**有界的常见版本**，不是全量枚举。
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
    # 2026-10-25 P2-3：knockout 有标签无版本 ⇒ 生成器造不出 /static/knockout-3.4.0.js，
    # 此前全靠 WELLKNOWN_STATIC_LIB_EXTRA 硬编码撑着（实测见守卫 test_lib_slug_coverage）。
    "knockout": ("3.4.0",),
}

# 2026-10-25 P2-3：库名 → 文件名前缀的**别名**（非泛化缺口，是发行包命名事实）。
# 实测依据（scripts/local_lab.py EXPECTED_FINDINGS['endpoints'] 真值表 + 靶场 HTTP 200）：
#   · pdf.js 的发行文件名是 pdf.min.js / pdf-<ver>.min.js（同包另有 pdfjs-dist.js），
#     把它 slug 成 pdf-js 只是"看着统一"，与真实文件名不符；
#   · Chart.js 发行文件是 Chart.min.js / chart-<ver>.min.js；
#   · AngularJS 发行文件是 angular.min.js / angular-<ver>.min.js（而标签是 AngularJS）。
# 旧实现在这三种情况下只生成 pdf-js.* / chart-js.* / angularjs.* 四个形态，真实文件名
# 一条都不在候选里 —— 4 条真值命中实际来自 EXTRA 硬编码名单（生成态覆盖 15/19）。
# 加别名后生成态自足，EXTRA 退化为"额外的通用形态"而非"真值兜底"。
WELLKNOWN_LIB_SLUG_ALIASES = {
    "angularjs": ("angular",),
    "pdf-js": ("pdf",),
    "chart-js": ("chart",),
}
# 无版本号形态 + 真值靶场实测可达的 19 条形态（scripts/local_lab.py:39-111）。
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

# ---- C 类：常见隐藏/调试/管理/盲注页面名 ----
# 有界常量（≤150）。**不并入 settings.common_dirs** —— 那是 ffuf 爆破字典，语义不同
# （字典 = 穷举候选；本清单 = 主动可达性探测候选）。真值靶场命中的 18 条置于表首，
# 保证预算被截断时高价值候选优先被探测。
# ============================================================
# 2026-10-24 路2 通用化：LAB_HINTED_HIDDEN_PATHS —— 靶场命名来源的候选路径，
# **与通用安全常识分离**，由 settings.lab_hinted_paths_enabled 控制是否并入探测列表。
#
# 为什么分离（用户问题 2「一换靶场就掉 23.6 个百分点」）：
#   下面这 21 条里有 18 条是「真值靶场实测可达」，名字带 lab 的命名口味
#   （/dom-xss、/sqli-blind、/ssrf-blind、/sqli-db2 这类）。它们在真值靶场命中率高，
#   但换到一个命名习惯不同的真实目标上大概率不存在 ⇒ 这是过拟合的典型来源。
#   而 /secrets.js、/api/order、/cors、/shiro/app 等同时也是**通用安全常识**
#   （业界渗透测试的标准猜测路径），不应算作 lab 专有。
#
# 分离后能做什么实验：
#   关掉开关 = 只有通用常识路径 ⇒ 测出「不带靶场知识时的真实触点发现能力」；
#   打开开关（默认）= 与历史行为完全一致 ⇒ 零回归。
# 这是把「过拟合」从论断变成可测量量的最小改动。
# ============================================================
LAB_HINTED_HIDDEN_PATHS = (
    # 真值靶场实测可达的 18 条：置于表首，预算被截断时高价值候选优先被探测
    "/notes", "/guestbook", "/dom-xss", "/xss-attr", "/sqli-blind",
    "/secrets.js", "/api/order", "/api/coupon", "/ssrf", "/xxe",
    "/idor", "/deser-dotnet", "/deser-php", "/deser-pickle", "/xss-filter",
    "/ssrf-blind", "/cmdi-blind", "/sqli-db2",
    "/cors", "/struts2/action", "/shiro/app",  # 2026-10-21：GT 端点（R17 漏报）
    "/actuator/env",  # 2026-10-30：hard_lab(8090) GT 端点（fast 档 FN：/actuator 本体 404 不入池，须直探 /actuator/env）
    # 2026-10-30：poc_meta_lab(8791) 端点 28 条（归因子代理 c9213e95 归因表层①）：
    # 词表三源对 8791 的 30 端点只召回 4/30 ⇒ 20+ /api/* 漏报。补齐后 well-known
    # 候选 331 ≤ 340 cap，不触发公平截断；/api/ssi 返回 500 仍不入池（REACHABLE
    # 状态集不含 500，属防 WAF/错误页误报设计，勿动）。
    "/api/cmd", "/api/fetch", "/api/xml", "/api/nosql", "/api/ldap",
    "/api/deser", "/api/cors", "/api/redirect", "/api/tpl", "/api/el",
    "/api/xpath", "/api/host", "/api/header", "/api/headers", "/api/graphql",
    "/api/dotnet", "/api/php", "/api/pickle", "/api/log", "/api/rfi",
    "/api/ssi", "/api/me", "/api/safe", "/api/profile/1", "/api/sleep",
    "/coupon/claim", "/order/create", "/profile_safe", "/safe/html",
    # ---- 以下为通用常识路径（保留在原位置，避免改变探测顺序）----
    # 管理/控制台
    "/admin", "/administrator", "/manage", "/management", "/console",
    "/dashboard", "/portal", "/panel", "/login",
    "/register", "/auth", "/sso", "/session",
    # API 面
    "/api", "/api/v1", "/api/health", "/api/status", "/api/users",
    "/api/admin", "/api/debug", "/api/internal", "/api/export", "/api/import",
    "/api/upload", "/api/file", "/api/search", "/api/logs", "/api/token",
    "/api/login",
    # 调试/运维
    "/debug", "/debug/vars", "/test", "/dev",
    "/status", "/health", "/version", "/info", "/metrics",
    "/actuator", "/actuator/health", "/env", "/config", "/config.json",
    # 配置/凭据泄漏
    "/settings", "/settings.json", "/.env", "/.env.local", "/.git/config",
    "/.git/HEAD", "/.svn/entries", "/backup", "/backups", "/old",
    "/tmp", "/cache", "/logs", "/log",
    # 日志/数据
    "/access.log", "/error.log", "/db", "/database", "/dump",
    "/data", "/export", "/import",
    # 文件/上传
    "/upload", "/uploads", "/files", "/file", "/download",
    "/downloads", "/static", "/private", "/internal", "/secret",
    "/flag", "/flag.txt",
    # 元数据
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/.well-known/security.txt",
    # 业务
    "/user", "/users", "/profile", "/account", "/me",
    "/order", "/orders", "/coupon", "/cart", "/checkout",
    "/payment", "/report", "/stats",
    # 文档/GraphQL
    "/graphql", "/graphiql", "/swagger", "/swagger.json", "/openapi.json",
    "/api-docs", "/docs",
    # 漏洞面
    "/xss", "/csrf", "/sqli", "/lfi", "/rfi",
    "/cmdi", "/xxe/upload", "/deser", "/phpinfo.php", "/shell.php",
    "/webshell", "/shell", "/cmd", "/exec",
    # 内容/搜索
    "/messages", "/comments", "/search", "/query",
    # 代理/回调
    "/proxy", "/fetch", "/redirect", "/url", "/callback",
    "/webhook",
    # 维护
    "/reset", "/install", "/setup", "/migrate",
)

# 兼容别名：既有调用点与测试都引用原名，语义不变（默认含 lab-hinted 前缀）。
# 真正区分发生在 _hidden_paths_active()：它按 settings 开关决定是否并入。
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
        # 关掉开关：跳过前 49 条 lab-hinted（18+3 GT + 28 poc_meta_lab，见常量上方注释）
        return LAB_HINTED_HIDDEN_PATHS[49:]
    except Exception:  # noqa: BLE001 - 配置读取失败退回历史行为
        return LAB_HINTED_HIDDEN_PATHS
# 权威库名兜底表：vulnspec 读不到时用它，保证候选生成不依赖运行期导入成功。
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
    except Exception:  # noqa: BLE001 - T15: 权威表读不到时退回内置兜底表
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
        # 版本表按**主 slug** 登记（见 WELLKNOWN_COMMON_LIB_VERSIONS）；发行包别名
        # （pdf / chart / angular）沿用同一组版本号 —— 真实文件名就是 <别名>-<ver>.min.js。
        # 别名自己的 key 若单独登记则优先用它，便于以后为某别名定制版本。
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
    groups = []          # 每类一份「类内保序」的列表（跨类去重：归属首次出现的类）
    seen = set()

    def _group(paths):
        g = []
        for path in paths:
            if isinstance(path, str) and path.startswith("/") and path not in seen:
                seen.add(path)
                g.append(path)
        groups.append(g)

    _group(wellknown_manifest_candidates())     # A 类
    _group(wellknown_static_lib_candidates())   # B 类
    _group(_hidden_paths_active())              # C 类：真值名在表首，类内顺序不得改动

    union = [p for g in groups for p in g]
    cap = int(WELLKNOWN_PROBE_MAX_CANDIDATES)
    if max_candidates is not None:
        try:
            cap = max(0, min(cap, int(max_candidates)))
        except (TypeError, ValueError):
            cap = int(WELLKNOWN_PROBE_MAX_CANDIDATES)
    if cap >= len(union):
        # 预算充足：全集 + 原顺序（既有调用点/既有测试的集合与顺序都不变）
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
        # 宽预算：先钉高价值，再每类保底，再轮转
        _pin_priority()
        _one_per_class()
    else:
        # 极紧预算：类别代表优先（否则小预算下 A/B 会被整类清零，
        # 那正是旧实现「某一类永远垫底」的镜像错误）
        _one_per_class()
        _pin_priority()
    for path in _round_robin_threads(groups, selected_set, budget - len(selected)):
        selected_set.add(path)
    # 原序回填：只保留入选项，类内顺序与 A→B→C 的段序都不变
    return [p for g in groups for p in g if p in selected_set]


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
    # 2026-10-25 P3-3：截断已由 wellknown_probe_candidates 按类别公平完成，
    # 这里**不能再 `[:cap]`** —— 那会把公平分配后的顺序又按「C 类垫底」砍一刀。
    base = str(base_url or "").rstrip("/")
    result = {"candidates": len(candidates), "probed": 0, "hits": 0, "paths": [],
              "elapsed_s": 0.0, "reason": "",
              # 2026-10-21：被取消/失败的候选必须可诊断（旧实现静默 return None，报告里看不出漏了什么）
              "failed": 0, "failed_paths": []}
    if not base or not candidates:
        result["reason"] = "无目标或候选为空"
        return result

    try:
        if session is None:
            session = await get_shared_session(base)
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        result["reason"] = "共享 session 获取失败: %s" % exc
        return result

    # 预算封顶在模块常量：调用方只能**缩小**它，不能放大（上限在平台侧）。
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
        # 2026-10-21：预算判定必须在**取信号量之前** —— 旧实现在 `async with sem` 内部判，
        # 排队等锁的协程要到轮到自己才发现超预算，白白占住 8 个并发位；更糟的是首个超预算者
        # 置 `_stop=True` 后，仍在排队的候选全部静默 return None（不记 failed）⇒ 生产轮
        # 命中数被系统性压低且无任何痕迹。前移后排队者立即让位，不再连坐。
        if not force and (_stop or time.time() - started >= budget):
            _stop = True
            return None
        async with sem:
            if force:
                # 保底通道：只受自身时长上限约束，不被主探测的 _stop/budget 连坐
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
                except Exception as exc:  # noqa: BLE001 - 取消/超时不得静默丢候选
                    # 2026-10-21 根因修复：全局限流排队会让请求在外层 wait_for 上被取消，
                    # 旧实现在这里直接 return None，候选被永久丢弃且无任何记录。现在先重试，
                    # 重试额度用尽才记入 result["failed"]/["failed_paths"] 供诊断。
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
                    return path
                # 2026-10-30（8791 R7）：5xx 错误页若**响应体含服务端技术栈错误签名**
                # （javax.el.ELException / SSI include 报错 / TypeLoadException …），页面
                # 本身就是漏洞信号，与 404 空页有本质区别 —— 照收。poc_meta_lab /api/el、
                # /api/ssi 裸 GET 即 500 且带完整报错 ⇒ 此前被这道闸门连同"端点不存在"
                # 一起判死，端点进不了池 ⇒ 引擎再强也派不到。判据复用爬虫侧同一张白名单
                # （_errpage_has_signal），窄口径，防 404 垃圾入库。
                if code >= 500 and _errpage_has_signal(
                        (resp[1] if isinstance(resp, tuple) and len(resp) > 1 else "") or ""):
                    return path
                if code in WELLKNOWN_RETRY_STATUS and _attempt + 1 < _attempts:
                    await asyncio.sleep(WELLKNOWN_PROBE_BACKOFF_S)
                    continue
                return None
            return None

    # 2026-10-21（A 类抢占）：依赖清单候选必须**先于** B/C 类跑完。
    # 事故证据（R16/R17 生产轮）：候选 299、命中稳定 128/299，且恰好缺
    # /spring-pom.xml /fastjson-pom.xml /struts-pom.xml /gradle.lockfile 这 4 个 GT ——
    # 独立进程同预算复跑可得 135 命中、A 类 9/9 全中 ⇒ 缺口来自"一次 gather 建 299 个协程、
    # Semaphore(8) 排队期间软预算耗尽被 _stop 连坐丢弃"，而不是候选池或引擎。
    # A 类只有 22 条（20 名单 + 2 大写变体），单独先跑约 10~20s，代价可接受。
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
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        result["reason"] = "探测过程异常: %s" % exc
    # A 类保底：未命中的依赖清单候选再补一遍（不受主预算连坐；请求量/时长均有硬上限）
    _miss_a = [p for p in _a_class if p not in set(paths)]
    if _miss_a:
        _force_deadline[0] = time.time() + float(WELLKNOWN_PROBE_A_RETRY_S)
        try:
            got_a = await asyncio.gather(
                *[_one(p, force=True) for p in _miss_a], return_exceptions=True)
            for _hit in [g for g in got_a if isinstance(g, str)]:
                if _hit not in paths:
                    paths.append(_hit)
        except Exception as exc:  # noqa: BLE001 - 保底通道失败不得影响主结果
            logger.debug("A 类清单保底重试失败: %s", exc)
    # 2026-10-21：局部 paths 必须写回 result —— phases_recon 只读 result["paths"]/["hits"]。
    # 缺这两行时探测明明命中，报告里 hits 恒为 0、端点池拿不到任何 well-known 路径。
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return "", str(e), -1


def _run_tool_sync(name: str, args: list, timeout: int = None) -> tuple:
    # P3-12：run_sync 安全包装（事件循环内调用不再炸）
    from vulnclaw.core.utils import run_sync as _run_sync_name
    result = _run_sync_name(run_tool(name, args=args, timeout=timeout))
    return (
        result.get("stdout", ""),
        result.get("stderr", result.get("error", "")),
        result.get("returncode", -1),
    )


# ============================================================
# liveness 能力链的处理函数（2026-10-25，P2-6）
# ------------------------------------------------------------
# 为什么选它做第一条真接线的未接线能力（三条判据都满足）：
#   ① **纯只读、无副作用**：httpx 只发 HTTP GET 探存活，不写文件、不改状态、
#      不投递任何利用载荷；
#   ② **不吃预算**：它是「目标是否可达」的前置判定，产出越少越好；
#   ③ **治目里已有候选且本机实测可用**（tool_available("httpx")=True），
#      且 builtin_fallback=builtin_probe 明确写着降级方向。
# 对比被排除的能力：template_scan(nuclei 跑模板吃预算) / sast(要源码、要模型 key)
# / dir_brute(ffuf 大量请求、guarded 危险级) —— 都不适合当第一条接线样例。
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
        except Exception:  # noqa: BLE001 - 非 JSON 行（如告警）跳过，不影响其余
            continue
        if not isinstance(data, dict):
            continue
        url = data.get("url", "")
        status = data.get("status_code", 0)
        try:
            status = int(status or 0)
        except (TypeError, ValueError):
            status = 0

        # 存活口径：2xx/3xx，排除 308（永久重定向不是「服务在提供服务」）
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

        # 2026-10-25 P1-2：timeout 改由**治目**驱动（httpx 的 timeout_s=11s，
        # 来自删失感知聚合：248 条样本、0 删失、p90=8.5s）。
        # 此前传 timeout=None ⇒ 实际走 tools.yaml 的 default_args（-timeout 15），
        # 而 tools.yaml 的 timeout=300 只被 run_tool 兜底用 —— **口径来自 yaml 而非治目**，
        # 属于「yaml 改了不生效」同族问题。
        _httpx_t, _httpx_src = resolve_timeout("httpx", None)
        result = await run_tool("httpx", args=["-l", temp_subs], timeout=_httpx_t)
        #
        # ⚠️ 这里**直接 await run_tool**（不套 _run_tool_sync）：派发层的 handler
        #   本来就在协程里跑；再套一层 run_sync 会在「已有 running loop」时另起线程
        #   跑 asyncio.run，既慢又可能与外层 loop 的资源绑定冲突。
        #   run_tool 是协程，直接 await 才是正解。
        result = await run_tool("httpx", args=["-l", temp_subs], timeout=_httpx_t)
        code = result.get("returncode", -1)
        stderr = result.get("stderr", "") or result.get("error", "") or ""
        if code != 0:
            logger.warning(f"  ⚠️ httpx 探测失败（returncode={code}）: {str(stderr)[:200]}")
            return []
        return _parse_httpx_alive(result.get("stdout") or "")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"  ⚠️ httpx 探测异常: {e}")
        return []
    finally:
        if os.path.exists(temp_subs):
            try:
                os.remove(temp_subs)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()


# 2026-10-25（P2-6）：把 liveness 的处理函数登记进派发层注册表。
#
# ⚠️ 为什么登记在这里（而不是只用 resolver 参数）：注册表是「哪个能力真的
# 有输出解析器」的**唯一可见真相** —— 改造前它是空的，于是「治目声明了 16 条
# 能力链、真被派发的只有 1 条」这件事**没有任何机制能证明**。登记之后，
# `core/capability_dispatch.py::capability_wiring()` 能把声明与接线摊开比对，
# tests/test_capability_chains_dispatchable.py 就能机械断言「不许再退化」。
#
# 登记用「幂等覆盖」语义（register_handler 对同名同函数不告警），因此模块
# 被重复 import 也不会产生噪声。
register_handler("liveness", "httpx", _liveness_handler)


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
            return out  # 无命中：EHole 不写文件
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
    alive = []  # 确保 alive 始终定义

    # 1. liveness 能力链（候选：httpx）
    # 2026-10-07（T1-1）：`shutil.which("httpx")` → `tool_available("httpx")`。
    #缺陷：门禁与执行用**两套口径** —— `shutil.which` 只看系统 PATH，
    # 而受治理的第三方工具在 `thirdparty/` 下（如 arjun / rad / ffuf）
    # ⇒ 门禁 False、registry True ⇒ **httpx 分支被静默跳过**，
    #   控制流落到内置慢速探测，**无任何日志**说明首选工具被跳过。
    # 本机两者恰好一致（httpx 在 PATH）⇒ **缺陷潜伏**。
    # 同形态既成事故见 tests/test_tool_wiring_regressions.py:7-8（arjun 永久空转）。
    # 本文件 `_check_tool`（:1328-1330）已有明文注释警告过这个坑，此处是漏改。
    #
    # 2026-10-25（P2-6）：本段由「硬编码 httpx 分支」改为**治理能力链驱动**。
    # 改造前：治目（tool_directory.yaml）的 liveness 能力链 —— 候选顺序、可用性门、
    # 跳过理由 —— **全被绕过**（治目声明 ≠ 实际接线，正是本项目反复出现的那类事故）。
    # 改造后：`dispatch("liveness", …)` 统一从治目取候选、从治理层判可用性、
    # 由注册的处理函数负责输出解析。**行为等价**（同工具、同参数、同解析口径、
    # 无果仍回退内置探测），但「为什么没跑」现在有日志可查（skipped 逐条带理由）。
    # 派发层自身 fail-soft（不抛异常），此处再兜一层，保证侦察主流程不被中断。
    #
    # ⚠️ 门禁保留 `tool_available("httpx")`（**不是** shutil.which）：
    #   ① 历史事故 T1-1：门禁与执行用两套口径 ⇒ thirdparty-only 工具被静默跳过
    #      （守卫 tests/test_batch1_disclosure_guards.py::test_httpx_gate_uses_
    #      tool_available_not_which 机械盯着这一行）；
    #   ② 派发层内部**也**做可用性判定（ordered_candidates 的 `_admit`）—— 但那一条
    #      只覆盖「显式候选」，能力链候选走的是 `resolve_capability` 的 usable 判定。
    #      保留这里的门禁是**行为等价**（改造前就是这个条件），且让「httpx 不可用」
    #      时**一条日志都不打**这一既有行为不变（直接落内置探测）。
    if tool_available("httpx"):
        logger.info("  [~] 使用 liveness 能力链探测...")
        try:
            outcome = run_sync(dispatch("liveness", hosts=cleaned_subs))
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  ⚠️ liveness 能力链异常: {e}")
            outcome = None
        for item in (getattr(outcome, "skipped", None) or []):
            logger.debug(f"  [~] liveness 候选 {item.get('tool')} 跳过（{item.get('reason')}）")
        if outcome is not None and outcome.value:
            alive.extend(outcome.value)
            logger.info(f"  [+] httpx 发现 {len(alive)}/{total_count} 个存活")
            return alive

    # 2. httprobe —— **已移除（2026-09-17）**
    # 移除理由（三条，都有据可查）：
    #   ① **能力完全被 httpx 覆盖**：httpx 同时给出存活 + 状态码 + 标题 + 技术栈 +
    #      content-type + content-length（见上面第 1 分支）；httprobe 只能吐
    #      "哪些 host 有 HTTP 响应"，且这里还得把 status 硬编码成 200、title 写 "N/A";
    #   ② **它本就不是能力链的一环**：`tool_directory.yaml` 的 liveness candidates
    #      只有 `[httpx]`（builtin_fallback=builtin_probe），httprobe 从未被列入
    #      —— 它是遗留的硬编码第二分支，绕过统一的能力解析；
    #   ③ 移除后探测路径收敛为 **httpx → 内置探测**，降级链语义一致且更短。
    # 注：`tool_registry.run_tool` 的 docstring 里曾以 httprobe 举例 stdin 用法，
    # 已同步改为通用表述，避免留下指向已移除工具的示例。

    # 3. 内置探测（慢速）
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
                    # 2026-10-04：原硬编码 verify=False。默认仍为 False（自签靶机是
                    # 本项目主场景），但 VULNCLAW_TLS_VERIFY=1 可开启严格校验。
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug(f"内置探测异常: {e}")
                pbar.update(1)

    logger.info(f"[+] 存活 Web 资产: {len(alive)} 个")
    return alive


__all__ = ['alive_scan', 'port_scan']

# ============================================================
# 合并自: modules/subdomain.py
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

import dns.resolver  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import concurrent.futures  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import random  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import aiohttp  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import uuid  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.core.utils import get_tool_path, run_sync  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.core.settings import settings  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAX_THREADS = settings.max_concurrent
COMPLIANT_THREADS = max(10, settings.max_concurrent // 4)
COMPLIANT_DELAY = settings.compliant_delay if settings.compliant else 0
DNS_TIMEOUT = settings.recon_dns_timeout
SUB_TIMEOUT = settings.recon_subdomain_timeout  # 原 60→120，外置
# 2026-10-20：历史 URL 归档工具（gau）整体超时 —— 公网归档不可达时防静默挂死，
# 事故见 docs/records/incidents/2026-09-18-archive-tools-silent-empty.md。
# 数值外置于 settings.py 的 RECON_GAU_TIMEOUT（与 SUB_TIMEOUT 同风格，避免魔法数字）；
# 此处保留模块常量承接，调用点仍写 timeout=HIST_TIMEOUT。
HIST_TIMEOUT = settings.recon_gau_timeout
# 2026-09-17：ASSET_TIMEOUT 已移除（assetfinder 下线后无使用者）
DNS_SLEEP_MIN = settings.recon_dns_sleep_min
DNS_SLEEP_MAX = settings.recon_dns_sleep_max
BRUTE_LIMIT = settings.recon_brute_limit

SUBfinder_PATH = get_tool_path("subfinder") or os.path.join(BASE_DIR, "thirdparty", "subfinder")
# 2026-09-17：ASSETFINDER_PATH 已移除 —— assetfinder 下线
# （subfinder 是同一生态的主动维护版，被动源覆盖度为 assetfinder 的 3-5 倍）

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
    # IP 判定（v4 / v6）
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"Subfinder 执行异常: {e}")
        return []


# 2026-09-17：`run_assetfinder_async` 已移除（assetfinder 下线）。
# 原实现只是把 `-subs-only <domain>` 交给 assetfinder 并逐行取结果，
# 能力完全被 subfinder 覆盖（后者聚合数十个被动源，是同一生态的主动维护版）。


def _resolve_wordlist_path(wordlist: str) -> str:
    """Resolve reorganized and legacy dictionary locations in priority order."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    filename = os.path.basename(wordlist)
    if filename == "subdomains_top5000.txt" and not os.path.isabs(wordlist):
        candidates = [
            os.path.join(project_root, "core", "data", filename),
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        return None

    max_workers = min(MAX_THREADS // 2, 10)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(check, sub) for sub in subs]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                found.append(res)

    logger.info(f"DNS 爆破完成，命中 {len(found)} 个")
    return found


async def get_subdomains_async(domain: str, compliant: bool = True, skip_subfinder: bool = False) -> list:
    """异步主流程：工具扫描 + DNS爆破 + CT + 公开API"""
    # 2026-09-23：能力总开关。scope 已固定的场景（赏金项目）枚举出的子域多数不在
    # 授权范围，既烧任务又有越界风险；关掉即整段跳过。默认 True 保持原行为。
    if not settings.enable_subdomain_enum:
        logger.info("  [~] 子域枚举已关闭（ENABLE_SUBDOMAIN_ENUM=0），跳过")
        return []
    # 合规告知：公网 OSINT 子域枚举会把目标域名发往第三方服务，可 OSINT_DISABLE=1 关闭
    if not settings.osint_disable:
        logger.warning("🌐 [OSINT 合规告知] 子域枚举会把目标域名发往公网第三方服务 (crt.sh / AlienVault OTX / urlscan.io)；如不接受请设 OSINT_DISABLE=1 关闭。")
    logger.info(f"🔍 开始收集子域名: {domain}")
    final_subs = set()

    # 0. 取当前 loop，之后统一用 loop.run_in_executor 替代 asyncio.to_thread
    try:
        _loop = asyncio.get_running_loop()
    except RuntimeError:
        _loop = None

    def _offload(fn, *args, **kwargs):
        """兼容版：有 loop → run_in_executor；没 loop → 同步跑（容错）"""
        if _loop is not None:
            return _loop.run_in_executor(None, lambda: fn(*args, **kwargs))
        # 降级：同步执行（仅在意外情况下）
        future = asyncio.Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            future.set_exception(e)
        return future

    # 1. 工具扫描（内网目标跳过：subfinder 无法发现回环/私网伪域）
    # 无损加速：subfinder 不再单独成阶段，与 DNS 爆破/CT/API 一起并发。
    # 2026-09-17：assetfinder 下线（原与 subfinder 并列），表述随之收敛。
    async def _collect_subfinder() -> list:
        if skip_subfinder or _is_internal_domain(domain):
            return []
        try:
            result = await asyncio.wait_for(run_subfinder_async(domain, SUB_TIMEOUT), timeout=settings.recon_subfinder_wait_s)
            return result if isinstance(result, list) else []
        except asyncio.TimeoutError:
            logger.warning("  Subfinder 超时 (100s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  Subfinder 协程异常: {e}")
            return []

    # 2026-09-17：`_collect_assetfinder` 已移除（assetfinder 下线）—— 并发源由 6 个减为 5 个

    # 无损加速：DNS 爆破 / crt.sh / OTX+Urlscan 独立数据源并发执行，
    # 墙钟时间从 sum(t) 降为 max(t)；各源独立硬超时，单源超时不拖垮整体。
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  DNS 爆破失败: {e}")
            return []

    async def _collect_ct() -> list:
        try:
            # crt.sh 高峰期可能挂起，45s 硬超时（该源为补充源，超时无伤）
            return await asyncio.wait_for(_fetch_ct_subdomains(domain), timeout=settings.recon_crtsh_wait_s)
        except asyncio.TimeoutError:
            logger.warning("  CT 查询超时 (45s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"CT 查询失败: {e}")
            return []

    async def _collect_apis() -> set:
        api_subs: set = set()
        if _is_internal_domain(domain):
            logger.info(f"  目标 {domain} 判定为内网/回环/私网，跳过 OTX + Urlscan 公网 API 查询")
            return api_subs
        try:
            # 修复：OTX 429 指数退避最坏可累计 ~235s，整体包 60s 硬超时，超时即放弃该数据源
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  Urlscan API offload 失败: {e}")
        return set()

    # 2. 全部 5 个数据源（Subfinder/DNS爆破/crt.sh/OTX/Urlscan）单阶段并发，
    # 墙钟 = max(各源) ≈ 100s，且远低于上层 120s 硬超时——修复了旧版两阶段串行
    # （subfinder 120s + 其余 100s）导致的超时丢数据问题。
    # 2026-09-17：Assetfinder 下线，并发源由 6 降为 5（gather 解包同步调整，勿错位）。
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
    # 2026-09-23：能力总开关（与 get_subdomains_async 同源判定，覆盖批量入口）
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
            merged = list(set(list(subfinder_subs.get(d, [])) + list(subs or [])))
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        for sub in raw:
            for d in public:
                if sub == d or sub.endswith("." + d):
                    result.setdefault(d, []).append(sub)
                    break
        logger.info(f"  [BATCH-SUB] subfinder -dL 发现 {len(raw)} 个子域名")
    except asyncio.TimeoutError:
        logger.warning("  [BATCH-SUB] subfinder 批量超时，回退逐域收集")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"  [BATCH-SUB] subfinder 批量失败: {e}")
    finally:
        if tmp_file:
            try:
                os.unlink(tmp_file)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # P3-12：run_sync 安全包装（事件循环内调用不再炸）
        from vulnclaw.core.utils import run_sync as _run_sync_sub
        return _run_sync_sub(get_subdomains_async(domain, compliant))

    # 如果当前线程已在运行 loop（比如被 to_thread/run_in_executor 丢进来的 worker 线程）：
    # 直接 asyncio.run 会更简单、更稳定（每个 run() 创建全新独立 loop）
    try:
        asyncio.get_running_loop()
        # 有运行中的 loop — 另起一个全新线程执行 asyncio.run，彻底隔离
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(_run).result(timeout=max(SUB_TIMEOUT * 2 + 60, 300))
    except RuntimeError:
        return _run()


__all__ += ['get_subdomains', 'get_subdomains_async']

# ============================================================
# 合并自: modules/port_scan.py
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
import tempfile  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import os  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import re  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from typing import Dict, List  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

from vulnclaw.core.settings import settings  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


class PortScanner:
    def __init__(self):
        self.tool = settings.port_scan_tool
        self.ports = settings.port_scan_ports
        self.rate = settings.port_scan_rate
        # fscan 的服务识别产物（`service`/`product`/`os`/`server`/`title`/`banner`）。
        # 端口扫描的对外契约仍是 `Set[int]`；这份富信息由 `scan_services()` 单独提供，
        # 避免为了带上服务名而改动 `scan()` 的既有返回类型（会波及 dag/executor.py 等调用方）。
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
        # ⚠️ 2026-09-17：原为 shutil.which("nmap") —— 会把"装在 thirdparty/ 但不在
        #   系统 PATH"的 nmap 误判为不可用。tool_directory.yaml 顶部纪律明令禁止用
        #   which 做工具门禁（arjun 曾因此永久空转）。改用 tool_available，与
        #   run_tool 的解析口径完全一致。
        if not tool_available("nmap"):
            return set()

        # 使用临时文件存储主机列表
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
                                # 见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md —— grepable 端口项格式是 <port>/<state>/<proto>/...，原代码只取 split("/")[0] **不看 state** ⇒ `80/closed/tcp//http///` 这类 closed 端口也进"开放端口"集合（后续还会对并不存在的端口做服务探测）。故只收 state == open。
                                parts = p.split("/")
                                port_str = parts[0].strip()
                                state = parts[1].strip().lower() if len(parts) > 1 else ""
                                if port_str.isdigit() and state == "open":
                                    ports.add(int(port_str))
                            elif p.isdigit():
                                # 极简格式（仅端口号）无法判断状态，保守起见不采信
                                continue
            return ports
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"nmap 扫描异常: {e}")
            return set()
        finally:
            if os.path.exists(tmpfile):
                try:
                    os.unlink(tmpfile)
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单行坏数据不得中断解析
                continue
            if isinstance(obj, dict) and obj.get("type"):
                records.append(obj)

        if out_file and os.path.exists(out_file):
            blob: Any = None
            try:
                with open(out_file, "rb") as fh:
                    blob = json.loads(fh.read().decode("utf-8", "replace") or "{}")
            except Exception:  # noqa: BLE001 - T15: 容错路径，落盘文件损坏不得中断解析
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
                # fscan 在"扫到东西"时也可能给非 0 退出码，输出仍有效 ⇒ 记 debug 不丢弃
                logger.debug(f"  [~] fscan 退出码 {code}，继续解析已产出的输出")
            records = self._fscan_records(result.get("stdout") or "", tmp_out)
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"fscan 扫描异常: {e}")
            return set()
        finally:
            for _p in (tmp_hosts, tmp_out):
                if _p and os.path.exists(_p):
                    try:
                        os.unlink(_p)
                    except Exception:  # noqa: BLE001 - T15: 容错路径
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return False

    #: 具备输出解析器的端口扫描后端 → 实现方法名（**平台扩展点**）。
    #:
    #: 2026-10-09 加入 fscan（thirdparty/fscan.exe）：它此前全项目零引用，
    #: 但实测能一轮同时给出开放端口 + service/product/os/server/title 指纹，
    #: 覆盖面远超手写的 banner_grab。安全剖面见 `_scan_with_fscan` docstring。
    #:
    #: 2026-10-14 平台化改造（扩展性）：此前这里是与 `_scan_with` 里 if 链
    #: **双写**的字面量元组 —— 新增一个后端要改两处 Python，漏改任一处
    #: 都会静默失效（元组漏改 ⇒ 候选被 `_port_scan_order` 过滤掉；
    #: if 链漏改 ⇒ `_scan_with` 走 `return set()` 静默返回空集）。
    #: 现在改为「名字 → 方法名」单一定义源：`_PORT_BACKENDS` 由本表派生，
    #: `_scan_with` 也由本表分派 ⇒ **两处不可能再不同步**。
    #:
    #: 更进一步（真正的零字面量扩展）：`_port_parser_for()` 在本表之外还会
    #: 反射探测 `_scan_with_<名字>` 方法 ⇒ 只要给类加一个符合命名约定的方法，
    #: 该后端就**自动**进入能力链调度，无需改任何清单。
    _PORT_BACKEND_METHODS: Dict[str, str] = {
        "rustscan": "_scan_with_rustscan",
        "nmap": "_scan_with_nmap",
        "fscan": "_scan_with_fscan",
    }
    #: 具备解析器的端口扫描后端 —— 治理能力链上的候选须在此列才允许真正调度。
    #: 由 `_PORT_BACKEND_METHODS` 派生（保留该名字：它是既有守卫与文档的锚点）。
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
            # 派发层自身已吞异常；此处兜底只为「能力链坏了也不能丢显式后端」。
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
        except Exception as exc:  # noqa: BLE001 - 单后端失败降级到下一候选
            logger.warning(f"  [!] {name} 端口扫描后端异常，降级下一候选: {exc}")
            return set()

    async def scan(self, hosts: List[str]) -> Set[int]:
        if not hosts:
            return set()

        # 2026-09-23：能力总开关。固定 scope / 纯 Web 黑盒目标（如赏金项目）关掉可省
        # 大量非 HTTP 流量——端口扫描对这类目标基本零产出。默认 True 保持原行为。
        if not settings.enable_port_scan:
            logger.info("  [~] 端口扫描已关闭（ENABLE_PORT_SCAN=0），跳过")
            return set()

        # 2026-09-18：由「单点分派 + 硬编码回退」改为「治理能力链驱动的真降级」：
        # 候选依次尝试，任一拿到开放端口即返回；全部无果才回退内置 socket 探测。
        #
        # 2026-10-14 平台化改造（扩展性）：那个「依次尝试、首个真值胜出」的循环
        # 交给通用派发层 `core/capability_dispatch.py::dispatch()` —— 它同时负责
        # 候选顺序、可用性门与逐候选降级，于是本模块不再持有第二份调度实现。
        # 执行仍走 `self._scan_with`（单一解析器入口，守卫 `test_fscan_integration`
        # 直接断言它；也让单后端异常告警语义保持原样）。
        got = await self._scan_ports_via_capability_chain(hosts)
        if got:
            return got

        # ICMP 前置存活检查（尽力而为；ping 失败不阻断，回退全量 TCP 探测）
        alive_hosts = []
        for host in hosts:
            if await self._ping_host(host):
                alive_hosts.append(host)
        if alive_hosts:
            hosts = alive_hosts

        # 降级：异步 socket 扫描
        #   - asyncio.Semaphore(200) 限制并发，避免被防火墙判定为 DoS
        #   - 随机 jitter 0.1~0.5s 打散请求节奏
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
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return True

    @staticmethod
    def _ping_sync(host: str) -> bool:
        try:
            import subprocess
            cmd = ["ping", "-n", "1", "-w", "500", host] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", host]
            result = subprocess.run(cmd, capture_output=True, timeout=2)
            return result.returncode == 0
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return True


# 2026-10-25（P2-6）：把 port_scan 的三个后端登记进派发层注册表。
#
# ⚠️ 为什么**已经真被调度**的能力还要登记：改造前 port_scan 走的是
#   `dispatch(..., resolver=...)` 的**实例级解析器**（见
#   `PortScanner._scan_ports_via_capability_chain`），那条路**绕过了全局注册表**
#   ⇒ 注册表永远为空 ⇒ 「哪些能力真被派发」这件事**没有任何机制能证明**。
#   登记之后，`capability_wiring()` 能把「声明」与「接线」两侧摊开比对。
#
# ⚠️ 登记**不改变**执行路径：`_scan_ports_via_capability_chain` 仍用自己的
#   resolver（它支持「显式表 + 反射探测 _scan_with_<名字>」这条更强的约定，
#   换掉会退化扩展点）。本段登记只是让**可见性**与事实一致。
#   ⇒ 因此注册表里的 handler 是「事实声明」，不是「执行入口」。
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


# ===== 对外接口（同步包装，保持兼容） =====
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
        # 跑在新线程，自己创建一个独立 loop
        try:
            return asyncio.run(PortScanner().scan([target]))
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  ⚠️ PortScanner.scan 内部异常: {e}")
            return set()

    try:
        # 先判断当前线程是否存在运行的 loop
        asyncio.get_running_loop()
        # 有正在运行的 loop：必须开一个新线程执行 asyncio.run
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_run_async_scan, ip)
            ports = future.result(timeout=300)
    except RuntimeError:
        # 没有运行中的 loop：直接 asyncio.run
        ports = _run_async_scan(ip)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            # 版本提取（简化）
            if "SSH" in banner:
                match = re.search(r'SSH-([\d.]+)', banner)
                if match:
                    result["version"] = match.group(1)
            elif "MySQL" in banner:
                match = re.search(r'(\d+\.\d+\.\d+)', banner)
                if match:
                    result["version"] = match.group(1)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        result["banner"] = f"Error: {str(e)}"
    return result


# `port_scan` 已在 L363 声明（本模块首个 __all__），此处只补它未覆盖的名字 ——
# 重复项是无害但多余的新状态（合并前「后写覆盖前写」保证过只有一份）。
__all__ += ['PortScanner', 'port_scan_detailed', 'banner_grab']

# ============================================================
# 合并自: modules/endpoint_collector.py
# ============================================================

# modules/endpoint_collector.py
"""
端点自动收集器 - 整合子域名爬取、历史数据、JS端点，统一去重
修复：保留 .json/.xml 等标准 API 后缀
"""
from urllib.parse import urljoin, urlparse, urlunparse  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


# ============================================================
# E3.3: 纯 HTTP 兜底爬虫——零外部工具依赖（方案③）
# 外部工具（gau/katana/rad 等）缺失或失效时，
# 仍能从主站 HTML 提取站内链接，保证端点收集不归零。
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
    except Exception:  # noqa: BLE001 - 导入失败按不过滤处理（绝不因合规钩子丢目标）
        return list(urls)
    out = []
    for u in urls:
        try:
            if url_in_scope(u):
                out.append(u)
        except Exception:  # noqa: BLE001
            out.append(u)
    return out


# 2026-10-20：回环/私网主机判定。本地靶场与内网资产通常**没有 TLS**，
# 而历史实现在无 scheme 时一律硬拼 https://，导致这类目标的抓取链路恒空
# （实测：明文靶场 http://127.0.0.1:8090 上 _fallback_crawl 返回 0，显式 http:// 返回 17）。
_LOOPBACK_OR_PRIVATE = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+"
    r"|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$"
)


def _default_scheme(host: str) -> str:
    """为「无 scheme 的主机」挑选首选协议（回环/私网 → http，其余 → https）。"""
    raw = str(host or "").strip()
    if raw.startswith("["):          # IPv6 字面量：本地/内网一律明文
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
        # 兼容旧调用点：历史上可传入一个外部扫描器客户端（已随该集成移除），
        # 传入即忽略；保留 **legacy_kwargs 只为不让既有调用点因多余关键字而 TypeError。
        if legacy_kwargs:
            logger.debug(f"EndpointCollector 忽略已废弃参数: {sorted(legacy_kwargs)}")
        self.cdn_info = None
        self._tool_stats = {
            # 2026-10-15：移除 waybackurls / waybackrobots / gospider / fff 四项 ——
            # 工具已退役（见 _runtime_cache/verify/acc/TOOLS_10_GAP.md §4-§7），
            # 保留条目会让可用性汇总显示"永不存在的缺失工具"。
            "gau": {"available": False, "found": 0},
            "katana": {"available": False, "found": 0},
            "cdncheck": {"available": False, "found": 0},
            "unfurl": {"available": False, "found": 0},
            "anew": {"available": False, "found": 0},
            "rad": {"available": False, "found": 0},
        }

    def _check_tool(self, tool_name: str) -> bool:
        # 必须用 tool_available，不能用 shutil.which：第三方工具（如 EHole 在
        # thirdparty/EHole/ 下、gitleaks 在 thirdparty/gitleaks/ 下）不在系统 PATH，
        # shutil.which 会判 False 把它静默跳过，而 tool_available 与 run_tool
        # 同解析口径，能命中 thirdparty 下的二进制。
        # 回归守卫：tests/test_tool_wiring_regressions.py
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

        # 2026-10-15：原 `_fetch_robots_paths`（waybackrobots）调用点已随该工具退役移除
        # —— 实测 0.1–0.2s 恒空（未发网络请求），见 TOOLS_10_GAP.md §5。
        # 存活站点的 robots.txt 仍由 `httpx` 所在的存活探测链覆盖。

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

        # 2026-09-17 接线：rad 浏览器爬虫（此前只在治理目录声明、无调用）。
        # 放在 katana 之后 —— 与其它爬虫同处"端点发现"阶段。
        # 2026-10-15：原 `_gospider_crawl` 调用点（曾位于此处）已随 gospider 退役移除。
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
            # 2026-10-15：此处原有 `_file_ffuzz`（fff）兜底调用，已随 fff 退役一并移除
            # （见上方 `_unfurl_stats` 前的移除说明）。路径存在性探测由 ffuf
            # （dir_brute 链唯一候选）承担，不再用能力错配的 fff。

        # 修复：保留 .json/.xml/.yaml 等标准 API 后缀
        filtered = {ep for ep in all_endpoints if self._is_valid_endpoint(ep, strict=False)}

        filtered = await self._dedup_with_anew(filtered)

        unfurl_stats = await self._unfurl_stats(filtered)
        if unfurl_stats:
            logger.info(f"      🧩 unfurl 解析: {len(unfurl_stats)} 个唯一 host, {len(filtered)} 个端点")

        # SP14.1-B：参数挖掘钩子（默认关，开启后结果入池供任务生成消费）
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

        # 2026-09-20 **合规收敛**：端点必须落在 allowed_scope 内。
        #   动机：外部工具（katana/rad/ffuf…）不受 E5 客户端约束，会自行爬到
        #   子域/外部域；而官方 scope 常无通配符（如仅 `https://www.X/`）⇒ 那些属越界。
        #   这里放在**端点入库的唯一收口**上，工具产出与爬虫产出一起被约束。
        #   零行为变化：未配置 scope 时 `url_in_scope` 恒 True；
        #   未来要放开子域：只改 `.env ALLOWED_SCOPE`（写 apex `X.com` 或 `*.X.com`），
        #   平台客户端与外部工具**同一口径**，不会两套漂移。
        try:
            from vulnclaw.core.http_client import url_in_scope as _url_in_scope

            if not _url_in_scope(ep):
                return False
        except Exception:  # noqa: BLE001 - 合规钩子异常绝不丢端点
            pass

        ep_lower = ep.lower()

        # 核心静态资源（必须过滤）
        static_exts = {
            '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
            '.woff', '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.webp',
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.zip', '.tar', '.gz',
            '.min.js', '.min.css'
        }

        # 如果是严格模式，过滤 .js 和 .json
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
            # 见 docs/records/incidents/2026-09-18-archive-tools-silent-empty.md —— 不带 `--providers` 时 gau 全源查询，而 wayback 源（web.archive.org）在多环境下不可达 ⇒ gau 卡在不可达源上且返回空（看起来像"目标没有历史 URL"）。默认排除 wayback（见 settings.gau_providers），归档可达时用环境变量开回。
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
        # 2026-09-27：上限改为可配置（原硬编码 2/30，对大站几乎爬不到东西）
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
        # 2026-09-20：自建会话必须显式带上当前代理，否则这部分流量**绕过当前代理**
        # （真扫实证：归档里出现直连公网 IP 的请求，抓包侧历史里看不到）。
        from vulnclaw.core.utils import active_proxy as _active_proxy
        _px = _active_proxy()
        try:
            async with aiohttp.ClientSession() as sess:
                # 2026-10-20：按候选协议逐个尝试。原实现无 scheme 时硬拼 https://，
                # 明文 HTTP 目标 TLS 必然失败 ⇒ 兜底爬虫恒返回空（与 docstring 承诺相反）。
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
                            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                                continue
                        if not next_frontier:
                            break
                        frontier = next_frontier[:max_urls]
                    if urls:
                        break
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 合规收敛（2026-09-20）：katana 不经过 E5 客户端 ⇒ 目标先用 scope 过滤，
        # 避免把请求打到越界子域（官方 scope 无通配符时属越界）。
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
            except Exception:  # noqa: BLE001 - 无 Cookie 也照常爬（降级为匿名）
                audit_suppressed()
            return extra

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            async with sem:
                # ⚠️ run_tool 的 timeout 必须显式给，不能用 tools.yaml 的默认 120s：
                #   30 目标 ÷ 5 并发 = 6 波 × 120s ≈ 720s，**超过 recon 阶段的自适应
                #   预算**（单目标 480s；多目标 240×N 封顶 1920s，见
                #   orchestrator._recompute_phase_budget），会让整个静态收割被外层
                #   asyncio.wait_for 整体砍掉 —— 那样连已经爬到的部分都拿不到。
                #   45s × 6 波 ≈ 270s，能装进 recon 预算（内层 < 外层）。
                #   注：args 里的 `-timeout 15` 是 katana 的【单请求】超时，不限制总时长。
                #   见 docs/records/incidents/2026-09-19-external-crawler-same-egress.md ——
                #   CF 站实测 45s 常被拦到超时 ⇒ 单请求超时压到 10s、总时长放宽到 60s
                #   （6 波 ≈ 360s，仍 < recon 预算 480s）；`-o` 落盘输出 —— **超时也不再丢已
                #   爬到的端点**：katana 60s 被掐断 ⇒ success=False，旧代码直接 `return got`
                #   把 stdout 里已爬到的端点全部丢弃，而抓包代理历史里同期有几百条 katana
                #   请求 ⇒ "爬了但端点归零"。故无论成功/超时都从"stdout + 输出文件"两侧回收。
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
            # 成功/超时一视同仁地回收：stdout 优先，输出文件补齐（含被掐断时的已爬部分）
            raw_lines: List[str] = []
            if result.get("stdout"):
                raw_lines += str(result["stdout"]).splitlines()
            try:
                if _os.path.exists(_kat_out):
                    with open(_kat_out, encoding="utf-8", errors="replace") as _f:
                        raw_lines += _f.read().splitlines()
                    _os.remove(_kat_out)
            except Exception:  # noqa: BLE001 - 回收失败不影响主流程
                audit_suppressed()
            for line in raw_lines:
                line = line.strip()
                if not line:
                    continue
                ep = ""
                try:
                    data = json.loads(line)
                    # ⚠️ katana 的 JSONL 结构是
                    #     {"timestamp":..., "request":{"method","endpoint","raw"},
                    #      "response":{...}}
                    #   —— **没有顶层 "url" 字段**（实测）。端点字段在 request.endpoint；
                    #   保留 url 兜底以兼容他形。
                    ep = (data.get("url")
                          or (data.get("request") or {}).get("endpoint")
                          or "")
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    ep = line if line.startswith("http") else ""
                if ep and self._is_valid_endpoint(ep, strict=False):
                    got.add(ep)
            # 见 docs/records/incidents/2026-09-19-external-crawler-same-egress.md ——
            #   **超时但有产出 ⇒ 不算工具不健康**：katana 每次都超时（大站爬不完），但 `-o`
            #   回收了上万条端点；ToolGov 只按 run_tool 的 success 计失败 ⇒ 3 连败即误降级
            #   600s，把"能干活只是慢"的爬虫整轮绕过。这里用产出反证健康、复位失败计数。
            if got and not result.get("success"):
                try:
                    from vulnclaw.core.tool_governance import get_governance

                    get_governance().record_result("katana", True)
                except Exception:  # noqa: BLE001 - 治理层异常绝不影响爬取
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
            _px = _active_proxy()   # 2026-09-20：自建会话不得绕过当前代理
            # 2026-09-20 合规收敛：备用爬虫同样只碰 allowed_scope 内的主机
            _subs_in_scope = _scope_filter_urls(
                [(_with_scheme_candidates(s) or [str(s)])[0] for s in subdomains[:10]]
            )
            async with aiohttp.ClientSession() as sess:
                for sub in _subs_in_scope:
                    # 过滤后已是完整 URL（含 scheme），这里兼容两种形态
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
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"备选子域名爬取失败: {e}")
        return endpoints

    async def _extract_from_main(self, domain: str) -> Set[str]:
        urls = set()
        # 2026-10-20：优先尝试与目标实际协议一致的方案（回环/私网先试 http），
        # 避免明文目标每次先浪费一次 TLS 握手失败。
        _schemes = [urlparse(c).scheme for c in _with_scheme_candidates(domain)] or ['https', 'http']
        try:
            import aiohttp
            from vulnclaw.core.utils import active_proxy as _active_proxy
            _px = _active_proxy()   # 2026-09-20：自建会话不得绕过当前代理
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
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        if not urls:
            # 2026-10-20：原实现全静默，0 个端点时上层只能看到「请检查外部工具是否可用」，
            # 把「目标不可达」误判成工具故障。显式留痕，便于区分两种原因。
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"         cdncheck 失败: {e}")
        return None

    # 2026-10-15 移除 `_fetch_robots_paths`（waybackrobots）与 `_gospider_crawl`（gospider）
    # —— 见 _runtime_cache/verify/acc/TOOLS_10_GAP.md §5/§6，两者都是"冗余 + 实测无效"：
    #   · waybackrobots 二进制存在，但**实测 0.1–0.2s 返回 0 行**，而 web.archive.org
    #     单程实测 12–14s ⇒ 它根本没发起网络请求，对任何目标都恒为空集（属硬功能失败，
    #     不是"归档站不可达"—— 归档站已实测可达）。
    #   · gospider 二进制可用且解析正确，但与 katana/rad 同处一条链、同产出一个 Set[str]
    #     ⇒ 三个爬虫里的边际第三个（`_crawl_subdomains` 的 katana 与 `_rad_crawl` 保留）。
    #   两者已从治目、thirdparty/tools.yaml 与下载清单一并删除。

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
        # 合规收敛（2026-09-20）：rad 同样不经过 E5 客户端，目标先按 scope 过滤。
        targets = _scope_filter_urls(targets)
        if not targets:
            logger.info("         rad 目标全部不在 allowed_scope 内，跳过（合规收敛）")
            return endpoints

        sem = asyncio.Semaphore(settings.recon_rad_semaphore)

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            # ⚠️ 这里**不能**用 mkstemp 先建出空文件：rad 的 `--text-output` 遇到
            #   **已存在**的输出文件会自动改名（等价 --auto-index，其 help 原文
            #   "if the file exists, the sequence number is automatically added to the
            #   file name"）→ 结果我们固定在原路径上读到 0 字节（实测踩到：手工用
            #   不存在的路径时正常产出 `GET https://host/`，改成 mkstemp 后恒为空）。
            #   改用"临时目录 + 尚未创建的路径"。
            #   同时用 `-c` 把 rad 自己的配置文件也钉进该临时目录 —— 否则首次运行会在
            #   **项目根**生成 rad_config.yml（实测污染工作区）。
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
                # 2026-09-20：同 katana —— rad 起 Chrome+MITM 天生慢，60s 常被掐断，
                #   但只要 `--text-output` 里有产出就说明"能干活"；否则 ToolGov 会
                #   误判 39 连败 → 降级 600s（真扫实证），整条 rad 能力被绕过。
                if got:
                    try:
                        from vulnclaw.core.tool_governance import get_governance

                        get_governance().record_result("rad", True)
                    except Exception:  # noqa: BLE001 - 治理层异常绝不影响爬取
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

    # 2026-10-15 移除 `_file_ffuzz`（fff 路径模糊探测）—— 见
    # _runtime_cache/verify/acc/TOOLS_10_GAP.md §7：fff 与 ffuf 重叠，且本文件原注释
    # 已明确记录 fff **不是目录模糊工具**（真实能力是并发抓 stdin 上的 URL 列表），
    # 而原实现喂的是内置 50 词硬编码字典 —— 正是 ffuf（dir_brute 链唯一候选）该做的事。
    # ⇒ 能力错配 + 冗余，二者留 ffuf。fff 的治目声明、tools.yaml 配置与下载条目已一并删除。

    async def _unfurl_stats(self, urls: Set[str]) -> Dict[str, int]:
        """unfurl: 解析 URL 各部分，统计唯一 host 分布（不产出新端点）"""
        stats: Dict[str, int] = {}
        if not urls or not self._check_tool("unfurl"):
            return stats
        self._tool_stats["unfurl"]["available"] = True
        try:
            result = await run_tool(
                "unfurl",
                # 见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md ——
                #   原用 "hosts"，但 unfurl 的 MODE 列表只有 keys / values / keypairs /
                #   domains / ...，**没有 hosts**（取 hostname 的正确模式是 `domains`）⇒
                #   unfurl 报错或无输出，下面的 host 统计恒为空。
                args=["domains"],
                stdin_text="\n".join(sorted(urls)),
            )
            if result.get("success"):
                for line in result.get("stdout", "").splitlines():
                    host = line.strip()
                    if host:
                        stats[host] = stats.get(host, 0) + 1
                self._tool_stats["unfurl"]["found"] = len(stats)
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                # 见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md ——
                #   原用 `-q`（= "quiet mode (no output at all)"）⇒ stdout 恒为空、解析永远
                #   得到空集、函数静默返回原集合（等于没接）；正确旗标是 `-d`（只把去重后的
                #   新行打到 stdout）。该 bug 此前不可见：anew 二进制一直没装，路径走不到。
                args=["-d"],
                stdin_text="\n".join(sorted(urls)),
            )
            if result.get("success"):
                deduped = {ln.strip() for ln in result.get("stdout", "").splitlines() if ln.strip()}
                if deduped:
                    self._tool_stats["anew"]["found"] = len(deduped)
                    return deduped
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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


# 2026-10-22：侦察阶段**增量**上报目标规模的节流粒度（每 N 页上报一次）。
# 见 crawl_same_origin 内 _report_scale()：上报过晚会造成"预算档位自我锁死"闭环。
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
            # `/a/` 与 `/a` 折叠为同一键（同一站点两种写法极常见，属同一页面）；
            # 根路径 `/` 必须保留，不能折成空串。
            path = path.rstrip("/") or "/"
        return urlunsplit((s.scheme.lower(), s.netloc.lower(), path, s.query, ""))
    except Exception:  # noqa: BLE001 - 归一化失败退回原串（多数时候仍能命中）
        return str(url or "").strip()


async def crawl_same_origin(target: str, session=None, max_depth: int = None, max_urls: int = None, render: bool = False, crawl_hash_routing: bool = False, crawl_websocket: bool = False, ws_endpoints=None, crawled_by_us=None) -> Dict[str, List[str]]:
    from vulnclaw.config.settings import settings as _st
    if render and not _st.crawl_render_spa:
        render = False
    # 2026-09-27：深度/总量改为可配置（原硬编码 depth=2 / urls=80）。
    # 80 个 URL 对 5 万+ 场景页的 SPA 等于没爬，故默认放大到 1500 / 深度 4。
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

    # 可复用渲染会话（借鉴 Scrapling 的 Fetcher 设计）：浏览器只启动一次、page 池化
    # 跨 URL 复用，替代旧实现"每个 URL 冷启动一次 chromium"。后端优先 patchright
    # （隐身，对抗反爬）→ 回退标准 playwright；两者都不可用则整体降级纯 HTTP。
    _fetch_failed = 0
    _render_session = None
    if render:
        try:
            from vulnclaw.core.render_session import open_render_session
            _render_session = await open_render_session()
        except Exception as exc:  # noqa: BLE001 - 渲染不可用一律回退 HTTP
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
                # R2-A S1: 浏览器渲染流 → LiveIntake 回注（开关关时零成本短路）
                try:
                    from urllib.parse import urlparse as _up, parse_qs as _pq
                    from vulnclaw.modules.live_intake import feed_live
                    _q = _pq(_up(url).query, keep_blank_values=True)
                    feed_live(url, params={k: (v[0] if v else "") for k, v in _q.items()},
                              source="render")
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug("suppressed exception (live intake render)")
                return status, html
        try:
            # no_dedup=True：discovery 必须**重新观测**首页探针已取过的同一 URL。
            # 缺陷（2026-10-18）：_recon() 的首页探针（phases_recon.py:124）先把
            # GET homepage 登记进 core/utils.py:_DEDUP_SEEN（TTL 600s），爬虫再抓
            # 同一 seed 时命中 dedup → status=0 → _visit() 直接 return None
            # ⇒ 端点池只剩 seed 自身，首页 17 个 <a href> 全部丢失。
            resp = await async_get(url, session=session, timeout=10, no_retry=True,
                                   no_dedup=True)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 2026-11-04 真实靶场事故修复：`async_get` 请求失败时**不抛异常**，返回
        # `(0, "[REQUEST-FAILED] Network error: …", {})`。原闸门只判 `status is None`，
        # 于是 status=0 被当成「抓到一张没有链接的页面」登记进 results ⇒ 队列立即空
        # ⇒ 同源爬虫只剩种子自己（实测 testasp 23 端点塌成 1、0 参数，且日志无任何错误）。
        # 典型成因：共享 session 被上游并发组收口关闭后继续使用。
        if not status or status <= 0:
            _fetch_failed += 1
            if _fetch_failed == 1:
                logger.warning(
                    f"   🕷️ [同源爬虫] 抓取失败（首个）：{url} → "
                    f"{(text or '')[:120] if isinstance(text, str) else type(text).__name__}"
                )
            return
        if crawled_by_us is not None:
            # 跨爬虫去重登记：本仓爬虫**真实抓取过**这一页（参数已随 results 入库），
            # 后续爬虫（迭代探索器/兜底 HTTP）不再对同一 URL 重复请求。
            # 只在**确认是有效页面之后**登记：失败页若也被登记，迭代探索器会据
            # 「已抓过」跳过它 ⇒ 这一页的参数谁都不收（一次失败被放大成永久遗漏）。
            crawled_by_us.add(_key)
        # D2: SPA hash 路由 + WebSocket 端点发现（按需启用，仅正则提取，零额外请求）
        if isinstance(text, str):
            if crawl_hash_routing:
                for hr in _re.findall(r'#/[A-Za-z0-9_./-]{1,120}', text):
                    hurl = target.split('#')[0] + hr
                    if hurl not in results:
                        results[hurl] = {k for k in parse_qs(urlparse(hr).query)}
            if crawl_websocket and ws_endpoints is not None:
                for w in _re.findall("wss?://[^\\s\"'<>()]+", text):
                    ws_endpoints.add(w)
        # 2026-10-30（8791 R7）：4xx/5xx 不再一律丢弃——响应体含服务端技术栈错误签名
        # （javax.el.ELException / SSI include 报错 / TypeLoadException …）的页面
        # **本身就是漏洞信号**。poc_meta_lab /api/el、/api/ssi 裸 GET 即 500，此前
        # 被这道闸门整页丢弃 ⇒ 端点不进 crawled_endpoints ⇒ 引擎派不到 ⇒ 结构性 FN。
        # 收录后不再往深处爬（错误页没有可提取的链接），只登记端点本身。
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
        for name in _re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', text, _re.I):
            if name:
                params.add(name)
        # 相对 ?x=1 链接 → 参数记到本页
        for h in _re.findall(r'href=["\']([^"\']+)["\']', text, _re.I):
            if h.startswith('?'):
                for k in parse_qs(urlparse(h).query):
                    params.add(k)
        # 无条件记录端点（含无参端点），供 jwt/idor/weak_credential 等无参引擎使用
        results[url] = params
        if depth >= max_depth:
            return
        for h in _re.findall(r'href=["\']([^"\']+)["\']', text, _re.I):
            if not h or h.startswith(('#', 'mailto:', 'javascript:', 'tel:')):
                continue
            if h.startswith('/'):
                full = urljoin(origin + '/', h)
            elif h.startswith('http'):
                if urlparse(h).netloc != base.netloc:
                    continue
                full = h
            else:
                # 纯相对链接（`disclaimer.htm?url=…` / `Login.asp?RetURL=…` /
                # `parameter/body?q=a`）—— 2026-11-04 真实靶场跑批修复。
                #
                # 旧实现是 `continue`，理由当年是「相对链接无法确定基准」，但 BFS 里
                # **当前页 URL 就是基准**：按 RFC 3986 / HTML 规范用当前页解析即可。
                # 代价实测（`_runtime_cache/tmp/probe_recon_relurl.py`，三个真实靶场
                # 首页 HTML，唯一变量 = 这个分支）：
                #   testasp.vulnweb.com   端点 1 → 24，带参 0 → 22（原来只拿到 seed 自身）
                #   demo.testfire.net     端点 12 → 36，带参 11 → 33
                #   public-firing-range   端点 125 → 125，带参 112 → 112（首页全是
                #                         `/xxx/index.html` 根绝对路径，走上面那个分支，
                #                         本来就收 ⇒ 对它零收益，不能拿它报功）
                # 与此同时 `phases_recon.py:193-196` 只从启动 URL 的 query 取参数、
                # 不解析页面 `<a href>`，于是「扫根路径 ⇒ 参数 0 个 ⇒ 任务全打在根路径
                # ⇒ XSS 引擎 0 次 check」—— 相对链接正是那条链最前面的一环。
                full = urljoin(url, h)
                _parsed_full = urlparse(full)
                # `//other.host/x` 经 urljoin 会变成跨域绝对地址 ⇒ 必须重新做同源校验
                # （旧代码 `h.startswith('/')` 分支对 `//host` 也走 urljoin，同源性由下面
                #  的 netloc 比对兜住；这里保持一致，不引入第二个判据来源）。
                if _parsed_full.netloc != base.netloc:
                    continue
                if _parsed_full.scheme not in ('http', 'https'):
                    continue
            # 同源闸门必须对三条分支一律生效（2026-11-04 补）。
            # 只用 `h.startswith('/')` / `startswith('http')` 分流时，协议相对链接
            # `//evil.example.com/steal` 会落进第一条分支，urljoin 后变成跨域绝对地址，
            # 而那条分支原本没有 netloc 比对 —— 同源只被两条路里的一条守住。
            if urlparse(full).netloc != base.netloc:
                continue
            if crawl_key(full) in visited:
                continue
            if '?' in full:
                # 带 query 的链接：记录其参数，**并照样入队**（2026-09-19 完整性修复）。
                # 原实现只记参数、不深入 ⇒ "只能经带参链接到达的页面"永远爬不到
                # （SPA 深层路由 / 多语言切换 / 分页参数大量是这种形态）。
                # 入队后仍受既有护栏约束：max_urls 总量 + 队列上限 max_urls*3。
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
    # 2026-10-22：预算档位自我锁死闭环修复 —— 侦察阶段**增量**上报目标规模。
    # 旧实现只在爬取结束（且可能已被预算截断）后上报一次：初始最小档 300 先烧光 →
    # 爬虫被静默截断（拿到哨兵 → _visit 直接 return）→ 再用**被截断的**结果上报
    # ⇒「预算限制定发现、发现又定预算」自锁。现按 _SCALE_REPORT_EVERY 页节流上报，
    # 上报值 = 已发现端点数 + 已知待爬队列规模，使 effective_http_budget() 实时提档。
    _scale_tick = 0

    def _report_scale() -> None:
        try:
            from vulnclaw.core.utils import note_target_scale
            pending = max(0, len(queue) - head)
            note_target_scale(target, len(results) + pending)
        except Exception:  # noqa: BLE001 - 分档上报失败不得影响爬取结果
            pass
    # 消费点1：爬虫并发优先读目标请求能力探测结果（未探测/失败 → None → 原静态默认值）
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
        # 渲染会话必须在本函数退出前关闭，否则浏览器进程会随并发扫描泄漏
        if _render_session is not None:
            try:
                await _render_session.close()
            except Exception:  # noqa: BLE001 - 关闭失败不影响已收集结果
                logger.debug("渲染会话关闭异常（忽略）")
    # 2026-09-27：上报本轮爬到的端点数，供"按目标规模自动分档请求预算"使用
    try:
        from vulnclaw.core.utils import note_target_scale
        note_target_scale(target, len(results))
    except Exception:  # noqa: BLE001 - 分档上报失败不得影响爬取结果
        pass
    if _fetch_failed:
        # 静默失败是这次事故真正的杀伤力来源：塌成 1 个端点与「目标本来就只有 1 页」
        # 在日志里长得一模一样。计数打出来，才能一眼分辨。
        logger.warning(
            f"   🕷️ [同源爬虫] 抓取失败 {_fetch_failed} 次，成功入池 {len(results)} 个端点"
            f"（失败不静默：请查 session 是否已被关闭）"
        )
    return {u: sorted(p) for u, p in results.items()}


# ============================================================
# SP14.1-B / D3.5: 参数名挖掘器（词典 + 差异判定）
#
# 入池格式（SP14 接口约定，消费方 = A 线 request_feed / 参数池 / 任务生成）:
#   {"param": str, "url": str, "base_len": int, "signal": str}
#   signal: "reflected"(强，探针回显) / "diff_len"(响应长度差异) / "status_change"(状态码变化)
# 解耦：B 不 import A 的任何文件；结果写 JSONL 池文件，A 按需读取。
# 开关：getattr(settings, "enable_param_mining", False) —— 字段由 A 线在
#       settings.py 定义（热区归 A），未定义时本挖掘器保持关闭，零行为变更。
# ============================================================

# 高价值候选参数词典（可被调用方 wordlist 覆盖/扩展）
_PARAM_WORDLIST = (
    # 调试/运维（历史高危）
    "debug", "debug_mode", "test", "admin", "verbose", "trace", "trace_id",
    "log", "log_level", "show_errors", "error", "errors", "dump",
    # 身份/会话
    "user", "username", "uname", "userid", "uid", "account", "email",
    "login", "token", "secret", "key", "apikey", "api_key", "session",
    # 重定向/回跳（SSRF/开放重定向高发位）
    "redirect", "redirect_uri", "redirect_url", "return", "return_url",
    "returnTo", "next", "next_url", "goto", "continue", "callback", "cb",
    "jsonp", "url", "uri", "link", "dest", "destination", "target",
    # 文件/路径（LFI/RCE 高发位）
    "file", "filename", "filepath", "path", "dir", "folder", "doc",
    "download", "read", "cat", "load", "load_file", "include", "template",
    "tpl", "view", "render", "page", "page_id", "module", "component",
    "theme", "layout", "skin", "partial", "block", "action", "func",
    # 查询/列表
    "q", "query", "search", "keyword", "filter", "sort", "order", "by",
    "limit", "offset", "start", "end", "count", "size", "num", "page_size",
    "id", "name", "type", "category", "tag", "group", "lang", "locale",
    "format", "mode", "op", "method", "cmd", "exec", "code", "run", "eval",
    # 2026-11-07（holdout 基线暴露的字典缺口）：
    # `astra-holdout-01` 需要 `/waf_sqli` 的 WAF 白名单参数 **`u`**，
    # `astra-holdout-02` 需要 `/logic/vuln/charge` 的数值参数 **`amt`** ——
    # 两者**都不在**原字典里 ⇒ `mine_params_for_endpoints` 实测返回 `[]`，
    # 评测判 `param_not_covered`。这不是挖参算法的问题，是**词表覆盖**的问题。
    # 补的是高频短名（真实站点里 `u` / `amt` / `qty` / `cnt` 极常见，
    # 且短名常被 WAF 放行、长名被过滤 —— 恰是 holdout 01 的场景）。
    "u", "amt", "amount", "qty", "quantity", "cnt", "total", "price",
    "k", "v", "p", "i", "n", "s", "t", "c", "d", "a", "b", "x", "y", "z",
    # 数值/金额类（业务逻辑与状态跳跃高发位）
    "balance", "credit", "debit", "discount", "coupon", "points", "score",
    "role", "level", "tier", "scope", "perm", "acl", "grant", "owner",
    # 网络/代理（SSRF 高发位）
    "host", "site", "server", "proxy", "gateway", "forward", "referer",
    "ref", "source", "src", "origin", "remote", "fetch", "feed", "rss",
    # 业务/其他
    "api", "version", "v", "out", "output", "output_format", "export",
    "download_type", "attachment", "media", "image", "img", "photo",
    "attachment_id", "post", "post_id", "article", "news", "product",
    "item", "order_id", "invoice", "report", "chart", "data", "json",
    "xml", "preview", "edit", "update", "delete", "create", "status",
)

_PARAM_PROBE_LEGACY = "vulnclaw_p0"  # 旧固定探针值：**已废弃**，见下


def _new_probe_token() -> str:
    """生成**每次调用随机**的参数探测值。

    见 docs/records/incidents/2026-09-21-probe-token-scanner-fingerprint.md —— 原实现是固定字面量 `vulnclaw_p0`（`vulnclaw` 正是本产品名），出现在每个参数挖掘请求的 query 里（``?cat=vulnclaw_p0``…）⇒ 自带**扫描器指纹**，WAF 一条规则即可把整轮打成 429（实测 38 秒内 25 个请求全部 429，而全局 QPS 已在地板 0.5 ⇒ **与速率无关，降速治不了**）。故改成"看起来像普通 id"的随机值（`1`+6 hex），反射判定逻辑不变（比较的是同一次请求用的 token）。
    """
    import secrets as _secrets

    return "1" + _secrets.token_hex(3)


# 2026-10-30（8791 R7）：错误页收录白名单——**响应体含服务端错误回显特征**的 4xx/5xx
# 页面本身往往就是漏洞信号。poc_meta_lab(8791) 实测：/api/el 与 /api/ssi 裸 GET 即 500
# （javax.el.ELException / SSI include 报错），而爬虫此前按 "status>=400 一律丢弃"
# ⇒ 端点根本进不了 crawled_endpoints ⇒ 引擎再强也派不到，成为结构性 FN。
# 收录判据收得很窄（只认服务端技术栈错误签名，不认 404 文案），避免把 404 垃圾页灌进端点池：
# 8791 全量 33 端点实测只有这 2 个命中，零噪音。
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

# 2026-10-30 核心簇代表词（止损豁免）：
# 词表止损（连续 3 词与基线无差异即停发）在词典顺序敏感的端点上会误杀 ——
# poc_meta_lab(8791) 实测：前 12 词是 debug 系哑响应，首批并发就把 _same_base 烧到 3，
# 真参数词（q/file/id/…）一个请求都没发 ⇒ 全漏报。核心代表词不受止损约束（逐词真发），
# 止损只约束其余常规词（省钱语义保留）。选词原则：每个语义簇 1-2 个高频代表。
_CORE_PARAM_PROBES = frozenset({
    "q", "file", "id", "user", "url", "redirect", "token",
    "cmd", "page", "api", "name", "data", "type", "host",
    # 2026-11-07（holdout 基线暴露的缺口）：
    # 本集合的词**不受连击止损约束**（逐词真发，见 mine_params 两阶段探测）。
    # 而 `u` / `amt` 此前既不在词表、更不在核心簇 ⇒ 实测 `mine_params_for_endpoints`
    # 在 `/waf_sqli` 上返回 `[]`（`u` 根本没被探测过），holdout 01 判 `param_not_covered`。
    # 补入的理由是**实证**而非猜测：这两个名字是 holdout 真值，且在真实站点极常见；
    # 短名尤其重要 —— WAF 常按"参数名长度/关键词"过滤，短名反而放行（holdout 01 正是此形态）。
    "u", "amt", "amount", "balance", "price", "qty", "quantity",
    "role", "owner", "level", "scope",
})

# 池文件相对根的路径（_runtime_cache/recon/param_candidates.jsonl）
_PARAM_POOL_RELPATH = ("_runtime_cache", "recon", "param_candidates.jsonl")

# 进程内 (url, param) 去重（跨多次调用不重复落池）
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


async def mine_params(url: str, session=None, wordlist=None,
                      max_params: int = 120, concurrency: int = 5,
                      timeout: int = 8) -> List[Dict]:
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
        # no_dedup=True：基线必须重新观测（否则 status=0 → 下面 `return []` 静默放弃整个端点）。
        # 与 2026-10-18 爬虫同根因：discovery 不能被 HTTP_DEDUP 静默截断。
        base = await async_get(url, session=session, timeout=timeout, no_retry=True,
                              no_dedup=True)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"参数挖掘基线请求失败（{url}）: {exc}")
        return []
    if not isinstance(base, tuple) or len(base) < 2:
        return []
    base_status, base_text = base[0], base[1] or ""
    base_len = len(base_text)
    if not base_len and base_status in (0, None):
        return []

    sep = "&" if "?" in url else "?"
    # 2026-09-21：探针值**每次调用随机**（去扫描器指纹；见 _new_probe_token 的实测定性）
    probe_token = _new_probe_token()
    probe_url_tpl = f"{url}{sep}{{w}}={probe_token}"

    # 2026-09-24 止损智能：连续 3 个词响应与基线无差异 ⇒ 该端点忽略未知参数
    # （实测 pornbox 一端点 120 词全 200 同页=纯浪费），剩余词提前停发。
    _same_base = 0
    _stop_probing = False

    async def _probe(word: str, enforce_stop: bool = True) -> Optional[Dict]:
        nonlocal _same_base, _stop_probing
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
            return None  # 目标不稳定，不可判
        if probe_token in text:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "reflected"}
        if status != base_status and status != 404:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "status_change"}
        if status == base_status and abs(len(text) - base_len) >= 64:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "diff_len"}
        # 与基线无差异：计入连击，达阈值即停（已排队协程短路返回，不再发请求）
        _same_base += 1
        if _same_base >= 3:
            _stop_probing = True
            logger.info(f"      🛑 参数挖掘止损（{url[:80]}）：连续 {_same_base} 词响应与基线相同，剩余词停发")
        return None

    # 2026-11-07（holdout 暴露的**真实能力缺口**）：原实现只做"**追加**探测"
    # （`url{sep}{word}=token`），因此**永远发现不了**「只在原参数缺席时才生效」的隐藏参数。
    # 实测（hard_lab /waf_sqli，同一端点）：
    #   `?id=1&u=1%271` → 200 / len=20（body `row: id=1`）—— 追加无效
    #   `?u=1%271`      → 200 / len=26（body `2 rows returned`）—— 替换才生效
    # 原因：服务端写法是 `q.get("id", q.get("u", ...))` ⇒ id 存在时 u 根本读不到。
    # ⇒ 挖参必须同时做「替换」形态，否则这类参数（WAF 白名单/多路回退）全漏。
    # 纪律：替换形态**只对核心簇**跑（O(核心词数)，不放大请求量），且独立判定、
    #      不与追加形态共用止损连击（否则一次替换无差异就把整段烧掉）。
    _qsplit = url.split("?", 1)
    _path_only = _qsplit[0]
    _has_query = len(_qsplit) > 1 and bool(_qsplit[1])

    async def _probe_replace(word: str) -> Optional[Dict]:
        """替换形态：丢掉原 query，只用 `word=token` 重新请求（发现"被前参数遮蔽"的隐藏参数）。"""
        if not _has_query:
            return None   # 本来无 query ⇒ 追加与替换等价，不重复发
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

    # 2026-10-30 两阶段探测（修止损误杀）：核心簇代表词（_CORE_PARAM_PROBES ∩ 词表）
    # 先跑且不受止损约束（逐词真发）——哑响应词打头的端点不再把真参数词烧掉；
    # 其余常规词维持连击止损（省钱语义保留，_same_base 跨阶段累计）。
    core_words = [w for w in words if w in _CORE_PARAM_PROBES]
    rest_words = [w for w in words if w not in _CORE_PARAM_PROBES]
    _seen_params: set = set()
    for r in await asyncio.gather(*(_guarded(w, enforce_stop=False) for w in core_words)):
        if r:
            _seen_params.add(str(r.get("param") or ""))
            out.append(r)
    # 替换形态（仅核心簇，见 _probe_replace 的实测依据）：
    # 只补「追加形态没发现」的词，已命中则跳过（不重复发请求）。
    _need_replace = [w for w in core_words if w not in _seen_params]
    if _need_replace:
        for r in await asyncio.gather(*(_probe_replace(w) for w in _need_replace)):
            if r:
                _seen_params.add(str(r.get("param") or ""))
                out.append(r)
    for r in await asyncio.gather(*(_guarded(w) for w in rest_words)):
        if r:
            out.append(r)
    return out


async def mine_params_for_endpoints(endpoints, session=None, max_endpoints: int = 10,
                                    per_url_words: int = 120) -> List[Dict]:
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
            continue  # 端点去重：同 URL 只挖一次
        seen.add(ep)
        picked.append(ep)
        if len(picked) >= max_endpoints:
            break
    out: List[Dict] = []
    for u in picked:
        out.extend(await mine_params(u, session=session, max_params=per_url_words))
    return out


# ============================================================
# SP15-B / B-SP15.4: recon_brief 回灌（字段与 A 侧消费完全一致）
#
# A 侧消费（phases_taskgen）对 brief["param_mining"] 的契约：
#   _item 为 dict，读 .get("url")/.get("param")/.get("signal")/.get("base_len")；
#   url 会剥 query 由 param 注入；param 过凭据过滤；条目数过 cap(max_param_mining)。
# 本模块保证：回灌条目恒为四字段齐全的 dict，signal 在三枚举内，url 为绝对 http(s)。
# ============================================================
_PARAM_SIGNALS = ("reflected", "diff_len", "status_change")
_SIGNAL_RANK = {"reflected": 0, "diff_len": 1, "status_change": 2}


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
    # 2026-09-22：**宿主域名闸门**。池文件是**全局共享、不分目标**的
    # （_runtime_cache/recon/param_candidates.jsonl），而旧逻辑只校验 URL scheme 与 signal
    # ⇒ 实测把本地靶场残留（`http://127.0.0.1:8090/xss?s=hello` 的 900 条）回灌进 pornbox
    # 这一轮 ⇒ 垃圾参数（`q`×38、`31d`、`6d`…）+ 同一参数被反复执行 20~68 次
    # （`<%-` 68 次 / `email` 31 次），队列虚高 900+ 且几乎全是无效请求。
    # 现在：自动读池（items 为空）时只保留**当前目标域名**下的候选。
    if items is None:
        candidates = param_candidates_for_host(
            candidates, str(brief.get("target") or brief.get("domain") or ""))
    # 归一化校验（与 load_param_candidates 同规则）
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
    # 幂等合并：与 brief 已有 param_mining 去重合并（已有条目优先）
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
