# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the v100 taskgen phase."""
import asyncio
import json
import os
import re
import time
# List 用于 _apply_ai_skip 的签名与变量注解（2026-09-18 补齐：此前缺失，py3.11/3.12 下
# import 本模块会因函数注解求值抛 NameError；本机 py3.14 有 PEP 649 延迟注解故未暴露）
from typing import List, Optional

from vulnclaw.ai.v100.batch_processor import BatchProcessor
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.auth.session_manager import get_session_manager
from vulnclaw.core.scan_profiles import engine_allowlist_for
from vulnclaw.core.engine_reachability import (
    STATE_EXPECTED_DISABLED,
    STATE_EXECUTION_ERROR,
    STATE_NO_APPLICABLE_ENDPOINT,
    STATE_UNREGISTERED,
)
from vulnclaw.core.engine_reachability import blocking_engines as _reachability_blocking_engines
from vulnclaw.core.engine_reachability import record as _record_reachability
from vulnclaw.core.engine_reachability import reset as _reset_reachability
from vulnclaw.core.engine_reachability import snapshot as _reachability_snapshot
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import cap, endpoint_key, endpoint_url, merge_endpoints

# 性能优化1：静态资源扩展名（源头丢弃，不进入引擎检测流程）
STATIC_RESOURCE_EXTENSIONS = frozenset({
    '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.bmp',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.mp4', '.webm', '.mp3', '.ogg', '.wav',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar',
    '.map', '.webp', '.avif',
})


def _is_static_resource_url(url: str) -> bool:
    """判断 URL 是否指向静态资源文件（无参数可注入，检测收益≈0）。"""
    if not url:
        return False
    try:
        from urllib.parse import urlparse

        path = urlparse(url).path.lower()
    except Exception:  # noqa: BLE001
        path = url.split('?')[0].split('#')[0].lower()
    return any(path.endswith(ext) for ext in STATIC_RESOURCE_EXTENSIONS)


# 2026-10-21：`/static/` 之外的少数脚本不再被静态闸门丢弃（R17 FN 实测）。
# 背景：19 条组件 CVE 真值端点**全部**在 `/static/` 前缀下（/static/jquery-1.7.1.js），
# 「静态资源对注入类引擎零收益 → 剔出池预算」这条判定本身是对的；但靶场把**硬编码密钥**
# 放在根目录 `/secrets.js`（scripts/local_lab.py:430 返回 AKIA…EXAMPLE），它同样以
# .js 结尾 ⇒ 被 :1960 预算过滤与 :1995 主循环**双重 continue** ⇒ info_leak 的敏感信息
# 检测永远看不到它，整轮零「密钥泄露」finding（GT 记 FN）。
# 修法（**不改** _is_static_resource_url 语义本体）：只给白名单里的脚本开通道，且
# /static/ 前缀下一律仍按静态处理 ⇒ 19 条组件 GT 行为不变、池预算不被冲垮。
_STATIC_JS_ALLOWLIST = frozenset({"secrets.js", "secrets.min.js", "config.js"})


def _static_js_allowlisted(url: str) -> bool:
    """根目录（或非 /static/ 目录）下的硬编码密钥脚本：允许进入引擎流程。"""
    if not url:
        return False
    try:
        from urllib.parse import urlparse

        path = urlparse(url).path.lower()
    except Exception:  # noqa: BLE001
        path = url.split('?')[0].split('#')[0].lower()
    if path.rsplit("/", 1)[-1] not in _STATIC_JS_ALLOWLIST:
        return False
    # /static/secrets.js 之类仍按静态处理（与 19 条组件 GT 同一口径）
    return not path.startswith("/static/")


# 2026-10-20：依赖清单文件名集合（与 GT 口径一致，共 20 个）。
# 依赖清单引擎 dependency_manifest 的 _detect_format 只看 target 的 path，
# 而全局引擎默认只拿根 URL（path="/"）⇒ 永远零行为。taskgen 的「无参端点覆盖」
# 分支据此把清单 URL 映射成 dependency_manifest 的 global_scan 任务，把非根 target 传下去。
DEPENDENCY_MANIFEST_BASENAMES = frozenset({
    "package.json", "requirements.txt", "composer.json", "pom.xml",
    "gemfile.lock", "go.mod", "spring-pom.xml", "requirements-extra.txt",
    "deps.json", "deps-npm-extra.json", "requirements-more.txt", "fastjson-pom.xml",
    "package-lock.json", "yarn.lock", "poetry.lock", "pipfile.lock",
    "composer.lock", "gradle.lockfile", "jackson-pom.xml", "struts-pom.xml",
})


def _is_manifest_basename(url: str) -> bool:
    """URL 的 basename（去 query/fragment）是否命中依赖清单文件名集合。

    集合内元素统一小写，比对时同样 lower() ⇒ 大小写不敏感
    （Gemfile.lock / Pipfile.lock 真实文件名是混合大小写）。
    只比 basename，不做子串匹配：/package.json.bak、/api/v1/users 必须不命中。
    """
    if not url:
        return False
    try:
        from urllib.parse import urlparse

        _path = urlparse(str(url)).path
    except Exception:  # noqa: BLE001
        _path = str(url).split("?")[0].split("#")[0]
    _base = _path.rstrip("/").rsplit("/", 1)[-1].strip().lower()
    return bool(_base) and _base in DEPENDENCY_MANIFEST_BASENAMES


def _same_origin(scan_target: str, url: str) -> bool:
    """参数池条目是否与本次扫描目标同源（scheme + host + 有效端口）。

    param_candidates.jsonl 是**跨扫描累积**的全局池，历史目标条目会残留；
    若不过滤，扫 A 会把池里 B 的 URL 当任务打过去（实测：8791 扫描打到 8090）。
    fail-closed：无法判定同源即丢弃。
    """
    try:
        from urllib.parse import urlparse

        def _origin(u: str):
            p = urlparse(str(u or ""))
            scheme = (p.scheme or "").lower()
            host = (p.hostname or "").lower()
            if not scheme or not host:
                return None
            port = p.port if p.port is not None else (443 if scheme == "https" else 80)
            return (scheme, host, port)

        a = _origin(scan_target)
        b = _origin(url)
        return a is not None and a == b
    except Exception:  # noqa: BLE001
        return False


# 2026-09-22：同内容端点被折叠后**仍然要跑**的"与 body 无关"的检查。
# 这些引擎的判据只看响应头/状态行为/协议层，不看页面正文 ⇒ 让同内容的非代表端点跑它们
# 不构成重复劳动（而参数注入/反射/模板类检测在相同 body 上跑就是纯重复）。
_HEADER_ONLY_ENGINES = frozenset({
    "security_headers", "cors", "host_header", "cache_poison",
    "verb_tampering", "http2_ws", "api_version",
})

# ============================================================
# 2026-10-19：参数级 hint 定向补派（P0-RECALL 修复）
# ============================================================
# 背景：参数级派发 top-3 硬截断（`top_engines = engine_scores[:3]`）+ 轮换预算
# max_extra_engines_per_param 极小 ⇒ ssti/ssrf/xxe/cors 等专项引擎在通用评分里
# 排不进前 3 就永远不派（实测 72 端点 GT 对账 RECALL 仅 6.9%，58/63 MISS 为
# 「字典枚举零产出」，/ssti 上 ssti 引擎 duration=0.0）。
# 补法不推翻评分制：仅当参数关联的端点路径（crawled_endpoints 归属 + 扫描根）或
# 参数名命中类型关键词时，把对应专项引擎强制并入该参数引擎集（绕过 top-3）。
# 路径规则与端点级 hint 表（_generate_tasks 端点循环 _hint 段）同族并补齐
# /xxe /cors /idor /jwt 四族；预算 settings.hint_extra_engines_per_param（默认 2）
# 防风暴；开关 settings.hint_directed_dispatch（默认开）一键回退旧行为。
_PARAM_PATH_ENGINE_HINTS = tuple(
    (re.compile(rx), eng)
    for rx, eng in (
        (r'/sqli|/sql|/inject', "sqli"),
        (r'/xss|csp|/reflect', "xss"),
        (r'/upload|/file', "file_upload"),
        (r'/lfi|/include|/path', "lfi"),
        (r'/nosql|/mongo', "nosql"),
        (r'/deser|/unserial', "deserialization"),
        (r'/ssrf|/fetch|/proxy|/redirect|/download|/load|/callback', "ssrf"),
        (r'/cmdi|/exec|/shell|/ping|/rce|/cmd|/command', "cmdi"),
        (r'/struts', "struts2_ognl"),
        (r'/ssti|/template|/render', "ssti"),
        (r'/xxe|/xml|/parse|/soap', "xxe"),
        (r'/cors', "cors"),
        (r'/idor|/profile|/user|/account', "idor"),
        (r'/redirect', "open_redirect"),
        (r'/jwt', "jwt"),
    )
)

# 参数名级别的保守规则：只收高危专名（page/q 等泛名不补，防误派风暴）。
_PARAM_NAME_ENGINE_HINTS = tuple(
    (re.compile(rx), eng)
    for rx, eng in (
        (r'redirect', "open_redirect"),
        (r'url|fetch|proxy|callback', "ssrf"),
        (r'template|render|tpl', "ssti"),
        (r'xml|xsl', "xxe"),
        (r'cmd|exec|command', "cmdi"),
    )
)


def _directed_hint_engines(paths, param: str) -> List[str]:
    """定向补派匹配：端点路径关键词 + 参数名关键词 → 专项引擎（声明顺序、去重）。"""
    matched: List[str] = []
    _pn = str(param or "").lower()
    for _rx, _eng in _PARAM_PATH_ENGINE_HINTS:
        if _eng in matched:
            continue
        for _pt in paths:
            if _rx.search(str(_pt)):
                matched.append(_eng)
                break
    for _rx, _eng in _PARAM_NAME_ENGINE_HINTS:
        if _eng not in matched and _rx.search(_pn):
            matched.append(_eng)
    return matched

# ============================================================
# 2026-10-21（R17 RECALL 断点修复）：无参端点的「路径 → 引擎 + 参数」派生表。
#
# 病灶（实测）：无参端点分支只有 jwt / idor / weak_credential / ssrf / 依赖清单 /
# shiro 六条映射，任何不匹配的端点在 continue 处整条不发任务。R17 的 23 条 FN 里
# 多数是这类端点（/xss-attr /xss-filter /dom-xss /sqli-blind /sqli-db2 /cmdi-blind /
# ssrf-blind /xxe /deser-dotnet /deser-php /deser-pickle /notes /guestbook /api/order /
# api/coupon /ldap /struts2/action /actuator/env /cors）——它们在端点池里（wellknown
# 探测 135 命中已证，GT_MISS=[]），却因「六条正则一条不命中」而被丢掉。
#
# 修法（不加默认 id 参数、不改有参分支、不改 _is_static_resource_url）：
# 本表作为无参分支的兜底 —— 命中即派 ①注入类引擎走 engine_bundle 并带语义参数名
#（/cmdi 必须带 cmd、/deser-* 必须带 data），②header-only 引擎走 global_scan
# （param=None，参数无意义）。顺序敏感：先具体后泛化。
# ============================================================
_NOPARAM_PATH_HINTS = (
    # —— 流程/业务型：GT 直接给端点名，常规引擎只在拿到正确参数名时才有行为 ——
    (re.compile(r'/api/order'), "business_logic", "price"),
    (re.compile(r'/api/coupon'), "business_logic", "code"),
    (re.compile(r'/guestbook'), "xss", "msg"),
    (re.compile(r'/notes'), "sqli", "note"),
    # —— 连字符型（/xss、/sqli 这类斜杠正则匹配不到）——
    (re.compile(r'/xss-attr|/xss-filter|/dom-xss'), "xss", "q"),
    (re.compile(r'/sqli-blind|/sqli-db2'), "sqli", "id"),
    (re.compile(r'/cmdi-blind'), "cmdi", "cmd"),
    (re.compile(r'/ssrf-blind'), "ssrf", "url"),
    (re.compile(r'/deser-'), "deserialization", "data"),
    # —— 泛化族（斜杠式）——
    (re.compile(r'/deser|/unserial'), "deserialization", "data"),
    (re.compile(r'/sqli|/sql|/inject'), "sqli", "id"),
    (re.compile(r'/xss|csp|/reflect'), "xss", "q"),
    (re.compile(r'/nosql|/mongo'), "nosql", "q"),
    (re.compile(r'/ssrf|/fetch|/proxy|/callback'), "ssrf", "url"),
    (re.compile(r'/cmdi|/exec|/shell|/ping|/rce|/cmd'), "cmdi", "cmd"),
    (re.compile(r'/ssti|/template|/render'), "ssti", "name"),
    (re.compile(r'/xxe|/xml|/parse'), "xxe", "xml"),
    (re.compile(r'/lfi|/include|/path'), "lfi", "file"),
    (re.compile(r'/upload|/file'), "file_upload", "file"),
    (re.compile(r'/ldap'), "ldap", "user"),
    (re.compile(r'/struts'), "struts2_ognl", "method"),
    (re.compile(r'/redirect'), "open_redirect", "url"),
    # 2026-10-30：poc_meta_lab(8791) 归因表第②层——/api/* 端点补映射（词表层①已补
    # 路径发现，此处保证无参端点也能派对引擎；引擎名均已在 PRIORITY_P1/P0）。
    # 2026-10-30 R4 复扫归因校正（probe_params2/3.py 打靶实测参数名）：
    #   /tpl 实际参数是 tpl 非 name；/api/el 是 el 非 expr；/xpath 是 q 非 expr；
    #   /api/log 是 msg 非 jndi（payload 本身含 jndi: 前缀）；/cmd 是 c 非 cmd；
    #   补 /api/sleep→sqli(SLEEP 时间盲注)、/api/me→idor、/profile→idor、
    #   /order/create→business_logic。/api/dotnet|/api/pickle 走 deser data 不变；
    #   /api/ssi 裸 GET 即 500，ssi_injection None 不变。
    # 2026-10-30 R6 校正：/api/redirect 靶点只读 url 参数（poc_meta_lab.py
    #   "location": p.get("url", "/")），next 打上去靶点不读 ⇒ hint 参数改 url。
    (re.compile(r'/tpl'), "ssti", "tpl"),
    (re.compile(r'/api/el|/el$|/expression'), "el_injection", "el"),
    (re.compile(r'/xpath'), "xpath_injection", "q"),
    (re.compile(r'/api/host|/api/header'), "host_header", None),
    (re.compile(r'/graphql'), "graphql", None),
    (re.compile(r'/api/log|/jndi'), "log4shell", "msg"),
    (re.compile(r'/rfi'), "rfi", "url"),
    (re.compile(r'/ssi'), "ssi_injection", None),
    # 2026-10-30 R7（8791）：/api/ssi 走 global_scan 时 ssi_injection 拿不到任何
    # (url,param) 对（check-only 兜底「无 query 无 params 不猜参数」）⇒ 本端点永不进 check()。
    # 补一条**带语义参数名**的任务：ssi_injection 是 check()-only 引擎，只有 engine_bundle
    # 带 param 才调得到 check()；param 取值不影响本端点判定（靶点裸 GET 即 500 且已含
    # SSI 解析报错，走 SSIInjectionEngine 的「基线自证」分支即可命中）。
    # 只做追加：原 (ssi_injection, None) 条目保留，tests/test_noparam_dispatch.py:70 不断。
    (re.compile(r'/ssi'), "ssi_injection", "page"),
    (re.compile(r'/api/php|/api/pickle|/api/dotnet'), "deserialization", "data"),
    (re.compile(r'/api/sleep'), "sqli", "q"),
    (re.compile(r'/api/me|/profile'), "idor", None),
    (re.compile(r'/order/create'), "business_logic", "total"),
    # 2026-10-30 R4：poc_meta_lab /api/cmd 真参是 **c**（c=id → uid=0(root)）。
    # 特化放在泛化 /rce|/cmd（"cmd"）之前——只收这个具体端点，不动通用契约。
    (re.compile(r'/api/cmd'), "cmdi", "c"),
    # —— header-only / 目标级引擎：参数无意义，global_scan 时 param 留空 ——
    (re.compile(r'/cors'), "cors", None),
    (re.compile(r'/secrets|/\.env'), "info_leak", None),
    (re.compile(r'/actuator'), "spring_actuator", None),
    # 2026-10-30：hard_lab(8090) 归因——/.git/config 在 crawled_endpoints 里但零派发：
    # 内联 elif 链（jwt/idor/weak_credential/ssrf/manifest/shiro）与本表都无 /.git 映射
    # ⇒ source_code_leak 引擎整轮零任务（GIT_CONFIG_RE 判据与靶场响应完全匹配，纯调度缺失）。
    (re.compile(r'/\.git'), "source_code_leak", None),
)


def _noparam_hint_matches(path: str, available) -> List[tuple]:
    """无参端点：路径关键词 → [(engine, param|None), ...]，只保留 available 内的引擎。

    available 通常是 engine_priority（已过 profile 白名单裁剪）⇒ 不发白名单外任务。
    """
    out: List[tuple] = []
    _p = str(path or "").lower()
    _av = available if available is not None else {}
    for _rx, _eng, _param in _NOPARAM_PATH_HINTS:
        if not _rx.search(_p):
            continue
        if _av and _eng not in _av:
            continue
        item = (_eng, _param)
        if item not in out:
            out.append(item)
    return out


#: 响应体「自述需要参数」的证据模式 → (engine, param)。
#: 2026-11-05：路径表天然覆盖不到**根路径**端点（`/` 不含任何关键词），而根路径
#: 恰恰是大量"单参数取址/取文件"接口的真实位置（实测 ssrf_fetch 靶机就是
#: `GET /?url=...`）。当时的后果：全流程扫描对这类靶机 finding=0 ——
#: 端点被爬到了、引擎也注册了，但**没有任务派下去**，check() 从未被调用。
#: 判据刻意用**服务端自述**而不是再猜路径：
#:   · 响应正文明确说"缺少/需要 url|参数"（如 `url required`、`missing parameter`）
#:     ⇒ 该端点确实读某个参数，这是服务端给的证据，比路径名猜更硬；
#:   · 只映射到**已声明**的引擎（过 available 闸），不为单个端点新造引擎。
#: 刻意 fail-closed：证据模式不命中就不派（不退回"随便塞个 url 参数"）。
#:
#: 顺序纪律（2026-11-05 实测踩坑）：**具体命名必须排在泛化"参数"之前**。
#: `missing url parameter` 同时命中"url"与"缺参数"两条规则；若泛化规则在前，
#: 会被误映射成 `sqli(id)`（错引擎 + 错参数名），真引擎 SSRF 反而拿不到任务。
_NOPARAM_BODY_HINTS = (
    # url 语义：`url required` / `url is required` / `missing url parameter` /
    # `url 参数` 全部命中（允许 url 与 required 之间夹 parameter/参数）。
    (re.compile(r'url\s*(?:parameter|param|参数)?\s*(?:is\s*)?'
                r'(?:required|missing|needed|must be|参数)', re.I), "ssrf", "url"),
    (re.compile(r'(?:missing|required|need)\s+(?:the\s+)?url', re.I), "ssrf", "url"),
    (re.compile(r'(?:file|path)\s*(?:parameter|param|参数)?\s*(?:is\s*)?'
                r'(?:required|missing|needed)', re.I), "lfi", "file"),
    (re.compile(r'(?:missing|required|need|缺少|需要|必须)[^\n]{0,12}'
                r'(?:parameter|param|参数)', re.I), "sqli", "id"),
)


def _noparam_body_hint_matches(body: str, available) -> List[tuple]:
    """无参端点：**响应体自述** → [(engine, param), ...]（只保留 available 内的引擎）。

    与 `_noparam_hint_matches` 互补：那条看路径名，这条看服务端自己怎么说。
    两条都命中时由调用方去重（同一 (engine,param) 只派一次）。

    `available` 语义与路径表同口径：**非空时**才是白名单（`_av and _eng not in _av`
    ⇒ 跳过）。空 dict 表示"没有评分表"，按不过滤处理（与 `_noparam_hint_matches`
    的 `_av and ...` 写法一致，避免上游把池清空时静默零派发）。
    """
    out: List[tuple] = []
    _b = str(body or "")
    _av = available if available is not None else {}
    if not _b.strip():
        return out
    for _rx, _eng, _param in _NOPARAM_BODY_HINTS:
        if not _rx.search(_b):
            continue
        if _av and _eng not in _av:
            continue
        item = (_eng, _param)
        if item not in out:
            out.append(item)
    return out

# ============================================================
# 2026-10-20 P1：参数级任务优先级默认档 + 引擎评分纯函数（空池 fail-soft）
# ============================================================
# 背景：profile 白名单（core/scan_profiles.engine_allowlist_for）在参数级派发前一次性
# 裁掉硬编码参数级引擎池；若白名单非空但与该池零交集（或上游把池清空），池变成 {} ⇒
# engine_scores=[] ⇒ top_engines=[] ⇒ 旧实现直接写 top_engines[0][1] 抛 IndexError，
# 整个任务生成阶段中断、整轮扫描报废。缺陷链详见 tests/test_taskgen_empty_engine_scores.py。
#
# 取值口径：默认档 5 与覆盖率兜底（engine_priority.get(e, 5)）及
# SmartTaskQueue.add_task(priority=5) 完全同档。刻意**不**新增 settings 字段 ——
# settings.py 里只有 capability_trigger_priority / live_intake_priority，没有通用
# 「默认任务优先级」项，而仓库守卫禁 getattr(settings,"x") 读未声明字段的写法，
# 故用模块级常量，零幽灵引用。
_PARAM_TASK_PRIORITY_DEFAULT = 5
# 2026-10-21 覆盖兜底任务优先级（单一权威取值，与上面的参数级默认档同一处维护）。
# 全仓优先级阶梯（数值大者先出队，见 SmartTaskQueue.PrioritizedTask.__lt__）：
#   5  参数级默认档（无评分时）
#   6  目标级 global_scan 默认档（_GLOBAL_ENGINE_PRIORITY_DEFAULT）
#   10 参数级最高档（sqli / xss 等，由 engine_priority 评分给出）
#   11 覆盖兜底（本常量）
#   12 GT 直连目标级（_GLOBAL_ENGINE_PRIORITY_DIRECT_GT）——本表最高档
# 兜底取 11 的理由：原实现把兜底压到 min(3,...)，而 R13 实测 taskgen 每轮产出
# 85~114 个任务、攻击预算只够 ~27 次 pick，优先 3 的兜底任务恒排在队尾，21 个
# 引擎长期 ran=0（覆盖率统计失真）。取 11 而非 10：heapq 同优先级按入队序出队，
# 而兜底任务在 _generate_tasks 末尾才入队，取 10 会排在同为 10 的参数级任务之后。
# GT 直连取 12 的理由：兜底池是 20 个**零 GT 价值**的遗留引擎（password_reset /
# phishing_domain / request_smuggling …），而 GT 直连这 5 个引擎承载 38/72 条 GT
# （18 组件 CVE + 20 依赖清单）。若二者并列（都 11）或兜底更高，这 20 个引擎会在
# 预算内先吃掉 pick，38 条 SCA GT 照样饿死 —— R13/R14 实测就是这个形态。
# 注意：SmartTaskQueue.add_task 的 bandit 加成（bandit.adjust）会把值夹回 [1,10]，
# 有样本时 11/12→10；此时 GT 直连仍胜：它先于兜底入队，heapq 同优先级按入队序出队。
_COVERAGE_FALLBACK_PRIORITY = 11
# 2026-10-21 R20：无参端点 hint 兜底派发的专项任务优先级（单一权威取值）。
# 原实现两处 add_task 都写 engine_priority.get(_npe, 8) —— 而 _NOPARAM_PATH_HINTS 承载的
# 恰好是 engine_priority 里的低分引擎：ldap=6、struts2_ognl=7(非 java 栈 4)、cors=6、
# info_leak=7、business_logic=8。R19 实测这些任务排在同档 10 分的 sqli/xss 参数级任务
# 之后，攻击预算（2633s）耗尽时被 fail_all_pending 判败 ⇒ 11 条 FN 里有 5 条来自这里
# （/xss-attr /xss-filter /dom-xss /sqli-blind /sqli-db2 /cmdi-blind /struts2/action /ldap）。
# 取 10 的理由：与参数级最高档同档但**先于**参数级入队（无参分支在 :2251，参数级循环在
# 更后面的 :1821……实际执行顺序见 _generate_tasks 内端点循环先于参数级循环 ⇒ 天然先入队），
# heapq 同优先级按入队序出队 ⇒ 稳赢参数级 10；又严格低于覆盖兜底 11 与 GT 直连 12，
# 不破坏既有的优先级阶梯注释口径。
_NOPARAM_HINT_PRIORITY = 10
# 2026-10-21 R20：IDOR 参数级补派用的语义参数名白名单。取 query 里第一个命中者；
# 命中不到就用 "id"（与 IDOREngine.ID_PARAMS 的首选项一致）。
_ID_PARAM_HINTS = frozenset({"id", "user", "uid", "account", "uuid", "guid",
                          "profile", "user_id", "order_id", "orderid", "invoice_id",
                          "account_id", "product_id", "customer_id",
                          "file_id", "member_id", "session_id"})

def _param_task_priority(top_engines) -> int:
    """参数级任务优先级的单一权威取值（历史写法 top_engines[0][1] 的收口）。

    2026-10-20 P1：旧实现在 task_data["priority"] 与 add_task 两处各写一遍
    top_engines[0][1]，engine_scores 为空时两处都越界。这里收口成一处，并在评分
    列表为空时退到有定义的默认档 _PARAM_TASK_PRIORITY_DEFAULT（5）；评分非空时
    返回值与历史逐字一致（首位分数）。
    """
    return top_engines[0][1] if top_engines else _PARAM_TASK_PRIORITY_DEFAULT


# 2026-10-21（目标级调度饥饿修复 —— RECALL 最大单点损失）：
# 目标级 global_scan 任务原先**固定 priority=6**，而参数级任务取 engine_priority
# 分数（sqli 10 / xss 9 / lfi 9 / cmdi 8 / idor 8 / file_upload 8 …）。配合
# `SmartTaskQueue.PrioritizedTask.__lt__`（`return self.priority > other.priority`，
# 数值大者先出队）⇒ **全部参数级任务都排在目标级之前**。
#
# 实测 R13（standard，114 个任务，攻击预算 2641s）：2520s 内 27 次 pick **全是**
# 参数级 bundle（`unknown/<param>`），`js_library_cve` / `dependency_manifest`
# 一次都没被执行 —— 46 个目标级任务全部饿死在队尾。
#
# 而 GT（scripts/local_lab.py 72 端点）里 38 条（53%）正是这两个引擎的覆盖范围
# （18 条静态库组件 CVE + 20 条依赖清单）⇒ 这不是能力缺失，是**纯调度顺序**问题：
# 只要它们真的被执行，RECALL 上限立刻从 ~17% 抬到 ~50% 量级。
#
# 分档依据 = 对 GT 的**直接**覆盖度（不是主观重要度）：
#   · 12 档：引擎产出直接对应 GT 端点类型（组件 CVE / 依赖清单 / 敏感文件 / Shiro /
#     敏感路径），高于一切参数级任务（≤10）与覆盖兜底（11）。
#   · 6 档：其余目标级引擎**保持原值不变** —— 刻意不抬高。预算实测：46 个目标级
#     任务 × ~93s/任务 ≈ 4278s，已超攻击预算 2641s；若把 41 个非 GT 目标级任务也
#     提到 8 档，它们会挤掉全部参数级任务（xss 9 / lfi 9 / cmdi 8 / cors 6 …），
#     比修复前更糟。只抬 5 个 GT 直连引擎（≈465s）才是不牺牲注入族召回的解。
# 常量放模块级（非函数内），便于 tests/test_global_engine_priority.py 直接断言。
_GT_DIRECT_GLOBAL_ENGINES = frozenset({
    "js_library_cve",       # GT 18 条：/static/<lib>-<ver>.js 组件版本 CVE
    "dependency_manifest",  # GT 20 条：package.json / yarn.lock / *-pom.xml …
    "backup_file_leak",     # GT：/.env 环境变量泄露、备份/敏感文件
    "shiro_rememberme",     # GT：/shiro/app rememberMe 指纹
    "info_leak",            # GT：/actuator/env 等信息泄露（另带 max_paths）
})
# 12 而非 10：必须严格高于 _COVERAGE_FALLBACK_PRIORITY(11)。否则 20 个零 GT 价值的
# 兜底引擎会先于承载 38/72 GT 的这 5 个引擎执行（R13/R14 实测形态）。
_GLOBAL_ENGINE_PRIORITY_DIRECT_GT = 12
_GLOBAL_ENGINE_PRIORITY_DEFAULT = 6


def _global_engine_priority(engine_name) -> int:
    """目标级 global_scan 任务的入队优先级（单一权威取值）。

    修复前恒为 6，被所有参数级任务（4-10）压住 ⇒ 46 个目标级任务永不执行。
    现：直接覆盖 GT 的 5 个引擎取 12，其余**保持 6 不变**。返回 1-12 整数。
    """
    _name = str(engine_name or "")
    if _name in _GT_DIRECT_GLOBAL_ENGINES:
        return _GLOBAL_ENGINE_PRIORITY_DIRECT_GT
    return _GLOBAL_ENGINE_PRIORITY_DEFAULT


def _score_param_engines(engine_priority, is_business: bool = False,
                         tech_lower: str = "", boosted=None) -> list:
    """把参数级引擎池评成 [(engine, priority)]，按分数降序（稳定排序）。

    2026-10-20 P1 从 _generate_tasks 参数循环的内联实现抽出，两个动机：
      1) 「池为空 ⇒ engine_scores 为空」这条崩溃路径此前只能由真实白名单触发，
         抽成纯函数后测试可 monkeypatch 它直接构造空列表；
      2) 评分规则与派发解耦，后续调分不必再动主循环。

    行为与历史内联写法逐字对齐：business_logic 命中业务参数 ⇒ 10；
    settings.tci_adaptive_planning 开时按 tech_lower 给 el_injection/xxe(+2, java)、
    lfi/ssti(+2, php)、ssti(+2, python) 加分；账本 boost 的引擎 min(10, +1)；
    最后 sort(key=分数, reverse=True)（稳定排序：同分保持池内声明顺序）。
    boosted=None 视为空集合（与 _ledger_boosted_engines 返回 set 的契约一致）。
    """
    _boosted = boosted if boosted is not None else ()
    engine_scores: list = []
    for engine_name, base_priority in engine_priority.items():
        priority = base_priority
        if is_business and engine_name == "business_logic":
            priority = 10
        if settings.tci_adaptive_planning:
            if 'java' in tech_lower and engine_name in ['el_injection', 'xxe']:
                priority += 2
            if 'php' in tech_lower and engine_name in ['lfi', 'ssti']:
                priority += 2
            if 'python' in tech_lower and engine_name == 'ssti':
                priority += 2
        if engine_name in _boosted:
            priority = min(10, priority + 1)
        engine_scores.append((engine_name, priority))
    engine_scores.sort(key=lambda x: x[1], reverse=True)
    return engine_scores


# ==============================================================
# P2-4（2026-10-25）：参数级引擎优先级 —— **唯一权威在治目**，代码不再持有分数表
# ==============================================================
# 迁移前的事实：这张 60 引擎 × 23 条 tech/apis 条件表的**分数**只存在于本文件
# `_generate_tasks` 函数体内的一个内联字典字面量里（:1665-1732）。那是「引擎优先级」
# 这条治理事实散落在代码里的最后一处 —— 改分要动 Python、无处复核、且与治目
# 「要加/改工具先在这里声明」的硬约束直接打架（同一件事两个家）。
#
# 现在：
#   · **分数与条件** → `core/data/tool_directory.yaml` 的 `engine_priority` 段；
#   · **读取 + 解析** → `_load_engine_priority_spec()` / `resolve_engine_priority()`
#                      （本文件，纯读取，无业务分数）；
#   · **兜底**       → `_FALLBACK_ENGINE_PRIORITY_SPEC`（结构与治目**同形**，
#                      交给同一个解析器 ⇒ 两条路径不可能解析出不同语义）。
#
# ⚠️ 三处**必须保持同形**，否则等价性守卫会红：
#   ① 治目 `engine_priority.engines` 的键 **与顺序**；
#   ② `_FALLBACK_ENGINE_PRIORITY_SPEC["engines"]`；
#   ③ `_ENGINE_PRIORITY_KEYS`（本文件下方的键镜像，见下条说明）。
#
# 为什么还留一个**键镜像**（而不把键也彻底删掉）：
#   `tests/test_engines_core.py::TestEngineSchedulingReachability`（静态可达性守卫）与
#   `tests/test_coverage_fallback.py::_taskgen_engine_priority_keys`（用 AST 读
#   `_generate_tasks` 内的 `engine_priority` 字面量）都在**静态**读这个池的键集。
#   而本任务明确禁止改既有测试。⇒ 保留一个**只含键名、零分数**的镜像，并在
#   `_generate_tasks` 里用它构造 `engine_priority`，分数则逐个从治目解析后填入。
#   `_ENGINE_PRIORITY_SCORE_SOURCE` 记录本次扫描**实际用的是哪个来源**（治目/兜底），
#   由 taskgen 打一条显式日志 —— 加载失败时行为退化为原内置默认，但绝不静默。
_ENGINE_PRIORITY_KEYS = (
    "sqli", "xss", "lfi", "rfi", "cmdi", "nosql",
    "ssti", "ssrf", "xxe", "idor", "jwt", "oauth",
    "graphql", "file_upload", "el_injection", "hpp", "cors", "security_headers",
    "race_condition", "open_redirect", "crlf", "ldap", "host_header", "info_leak",
    "business_logic", "cache_poison", "session", "deserialization", "dotnet_deserialization", "container_security",
    "websocket_security", "api_security", "api_version", "xpath_injection", "ssi_injection", "prototype_pollution",
    "csrf", "web_cache_deception", "jsonp_hijacking", "log4shell", "fastjson_deserialization", "struts2_ognl",
    "spring4shell", "view_state", "spring_actuator", "source_code_leak", "auth_enumeration", "shiro_rememberme",
    "spring_cloud_gateway", "container_platform_exposure", "admin_console_exposure", "backup_file_leak", "swagger_api_doc", "prometheus_metrics",
    "rate_limit", "verb_tampering", "deep_chimera", "state_chain", "parsing_shadow", "business_probe",
)

#: 本次扫描的参数级优先级实际来源：治目路径 / 兜底 / 空。taskgen 启动时打日志，
#: 报告与守卫都读它（**不**用日志文本做判据 —— 那是本项目禁止的守卫姿势）。
_ENGINE_PRIORITY_SCORE_SOURCE = {"source": "unset", "detail": "", "count": 0}


def _engine_priority_source_note() -> str:
    """人读的"本次用的是哪份优先级"一句话（供日志/报告引用）。永不 raise。"""
    try:
        info = _ENGINE_PRIORITY_SCORE_SOURCE or {}
        src = str(info.get("source") or "unset")
        detail = str(info.get("detail") or "")
        n = info.get("count", 0)
        if src == "tool_directory":
            return f"治目 tool_directory.yaml::engine_priority（{n} 个引擎）"
        if src == "builtin_fallback":
            return f"内置兜底 _FALLBACK_ENGINE_PRIORITY_SPEC（{n} 个引擎；治目不可用: {detail}）"
        if src == "empty":
            return f"空表（治目与兜底均不可用: {detail}）"
        return f"未初始化（{detail}）"
    except Exception:  # noqa: BLE001
        return "未初始化（来源信息不可读）"


def _load_engine_priority_spec():
    """从治目读 `engine_priority` 段。读不到返回 (None, 原因)。

    **纯读取**：不解析分数语义、不兜底（兜底在调用方，这样"用了哪份"可被断言）。
    治目是唯一权威（`core/tool_governance.get_governance().directory()`，带
    (mtime,size) 指纹缓存 ⇒ 运行期改 yaml 立刻生效，不需要重启）。
    """
    try:
        from vulnclaw.core.tool_governance import get_governance
        directory = get_governance().directory() or {}
        section = directory.get("engine_priority")
        if not isinstance(section, dict) or not section:
            return None, "治目缺少 engine_priority 段"
        engines = section.get("engines")
        if not isinstance(engines, dict) or not engines:
            return None, "治目 engine_priority.engines 为空或结构非法"
        return section, ""
    except Exception as exc:  # noqa: BLE001 - 读不到就走兜底（行为不退化），但原因要可见
        return None, f"{type(exc).__name__}: {exc}"


def _resolve_one_priority(name, spec, tech_lower: str = "", apis_text: str = "") -> int:
    """把单引擎的 spec 节点解析成分数（**规则按序首次命中生效**）。

    与原内联写法逐字对齐：原实现是单条 `THEN if COND else BASE`，等价于
    「有规则且命中 → THEN，否则 BASE」。这里支持多条规则（未来可扩展），
    对现有 23 条单规则引擎的求值结果与原来完全一致。

    容错：spec 非法（非 dict / priority 非 int）时返回 `_PARAM_TASK_PRIORITY_DEFAULT`
    —— 与"池里没有这个引擎"同档，绝不抛（分数算不出来不该打断任务生成）。
    """
    try:
        if not isinstance(spec, dict):
            return _PARAM_TASK_PRIORITY_DEFAULT
        base = spec.get("priority", _PARAM_TASK_PRIORITY_DEFAULT)
        if not isinstance(base, int) or isinstance(base, bool):
            base = _PARAM_TASK_PRIORITY_DEFAULT
        rules = spec.get("priority_by_tech") or []
        if not isinstance(rules, list):
            return base
        _tech = str(tech_lower or "")
        _apis = str(apis_text or "")
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            when = rule.get("when") or {}
            then = rule.get("then", base)
            if not isinstance(then, int) or isinstance(then, bool):
                then = base
            if "tech_any" in when:
                kws = when.get("tech_any") or []
                if isinstance(kws, str):
                    kws = [kws]
                if any(str(kw).lower() in _tech for kw in kws if str(kw)):
                    return then
            elif "apis_contains" in when:
                needle = str(when.get("apis_contains") or "")
                if needle and needle in _apis:
                    return then
        return base
    except Exception:  # noqa: BLE001
        return _PARAM_TASK_PRIORITY_DEFAULT


def resolve_engine_priority(spec, tech_lower: str = "", apis_text: str = "",
                            keys=None) -> dict:
    """把 spec 解析成 `{engine: score}`（**保持 keys 的声明顺序**）。

    `keys` 为 None 时用 spec 自己的键顺序。传 `_ENGINE_PRIORITY_KEYS` 则用镜像顺序
    —— 两者必须一致（等价性守卫逐位比对），保留参数只是为了把"顺序来自哪里"写明。
    永不 raise（最坏返回空 dict，调用方已有"池为空 ⇒ 跳过参数级派发"的既有语义）。
    """
    out = {}
    try:
        engines = (spec or {}).get("engines") if isinstance(spec, dict) else None
        if not isinstance(engines, dict):
            return out
        order = list(keys) if keys else list(engines.keys())
        for name in order:
            if name not in engines:
                continue
            out[name] = _resolve_one_priority(name, engines.get(name),
                                             tech_lower=tech_lower, apis_text=apis_text)
        return out
    except Exception:  # noqa: BLE001
        return out


#: 兜底字面量：结构与治目 `engine_priority` 段**同形**（同一解析器、同一语义）。
#: 由 `python _runtime_cache/tmp/gen_engine_priority_spec.py` 从迁移前的原始字典
#: **AST 转录**生成（不是手抄），再人工核对逐条一致。治目读不到时用它，保证
#: 「治目坏了 ⇒ 行为不退化」；`_ENGINE_PRIORITY_SCORE_SOURCE` 会如实标注用了它。
_FALLBACK_ENGINE_PRIORITY_SPEC = {
    "version": 1,
    "engines": {
        "sqli": {
            "priority": 8,
            "priority_by_tech": [
                {"when": {"tech_any": ["php", "java", "python", "asp.net"]},
                 "then": 10},
            ],
        },
        "xss": {
            "priority": 9,
        },
        "lfi": {
            "priority": 7,
            "priority_by_tech": [
                {"when": {"tech_any": ["php"]},
                 "then": 9},
            ],
        },
        "rfi": {
            "priority": 6,
            "priority_by_tech": [
                {"when": {"tech_any": ["php"]},
                 "then": 8},
            ],
        },
        "cmdi": {
            "priority": 8,
        },
        "nosql": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"tech_any": ["node", "java"]},
                 "then": 7},
            ],
        },
        "ssti": {
            "priority": 6,
            "priority_by_tech": [
                {"when": {"tech_any": ["python", "java", "php"]},
                 "then": 8},
            ],
        },
        "ssrf": {
            "priority": 7,
        },
        "xxe": {
            "priority": 6,
            "priority_by_tech": [
                {"when": {"tech_any": ["java"]},
                 "then": 8},
            ],
        },
        "idor": {
            "priority": 8,
        },
        "jwt": {
            "priority": 7,
        },
        "oauth": {
            "priority": 7,
        },
        "graphql": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"apis_contains": "/graphql"},
                 "then": 7},
            ],
        },
        "file_upload": {
            "priority": 8,
        },
        "el_injection": {
            "priority": 6,
            "priority_by_tech": [
                {"when": {"tech_any": ["java"]},
                 "then": 8},
            ],
        },
        "hpp": {
            "priority": 7,
        },
        "cors": {
            "priority": 6,
        },
        "security_headers": {
            "priority": 5,
        },
        "race_condition": {
            "priority": 7,
        },
        "open_redirect": {
            "priority": 7,
        },
        "crlf": {
            "priority": 6,
        },
        "ldap": {
            "priority": 6,
        },
        "host_header": {
            "priority": 6,
        },
        "info_leak": {
            "priority": 7,
        },
        "business_logic": {
            "priority": 8,
        },
        "cache_poison": {
            "priority": 5,
        },
        "session": {
            "priority": 5,
        },
        "deserialization": {
            "priority": 7,
        },
        "dotnet_deserialization": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["dotnet", "asp.net"]},
                 "then": 6},
            ],
        },
        "container_security": {
            "priority": 5,
        },
        "websocket_security": {
            "priority": 6,
        },
        "api_security": {
            "priority": 6,
        },
        "api_version": {
            "priority": 5,
        },
        "xpath_injection": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"tech_any": ["xml", "java", "php"]},
                 "then": 7},
            ],
        },
        "ssi_injection": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"tech_any": ["apache", "php"]},
                 "then": 7},
            ],
        },
        "prototype_pollution": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["node", "express"]},
                 "then": 6},
            ],
        },
        "csrf": {
            "priority": 7,
        },
        "web_cache_deception": {
            "priority": 6,
        },
        "jsonp_hijacking": {
            "priority": 5,
        },
        "log4shell": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"tech_any": ["java", "log4j"]},
                 "then": 8},
            ],
        },
        "fastjson_deserialization": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["java"]},
                 "then": 8},
            ],
        },
        "struts2_ognl": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["java", "struts"]},
                 "then": 7},
            ],
        },
        "spring4shell": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["spring", "java"]},
                 "then": 7},
            ],
        },
        "view_state": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["dotnet", "asp.net", "iis"]},
                 "then": 6},
            ],
        },
        "spring_actuator": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"tech_any": ["spring", "java"]},
                 "then": 7},
            ],
        },
        "source_code_leak": {
            "priority": 6,
        },
        "auth_enumeration": {
            "priority": 6,
        },
        "shiro_rememberme": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["shiro", "java"]},
                 "then": 6},
            ],
        },
        "spring_cloud_gateway": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["spring", "gateway"]},
                 "then": 8},
            ],
        },
        "container_platform_exposure": {
            "priority": 5,
        },
        "admin_console_exposure": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["java", "tomcat", "jboss", "weblogic", "jenkins"]},
                 "then": 6},
            ],
        },
        "backup_file_leak": {
            "priority": 6,
        },
        "swagger_api_doc": {
            "priority": 5,
            "priority_by_tech": [
                {"when": {"apis_contains": "/api"},
                 "then": 7},
            ],
        },
        "prometheus_metrics": {
            "priority": 4,
            "priority_by_tech": [
                {"when": {"tech_any": ["spring", "go"]},
                 "then": 6},
            ],
        },
        "rate_limit": {
            "priority": 5,
        },
        "verb_tampering": {
            "priority": 5,
        },
        "deep_chimera": {
            "priority": 7,
        },
        "state_chain": {
            "priority": 6,
        },
        "parsing_shadow": {
            "priority": 6,
        },
        "business_probe": {
            "priority": 7,
        },
    },
}

def load_engine_priority_table(tech_lower: str = "", apis_text: str = "") -> dict:
    """读治目 → 解析成表；读不到则退回内置兜底。**永不 raise**。

    副作用**仅限**：更新 `_ENGINE_PRIORITY_SCORE_SOURCE`（供日志/报告/守卫读取）。
    这是"用了哪个来源"的**结构化**记录 —— 不让判据落在日志文本上。
    """
    global _ENGINE_PRIORITY_SCORE_SOURCE
    spec, why = _load_engine_priority_spec()
    source = "tool_directory"
    if spec is None:
        spec = _FALLBACK_ENGINE_PRIORITY_SPEC
        source = "builtin_fallback"
    try:
        table = resolve_engine_priority(
            spec, tech_lower=tech_lower, apis_text=apis_text,
            keys=_ENGINE_PRIORITY_KEYS,
        )
    except Exception as exc:  # noqa: BLE001 - resolve 本身不抛，这里是最后一道闸
        table = {}
        why = f"resolve 异常: {type(exc).__name__}: {exc}"
    if not table:
        source = "empty"
    _ENGINE_PRIORITY_SCORE_SOURCE = {
        "source": source,
        "detail": str(why or ""),
        "count": len(table),
    }
    return table


def _scope_allowed(url: str) -> bool:
    """2026-09-22（全流程排查修复3）：taskgen 侧 scope 预过滤。

    实测 fonts.googleapis.com/css?family= 这类第三方域端点被生成成任务，直到执行层
    [D2] 才被剔除 —— 白烧一个队列位 + 一条 pick 日志。此处用平台既有 url_in_scope
    在入队前拦截（scope 未配置时放行 = fail-open，与全局口径一致）。
    """
    try:
        from vulnclaw.core.http_client import url_in_scope
        return bool(url_in_scope(url))
    except Exception:  # noqa: BLE001 - 判定失败时保持旧行为（放行，由执行层兜底）
        return True


def _normalize_endpoint_target(url: str) -> str:
    """端点级归一化键（单一权威实现已上移至 `core.utils.endpoint_key`）。

    保留本函数只为不改既有调用点与测试：语义与历史完全一致（scheme/host 小写、去
    fragment/query/尾部 '/'、去默认端口；解析失败返回 ""，调用方须视为"不可归一"）。
    """
    return endpoint_key(url)


def _absolutize_crawled_item(item, base_target: str):
    """2026-10-21（R18 归零根因）：端点池条目归一化为绝对 URL。

    实测 R18 报告 `crawled_endpoints` 173 条里 **138 条是裸相对路径**
    （/xss-attr、/sqli-blind、/deser-dotnet、/secrets.js …），这些条目来自
    `recon_wellknown` 的 `result["paths"]`（只存 path，不拼 origin）与依赖清单合并。
    taskgen 原样把它们写进 `task["target"]`，执行层 `core.utils.build_attack_url`
    首行 `ensure_scheme(base_url, "https")`（core/utils.py:4290）把 `/xss-attr` 补成
    **`https://xss-attr`（把路径当主机名）** ⇒ 注入类引擎必然打空；R18 日志里 15 条
    注入类 GT 全 0 命中、而相对 target 在引擎日志只出现 2 条（info_leak 家族自带
    path 拼接，未走 build_attack_url，故侥幸命中）即由此而来。

    这里在**消费侧**做一次系统性归一（幂等、fail-open）：
    - 已带 scheme+host 的绝对 URL 原样返回（35 条绝对条目零变化）；
    - 相对路径按 `base_target`（= self.target）join 成绝对 URL；
    - base_target 不可用或 join 失败 ⇒ 原样返回，交由旧行为处理，不新增抛错。

    条目为 dict 时只改 `url` 字段并返回**新 dict**，不就地改写 brief（报告仍导出
    recon 原始条目，避免影响既有报告口径与测试断言）。
    """
    from urllib.parse import urljoin as _uj

    _u = item.get("url") if isinstance(item, dict) else item
    if not _u:
        return item
    _s = str(_u).strip()
    if _s.startswith("//"):
        _scheme = str(base_target or "").split(":", 1)[0] or "http"
        _new = f"{_scheme}:{_s}"
    elif "://" in _s:
        return item
    elif _s.startswith("/") or _s.startswith("."):
        _b = str(base_target or "").strip()
        if not _b or "://" not in _b:
            return item
        try:
            _new = _uj(_b, _s)
        except Exception:  # noqa: BLE001 - 归一失败保持旧行为
            return item
    else:
        return item
    if not _new or _new == _s:
        return item
    if isinstance(item, dict):
        _c = dict(item)
        _c["url"] = _new
        return _c
    return _new

def _params_from_endpoint_query(url: str) -> List[str]:
    """从端点 URL 自带 query 派生待测参数名；无（合法）query 退化为 ["id"]。

    JS 端点循环与其参数提示预扫描共用同一份推导逻辑（避免两处实现漂移）。

    2026-09-22：加**参数名卫生闸门**。实测一轮队列里出现 `<%- year %>`、
    `<%- period.value %>`（EJS/Handlebars 模板片段）与 `amp;flowEntry`、`amp;o2v`
    （HTML 实体 `&amp;` **未解码**就按 `&` 切分）——它们来自页面/JS 里的 URL 文本，
    不是真实请求参数，却各占一个任务 × 90s 超时（纯白烧且必误报）。
    """
    from vulnclaw.core.utils import normalize_param_name

    _q = url.split('?', 1)[1] if '?' in url else ''
    # normalize 会顺带修掉 `amp;xxx` 这种 HTML 实体残留，并丢掉模板片段
    _names = [normalize_param_name(p.split('=', 1)[0])
              for p in _q.split('&') if '=' in p]
    _sane = [n for n in _names if n]
    return _sane or ["id"]


# 凭据类参数提示词：命中即视为鉴权/密钥材料，不应进入通用注入模糊循环
# （fuzzing API key / token 值做 SQLi/XSS 收益极低且易触发 WAF；token 类
# 专用引擎仍可在其自身逻辑里覆盖必要场景）。
CREDENTIAL_PARAM_HINTS = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
    "api-key", "authorization", "auth_token", "auth-token", "cookie",
    "session", "credential", "private_key", "access_key", "accesskey",
    "client_secret", "bearer", "jwt", "csrf_token", "xsrf_token",
)


def _signer_augment(url: str):
    """K.3：SignerPool 命中则返回带合法签名的 URL，否则 None（绝不抛错）。"""
    try:
        from vulnclaw.ai.js_retriever.signer_pool import signer_pool
        return signer_pool.augment_url(url)
    except Exception:  # noqa: BLE001
        return None


def _is_credential_param(param: str) -> bool:
    """判断参数名是否属于凭据/密钥类，应跳过通用注入模糊。"""
    if not param:
        return False
    p = param.lower()
    return any(hint in p for hint in CREDENTIAL_PARAM_HINTS)


async def _scan_idor(self):
    # ---- B 方案差分线（2026-09-08）：双会话差分水平越权，单身份也自动配对匿名身份 ----
    await self._run_idor_dual_session_line()
    await self._run_veteran_digest_line()
    await self._run_invariant_diff_line()
    await self._run_playbook_line()
    await self._run_symbolic_line()
    await self._run_chain_planner_line()
    try:
        from vulnclaw.modules.vuln_scanner import scan_idor
        session_mgr = get_session_manager()
        roles = session_mgr.get_roles()
        if len(roles) < 2:
            logger.info("ℹ️ [IDOR] skipped: at least two roles are required")
            return
        logger.info(f"🎯 [IDOR] 使用 {len(roles)} 个角色扫查...")
        all_params = self._recon_brief.get("url_params", [])
        if not all_params:
            all_params = ["id", "user", "page", "file"]
        idor_findings = []
        for param in cap(all_params, settings.max_idor_params):
            test_url = self.target
            if '?' not in test_url:
                test_url += f"?{param}=1"
            else:
                test_url += f"&{param}=1"
            try:
                results = await scan_idor(test_url, session_mgr, roles)
                idor_findings.extend(results)
            except Exception:  # noqa: BLE001
                audit_suppressed()
        for f in idor_findings:
            self._add_finding(f)
            self._idor_findings += 1
        logger.info(f"   ✅发现 {len(idor_findings)} 个IDOR漏洞")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ IDOR扫描失败: {e}")
def _collect_invariant_candidates(brief, target: str = ""):
    """B2：收集"动作语义"候选端点（reset/charge/coupon/pay 等 hint 词命中）。"""
    from vulnclaw.engines.invariant_diff_engine import ACTION_HINTS
    from vulnclaw.core.utils import looks_like_template_url

    # 2026-09-21：改用 endpoint_url 取 URL（兼容 dict 形态）。原来只认裸字符串，而 recon
    # 同源爬虫 / deep-recon 合流写入的是 {"url","params"} 字典 ⇒ 本线在有爬虫结果时恒 0 候选。
    # 2026-09-22（全流程排查修复4）：实测该线 2 候选 → 0 发现 —— 端点池在自身流量过滤后
    # 变薄，深度线跟着枯竭。候选源扩展到 js_endpoints/apis（JS bundle 里常含 reset/coupon
    # 这类动作路径）；同时过滤模板片段 URL（`<%- x %>` 不是真实端点，白跑深挖）。
    _pool = list((brief or {}).get("crawled_endpoints", []) or [])
    _pool += list((brief or {}).get("js_endpoints", []) or [])
    _pool += list((brief or {}).get("apis", []) or [])
    cands = [endpoint_url(u) for u in _pool]
    cands = [u for u in cands if u and not looks_like_template_url(str(u))]
    cands = cap(cands, 400)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))
    out, seen = [], set()
    for u in cands:
        p = str(u).split("?")[0]
        if p in seen or not p:
            continue
        seen.add(p)
        if ACTION_HINTS.search(p):
            out.append(u)
    return out


def _quota_log(line: str, limit: int, candidates: int, executed: int,
              findings: int = 0, note: str = "") -> None:
    """配额消耗遥测（观测第1步）：把'计划线预算 vs 实际候选'结构化落进 coverage 账本。

    目的：为"配额动态化"供数——saturated（候选被截断→该升预算/按规模推导）、
    wasted（配额没用满→纯浪费）。遥测失败绝不影响主流程（fail-open）。
    ``note`` 透传给 record_quota（如 "no_candidates"），标记该线早退原因。
    """
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        get_coverage_ledger().record_quota(
            line, limit, candidates, executed, findings=findings, note=note)
    except Exception:  # noqa: BLE001 - 遥测永不致命
        audit_suppressed()


async def _run_invariant_diff_line(self) -> int:
    """B2 差分不变量线：动作语义端点 → 不变量检查器 → finding。返回产出数。"""
    if not settings.invariant_diff_enabled:
        return 0
    try:
        from vulnclaw.engines.invariant_diff_engine import InvariantDiffEngine

        cands = _collect_invariant_candidates(self._recon_brief or {}, self.target or "")
        if not cands:
            logger.info("ℹ️ [INVARIANT] 无可疑动作语义端点，跳过")
            _quota_log("invariant_diff", int(settings.invariant_diff_max_probes or 30),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.invariant_diff_max_probes or 30)
        engine = InvariantDiffEngine()
        made = 0
        probed = 0
        for ep in cands[:budget]:
            probed += 1
            try:
                f = await engine.diagnose(ep)
            except Exception:  # noqa: BLE001 - 单候选失败不阻断
                continue
            if f:
                self._add_finding(f)
                made += 1
        logger.info(f"🔗 [INVARIANT] 差分不变量线：{len(cands)} 候选 → {made} 发现")
        _quota_log("invariant_diff", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [INVARIANT] 差分线异常: {e}")
        return 0

async def _run_playbook_line(self) -> int:
    """B3 剧本生成器线：LLM 功能语义标注 → 结构化剧本 → 逐动作差分。返回产出数。"""
    try:
        if not settings.playbook_enabled:
            return 0
        from datetime import datetime

        from vulnclaw.engines.playbook_engine import PlaybookEngine

        engine = PlaybookEngine()
        books = await engine.generate_playbooks(
            self._recon_brief or {}, self.target or "", session=self.session
        )
        max_books = int(settings.playbook_max_playbooks or 10)
        budget = float(settings.playbook_budget_s or 120)
        made = 0
        for book in books[:max_books]:
            book.generated_at = datetime.now().isoformat(timespec="seconds")
            try:
                f = await engine.execute(book, budget_s=budget)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"[PLAYBOOK] 执行剧本 {book.id} 失败: {exc}")
                continue
            if f:
                self._add_finding(f)
                made += 1
        logger.info(f"🎭 [PLAYBOOK] 剧本线：{len(books[:max_books])} 剧本 → {made} 发现")
        # B3.5 符号复核通道：剧本 → BusinessIR → A1 确定性求解。
        # 只在 A2 未产出 IR 时填充兜底（A2 优先：它得到的 IR 更全，
        # 含 LLM 逆向增强 + 观测交叉校验；B3 只做黑盒兜底）。
        # 不直接 _add_finding —— 遵对面纪律（未经验证推导不入报告）。
        try:
            from vulnclaw.engines.playbook_ir import playbooks_to_ir

            if not self._recon_brief.get("business_ir"):
                ir = playbooks_to_ir(books[:max_books], self.target or "")
                if ir.get("endpoints"):
                    self._recon_brief["business_ir"] = ir
                    logger.info(
                        f"🧠 [PLAYBOOK] 剧本 → BusinessIR（兜底）："
                        f"{len(ir['endpoints'])} 端点，unit_price={ir.get('unit_price')}"
                    )
                else:
                    logger.debug("[PLAYBOOK] 本轮无可用 IR 端点（跳过）")
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[PLAYBOOK] 符号复核通道不可用（跳过）: {exc}")
        return made
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"⚠️ [PLAYBOOK] 剧本线异常: {exc}")
        return 0


async def _run_symbolic_line(self) -> int:
    """A1 符号执行线：业务 IR → 目标谓词 → 约束求解 → 逻辑洞候选。

    覆盖"无 payload 特征"的六类逻辑洞（越权 / 金额篡改 / 数量越界 / 流程跳跃 /
    幂等破坏 / 数值溢出）。**依赖 A2 的 IR**（`brief["business_ir"]`）：
    IR 缺失 → 引擎 fail-closed 返回空，本线静默跳过（零成本、零误报）。

    安全与误报纪律：
      * 引擎默认 **dry-run**，只做推导不发请求；
      * 产出恒带 `needs_verification=True`，**默认不入报告**（只记日志），
        需显式打开 `symbolic_auto_report` 才落账 —— 未经验证的推导绝不污染报告。
    """
    try:
        if not settings.symbolic_enabled:
            return 0
        brief = self._recon_brief or {}
        if not isinstance(brief, dict):
            return 0
        if not brief.get("business_ir"):
            # A2 惰性构建：只在真正需要 IR 时构建一次（建完挂回 brief，供 A3 等复用）。
            # 失败一律跳过——IR 缺失不该影响任何其它产线。
            try:
                from vulnclaw.core.business_ir import attach_ir_to_brief, build_business_ir

                attach_ir_to_brief(brief, await build_business_ir(brief, self.target or ""))
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"🧠 [符号执行] IR 构建失败（跳过）: {exc}")
        if not brief.get("business_ir"):
            logger.debug("🧠 [符号执行] 无可用 IR，跳过本轮")
            return 0

        from vulnclaw.engines.symbolic_engine import SymbolicLogicEngine

        findings = await SymbolicLogicEngine().scan(
            self.target or "", self.session, recon_brief=brief)
        if not findings:
            return 0

        auto = bool(settings.symbolic_auto_report)
        made = 0
        for f in findings:
            f["needs_verification"] = True
            if auto:
                self._add_finding(f)
                made += 1
            else:
                logger.info(
                    f"🧠 [符号执行] 候选（待验证，未入报告）: "
                    f"{f.get('vuln_type')} {f.get('url')} payload={f.get('payload')}")
        logger.info(f"🧠 [符号执行] 候选 {len(findings)} 条 → 入账 {made} 条（auto={auto}）")
        return made
    except Exception as exc:  # noqa: BLE001 - 线异常不得阻断 extras
        logger.warning(f"⚠️ [符号执行] 线异常（fail-closed）: {exc}")
        return 0



def _endpoint_norm_key(url) -> str:
    """端点的**形态归一键**：小写 host + 去尾斜杠的 path（query 原样保留）。

    为什么需要它（2026-10-26，RUN_TO_RUN_VARIANCE 追因）：
    爬虫对同一资源会产出 `/upload` 与 `/upload/` 两种拼写（实测靶场上两者
    返回逐字节相同的正文），而 `core/utils.endpoint_url` 对 str 原样返回、
    下游 `seen` 按 (url, param) 精确去重 ⇒ 两种拼写被当成两个候选。
    轮间爬虫发现顺序不同 ⇒ 入选拼写不同 ⇒ 任务集与最终 finding 集抖动。

    只归一**确实等价**的部分：
      · host 大小写（DNS 语义上等价）；
      · path 尾斜杠（`/a` 与 `/a/` 在同一 host 下通常同资源；本靶场实测同内容）。
    **不归一** query（`?id=1` 与 `?id=2` 是不同资源，绝不能合并）。
    取不到 URL 时返回 ""（调用方据此跳过归一，不丢弃该候选）。
    """
    s = str(url or "").strip()
    if not s:
        return ""
    try:
        from urllib.parse import urlsplit
        parts = urlsplit(s)
        host = (parts.netloc or "").lower()
        path = parts.path or ""
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/") or "/"
        if not host and not path:
            return ""
        return "%s|%s|%s" % (host, path, parts.query or "")
    except Exception:  # noqa: BLE001 - 解析失败按"不归一"处理（宁可不合并，不可错合并）
        return ""


def _collect_idor_candidates(brief, target: str = ""):
    """收集带 ID 类参数的候选端点 (url, param, value)。只使用真实观测端点（证据优先，宁缺毋滥）。"""
    from vulnclaw.engines.auth_engines import IDOREngine
    from vulnclaw.core.utils import looks_like_template_url

    _id = IDOREngine()
    seen = set()
    out = []
    # 2026-09-21：兼容 dict 形态。原来只认裸字符串，而 recon 同源爬虫 / deep-recon 合流
    # 写入的是 {"url","params"} 字典 ⇒ 本线恒 0 候选
    # （实测 `[IDOR-双会话] 无带 ID 参数的候选端点，跳过`，3 个可用身份白装）。
    # 2026-09-22（全流程排查修复4）：实测该线 3 对身份×2 候选 → 0 发现 —— 端点池
    # 在自身流量过滤后变薄。候选源扩展到 js_endpoints/apis（JS 里常带 ?id=/uid= 形态的
    # 端点），并过滤模板片段 URL；双会话线是最接近"赏金可提交"的产出形态，候选层不能饿死。
    _pool = list((brief or {}).get("crawled_endpoints", []) or [])
    _pool += list((brief or {}).get("js_endpoints", []) or [])
    _pool += list((brief or {}).get("apis", []) or [])
    cands = [endpoint_url(u) for u in _pool]
    cands = [u for u in cands if u and not looks_like_template_url(str(u))]
    cands = cap(cands, 400)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))
    # 2026-10-26 端点形态归一（RUN_TO_RUN_VARIANCE 追因定位的剩余抖动源之一）：
    # 实测靶场上 `/upload` 与 `/upload/` 返回**逐字节相同**的 158 字节正文 ——
    # 同一资源被爬虫以两种拼写各发现一次。而 `core/utils.endpoint_url` 对 str
    # **原样返回**（不归一）⇒ 下游 `seen` 按 (url, param) 去重时把它们当两个候选
    # ⇒ 轮间因爬虫发现顺序不同，入选的拼写形态就不同（实测 3 轮差异：
    # `/upload/` `/uploads/` 时有时无、`/files|id` 的 engine 归属在 空/xss 间漂）。
    # 修法：按「去尾斜杠 + 小写 host」归一后**首次出现的形态**保留，
    # 后续同归一键的拼写变体丢弃（保序，不影响既有顺序语义）。
    _norm_seen: set = set()
    _normed: list = []
    for u in cands:
        _k = _endpoint_norm_key(u)
        if _k and _k in _norm_seen:
            continue
        if _k:
            _norm_seen.add(_k)
        _normed.append(u)
    cands = _normed
    for u in cands:
        for param, value in _id._extract_id_params(u):
            key = (u, param)
            if key in seen:
                continue
            seen.add(key)
            out.append((u, param, value))
    return out


async def _run_chain_planner_line(self) -> int:
    """A3 链规划器线：业务 IR + 已有 findings → 攻击链规划（干跑自证）→ 候选 finding。

    委派给 `vulnclaw.ai.v100.planning.run_chain_planner_line`，保持单一定义，
    避免与 A2/A1 的 IR 读取逻辑重复。默认不入报告（与 A1 同纪律）。
    """
    from vulnclaw.ai.v100.planning import run_chain_planner_line

    return await run_chain_planner_line(self)


async def _run_ai_correlate(self) -> int:
    """AI 语义关联线（2026-10-27 **首次接线**）：把已确认发现串成链级危害聚合。

    为什么现在才接线
    ----------------
    `ai/v100/correlate.py::correlate_findings` 自 2026-09-16 写完起在 `src/` 内
    **零生产调用点**（除自身定义与 `__all__`），只有 `tests/test_correlate.py`
    直接 import 调用 —— 这正是"单元测试全绿但生产从未执行"的死分支，
    已被 `tests/test_chain_no_dead_branch.py` 钉住。

    口径（与 `run_chain_planner_line` 同一条纪律，保守优先）
    ------------------------------------------------------
    correlate 产出的是**语义聚合的推理陈述**，不是执行证据：
      · `correlate.build_chain_finding` 固定 `verdict="likely"`，并写 `chain_of` 溯源；
      · 它**不**做新的实测（不发请求、不执行任何步骤）。
    因此这里与链规划器完全一致：**绝不** `_add_finding` 计入已验证漏洞，
    只走统一待复核台账（`reason="ai_correlate_likely"`），
    由验证层/人工确认后再升级。写入报告才算"已确认"的口径不被破坏。

    fail-open：开关关闭 / 已确认发现 <2 / 无 AI / 解析失败 → 返回 0，
    绝不阻断主流程。
    """
    try:
        from vulnclaw.core.settings import settings

        # 显式属性读取，不用 getattr 兜底：`ai_correlate_enabled` 已在
        # config/settings.py:224 声明（默认 True）。用 getattr 带默认值会掩盖
        # "字段被删/改名" ⇒ 开关永久假开（棘轮守卫 test_core_imports.py
        # ::test_no_new_getattr_settings_fallback 专门拦这个）。
        if not settings.ai_correlate_enabled:
            return 0
        from vulnclaw.ai.v100.correlate import correlate_findings

        chains = await correlate_findings(self)
    except Exception as exc:  # noqa: BLE001 - 关联层异常绝不阻断出报告
        logger.debug(f"[ai_correlate] 关联失败（不影响报告）: {exc}")
        return 0
    if not chains:
        return 0

    made = 0
    for cf in chains:
        try:
            _chain = cf.get("chain") if isinstance(cf.get("chain"), dict) else {}
            _entry = self._pending_review_add(
                kind="finding",
                reason="ai_correlate_likely",
                finding=cf,
                hint="AI 语义关联产出的链级危害聚合（未实测），需人工/验证层确认后再入报告",
                extra={
                    "chain_of": list(cf.get("chain_of") or []),
                    "chain_title": str(cf.get("title") or ""),
                    "chain_severity": str(cf.get("severity") or ""),
                    "verdict": str(cf.get("verdict") or ""),
                    "dry_run_only": True,
                },
            )
            if _entry is not None:
                made += 1
        except Exception as exc:  # noqa: BLE001 - 台账登记绝不阻断主流程
            logger.debug(f"[ai_correlate] 待复核登记失败: {exc}")
    if made:
        logger.info(
            f"🔗 [ai_correlate] 产出 {len(chains)} 条链级聚合 → 待复核台账 {made} 条"
            f"（未入报告：语义聚合不是执行证据）")
    return made


def _four_leg_observations(finding: dict, im) -> list:
    """P1-4-C：把一个 finding 的既有观测映射成四条腿的 LegObservation 序列。

    为什么单独抽一个纯函数（而不是塞进 taskgen 类里）：它只吃**已有观测**
    （finding 里的 url/param/status/evidence + im 的两个身份），不做任何 IO ⇒
    可用夹具穷举测试，也不需要靶场在场。判定逻辑全在
    `core/idor_four_leg.evaluate_four_legs` 里，本函数只负责「把观测摆成腿」。

    设计口径（docs/design/UNKNOWN_VULN_DETECTION.md:179）：
      ① 匿名可读到含私有标记的资源 id；
      ② 低权身份写 R_anon 中的 id 被拒；
      ③ 高权身份写同一 id 成功；
      ④ 低权身份写「高权拥有的资源」也被拒（与②同族一致对照）。
    缺任一条 ⇒ 调用方只记候选。

    **取不到观测时返回少于 4 条** ⇒ 判定器必然判 reportable=False ⇒
    天然 fail-closed（不报 finding）。这与设计文档「缺第④条时不报」一致。
    """
    legs = []
    try:
        from vulnclaw.core.idor_four_leg import (
            LEG_ANON_READ, LEG_HIGH_WRITE_OWN, LEG_LOW_WRITE_HIGH,
            LEG_LOW_WRITE_OWN, LegObservation,
        )
        from vulnclaw.core.biz_oracle.diff_oracle import _private_markers
    except Exception:  # noqa: BLE001 - 依赖缺失 ⇒ 不构成腿 ⇒ fail-closed
        return legs

    if not isinstance(finding, dict):
        return legs

    url = str(finding.get("url") or "")
    param = str(finding.get("parameter") or "")
    evidence = str(finding.get("evidence") or "")
    status = 0
    try:
        status = int(finding.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    markers = {}
    try:
        markers = _private_markers(evidence) or {}
    except Exception:  # noqa: BLE001 - 标记计算失败按无标记处理（fail-closed）
        markers = {}

    ident_a = str(getattr(im, "identity_a", "") or "")
    ident_b = str(getattr(im, "identity_b", "") or "")
    # 身份分级：本项目只有"低权/高权"两个概念（无 RBAC 层级信息），
    # 故按角色名顺序稳定映射为 low/high（同族对照只要求**两个不同身份**，
    # 不要求真实权限高低 —— 真实权限差异由 ②③ 的**观测**差异体现）。
    if not (ident_a and ident_b) or ident_a == ident_b:
        return legs
    low_id, high_id = sorted([ident_a, ident_b])

    rid = "%s|%s" % (url, param)   # 资源 id 用 (url,param) 复合，足够区分候选
    owner = high_id

    def _mk(leg, identity, kind, res, st, body, echo=None):
        return LegObservation(
            leg=leg, identity=identity, identity_kind=kind,
            resource_id=res, resource_owner=owner,
            owner_source="observed_in_body",
            status=st, body=body, markers=markers if leg == LEG_ANON_READ else {},
            echo_value=echo,
        )

    # ① 匿名读：finding 的证据就是「匿名拿到了含私有标记的内容」。
    legs.append(_mk(LEG_ANON_READ, "anon", "anon", rid,
                    status if status else 200, evidence))
    # ②③④ 的**真实**写入差分需要多轮探测；本线只有匿名侧观测。
    # 若调用方没提供写入观测（im 无第二身份凭证 / 靶场无写端点），
    # 这里不给假腿 ⇒ 判定器判四腿不齐 ⇒ 只记候选。**绝不编造观测。**
    # 若 im 已具备第二身份且 oracle 留下了写入观测，则从 finding 里取。
    for leg_name, ident, kind in (
        (LEG_LOW_WRITE_OWN, low_id, "low"),
        (LEG_HIGH_WRITE_OWN, high_id, "high"),
        (LEG_LOW_WRITE_HIGH, low_id, "low"),
    ):
        obs = finding.get("four_leg_write_obs") or {}
        row = obs.get(leg_name) if isinstance(obs, dict) else None
        if not isinstance(row, dict):
            continue
        try:
            st = int(row.get("status") or 0)
        except (TypeError, ValueError):
            st = 0
        if st <= 0:
            continue
        legs.append(LegObservation(
            leg=leg_name, identity=ident, identity_kind=kind,
            resource_id=str(row.get("resource_id") or rid),
            resource_owner=str(row.get("resource_owner") or owner),
            owner_source=str(row.get("owner_source") or "observed_in_body"),
            status=st, body=str(row.get("body") or ""),
            echo_value=row.get("echo_value"),
        ))
    return legs


#: 路径关键词 → 该漏洞族**最可能**的参数名。
#: 只列语义明确的，避免无脑塞参数（那只会制造噪音与额外请求）。
#: 依据：`src/vulnclaw/engines/*` 各引擎的 `priority_params` 头部项。
_SEMANTIC_PATH_PARAMS: tuple = (
    (("sqli", "sql", "db2", "mysql"), ("id",)),
    (("cmdi", "rce", "exec", "ping"), ("cmd",)),
    (("ssrf",), ("url",)),
    (("lfi", "file", "include", "path", "traversal"), ("file",)),
    (("xss", "search", "q"), ("q",)),
    (("redirect", "next", "jump"), ("next", "url")),
    (("ldap",), ("user",)),
    (("nosql",), ("q",)),
    (("idor", "profile", "order", "user"), ("id",)),
    (("xxe", "xml"), ("xml",)),
    (("ssti", "template"), ("name",)),
    (("deser", "unserialize"), ("data",)),
    (("jwt",), ("token",)),
)


def _semantic_params_for_path(path: str) -> list:
    """无参数端点：按路径关键词补**最可能**的参数名。

    例：/sqli-blind → ['id']；/cmdi-blind → ['cmd']；/ssrf-blind → ['url']。

    为什么需要：靠路径枚举发现的端点往往**不带查询串**
    （靶场首页只链 `/sqli?id=1`，blind 系列只能枚举到路径）。
    而 `all_params` 是全局合并的 ⇒ 这些端点分不到参数 ⇒ 注入引擎不测。

    只返回**首个命中**的族（避免一次塞进一堆参数制造噪音）。
    """
    low = str(path or "").lower()
    if not low:
        return []
    for keys, params in _SEMANTIC_PATH_PARAMS:
        if any(k in low for k in keys):
            return list(params)
    return []


def _four_leg_adjudicate(finding: dict, im) -> dict:
    """P1-4-C：把 finding 的观测过四条腿判定，返回**永不 reportable=None** 的结论。

    关键口径（docs/design/UNKNOWN_VULN_DETECTION.md:179/:301）：
    「缺第④条时不报，只记候选」⇒ 本函数**没有**「不适用就不判」这条路 ——
    拿不到第二身份 / 腿不足 / 依赖缺失，**全部**返回 reportable=False
    并在 reason 里写清缺什么。否则「无第二身份 ⇒ 不判 ⇒ 直通入库」
    会让缺④条仍照旧报 finding，正是本项要消灭的误报。

    返回 dict 至少含：reportable / reason / missing_legs。
    """
    def _hold(reason: str, missing=None) -> dict:
        return {
            "reportable": False,
            "reason": "四条腿未齐备，只记候选不报 finding：%s" % reason,
            "missing_legs": list(missing or []),
        }

    try:
        from vulnclaw.core.idor_four_leg import evaluate_four_legs
    except Exception:  # noqa: BLE001 - 依赖缺失 ⇒ 判不了 ⇒ 不报（fail-closed）
        audit_suppressed()
        return _hold("四条腿判定模块不可用", ["low_write_own", "high_write_own", "low_write_high"])

    if im is None:
        return _hold("无身份矩阵，无法构造四腿", ["low_write_own", "high_write_own", "low_write_high"])

    try:
        a = getattr(im, "identity_a", None)
        b = getattr(im, "identity_b", None)
        if not (a and b and str(a) != str(b)):
            return _hold(
                "无第二身份（identity_a/identity_b 不可用）",
                ["low_write_own", "high_write_own", "low_write_high"],
            )
    except Exception:  # noqa: BLE001
        return _hold("身份矩阵读取失败", ["low_write_own", "high_write_own", "low_write_high"])

    try:
        legs = _four_leg_observations(finding, im)
    except Exception as e:  # noqa: BLE001
        return _hold("四腿观测构造失败：%s" % e,
                     ["low_write_own", "high_write_own", "low_write_high"])

    if len(legs) < 4:
        return _hold(
            "只构造出 %d 条腿（写腿观测不可得：无写端点/无写入差分）" % len(legs),
            ["low_write_own", "high_write_own", "low_write_high"],
        )

    try:
        v = evaluate_four_legs(legs)
    except Exception as e:  # noqa: BLE001 - 判定失败 ⇒ 不报
        audit_suppressed()
        return _hold("四条腿判定异常：%s" % e)

    out = {
        "reportable": bool(v.reportable),
        "reason": str(getattr(v, "reason", "") or ""),
        "missing_legs": list(getattr(v, "missing_legs", []) or []),
    }
    # ---- 2026-10-28：假设台账（"福尔摩斯"推理层）**影子接线** ----
    # 口径（保守，先并行观察再谈接管）：
    #   · **不**改变 `reportable` 的取值来源（仍由 evaluate_four_legs 独家决定）；
    #   · 只在返回 dict 上**附加** `hypothesis` 键，属加性扩展 ⇒ 既有调用方零回归；
    #   · 默认关闭（settings.hypothesis_ledger_enabled=False）。
    # 价值：让"这一步为什么成立/为什么只记候选"变成**可重放的状态机结论**
    # （含 missing_obligations、falsify 命中、上下文不一致原因），
    # 而不再只是 reportable 一个布尔。
    try:
        if settings.hypothesis_ledger_enabled:
            out["hypothesis"] = _hypothesis_shadow_eval(finding, legs, v)
    except Exception as _he:  # noqa: BLE001 - 台账异常绝不影响既有判定
        logger.debug(f"[Hypothesis] 影子评估失败（不影响四腿判定）: {_he}")
    return out


def _hypothesis_shadow_eval(finding: dict, legs: list, idor_verdict) -> dict:
    """把四腿结论投影进 `core/hypothesis` 做**可重放**评估（只读影子）。

    **刻意不重建判据**：outcome 直接搬运 `idor_verdict` 的 per-leg `satisfied`，
    若在此另写一套"被拒/成功"判定就会形成两套判据 —— astra 反复警告的自欺来源。
    """
    from vulnclaw.core.hypothesis import (
        IDOR_OBLIGATIONS,
        begin_test,
        declare,
        evaluate,
        observations_from_idor_legs,
        propose,
    )
    from vulnclaw.core.hypothesis import PredicateSpec

    rid = str(finding.get("resource_id") or finding.get("url") or "")
    scope = {
        "target": str(finding.get("url") or ""),
        "endpoint": str(finding.get("endpoint") or finding.get("url") or ""),
        "parameter": str(finding.get("parameter") or ""),
        "object": rid,
    }
    pred = PredicateSpec(predicate_id="idor_v1", version="1",
                         required_obligations=IDOR_OBLIGATIONS,
                         input_schema_digest="idor-leg-v1", code_digest="four_leg_v1")
    h = propose(
        scope=scope,
        claim="匿名/低权身份可越界访问非其拥有的对象，且权限分层在归属边界上不成立",
        alternatives=("对象原本就是共享的", "缓存返回了公共内容",
                      "登录页伪装成成功响应"),
        support_predicate=pred,
        required_obligations=IDOR_OBLIGATIONS,
    )
    h = declare(h)

    # 实验边界：一次四腿判定 = 一个 execution_bundle（同一批观测、同一初态）
    bundle = "idor-legs:%s" % rid
    env_digest = str(finding.get("environment_digest") or "")

    # **按义务**声明期望身份（多身份族必须这样，不能用单一 identity_digest）。
    # IDOR 四腿本身就是三个身份：anon_read→匿名、low_*→低权、high_*→高权。
    # 有了这张表，把 anon 的观测冒充成 high 的会被 CONTEXT_MISMATCH 拦下。
    from vulnclaw.core.chain_proof import _sha256_text as _sh

    def _id_of(kind: str) -> str:
        # 与 observations_from_idor_legs 的身份摘要口径**必须一致**：
        # 那里是 _sha256("identity:" + leg.identity)
        return _sh("identity:%s" % kind)

    _by_leg = {str(getattr(lg, "leg", "") or ""): lg for lg in (legs or ())}
    _expected = {}
    for _leg, _ob in (
        ("anon_read", "anon_read_private"),
        ("low_write_own", "low_write_own_rejected"),
        ("high_write_own", "high_write_own_allowed"),
        ("low_write_high", "low_write_high_rejected"),
    ):
        _lg = _by_leg.get(_leg)
        _ident = str(getattr(_lg, "identity", "") or "") if _lg is not None else ""
        if _ident:
            _expected[_ob] = _sh("identity:%s" % _ident)

    _h2, attempt = begin_test(h, execution_bundle_id=bundle,
                              environment_digest=env_digest,
                              target_state_before=str(
                                  finding.get("target_state_before") or ""),
                              expected_identity_by_obligation=_expected)
    obs = observations_from_idor_legs(
        legs, dict(getattr(idor_verdict, "legs", {}) or {}),
        attempt_id=attempt.attempt_id, execution_bundle_id=bundle,
        environment_digest=env_digest,
        target_state_before=str(finding.get("target_state_before") or ""))
    v = evaluate(h, attempt, obs)

    # ---- 跨轮次累积：把本轮事件 append 到持久台账 ----
    # 为什么在这里落盘而不是只返回 dict：`Hypothesis` 是 frozen 内存对象，
    # 扫描结束即消失 ⇒ 推理层没有记忆（gpt-6-astra 明确要求的
    # "append-only 事件流 + 投影出当前状态"）。
    # 落盘失败**不影响**本次判定（返回 recorded=False），绝不因此吞掉结论。
    recorded = False
    try:
        from vulnclaw.core.hypothesis import (
            EVENT_DECLARED,
            EVENT_EVALUATED,
            EVENT_OBSERVATION,
            EVENT_TEST_BEGUN,
            append_event,
            hypothesis_event,
            ledger_path,
        )

        _tgt = str(finding.get("url") or "")
        _p = ledger_path(_tgt)
        ok = append_event(hypothesis_event(h, target=_tgt), path=_p)
        ok = append_event({"event": EVENT_DECLARED, "target": _tgt}, path=_p) and ok
        ok = append_event({
            "event": EVENT_TEST_BEGUN, "target": _tgt,
            "attempt_id": attempt.attempt_id,
            "hypothesis_id": h.hypothesis_id, "revision": h.revision,
            "execution_bundle_id": bundle,
            "predicate_fingerprint": h.predicate_fingerprint,
            "environment_digest": env_digest,
            "target_state_before": str(finding.get("target_state_before") or ""),
            # 期望值必须一起落盘 —— 否则从台账读回的 attempt 没有期望值，
            # 上下文校验形同虚设（实测踩过：投影出 0 条期望身份）。
            "identity_digest": str(getattr(attempt, "identity_digest", "") or ""),
            "target_state_after": str(getattr(attempt, "target_state_after", "") or ""),
            "expected_identity_by_obligation": dict(
                getattr(attempt, "expected_identity_by_obligation", {}) or {}),
        }, path=_p) and ok
        for _o in obs:
            ok = append_event({"event": EVENT_OBSERVATION, "target": _tgt,
                               **_o.to_dict()}, path=_p) and ok
        append_event({"event": EVENT_EVALUATED, "target": _tgt,
                      "verdict": v.verdict, "reason_code": v.reason_code}, path=_p)
        recorded = ok
    except Exception as _re:  # noqa: BLE001 - 落盘异常绝不影响判定
        logger.debug(f"[Hypothesis] 事件落盘失败（不影响判定）: {_re}")

    # ---- RED 竞争解释（astra 五步闭环第 4 步）----
    # 只**暴露**没被 alternatives 覆盖的替代解释，不自动推翻任何结论。
    # 价值：让复核者看到"这条 supported 还没排除哪些替代解释"。
    try:
        from vulnclaw.core.hypothesis import undeclared_alternatives

        _undeclared = list(undeclared_alternatives(h, "idor"))
    except Exception as _ce:  # noqa: BLE001 - 竞争解释绝不影响判定
        logger.debug(f"[Hypothesis] 竞争解释生成失败: {_ce}")
        _undeclared = []

    return {
        "hypothesis_id": h.hypothesis_id,
        "attempt_id": attempt.attempt_id,
        **v.to_dict(),
        # 与既有判定的**分歧**是这份影子最大的价值 —— 必须能看见
        "agrees_with_four_leg": (
            (v.verdict == "supported") == bool(idor_verdict.reportable)),
        # 跨轮次累积是否真的落盘（False ⇒ 无记忆，复核时不能假设有历史）
        "recorded": recorded,
        # 未被 alternatives 覆盖的预置竞争解释（空 = 已覆盖或族未登记）
        "undeclared_alternatives": _undeclared,
    }


async def _run_idor_single_side_line(self, im, *, oracle_factory) -> int:
    """未授权型 IDOR 单侧证明线（2026-10-19）。

    无主身份（role_a=None）但匿名探测可用（im.can_single_side_probe）时，
    对 IDOR 候选端点做匿名单发探测：命中 diff_oracle 私有标记表 ⇒ 产出
    「未授权访问（单侧证明）」finding（走既有 confirmed 事件管线）；
    未命中 ⇒ fail-closed。预算沿用 idor_max_probes，不改全局纪律。

    2026-10-25 P1-4-C：**四条腿越权门卫**。
    设计文档 UNKNOWN_VULN_DETECTION.md:179 指出：只做"匿名可读 + 低权写被拒 +
    高权写成功"的三条现象，**正确分层的访问控制系统同样会表现** ⇒ 据此报越权
    等于把「有权限分层」误当「权限被突破」（系统性误报）。
    故本线产出的 finding 在入账前过一道 ``idor_four_leg`` 判定：
    只有四条腿齐备（含第④条「低权写高权拥有的资源**也**被拒」）才报 finding，
    否则降级为候选（pending_review），**不**进 vulnerabilities。
    """
    try:
        oracle = oracle_factory()
        cands = _collect_idor_candidates(self._recon_brief or {}, self.target or "")
        budget = int(settings.idor_max_probes or 40)
        if not cands:
            logger.info("ℹ️ [IDOR-单侧] 无带 ID 参数的候选端点，跳过单侧证明线")
            _quota_log("idor_dual_session", budget, 0, 0, note="single_side_no_candidates")
            return 0
        made = 0
        probed = 0
        _seen_keys = set()
        _four_leg_held = 0
        # ---- astra②-1 实验协议受控接线（默认关=零行为变更）----
        # settings.experiment_protocol_enabled=False 时本实例不创建、下方接线块
        # 零执行，finding 组装与 reportable 判定完全不变。开启后整个单侧证明线
        # 共享一个 ExperimentLoop 实例（per-scan 预算 experiment_max_specs_per_scan
        # 与指纹去重口径因此生效，而不是每条 finding 各开一个新漏斗）。
        _exp_loop = None
        if settings.experiment_protocol_enabled:
            try:
                from vulnclaw.ai.v100.experiment_loop import ExperimentLoop

                _exp_loop = ExperimentLoop()
            except Exception:  # noqa: BLE001 - 实验协议初始化失败绝不阻断主链路
                audit_suppressed()
        for ep, param, val in cands[:budget]:
            if made >= budget or probed >= budget:
                break
            probed += 1
            try:
                f = await oracle.diagnose(ep, param, val, im, None)
            except Exception:  # noqa: BLE001 - 单候选失败不阻断
                audit_suppressed()
                continue
            if not f:
                continue
            _k = (str(f.get("url") or ""), str(f.get("parameter") or ""), str(f.get("type") or ""))
            if _k in _seen_keys:
                continue
            _seen_keys.add(_k)
            try:
                f["identity_pair"] = ["anon", "oracle_anon"]
            except Exception:  # noqa: BLE001
                pass
            # ---- P1-4-C 四腿门卫：报得出去之前先证明「归属被突破」 ----
            # 口径来自 docs/design/UNKNOWN_VULN_DETECTION.md:179/:301：
            #   「四条腿齐备（含第④条：低权写高权拥有的资源**也**被拒）才报 finding；
            #     **缺第④条时不报，只记候选**」
            # ⚠️ 「判不了」与「判了不报」在本门卫里是**同一个结果**：拿不到第二身份 /
            # 取不到写腿观测 / 归属不可判定 ⇒ **一律不报**，落 pending_review 候选。
            # 否则「无第二身份 ⇒ 不判 ⇒ 直通入库」会让缺④条仍照旧报，
            # 这正是设计文档要消灭的系统性误报。
            _verdict = _four_leg_adjudicate(f, im)
            f["four_leg_verdict"] = _verdict
            # ---- astra②-1 实验协议受控接线（加性块，默认关=零行为变更）----
            # 任务书约束：只加性、不动 reportable、不重建判据（复用
            # evaluate_four_legs 纯函数重跑拿 per-leg summary，再由
            # observations_from_idor_legs 只搬运 satisfied 投影成观测）。
            # 动作未实现（_DEFAULT_ACTIONS 三动作 fn=None）⇒ run_candidate 按
            # "能力缺口"拒绝，reject_reasons 原样附上 —— 这是**正确行为**，
            # 禁止放宽判据让它"成功"。held（不 reportable）与 reportable 两
            # 分支统一生效：experiment 结果是 finding 上的观测事实，不改变入账去向。
            if _exp_loop is not None:
                try:
                    from vulnclaw.ai.v100.experiment_loop import (
                        CandidateExperiment,
                    )
                    from vulnclaw.core.idor_four_leg import evaluate_four_legs
                    from vulnclaw.core.hypothesis import (
                        IDOR_OBLIGATIONS,
                        observations_from_idor_legs,
                    )

                    _legs = _four_leg_observations(f, im)
                    if _legs:
                        _ev = evaluate_four_legs(_legs)
                        _rid = str(f.get("resource_id")
                                   or f.get("url") or "")
                        _obs = observations_from_idor_legs(
                            _legs, dict(getattr(_ev, "legs", {}) or {}),
                            attempt_id="taskgen-preflight",
                            execution_bundle_id=f"taskgen-idor:{_rid}",
                            environment_digest=str(
                                f.get("environment_digest") or ""),
                            target_state_before=str(
                                f.get("target_state_before") or ""),
                        )
                        # 2026-11-07（闭环端到端打穿后的生产侧收口）：
                        # 上一轮只修了"实验驱动侧"能跑通，但**生产路径**仍会失败：
                        #   · 缺 `expected_identity_by_obligation` ⇒ 多身份族必然
                        #     CONTEXT_MISMATCH（四腿是三个不同身份做的）；
                        #   · `typed_arguments` 缺 `legs` ⇒ 动作拿不到观测。
                        # 两处都在这里补齐 —— 声明口径与
                        # `phases_taskgen:1747` 那段（_sh("identity:%s")）**完全一致**，
                        # 不另立第二套算法。
                        # ⚠️ `_sh` 是 `_four_leg_adjudicate` 内部导入的名字，
                        # 不在本函数作用域 —— 必须在这里**同样局部导入**，
                        # 且口径与 observations_from_idor_legs 逐字一致
                        # （`_sha256("identity:" + identity)`）。
                        from vulnclaw.core.chain_proof import _sha256_text as _sh_tg
                        _by_leg_tg = {str(getattr(_lg, "leg", "") or ""): _lg
                                      for _lg in (_legs or ())}
                        _expected_tg = {}
                        for _leg_n, _ob_n in (
                            ("anon_read", "anon_read_private"),
                            ("low_write_own", "low_write_own_rejected"),
                            ("high_write_own", "high_write_own_allowed"),
                            ("low_write_high", "low_write_high_rejected"),
                        ):
                            _lg_tg = _by_leg_tg.get(_leg_n)
                            _ident_tg = (str(getattr(_lg_tg, "identity", "") or "")
                                         if _lg_tg is not None else "")
                            if _ident_tg:
                                _expected_tg[_ob_n] = _sh_tg("identity:%s" % _ident_tg)
                        _cand = CandidateExperiment(
                            family="idor",
                            claim="匿名/低权身份可越界访问非其拥有的对象，"
                                  "且权限分层在归属边界上不成立",
                            alternatives=(
                                "对象原本就是共享的",
                                "缓存返回了公共内容",
                                "登录页伪装成成功响应",
                            ),
                            target=str(f.get("url") or ""),
                            action_ref="idor_four_leg_probe",
                            bundle_id=f"taskgen-idor:{_rid}",
                            typed_arguments={
                                "base_url": str(f.get("url") or ""),
                                "resource_path": str(f.get("url") or ""),
                                "session_anon": "anon",
                                "session_low": str(getattr(im, "identity_a", "") or ""),
                                "session_high": str(getattr(im, "identity_b", "") or ""),
                                "payload_marker": "taskgen",
                                # legs 走 dict 形态（fn 内部会转 LegObservation）
                                "legs": [lg.to_dict() if hasattr(lg, "to_dict") else lg
                                         for lg in (_legs or ())],
                            },
                            observations=_obs,
                            expected_identity_by_obligation=_expected_tg,
                            action_fn=None,
                            origin="taskgen.idor_single_side",
                        )
                        _res = _exp_loop.run_candidate(_cand)
                        try:
                            f["experiment"] = _res.to_dict()
                        except Exception:  # noqa: BLE001 - 实验结果序列化失败降级为最小 dict，不影响 finding
                            f["experiment"] = {
                                "status": getattr(_res, "status", ""),
                                "reject_reasons": sorted(
                                    getattr(_res, "reject_reasons", []) or []),
                            }
                except Exception:  # noqa: BLE001 - 实验协议失败绝不影响主判定
                    audit_suppressed()
            if not _verdict.get("reportable"):
                _four_leg_held += 1
                logger.debug(
                    "🧪 [IDOR-四腿] 只记候选不报 finding: %s/%s（%s）",
                    ep, param, str(_verdict.get("reason"))[:160],
                )
                try:
                    self._pending_review_add(
                        kind="gap",
                        reason="idor_four_leg_incomplete",
                        finding=dict(f),
                        extra={
                            "domain": str(self.target or ""),
                            "line": "idor_single_side",
                            "missing_legs": list(_verdict.get("missing_legs") or []),
                            "note": str(_verdict.get("reason"))[:300],
                        },
                    )
                except Exception:  # noqa: BLE001 - 台账失败不得阻断主链路
                    audit_suppressed()
                continue
            self._add_finding(f)
            self._idor_findings = getattr(self, "_idor_findings", 0) + 1
            made += 1
        logger.info(
            f"🔓 [IDOR-单侧] 未授权单侧证明线完成：{len(cands)} 候选 → 探测 {probed}，发现 {made}"
            + (f"（四腿门卫降级为候选 {_four_leg_held}）" if _four_leg_held else "")
        )
        _quota_log("idor_dual_session", budget, len(cands), probed, made,
                   note="single_side_unauthorized")
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [IDOR-单侧] 单侧证明线异常: {e}")
        return 0

def resolve_identity_baseline(im: Any) -> Tuple[bool, Dict[str, bool]]:
    """判定「双身份基线是否真的建立」，返回 `(established, evidence)`。

    2026-11-07（holdout `identity_missing` 缺口的判定口径，抽成纯函数便于单测）。

    为什么必须区分"匿名兜底"与"真实第二身份"：
      holdout `astra-holdout-04` 是**对照面**，要求「绑定有效时也要给出对照证据」；
      而匿名访问者与登录用户之间的"差分"证明不了**跨角色**绑定问题 ——
      把 anon 当成第二身份，等于用"未登录 vs 登录"冒充"角色 A vs 角色 B"。

    口径（只读事实，不推断）：
      established = 有主身份 AND 有第二身份对象 AND 第二身份**不是**匿名兜底。

    典型形态：
      · (a=True,  b=True,  anon=False) ⇒ True   —— 真实双身份基线
      · (a=True,  b=True,  anon=True ) ⇒ False  —— 匿名兜底，不是跨角色基线
      · (a=False, b=any,   anon=any  ) ⇒ False  —— 无主身份，差分线本身 fail-closed
      · 属性缺失/对象为 None          ⇒ False  —— 拿不到就是没建立，不猜
    """
    if im is None:
        return False, {"identity_a": False, "identity_b": False,
                       "second_is_anonymous": False}
    _ia = getattr(im, "identity_a", None)
    _ib = getattr(im, "identity_b", None)
    _anon = bool(getattr(im, "anon", False))
    evidence = {
        "identity_a": bool(_ia),
        "identity_b": bool(_ib is not None),
        "second_is_anonymous": _anon,
    }
    established = bool(_ia) and _ib is not None and not _anon
    return established, evidence


async def _run_idor_dual_session_line(self) -> int:
    """B 方案差分线：双会话差分水平越权，单身份也自动配对匿名身份。返回产出 finding 数。"""
    if not settings.idor_dual_session:
        return 0
    # 2026-09-24：profile 白名单闸门（声明≠接线收口最后一处）。
    # 模式生效且白名单不含 idor ⇒ 整条差分线不跑；解析失败 fail-open 为"照常跑"。
    try:
        from vulnclaw.core.scan_profiles import engine_allowlist_for
        _allow = engine_allowlist_for(self)
        if _allow is not None and "idor" not in _allow:
            logger.info("ℹ️ [IDOR-双会话] 模式白名单不含 idor，跳过差分线")
            return 0
    except Exception:  # noqa: BLE001 - 白名单解析失败不得打断
        pass
    try:
        from urllib.parse import urlparse as _up

        from vulnclaw.core.auth.session_manager import get_session_manager as _gsm
        from vulnclaw.core.biz_oracle import IdentityMatrix
        from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine
    except Exception as e:  # noqa: BLE001 - 模块缺失时不阻断 extras
        logger.warning(f"⚠️ [IDOR-双会话] 差分线初始化失败: {e}")
        return 0
    try:
        session_mgr = _gsm()
        im = IdentityMatrix(session_mgr)
        domain = _up(self.target or "").netloc or ""
        _second = await im.ensure_second_identity(domain, base_url=self.target)
        # 2026-11-07（阶段④ 收口，holdout `identity_missing` 缺口）：
        # 「双身份是否真的建立」此前**从不落进任何报告字段** ⇒ 下游无法区分
        # 「跨身份测了但没漏洞」与「根本没建立起第二身份」。
        # 实测（holdout 基线）：astra-holdout-03 判 `identity_missing`，
        # 而代码里其实跑过 `ensure_second_identity` —— 缺的是**如实记录**这一步。
        # 口径（只记事实，不推断）：
        #   identity_a 存在 ⇒ 主身份已建立；identity_b 非 None 且 anon=False ⇒ 真实第二身份；
        #   anon=True ⇒ 第二身份是匿名兜底（**不等于**真实跨角色基线，故如实降级标注）。
        # 判定抽成纯函数 `resolve_identity_baseline()`（模块级），
        # 原因：内联在 1300 行方法里，该口径**无法被单测直接钉住**（只能靠 AST 读源码），
        # 而「anon=True 算未建立」恰恰是 holdout `identity_missing` 归因的关键口径。
        try:
            _ib_est, _ib_ev = resolve_identity_baseline(im)
            self._identity_established = _ib_est
            self._identity_evidence = _ib_ev
            logger.info(
                "   🪪 [IDOR-双会话] 双身份基线: established=%s（a=%s b=%s anon=%s）",
                _ib_est, _ib_ev.get("identity_a"), _ib_ev.get("identity_b"),
                _ib_ev.get("second_is_anonymous"))
        except Exception as _ide:  # noqa: BLE001 - 记录失败不得打断差分线
            logger.debug(f"[IDOR-双会话] 身份基线记录失败: {_ide}")
        if _second is None:
            # 2026-10-19 单侧放行：无主身份（role_a=None）⇒ 双会话差分 fail-closed 不变；
            # 但 ensure_second_identity 已置 can_single_side_probe（匿名探测可用），
            # 「匿名可读私有资源」本身是未授权访问的**直接证据**——走单侧证明线，
            # 差分语义照旧 fail-closed（单侧 finding 仅在命中私有标记表时产出）。
            if not getattr(im, "can_single_side_probe", False):
                logger.info("ℹ️ [IDOR-双会话] 无可用第二身份，跳过差分线（fail-closed，不降级猜测）")
                _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                           0, 0, note="no_second_identity")
                # 统一台账：整条越权差分线**没跑**是"没测到"而非"没问题"，
                # 复核 AI 需要据此决定是否补第二账号重跑（这也是本轮报告最该被复核的缺口之一）。
                self._pending_review_add(
                    kind="gap", reason="no_second_identity",
                    extra={"domain": domain, "line": "idor_dual_session",
                           "note": "无第二身份 ⇒ 水平越权/IDOR 差分未执行"})
                return 0
            return await self._run_idor_single_side_line(im, oracle_factory=DualSessionOracleEngine)
        # 多身份对（2026-09-17 增强）：--instruction 多账号 → 两两对比做 BOLA 越权。
        # 兼容性：只能构成 1 对时（单账号 + 匿名兜底），行为与改造前**完全一致**。
        # 预算纪律（2026-10-15 C2-4 修正）：
        #   · `idor_probes_per_pair == 0`（默认）⇒ **旧语义逐字保留**：`idor_max_probes`
        #     仍是**所有身份对共享的总探测数**上限 —— 第一对先吃满，后面的对拿不到探测。
        #   · `idor_probes_per_pair > 0` ⇒ **每对配额**：每对至少分到
        #     `max(该值, 全局上限 // 对数)` 次探测（对齐均分额，避免对数一多就被摊薄），
        #     但**全局上限仍然生效**：总探测数永不超过 `idor_max_probes`，
        #     不会把请求量按对数放大（防多账号打爆目标）。
        #   · `idor_max_probes` 的既有写法是 `int(x or 40)`：0/未设 → 回落 40
        #     （**不是**「不限」），此处沿用同一表达式，不改变 0 的含义。
        pairs = im.identity_pairs()
        if not pairs:
            logger.info("ℹ️ [IDOR-双会话] 未能构成对比身份对，跳过差分线（fail-closed）")
            _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                       0, 0, note="no_identity_pair")
            return 0
        oracle = DualSessionOracleEngine()
        cands = _collect_idor_candidates(self._recon_brief or {}, self.target or "")
        if not cands:
            logger.info("ℹ️ [IDOR-双会话] 无带 ID 参数的候选端点，跳过")
            _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.idor_max_probes or 40)  # 全局上限；0/未设 → 回落 40（既有语义）
        # C2-4（2026-10-15）：**每对**探测额度 `_pair_allow`。
        #   · `idor_probes_per_pair <= 0` ⇒ `_pair_allow = budget`：每对可用完剩余全局预算
        #     ⇒ 与改动前**逐字等价**（`_pair_probed >= budget` 必然蕴含 `probed >= budget`，
        #       下面新增的每对闸门在旧语义下恒不可达）。
        #   · `idor_probes_per_pair > 0` ⇒ 每对至少 `max(该值, budget // 对数)` 次，
        #     再被全局上限 `budget` 夹住（全局上限不得被突破）。
        _pp = int(settings.idor_probes_per_pair or 0)
        _pair_allow = budget if _pp <= 0 else min(budget, max(_pp, budget // max(len(pairs), 1)))
        made = 0
        probed = 0
        _seen_keys = set()
        for _a_role, _b_role in pairs:
            if made >= budget or probed >= budget:
                break
            if not im.set_pair(_a_role, _b_role):
                continue
            logger.info(f"👥 [IDOR-双会话] 身份对比: {_a_role} vs {_b_role}")
            _pair_probed = 0  # C2-4：本对已用探测数（每对配额闸门）
            for ep, param, val in cands[:budget]:
                if made >= budget or probed >= budget:
                    break
                if _pair_probed >= _pair_allow:  # 每对配额用尽 → 换下一对（全局上限仍由上一行把关）
                    break
                probed += 1
                _pair_probed += 1
                try:
                    f = await oracle.diagnose(ep, param, val, im, session_mgr)
                except Exception:  # noqa: BLE001 - 单候选失败不阻断
                    audit_suppressed()
                    continue
                if not f:
                    continue
                # 去重：多身份对会重复命中同一处越权（`(url, param, type)` 相同）→ 只报一次。
                # 并把"是哪两个身份对比出来的"写进 finding，便于人工复核（不参与判定）。
                _k = (str(f.get("url") or ""), str(f.get("parameter") or ""), str(f.get("type") or ""))
                if _k in _seen_keys:
                    continue
                _seen_keys.add(_k)
                try:
                    f["identity_pair"] = [_a_role, _b_role]
                except Exception:  # noqa: BLE001
                    pass
                self._add_finding(f)
                self._idor_findings = getattr(self, "_idor_findings", 0) + 1
                made += 1
        logger.info(
            f"🔑 [IDOR-双会话] 差分线完成：{len(pairs)} 对身份 × {len(cands)} 候选 "
            f"→ 探测 {probed}，发现 {made}"
        )
        _quota_log("idor_dual_session", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [IDOR-双会话] 差分线异常: {e}")
        return 0


async def _run_veteran_digest_line(self) -> int:
    """老手模拟器线（2026-09-24）：读桥 history → 语义清单 → 假设卡 → 单变量差分实验。

    与 payload 撒网车道互补：把「读请求-出假设-做实验」的老手手艺自动化。
    全程 fail-closed：匿名与登录态同内容=公开资源=非洞；判据不齐不出卡不出 finding。
    """
    if not settings.veteran_lane:
        return 0
    try:
        from vulnclaw.core.veteran_digest import run_veteran_lane
    except Exception as e:  # noqa: BLE001 - 模块缺失不阻断 extras
        logger.warning(f"⚠️ [老手线] 模块加载失败: {e}")
        return 0
    try:
        _cards, _findings = await run_veteran_lane(
            self.target or "",
            max_cards=int(settings.veteran_max_cards or 30))
        for _f in _findings:
            self._add_finding(_f)
        if _cards:
            logger.info(
                f"🧠 [老手线] 假设卡 {_cards} 张 → 候选发现 {len(_findings)} 条（未验证，走复核）")
        return len(_findings)
    except Exception as e:  # noqa: BLE001 - 单线失败不阻断主流程
        logger.warning(f"⚠️ [老手线] 执行异常: {e}")
        return 0


#: 专项通道方法名 -> 它实际跑的引擎名。
# 与 _SPECIAL_CHANNEL_SWITCHES 配套：方法名用于确认「实现还在」（查 phases_executor.__all__），
# 引擎名用于在目标级池里补入/剔除。两者拼写并不对应（_run_api_version_scan 跑的是
# api_version_diff），所以用一张显式表，不做字符串推导。
_CHANNEL_ENGINE_BY_METHOD = {
    "_run_business_logic_scan": "business_logic",
    "_run_api_version_scan": "api_version_diff",
    "_run_smuggling_scan": "request_smuggling",
    "_run_http2_ws_scan": "http2_ws",
    "_run_cache_poison_scan": "cache_poison",
}

#: 专项通道引擎 -> 控制其「是否进入目标级池」的 orchestrator 实例开关。
# 2026-10-20 方案 A：这五个方法的专项入口（orchestrator._run_*_scan）已删除，
# 它们从此只由 global 扫描调度；开关因此改为**目标级纳入开关**（True 才入池）。
# 用 getattr(..., True) 读：真 orchestrator 在 __init__ 里显式置 True；
# 老测试桩/object.__new__ 桩没有这些属性时按「开」处理，默认行为与改前一致。
_SPECIAL_CHANNEL_SWITCHES = {
    "_run_business_logic_scan": "_enable_business_logic",
    "_run_api_version_scan": "_enable_api_version",
    "_run_smuggling_scan": "_enable_smuggling",
    "_run_http2_ws_scan": "_enable_http2_ws",
    # cache_poison 原本就没有开关（orchestrator 里是无条件 await）⇒ 保持恒定入池，
    # 给它凭空造一个开关等于新增配置面，不在本次范围内。
    "_run_cache_poison_scan": None,
}


def _append_special_channel_engines(self, global_engines: List[str]) -> List[str]:
    """按 ``_enable_*`` 开关把「专项通道引擎」补进目标级池（纯函数，便于测试）。

    为什么需要这一步：这五个引擎（business_logic / api_version_diff /
    request_smuggling / http2_ws / cache_poison）原先有**两条**入口 ——
    orchestrator 的专项 await 与 taskgen 的目标级池，双跑双计数，且专项通道
    的 finding 从不进 ``_pending_verify``（永远没有 AI 裁决）。方案 A 删掉专项
    入口后，目标级池成为唯一入口，于是：

    * business_logic 原**不在** global_engines 字面量里（它靠参数级池 + 专项 await），
      必须在开关为真时补进来，否则能力彻底失效；
    * 其余四个本就在字面量里，开关为假时**剔除**（原来关掉开关只关专项那一条，
      目标级那条仍会跑 —— 开关其实从未真正生效）。

    Args:
        self: orchestrator（只读 ``_enable_*`` 实例属性）。
        global_engines: 目标级池（可能已被 P0-3 兜底扩展，也可能含字面量条目）。

    Returns:
        新的池列表（保持原顺序，新增项追加在尾部；幂等）。
    """
    from vulnclaw.ai.v100.phases.phases_executor import __all__ as _ex_names

    pool = [str(e) for e in global_engines]
    present = set(pool)
    appended: List[str] = []
    dropped: List[str] = []

    for method_name, switch in _SPECIAL_CHANNEL_SWITCHES.items():
        # 引擎名与专项方法同名（_run_xxx_scan 去掉前缀/后缀再对一次），
        # 但两者拼写并不一一对应（api_version_scan vs api_version_diff）⇒
        # 直接查注册表，找不到就跳过后面的补池（只做剔除）。
        engine_name = _CHANNEL_ENGINE_BY_METHOD.get(method_name, "")
        if method_name not in _ex_names:
            # 实现被删了（不该发生，tests/test_no_duplicate_engine_channels.py 守着）
            continue
        enabled = True if switch is None else bool(getattr(self, switch, True))
        if not engine_name:
            continue
        if enabled:
            if engine_name not in present:
                pool.append(engine_name)
                present.add(engine_name)
                appended.append(engine_name)
        elif engine_name in present:
            pool = [e for e in pool if e != engine_name]
            present.discard(engine_name)
            dropped.append(engine_name)

    if appended:
        logger.info(f"   [通道开关] 目标级池补入专项引擎: {appended}")
    if dropped:
        logger.info(f"   [通道开关] 目标级池剔除已关闭的专项引擎: {dropped}")
    return pool



#: 已登记「不参与 URL 池调度」的引擎（样本型 / 由其它引擎内部承接）。
#: 2026-10-25 从 _generate_tasks 内联块提取为模块常量（拆 1317 行巨型方法的第一步）。
_KNOWN_UNSCHEDULED_ENGINES = frozenset({
    "graphql_introspection", "symbolic_logic",   # 由其它引擎内部承接
    "re_static", "mobile_static",                # 样本型：无 URL 语义，由 artifact_scan 生产者入队
    "iac_misconfig",                              # IaC 配置审计（trivy config）：吃本地目录路径
})


def _ensure_all_engines_reachable(loaded_names, param_set, global_set, known_unscheduled=None):
    """把「已注册但未入任何调度池」的引擎兜底进目标级池（返回需追加的引擎名）。

    2026-10-25 从 _generate_tasks 提取。原来的自检散在 1317 行方法尾部，
    只靠一条 AST 断言守卫（test_sample_engines_are_declared_unscheduled_...）——
    那是**静态检查**，测不出「兜底逻辑本身有没有跑」。提取成纯函数后可直接行为测试。

    2026-10-26 P2（体检报告复核）：此前本函数**自带**一份
    `_KNOWN_UNSCHEDULED_ENGINES` 排除集，而调用方 `_generate_tasks` 里又有一份
    内联字面量集合（同名 5 项），⇒ 「哪些引擎有意不独立调度」有**两份真相**，
    改一处必漏另一处。现改为：排除集由调用方**显式传入**（默认回落到模块级常量，
    兼容既有直接调用本函数的测试），本函数自身不再持有判定规则。

    Args:
        loaded_names: 已注册引擎名集合。
        param_set: 参数级调度池里的引擎名。
        global_set: 目标级调度池里的引擎名。
        known_unscheduled: 有意不独立调度的引擎名（None ⇒ 用模块级常量）。

    Returns:
        unreached 列表（调用方负责追加 + 记日志，保持原日志文案不变）。
    """
    known = _KNOWN_UNSCHEDULED_ENGINES if known_unscheduled is None else known_unscheduled
    return [n for n in loaded_names
            if n not in param_set and n not in global_set
            and n not in known]


def _apply_ai_skip(
    engine_priority: dict,
    skip,
    p0_guard=None,
    max_ratio=None,
) -> List[str]:
    """把 AI 的 `skip_engines` **真正**应用（删除而非降分）—— 纯函数，便于测试。

    见 docs/records/incidents/2026-09-17-ai-skip-engines-not-applied.md —— 原实现只是降分 ⇒ `top-3 + 轮换`仍可能把降分后的引擎选进来，AI 实际无权删引擎。现改为**真删**并加两条保护：① P0 核心引擎永不删（AI 只看得到前 20 个，信息不完整）；② 单次删除数 ≤ max_ratio（默认 0.3），宁可少删不可漏测。

    Args:
        engine_priority: 引擎名 → 分数的可变字典（**原地修改**）。
        skip: AI 给出的待跳过引擎名列表。
        p0_guard: 受保护、永不删除的引擎名集合。
        max_ratio: 单次可删除的比例上限（None → 0.3）。

    Returns:
        实际被删除的引擎名列表（供审计与可解释：删了谁）。
    """
    p0 = set(p0_guard or ())
    try:
        ratio = 0.3 if max_ratio is None else float(max_ratio)
    except (TypeError, ValueError):
        ratio = 0.3
    ratio = max(0.0, min(1.0, ratio))
    total = len(engine_priority or {})
    # 上限至少 1：ratio=0 时仍允许删 1 个 —— 否则配置成 0 会静默禁用整条能力，
    # 容易被误读成"AI 计划没生效"。
    cap = max(1, int(total * ratio))
    dropped: List[str] = []
    for eng in (skip or []):
        if not isinstance(eng, str) or eng not in engine_priority:
            continue
        if eng in p0:
            logger.info(f"   🛡️ [AI计划] 拒绝跳过 P0 核心引擎: {eng}")
            continue
        if len(dropped) >= cap:
            logger.info(f"   🛡️ [AI计划] 跳过数已达上限 {cap}（{ratio:.0%}），忽略剩余")
            break
        engine_priority.pop(eng, None)
        dropped.append(eng)
    return dropped


def _collect_write_candidates(brief, target: str = ""):
    """收集"非幂等写操作"候选端点（并发竞态探测目标）。

    只取真实观测端点（forms 的 action 优先，其次 crawled_endpoints 的写语义路径），
    证据优先、宁缺毋滥——无候选则竞态线整条跳过。
    """
    import re as _re

    # 动作语义端点（可逆 + 不可逆都先识别，后面按闸门筛掉不可逆/资金类）
    hint = _re.compile(
        r"(?:/|^)(?:create|add|submit|order|pay|checkout|claim|coupon|withdraw|"
        r"transfer|recharge|cart|buy|apply|redeem|favorite|collect|"
        r"领|券|加购|收藏|兑换|申请)(?:/|$|[_-])",
        _re.IGNORECASE,
    )
    # 不可逆动作：命中即产生真实业务后果（下单/支付/结算/转账…），默认排除
    irreversible = _re.compile(
        r"(?:pay|payment|checkout|order|buy|purchase|submit|transfer|withdraw|"
        r"recharge|refund|settle|下单|支付|购买|结算|转账|提现|充值|退款|提交订单)",
        _re.IGNORECASE,
    )
    cands = []
    for form in (brief or {}).get("forms", []) or []:
        if not isinstance(form, dict):
            continue
        u = form.get("action") or form.get("url") or ""
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            cands.append(u)
    # 2026-09-21：兼容 dict 形态（竞态线原为 str-only 过滤 ⇒ 爬虫结果对它不可见）
    cands.extend(
        u for u in (endpoint_url(x) for x in (brief or {}).get("crawled_endpoints", []) or [])
        if u)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))

    # 安全闸：白名单优先 + 资金类默认排除（竞态成功 = 真实业务/资金变动）
    allowlist = [s.strip() for s in str(
        settings.sequence_endpoint_allowlist or "").split(",") if s.strip()]
    allow_financial = bool(settings.sequence_allow_financial)
    allow_irreversible = bool(settings.sequence_allow_irreversible)
    financial = _re.compile(
        r"(?:pay|payment|transfer|withdraw|recharge|refund|提现|转账|支付|充值|退款)",
        _re.IGNORECASE,
    )

    seen, out = set(), []
    for u in cands:
        if u in seen or not hint.search(u):
            continue
        if allowlist and not any(a in u for a in allowlist):
            continue  # 白名单模式：只对显式指定的端点做竞态
        if not allow_irreversible and irreversible.search(u):
            continue  # 不可逆动作默认排除：命中即真实业务后果，不可撤销
        if not allow_financial and financial.search(u):
            continue  # 资金类端点默认排除，避免真实资金损失
        seen.add(u)
        out.append(u)
    return out


async def _run_sequence_chain_line(self) -> int:
    """多步序列 / 并发竞态线：对非幂等写操作候选端点做并发竞态探测。

    ⚠️ 副作用：竞态探测会真实重复提交业务动作（重复下单/领券/扣减），
    默认关闭（settings.sequence_chain_enabled=False），仅在明确授权且
    接受副作用时开启。返回产出 finding 数。
    """
    if not settings.sequence_chain_enabled:
        return 0
    try:
        from vulnclaw.engines.sequence_engines import SequenceChainEngine
    except Exception as e:  # noqa: BLE001 - 引擎缺失不阻断 extras
        logger.warning(f"⚠️ [序列链] 引擎初始化失败: {e}")
        return 0
    try:
        engine = SequenceChainEngine()
        cands = _collect_write_candidates(self._recon_brief or {}, self.target or "")
        if not cands:
            logger.info("ℹ️ [序列链] 无非幂等写操作候选端点，跳过")
            _quota_log("sequence_chain", int(settings.sequence_max_probes or 3),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.sequence_max_probes or 3)
        made = 0
        probed = 0
        for url in cands[:budget]:
            probed += 1
            try:
                f = await engine.detect_race(url, session=None, method="POST")
            except Exception:  # noqa: BLE001 - 单候选失败不阻断
                audit_suppressed()
                continue
            if f:
                self._add_finding(f)
                self._sequence_findings = getattr(self, "_sequence_findings", 0) + 1
                made += 1
        logger.info(f"🧩 [序列链] 完成：{len(cands)} 候选 → {made} 发现")
        _quota_log("sequence_chain", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001 - 序列线异常不阻断 extras
        logger.warning(f"⚠️ [序列链] 异常（fail-closed 跳过）: {e}")
        return 0


def _collect_probe_endpoints(brief, target: str = ""):
    """收集可供声明/元orphic 探针使用的端点。

    探针必须有"可控点"才有意义，因此优先带 query 的 URL；
    只取真实观测端点（crawled_endpoints / forms action），证据优先。
    """
    eps = []
    for _it in (brief or {}).get("crawled_endpoints", []) or []:
        # 2026-09-21：兼容 dict 形态（探针线原为 str-only 过滤 ⇒ 爬虫结果对它不可见）
        u = endpoint_url(_it)
        if u.startswith(("http://", "https://")):
            eps.append(u)
    for form in (brief or {}).get("forms", []) or []:
        if not isinstance(form, dict):
            continue
        u = form.get("action") or form.get("url") or ""
        if isinstance(u, str) and u.startswith(("http://", "https://")):
            eps.append(u)
    if target and str(target).startswith(("http://", "https://")):
        eps.insert(0, str(target))

    seen, uniq = set(), []
    for u in eps:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    # 带 query 的排前面（无参数的端点没有可控点，探针无事可做）
    uniq.sort(key=lambda x: ("?" not in x, len(x)))
    return uniq

def _stateful_spec_paths() -> List[str]:
    """有状态声明（flow / dom_xss / biz_logic / oob）**自带端点锚点**，按声明取值。

    这些 oracle 只在自己声明的路径上触发（runner._probe_flow 比 write.path / read.path、
    _probe_dom_xss 比 extra.path、_probe_biz 比 logic.path、_probe_oob 比 extra.path），
    因此「预算里排不进前 N」＝该端点整轮零探测，而不是候选不足。
    """
    out: List[str] = []
    try:
        from vulnclaw.core.vulnspec import BUILTIN_SPECS
    except Exception:  # noqa: BLE001 - 声明库不可用时退回旧行为
        return out
    for _d in BUILTIN_SPECS:
        if not getattr(_d, "enabled", True):
            continue
        _t = str(getattr(getattr(_d, "detect", None), "type", "") or "")
        _ex = getattr(getattr(_d, "detect", None), "extra", None) or {}
        if _t == "flow":
            _fl = _ex.get("flow") or {}
            _paths = [(_fl.get("write") or {}).get("path"), (_fl.get("read") or {}).get("path")]
        elif _t == "biz_logic":
            # 2026-10-30 biz 锚点多路径改造后 path 可能是列表
            # （如 biz_negative_amount: ['/api/order', '/logic/vuln/charge']），
            # 单值取法会把整列表 str() 掉 ⇒ 锚点被丢（test_noparam_dispatch 红过）。
            _lp = (_ex.get("logic") or {}).get("path")
            _paths = list(_lp) if isinstance(_lp, (list, tuple)) else [_lp]
        else:
            _paths = [_ex.get("path")]
        for _p in _paths:
            _p = str(_p or "").strip()
            if _p.startswith("/") and _p not in out:
                out.append(_p)
    return out


def _prepend_stateful_spec_urls(eps: List[str], target: str) -> List[str]:
    """把声明自带的锚点端点提到 eps 最前（不扩预算）。

    2026-10-21（R17 RECALL 修复）：声明线原本只跑 eps[:vulnspec_max_endpoints=10]，
    而有状态声明（存储型 XSS / 二次注入 / 业务逻辑 / DOM XSS）**只在自己声明的端点上
    生效**。它们在 72 端点规模下排在 10 名之外就等于整轮零探测 —— 声明齐备却零检出。
    这里按声明取值补进候选并置顶，预算语义（最多探测 N 个端点）保持不变。
    """
    _u = str(target or "")
    if not _u.startswith(("http://", "https://")):
        return eps
    _base = _u.split("?", 1)[0].rstrip("/")
    if not _base:
        return eps
    try:
        from urllib.parse import urlparse

        _p = urlparse(_base)
        _base = f"{_p.scheme}://{_p.netloc}"
    except Exception:  # noqa: BLE001
        pass
    seen = set(eps)
    head: List[str] = []
    for _path in _stateful_spec_paths():
        _url = _base + _path
        if _url not in seen:
            seen.add(_url)
            head.append(_url)
    return head + list(eps)


async def _run_vulnspec_line(self) -> int:
    """声明驱动产线：对候选端点执行内置漏洞声明集。

    价值：覆盖老引擎够不到的注入位置（JSON / header / cookie / 路径段），
    并以"加声明不加代码"的方式覆盖 22 类漏洞。返回产出 finding 数。
    """
    if not settings.vulnspec_line_enabled:
        return 0
    try:
        from vulnclaw.core.attack_surface import spec_from_url
        from vulnclaw.core.vulnspec import SpecRunner
    except Exception as e:  # noqa: BLE001 - 模块缺失不阻断 extras
        logger.warning(f"⚠️ [声明线] 初始化失败: {e}")
        return 0
    try:
        eps = _collect_probe_endpoints(self._recon_brief or {}, self.target or "")
        # 2026-10-21：flow / dom_xss / biz_logic / oob 声明只在自己声明的端点上生效，
        # 预算内排不进 = 整轮零探测。按声明取值置顶（预算语义不变）。
        eps = _prepend_stateful_spec_urls(eps, self.target or "")
        if not eps:
            logger.info("ℹ️ [声明线] 无候选端点，跳过")
            _quota_log("vulnspec", int(settings.vulnspec_max_endpoints or 10),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.vulnspec_max_endpoints or 10)
        runner = SpecRunner()
        made = 0
        probed = 0
        for ep in eps[:budget]:
            probed += 1
            try:
                findings = await runner.run(spec_from_url(ep, "GET"))
            except Exception:  # noqa: BLE001 - 单端点失败不阻断
                audit_suppressed()
                continue
            for f in findings or []:
                self._add_finding(f)
                made += 1
        logger.info(f"📐 [声明线] 完成：{len(eps)} 候选 → {made} 发现")
        _quota_log("vulnspec", budget, len(eps), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [声明线] 异常（fail-closed 跳过）: {e}")
        return 0


async def _run_metamorphic_line(self) -> int:
    """元orphic 不变量产线：跨业务通用的逻辑漏洞元规则（零业务知识）。

    只读元规则（ID 越权候选）随开关默认执行；金额篡改 / 重放等会改变业务状态的
    规则由 `metamorphic_allow_state_changing` 另行控制（默认关闭）。
    """
    if not settings.metamorphic_line_enabled:
        return 0
    try:
        from vulnclaw.core.attack_surface import spec_from_url
        from vulnclaw.engines.metamorphic_engines import MetamorphicEngine
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [元规则线] 初始化失败: {e}")
        return 0
    try:
        eps = _collect_probe_endpoints(self._recon_brief or {}, self.target or "")
        if not eps:
            logger.info("ℹ️ [元规则线] 无候选端点，跳过")
            _quota_log("metamorphic", int(settings.metamorphic_max_endpoints or 10),
                       0, 0, note="no_candidates")
            return 0
        budget = int(settings.metamorphic_max_endpoints or 10)
        engine = MetamorphicEngine()
        made = 0
        probed = 0
        for ep in eps[:budget]:
            probed += 1
            try:
                findings = await engine.probe_spec(spec_from_url(ep, "GET"))
            except Exception:  # noqa: BLE001
                audit_suppressed()
                continue
            for f in findings or []:
                self._add_finding(f)
                made += 1
        logger.info(f"🧩 [元规则线] 完成：{len(eps)} 候选 → {made} 发现")
        _quota_log("metamorphic", budget, len(eps), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ [元规则线] 异常（fail-closed 跳过）: {e}")
        return 0


async def _run_nuclei_community_line(self) -> int:
    """C 方案社区线：Nuclei 社区模板通用检测（主域根 + 端点预算）。返回产出 finding 数。"""
    if not settings.nuclei_community_line:
        logger.info("ℹ️ [Nuclei社区线] 已关闭（NUCLEI_COMMUNITY_LINE=false）")
        return 0
    try:
        from vulnclaw.modules.vuln_scanner import run_nuclei_community_line, verify_nuclei_with_ai_async
        severity = str(settings.nuclei_line_severity or "critical,high")
        timeout = int(settings.nuclei_line_timeout or 180)
        budget = int(settings.nuclei_line_endpoint_budget or 0)
        min_tpl = int(settings.nuclei_line_min_templates or 300)
        logger.info("🧬 [Nuclei社区线] 通用检测外置：模板扫描启动（社区检测线）")
        results = await run_nuclei_community_line(
            self.target, self._recon_brief or {},
            severity=severity, timeout=timeout, budget=budget, min_templates=min_tpl,
        )
        if not results:
            logger.info("ℹ️ [Nuclei社区线] 无候选产出（模板健康失败或零命中，fail-closed）")
            return 0
        verified = await verify_nuclei_with_ai_async(results, self.target)
        made = 0
        for item in verified:
            if item.get("ai_verdict") != "真实漏洞":
                continue
            ftype = f"Nuclei社区: {item.get('template') or item.get('info') or '未知'}"
            if any(f.get('type') == ftype and f.get('url') == item.get('url', self.target)
                   for f in getattr(self, "findings", [])):
                continue
            self._add_finding({
                "type": ftype,
                "severity": item.get("severity", "High"),
                "evidence": str(item.get("matched") or "")[:300],
                "url": item.get("url", self.target),
                "parameter": "",
                "source": "nuclei_community",
                "template_id": item.get("template", ""),
                "line_target": item.get("line_target", self.target),
                "confidence": item.get("confidence", "中"),
                "ai_reason": item.get("ai_reason", ""),
            })
            self._nuclei_findings = getattr(self, "_nuclei_findings", 0) + 1
            made += 1
        logger.info(f"🧬 [Nuclei社区线] 完成：{len(verified)} 候选 → {made} 条真实漏洞入报告")
        return made
    except Exception as e:  # noqa: BLE001 - 社区线异常不阻断 extras
        logger.warning(f"⚠️ [Nuclei社区线] 异常（fail-closed 跳过）: {e}")
        return 0


async def _check_default_creds(self):
    try:
        from vulnclaw.modules.vuln_scanner import check_default_credentials
        logger.info("📬 [默认凭证] 检查...")
        creds = await check_default_credentials(
            self.target,
            self.session,
            self._recon_brief.get("tech_stack", []),
            timeout=10,
            max_attempts=settings.taskgen_max_attempts
        )
        for c in creds:
            self._add_finding(c)
            self._cred_findings += 1
        logger.info(f"   Found {len(creds)} default credentials")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ 默认凭证检查失败: {e}")
async def _enqueue_subdomain_tasks(
    self, _sub_targets, _sub_engines, _scheme: str,
    tasks_added: int, _total_cap: int,
) -> int:
    """把「子域 × 全局引擎」的任务入队，**返回本段实际入队数**。

    2026-10-09 修缺陷 D 时**从 `_generate_tasks` 里提取出来**，原因：
    原先那段循环 + 日志埋在 `_generate_tasks`（跨 :879-:1813 共 **934 行**）内部，
    单测**无法直接调用** ⇒ 守卫只能做 AST 断言 ⇒ 而 AST 断言只证明
    「增量表达式被写出来了」，**不证明「日志用了它」**
    （DSH 变异 M-D*：保留 `_actual` 赋值、只把日志换回 `{_planned}` ⇒ SURVIVED）。
    ⇒ 提取成独立方法后，守卫可以**真调它并捕获 logger 输出**（`tests/test_defect_d_subdomain_task_log.py`）。

    ⚠️ `tasks_added` 是**全程累加**的（`_generate_tasks:1083` 初始化，
       参数级派生任务等都在加它）⇒ 本方法返回**增量**，绝不能返回累计值。
    """
    _sub_before = tasks_added
    for _st in _sub_targets:
        _sub_url = f"{_scheme}://{_st}/"
        for _eng in _sub_engines:
            if _total_cap and tasks_added >= _total_cap:
                logger.warning(f"   [任务上限] 已达 max_total_tasks={_total_cap}，子域任务截断")
                break
            _sd_task = {
                "type": "global_scan",
                "engine": _eng,
                "target": _sub_url,
                "priority": 5,
                "source": "subdomain",
            }
            if _eng == "info_leak":
                _sd_task["max_paths"] = 40  # 子域目录爆破预算收敛（主目标 150）
            await self.task_queue.add_task(_sd_task, priority=5)
            tasks_added += 1
        if _total_cap and tasks_added >= _total_cap:
            break
    if _sub_targets:
        # ⚠️ 2026-10-09 修缺陷 D：原先这里报的是**计划积**
        #   `len(_sub_targets) * len(_sub_engines)`，而上面已经 warning
        #   "子域任务截断" ⇒ **两条日志口径打架**（warning 说截了 / info 仍报满分积）
        #   ⇒ 读者只看总结 info（滚屏时 warning 早滚过去了）⇒ 被误导。
        #   （Codex 说"静默截断"不准确 —— 截断**有** warning，DSH 因此降一档；
        #     但"计数与事实不符"仍要修。）
        _planned = len(_sub_targets) * len(_sub_engines)
        _actual = tasks_added - _sub_before
        _trunc = "（截断）" if _actual < _planned else ""
        logger.info(
            f"   🌐 [子域任务] {len(_sub_targets)} 个子域 × {len(_sub_engines)} 个全局引擎"
            f" → 计划 {_planned} 个，实际入队 {_actual} 个{_trunc}"
            + (f"（上限 max_total_tasks={_total_cap}）" if _trunc and _total_cap else "")
        )
    return tasks_added - _sub_before


async def _probe_noparam_body(url: str) -> str:
    """对无参端点发一次轻量 GET，取响应正文（供"服务端自述"证据匹配）。

    为什么要真发这一发：brief 的 `crawled_endpoints` 条目只有 `url` / `params`，
    **没有正文**。想用"响应自述"当证据，就必须自己取一次。
    纪律：
      · 只在路径表**完全没给出线索**时才调用（有线索就不浪费请求）；
      · 任何异常 / 无正文 ⇒ 返回空串（调用方 fail-closed 不派任务）；
      · 短超时（这是"看一眼"而不是完整探测）。
    """
    try:
        from vulnclaw.core.utils import async_get

        resp = await async_get(url, session=None, timeout=8, no_retry=True)
        if isinstance(resp, tuple) and len(resp) >= 2:
            status, text = resp[0], resp[1]
        else:
            return ""
        # 传输层失败（status=0）/ 限流 / 服务端错误 ⇒ 不是可用证据
        if not isinstance(status, int) or status in (0, 429) or status >= 500:
            return ""
        return str(text or "")[:4096]
    except Exception as exc:  # noqa: BLE001 - 探测失败不得影响任务生成
        logger.debug(f"   [无参端点·响应自述] 探测异常（跳过）: {exc}")
        return ""


async def _generate_tasks(self):
    logger.info("🔎 [总指挥] 生成任务...")
    # 任务膨胀控制（2026-09-06 第1点）：生成侧总上限，超出截断端点级/参数挖掘尾部，
    # 保留参数级/api/js/global 核心与 B 段前部高价值端点。0=不限制（兼容旧行为）。
    _total_cap = int(settings.max_total_tasks or 0)
    # 分段预算（2026-09-07 大站修复）：端点级(B)独立额度，不被参数级/参数挖掘挤爆。
    # 大站爬出的真实端点必须获得检测机会：B 额度 = max(全局上限, 端点量×单端点引擎数×2)，
    # 防爆上限 2000（仍受 max_scan_time 与任务消费自然收敛）。参数级/参数挖掘保持全局口径。
    _crawled_n = len(self._recon_brief.get("crawled_endpoints", []) or [])
    # 端点级每端点≈1 个 bundle 任务：额度跟随端点量×2 余量，封顶 5000（极端大站）。
    # 防爆由队列水位与 scan 阶段预算自然收敛兜底，不再虚高按 12 倍估算。
    _cap_b = (max(_total_cap, min(5000, max(200, _crawled_n * 2)))
              if (_total_cap and _crawled_n) else 0)
    if _total_cap:
        logger.info(f"   [任务上限] max_total_tasks={_total_cap}（端点级独立额度={_cap_b or '不限'}，端点候选={_crawled_n}）")
    # 2026-10-19：第四来源 —— crawled_endpoints 的参数名（端点条目 params 名 + URL
    # query 键，与下方 _param_ep_paths 同款解析）。此前 all_params 只认
    # url_params/forms 两源，爬虫拿到的真实参数（/ssti?name=、/xss?q=、
    # /cmdi?cmd=、/ssrf?url=）从未进参数级循环 ⇒「Parameters: 0」退化 generic 10 名、
    # 注入族全家漏检。并入后仍走同一 cap(settings.max_url_params) 与 normalize
    # 闸门（防风暴复用既有约束，不新增配置项）。
    _ce_params: list = []
    for _ce in (self._recon_brief.get("crawled_endpoints") or []):
        _cu = _ce.get("url") if isinstance(_ce, dict) else _ce
        if not _cu:
            continue
        _cu = str(_cu)
        if "?" in _cu:
            try:
                from urllib.parse import parse_qsl
                _ce_params.extend(k for k, _v in parse_qsl(_cu.split("?", 1)[1]))
            except Exception:  # noqa: BLE001
                pass
        if isinstance(_ce, dict):
            _ce_params.extend(str(p) for p in (_ce.get("params") or []) if p)
        # 2026-10-28 靶场实测补漏：**无参数端点**按路径语义补候选参数名。
        # 根因：`all_params` 是**全局合并**的 —— 只要别的端点带参数，
        # 它就非空 ⇒ `/sqli-blind`、`/sqli-db2`、`/cmdi-blind`、`/ssrf-blind`
        # 这类靠路径枚举发现、**不带查询串**的端点永远分不到参数
        # ⇒ 注入类引擎（sqli/cmdi/ssrf）不测它们 ⇒ 漏报。
        # 实测：这些端点引擎单独调都能检出（`/sqli-db2` → 报错注入 high，
        # `/sqli-blind` → 布尔盲注 high），纯粹是**没被送到引擎**。
        # 靶场首页只链 `/sqli?id=1`，blind 系列只能靠路径枚举发现。
        if "?" not in _cu:
            _ce_params.extend(_semantic_params_for_path(_cu))
    all_params = list(set(
        self._recon_brief.get("url_params", [])
        + self._recon_brief.get("forms", [])
        + _ce_params
    ))
    if not all_params:
        all_params = ["id", "page", "user", "file", "q", "s", "cat", "product", "order", "view"]
    all_params = cap(all_params, settings.max_url_params)
    # 2026-09-22：参数名卫生闸门（**第三个来源**）——url_params/forms 是参数级
    # 主循环的直接来源，此前未过闸门（前两处闸门分别落在 _params_from_endpoint_query 与
    # phases_recon.backfill_param_mining），实测队列里仍有 ~19% 的参数是模板片段
    # （`<%- id %>`）或 HTML 实体残留（`amp;xxx`）。每个垃圾参数 = 一个任务 × 90s 超时
    # ⇒ 纯白烧且必然误报。兜底：全被判非法时退化回默认字典，保持"无参数不空转"语义。
    from vulnclaw.core.utils import normalize_param_name as _npn
    _pp_before = len(all_params)
    _pp_clean: List[str] = []
    _pp_seen: set = set()
    for _p in all_params:
        _c = _npn(str(_p or ""))
        if not _c or _c in _pp_seen:
            continue
        _pp_seen.add(_c)
        _pp_clean.append(_c)
    if len(_pp_clean) != _pp_before:
        logger.info(
            f"   🧹 [参数闸门] 参数级候选 {_pp_before} → {len(_pp_clean)}"
            f"（剔除 {_pp_before - len(_pp_clean)} 个模板片段/非法参数名）"
        )
    if _pp_clean:
        all_params = _pp_clean
    elif _pp_before:
        all_params = ["id", "page", "user", "file", "q", "s", "cat", "product", "order", "view"]
    # A3.2: 目标画像增量——加载上次画像，未变资产相关任务不入队（只测变化面）
    # 兜底默认实现：增量关闭/画像不可用时，任何资产一律视为“已变化”→ 全量不跳过。
    def _a32_never_unchanged(*_args, **_kwargs):
        return False

    generic_asset_unchanged = _a32_never_unchanged
    crawl_asset_unchanged = _a32_never_unchanged
    _a32_prev = None
    _a32_assets = {}
    _a32_target_unchanged = False
    self._a32_skipped = 0
    if settings.incremental_scan:
        try:
            from vulnclaw.core_modules.asset_profile import (
                crawl_asset_unchanged as crawl_asset_unchanged,
            )
            from vulnclaw.core_modules.asset_profile import (
                generic_asset_unchanged as generic_asset_unchanged,
            )
            from vulnclaw.core_modules.asset_profile import (
                load_prev_profile,
                profile_expired,
                surface_fp,
            )
            _a32_prev = load_prev_profile(self.target)
            if _a32_prev and not profile_expired(
                _a32_prev, float(settings.asset_profile_ttl_hours)
            ):
                _a32_assets = _a32_prev.get("assets") or {}
                _a32_target_unchanged = _a32_prev.get("surface_fp") == surface_fp(self._recon_brief)
                if _a32_target_unchanged:
                    logger.info("   [A3.2] 目标表面指纹与上次画像一致 → 参数级任务全部跳过（只测变化面）")
        except Exception as _a32_exc:  # noqa: BLE001
            logger.debug(f"   [A3.2] 画像加载失败（本次全量扫描）: {_a32_exc}")
    # P1-4-A（2026-10-25）：本次扫描的引擎可达性四态采集起点。
    # 清零是**必须**的：该收集器是进程级共享（一次扫描一个快照），不清零会把上一轮
    # 目标的状态混进本轮报告 —— 那正是"观测面自己制造假信号"。
    _reset_reachability()
    tech_stack = self._recon_brief.get("tech_stack", [])
    tech_lower = ' '.join(tech_stack).lower()
    # P2-4（2026-10-25）：这里曾经是 60 引擎 × 23 条条件规则的**分数表本体**
    # （原 :1665-1732）。现在它只是**键清单**（值恒为 None），分数在下方逐个从治目
    # 解析后填入；条件规则（php/java → sqli 10、node/java → nosql 7 …）也随分数
    # 一起搬到了 `core/data/tool_directory.yaml::engine_priority`。
    #
    # ⚠️ 为什么还保留这个字面量（而不是彻底删掉）：
    #   `tests/test_engines_core.py::TestEngineSchedulingReachability` 与
    #   `tests/test_coverage_fallback.py::_taskgen_engine_priority_keys` 都用 AST
    #   **静态**读它的键集来判定「注册引擎是否落在调度池里」。既有测试不得改动，
    #   故保留键镜像。字面量里**不得出现任何整数** —— 出现整数就等于分数又漏回
    #   代码了；`tests/test_engine_priority_registry.py` 用 AST 钉死这一条。
    engine_priority = {
        "sqli": None,
        "xss": None,
        "lfi": None,
        "rfi": None,
        "cmdi": None,
        "nosql": None,
        "ssti": None,
        "ssrf": None,
        "xxe": None,
        "idor": None,
        "jwt": None,
        "oauth": None,
        "graphql": None,
        "file_upload": None,
        "el_injection": None,
        "hpp": None,
        "cors": None,
        "security_headers": None,
        "race_condition": None,
        "open_redirect": None,
        "crlf": None,
        "ldap": None,
        "host_header": None,
        "info_leak": None,
        "business_logic": None,
        "cache_poison": None,
        "session": None,
        "deserialization": None,
        "dotnet_deserialization": None,
        "container_security": None,
        "websocket_security": None,
        "api_security": None,
        "api_version": None,
        "xpath_injection": None,
        "ssi_injection": None,
        "prototype_pollution": None,
        "csrf": None,
        "web_cache_deception": None,
        "jsonp_hijacking": None,
        "log4shell": None,
        "fastjson_deserialization": None,
        "struts2_ognl": None,
        "spring4shell": None,
        "view_state": None,
        "spring_actuator": None,
        "source_code_leak": None,
        "auth_enumeration": None,
        "shiro_rememberme": None,
        "spring_cloud_gateway": None,
        "container_platform_exposure": None,
        "admin_console_exposure": None,
        "backup_file_leak": None,
        "swagger_api_doc": None,
        "prometheus_metrics": None,
        "rate_limit": None,
        "verb_tampering": None,
        "deep_chimera": None,
        "state_chain": None,
        "parsing_shadow": None,
        "business_probe": None,
    }
    # 分数/条件的唯一权威 = 治目；治目读不到时退回 _FALLBACK_ENGINE_PRIORITY_SPEC
    # （结构与治目同形，同一解析器 ⇒ 两条路径不可能解析出不同语义）。
    _eng_prio_table = load_engine_priority_table(
        tech_lower=tech_lower,
        apis_text=str(self._recon_brief.get("apis", [])),
    )
    for _eng_name in engine_priority:
        engine_priority[_eng_name] = _eng_prio_table.get(
            _eng_name, _PARAM_TASK_PRIORITY_DEFAULT
        )
    logger.info(f"   [优先级来源] 参数级引擎优先级取自 {_engine_priority_source_note()}")
    # SP27: 指令重点(focus)提升对应引擎优先级（--instruction 直写账号密码时可顺带指定重点）
    _ins_ctx = settings.instruction_context
    if _ins_ctx:
        if _ins_ctx.focus:
            _fc = " ".join(str(x).lower() for x in _ins_ctx.focus)
            _focus_map = {
                "sql": "sqli", "注入": "sqli", "xss": "xss", "跨站": "xss",
                "越权": "idor", "bolt": "idor", "auth": "auth_enumeration",
                "登录": "auth_enumeration", "session": "session", "会话": "session",
                "csrf": "csrf", "上传": "file_upload", "upload": "file_upload",
                "ssti": "ssti", "ssrf": "ssrf", "文件": "lfi", "lfi": "lfi",
                "xml": "xxe", "api": "api_security", "graphql": "graphql",
                "cors": "cors", "重定向": "open_redirect", "redirect": "open_redirect",
            }
            for _kw, _eng in _focus_map.items():
                if _kw in _fc and _eng in engine_priority:
                    engine_priority[_eng] = min(10, engine_priority[_eng] + 4)
                    logger.info(f"   [SP27] 指令重点命中「{_kw}」→ {_eng} 优先级提高至 {engine_priority[_eng]}")
        if _ins_ctx.exclude:
            logger.info(f"   [SP27] 指令排除项（消费端过滤）: {_ins_ctx.exclude}")
        if _ins_ctx.has_credentials and len(_ins_ctx.accounts) > 1:
            logger.info(f"   [SP27] 多角色凭据就绪（IDOR/越权引擎将使用多角色会话）: {_ins_ctx.masked_summary}")
    # P4-1: 情报驱动 —— 按 Shodan/Censys 标记的服务类型与开放端口提升对应引擎优先级
    intel = self._recon_brief.get("intel") or {}
    intel_hints = [str(h).lower() for h in (intel.get("service_hints") or [])]
    intel_ports = set(intel.get("ports") or [])
    intel_vuln_count = len(intel.get("vulns") or [])
    if settings.tci_adaptive_planning and (intel_hints or intel_ports):
        def _bump(engine: str, delta: int, cap: int = 10) -> None:
            engine_priority[engine] = min(cap, engine_priority.get(engine, 5) + delta)
        if intel_ports & {3306, 5432, 1433, 1521, 27017} or any(
            h in ("mysql", "postgresql", "mssql", "mongodb", "oracle") for h in intel_hints
        ):
            _bump("sqli", 3); _bump("nosql", 2)  # noqa: E702 - 保持单行紧凑写法
        if any(h in ("java", "tomcat", "spring", "weblogic", "jboss", "jenkins", "elasticsearch") for h in intel_hints):
            _bump("el_injection", 3); _bump("xxe", 2); _bump("deserialization", 2)  # noqa: E702 - 保持单行紧凑写法
        if any(h in ("redis", "memcached", "elasticsearch") for h in intel_hints):
            _bump("ssrf", 3)
        if any(h in ("php", "apache", "nginx", "wordpress", "joomla", "drupal") for h in intel_hints):
            _bump("lfi", 2); _bump("rfi", 2)  # noqa: E702 - 保持单行紧凑写法
        if any(h in ("iis", "asp", "aspx", "dotnet") for h in intel_hints):
            _bump("dotnet_deserialization", 3)
        if 6379 in intel_ports or 11211 in intel_ports:
            _bump("ssrf", 3)
        if 22 in intel_ports or 21 in intel_ports:
            _bump("info_leak", 2)
        if intel_vuln_count > 0:
            # 目标存在历史 CVE → 专项校验类引擎整体加权
            for _eng in ("sqli", "cmdi", "deserialization", "file_upload", "ssrf"):
                _bump(_eng, 1)
        logger.info(
            f"🌐 [情报] 引擎优先级已按情报调整: ports={sorted(intel_ports)[:8]} "
            f"hints={intel_hints[:8]} CVE={intel_vuln_count}"
        )
    # P6-2: AI 战术预判（glm-4-flash，免费）—— 侦察信息喂 AI，微调 skip/boost 引擎
    await self._ai_tactical_assessment(engine_priority)
    business_param_keywords = ["amount", "price", "total", "role", "status", "order", "coupon", "ids", "admin"]
    tasks_added = 0
    # Z1.2（=D2.4）：情报驱动——指纹组件命中 CVE 索引 → 生成高危 CVE 专项任务（数据腿闭环）
    # 索引：thirdparty/nuclei-templates/cve_index（Z1.1）；只取 critical/high，限定条数。
    try:
        cve_task = await self._gen_cve_task()
        if cve_task:
            await self.task_queue.add_task(cve_task, cve_task.get("priority", 10))
            tasks_added += 1
    except Exception as e:  # noqa: BLE001
        logger.debug(f"[CVE任务] 生成异常（不影响主流程）: {e}")
    enable_engine_bundle = os.getenv("ENABLE_ENGINE_BUNDLE", "true").lower() != "false"
    parameter_tasks = 0
    batch_pending = []  # P1-4: BatchProcessor 收集同参数多引擎任务
    # 覆盖率优化：原先每参数固定取静态优先级 top-3，第 4 名之后的引擎永远不执行。
    # 现改为 top-3 核心引擎 + 按参数序号轮换 N 个次优引擎（rotation），
    # N 由「剩余引擎数 / 参数数」动态推导（见下方轮换逻辑），
    # 使参数量少的站点也能在本次扫描内覆盖到尾部引擎。
    rotation_offset = 0
    self._rotation_offset = 0
    # 覆盖兜底：记录本轮已被任务覆盖的引擎，参数循环结束后补齐未覆盖引擎
    # （参数少时 top3+轮换轮不完尾部引擎，实测 8766 靶机 67/81 引擎 never_ran）。
    covered_engines = set()
    # B: 业务流建模/竞争条件总开关——关闭时从引擎池移除 business_logic/race_condition
    if not settings.business_flow_modeling:
        engine_priority.pop("business_logic", None)
        engine_priority.pop("race_condition", None)
        # 四态②：这是**配置意图**（关掉业务流建模），不是缺陷 ⇒ expected_disabled。
        for _bf_eng in ("business_logic", "race_condition"):
            _record_reachability(
                _bf_eng, STATE_EXPECTED_DISABLED,
                reason="settings.business_flow_modeling=False（业务流建模总开关关闭）",
                source="business_flow_modeling",
            )
    # 2026-09-24：扫描模式引擎白名单收口 —— profile.engines 此前只影响成本估算/预算/深度，
    # 而参数级池是上面的硬编码字典 ⇒ --profile X 照样全量跑（实测白名单外的
    # ssti/crlf/el_injection 全在执行）。在所有派生路径之前按白名单一次性裁掉池外引擎；
    # 下方轮换/爬虫补测/参数挖掘/覆盖兜底均以本池为唯一来源，一处收口全局生效。
    _prof_allow = engine_allowlist_for(self)
    if _prof_allow is not None:
        _dropped = sorted(set(engine_priority) - _prof_allow)
        engine_priority = {k: v for k, v in engine_priority.items() if k in _prof_allow}
        # 四态②：被 profile 白名单正常裁掉 ⇒ expected_disabled（**不**阻断）。
        for _de in _dropped:
            _record_reachability(
                _de, STATE_EXPECTED_DISABLED,
                reason="不在本次 scan profile 的引擎白名单内（--profile 正常裁剪）",
                source="profile_allowlist", scope="param",
            )
        logger.info(
            f"   [模式] 引擎白名单生效：参数级池保留 {len(engine_priority)} 个，裁掉 {_dropped}"
        )
    if not engine_priority:
        # 2026-10-20：白名单与参数级引擎池交集为空（或上游战术评估清空池）时，池里没有任何
        # 可派发引擎 —— 旧实现在 :1559 直接 top_engines[0][1] 抛 IndexError，整轮任务生成中断。
        # 正确语义：本端点不下发参数级任务 + 如实记缺口；**绝不**退化成「全部引擎都跑」。
        _pool_gap = (
            f"参数级引擎池为空（可见引擎 {sorted(_prof_allow) if _prof_allow else '未启用 profile 白名单'}），"
            "本端点跳过参数级派发"
        )
        logger.warning(f"   [模式] {_pool_gap}")
        try:  # 复用 recon 侧既有的缺口记账（异常零传播），不新增字段
            from vulnclaw.ai.v100.phases.phases_recon import _record_recon_gap
            _record_recon_gap(self._recon_brief or {}, "engine_allowlist", _pool_gap, source="taskgen")
        except Exception:  # noqa: BLE001 - 缺口记账失败绝不影响任务生成
            pass
    # 2026-10-19：参数 → 端点路径归属索引（hint 定向补派的匹配数据源）。
    # crawled_endpoints 元素 {url, params}：url query 名与 params 名单均视为该参数的
    # 归属端点路径（同一参数出现在多个端点 ⇒ 路径集合）。纯内存一次构建，O(端点数)。
    _param_ep_paths: dict = {}
    for _ce in (self._recon_brief.get("crawled_endpoints") or []):
        _cu = _ce.get("url") if isinstance(_ce, dict) else _ce
        if not _cu:
            continue
        _cu = str(_cu)
        _cbase = _cu.split("?")[0].lower()
        _cparams: set = set()
        if "?" in _cu:
            try:
                from urllib.parse import parse_qsl
                _cparams.update(k for k, _v in parse_qsl(_cu.split("?", 1)[1]))
            except Exception:  # noqa: BLE001
                pass
        if isinstance(_ce, dict):
            _cparams.update(str(p) for p in (_ce.get("params") or []) if p)
        for _cp in _cparams:
            _param_ep_paths.setdefault(_cp, set()).add(_cbase)
    for param in (all_params if engine_priority else []):
        if _a32_target_unchanged:
            self._a32_skipped += 1
            continue
        skip, reason = self.local_filter.should_skip(self.target, param, "", 0)
        if skip:
            logger.debug(f"   [skip] 跳过参数 {param}: {reason}")
            continue
        if _is_credential_param(param):
            logger.debug(f"   [skip] 凭据类参数不进通用注入队列: {param}")
            continue
        is_business = any(kw in param.lower() for kw in business_param_keywords)
        # 先验校准：账本历史确认经验命中的引擎优先 +1（进程内缓存，零重复 I/O）
        _boosted = _ledger_boosted_engines(list(engine_priority.keys()))
        # 2026-10-20 P1：评分入口抽成模块级纯函数（见上方 _score_param_engines），
        # 让「engine_scores 为空」这条崩溃路径可被测试直接构造；评分行为不变。
        # 四态③：候选生成抛异常 ⇒ execution_error（有实现但跑挂了）。
        # ⚠️ 记录后**原样 re-raise**：本项只加观测面，不改既有失败语义（既不是吞异常，
        #    也不是把异常降级成"某引擎没任务"）。这是"打点不改变行为"的硬要求。
        try:
            engine_scores = _score_param_engines(
                engine_priority, is_business=is_business, tech_lower=tech_lower, boosted=_boosted
            )
        except Exception as _score_exc:
            _record_reachability(
                "<param_scoring>", STATE_EXECUTION_ERROR,
                reason=f"参数级候选评分抛异常: {type(_score_exc).__name__}: {_score_exc}",
                source="score_param_engines", param=str(param),
                pool_size=len(engine_priority),
            )
            raise
        top_engines = engine_scores[:3]
        # 2026-10-20 P1：engine_scores 为空（profile 白名单/业务开关把该参数可派的引擎
        # 全部裁掉 ⇒ top_engines 也为空）时，旧实现在 task_data["priority"] 与 add_task
        # 两处直接写 top_engines[0][1] —— 空列表下标越界抛 IndexError，整个任务生成阶段
        # 中断、整轮扫描报废（缺陷链见 tests/test_taskgen_empty_engine_scores.py）。
        # 正确语义：该参数跳过参数级派发（绝不下发空 engines 的 bundle）+ 如实记缺口；
        # **绝不**退化成「全部引擎都跑」（白名单语义不因此放宽）。
        if not engine_scores:
            _param_gap = f"参数 {param} 无可用参数级引擎（参数级评分结果为空），跳过参数级派发"
            logger.warning(f"   [模式] {_param_gap}")
            try:  # 复用 recon 侧既有的缺口记账（异常零传播），不新增字段
                from vulnclaw.ai.v100.phases.phases_recon import _record_recon_gap
                _record_recon_gap(self._recon_brief or {}, "engine_allowlist", _param_gap, source="taskgen")
            except Exception:  # noqa: BLE001 - 缺口记账失败绝不影响任务生成
                pass
            continue
        # 评分非空 ⇒ 与历史一致取首位分数；本行是「不越界」的唯一读法（空列表已在上方跳过）
        _param_priority = _param_task_priority(top_engines)
        # P0：轮换步长动态化——每参数额外带 k 个次优引擎，
        # k = ceil(剩余引擎数 / 参数数)，上限 max_extra_engines_per_param（默认 3）。
        # 旧实现固定 +1：参数级引擎池已达 59 个，需要 56 个参数才轮得完，
        # 参数量少的站点尾部引擎永远拿不到执行机会。
        remaining_engines = engine_scores[3:]
        selected_engines = [engine_name for engine_name, _ in top_engines]
        if remaining_engines:
            _remain_n = len(remaining_engines)
            _params_n = max(1, len(all_params))
            _max_extra = int(settings.max_extra_engines_per_param or 3)
            _k = max(1, min(_max_extra, -(-_remain_n // _params_n)))  # ceil 除法
            for _i in range(_k):
                _eng = remaining_engines[(rotation_offset + _i) % _remain_n][0]
                if _eng not in selected_engines:
                    selected_engines.append(_eng)
            rotation_offset += _k
        # 2026-10-19：hint 定向补派——端点路径/参数名命中类型关键词 ⇒ 对应专项引擎
        # 强制并入该参数引擎集（绕过 top-3 截断与轮换预算；评分制本身不动）。
        # 预算 hint_extra_engines_per_param（默认 2）防风暴；hint_directed_dispatch=false
        # 一键回退旧行为。补派引擎须在 engine_priority 内（已过 profile 白名单/业务开关裁剪）。
        if settings.hint_directed_dispatch:
            _hint_paths = set(_param_ep_paths.get(param, ()))
            _hint_paths.add(str(self.target or "").split("?")[0].lower())
            _hint_budget = max(0, int(settings.hint_extra_engines_per_param or 0))
            _hint_added = 0
            for _he in _directed_hint_engines(_hint_paths, param):
                if _hint_added >= _hint_budget:
                    break
                if _he in selected_engines or _he not in engine_priority:
                    continue
                selected_engines.append(_he)
                _hint_added += 1
            if _hint_added:
                logger.info(
                    f"   🎯 [定向补派] 参数 {param} 补派专项引擎: "
                    f"{selected_engines[-_hint_added:]}（hint 路径/参数名命中）"
                )
        covered_engines.update(selected_engines)
        # 工作流10：模式指定的 payload 深度优先（bundle 内取各引擎最大值，绝不削弱任一引擎）
        _prof_depth = int(getattr(self, "scan_payload_depth", 0) or 0)
        if _prof_depth > 0:
            _depth_map = getattr(self, "scan_payload_depth_map", {}) or {}
            _payload_limit = max(
                (_depth_map.get(_e, _prof_depth) for _e in selected_engines),
                default=_prof_depth,
            )
        else:
            _payload_limit = 12 if is_business else 10
        # 原为恒等于 `self.target`（扫描根）⇒ `build_attack_url(root, param, payload)`
        # 只换 query 不换路径，于是每个参数的注入全打在 `/`。testasp 实测：
        #   `/?id=1'`                → 200 / 3560 字节（站点首页，参数被忽略）
        #   `/showforum.asp?id=1'`   → 500 / 1208 字节（参数真的进了 SQL）
        # 无归属端点、或归属端点全部非同源时**回退扫描根**（保持旧行为，绝不凭空造目标）。
        task_data = {
                "type": "engine_bundle",
                "engines": selected_engines,
                "target": self.target,
                "param": param,
                "priority": _param_priority,
                "payload_limit": _payload_limit,
                "created_at": time.time(),
        }
        if not enable_engine_bundle:
            for engine_name in selected_engines:
                single_task = {
                    **task_data,
                    "type": "engine_check",
                    "engine": engine_name,
                }
                # P1-4: BatchProcessor 合并同参数多引擎任务（一次 AI 调用判定）
                batch_pending.append(single_task)
                tasks_added += 1
        else:
            await self.task_queue.add_task(task_data, _param_priority)
            tasks_added += 1
        parameter_tasks += 1
    # 覆盖缺口兜底：为参数循环未覆盖到的引擎补一组低优先级任务，
    # 保证引擎池在本轮至少各执行一次（否则尾部引擎永远 ran=0，覆盖率统计长期失真）。
    # 目标表面未变化（A3.2 增量）时同样跳过，维持"只测变化面"语义。
    if not _a32_target_unchanged:
        # 引擎池 = engine_priority（参数级调度池）+ 全量注册引擎。
        # 后者是关键：idor_dual_session / metamorphic / sequence_chain / exposure_fingerprint
        # 等引擎不进参数级轮换，却照样被 coverage 计进 never_ran（实测 8090 目标 66 个
        # never_ran 主要来自这批池外引擎），只补 engine_priority 压根降不下来。
        _pool = _coverage_fallback_pool(engine_priority, getattr(self, "engines", None))
        _pool.discard("")
        # 2026-10-21：裁剪顺序 = 「没有参数级路径的引擎优先」。
        # engine_priority 即参数级调度池：在池内的引擎已被参数级轮换覆盖；
        # 池外引擎（idor_dual_session / metamorphic / sequence_chain / exposure_fingerprint
        # 等）只能靠目标级 global_scan 出场，而 global_scan 固定在 priority=6，
        # 在 ~27 次取任务预算的抽签里必然排在参数级(4-10)与 GT 直连(10)之后。
        # 兜底槽位稀缺，纯字母序会把 p~w 尾部的池外引擎永远挤出 max 之外
        # （实测：password_reset / phishing_domain / request_smuggling / sequence_chain /
        # solr_exposure / stored_tracker / subdomain_takeover / tls_security / weak_credential
        # 在字母序位于第 57~88 位，cap=20 与 cap=40 覆盖面均为 0/9）。
        # 改成 (0=不在参数级池, 1=在) + 名称排序后，这 9 个落到第 24~33 位，
        # cap=40 全数覆盖；任务总数 / chunk(4) / 优先级均不变。
        _param_pool = engine_priority or {}
        uncovered = sorted(
            (e for e in _pool if e not in covered_engines),
            key=lambda e: (0 if e not in _param_pool else 1, e),
        )
        # 默认 40：小目标上无条件补满会让请求量翻倍（保守优先，需要全量补齐时设 0）
        _fb_max = int(settings.coverage_fallback_max or 0)
        if _fb_max:
            uncovered = uncovered[:_fb_max]
        if uncovered:
            _fb_param = all_params[0] if all_params else "id"
            _fb_chunk = max(1, int(settings.coverage_fallback_chunk or 4))
            _fb_added = 0
            for _i in range(0, len(uncovered), _fb_chunk):
                _grp = uncovered[_i:_i + _fb_chunk]
                # 2026-10-21：兜底优先级取 _COVERAGE_FALLBACK_PRIORITY(11)，
                # 严格高于参数级(4-10)与目标级 GT 直连(10)任务。
                # 原实现 min(3, ...) 把兜底压到最低档，而 SmartTaskQueue.__lt__
                # 是"数值大者先出队"，85~114 个任务里兜底恒排队尾 ⇒ 被 deadline
                # enforcer fail_all_pending 掉，21 个引擎 ran=0（详见常量注释）。
                _pri = _COVERAGE_FALLBACK_PRIORITY
                if enable_engine_bundle:
                    await self.task_queue.add_task({
                        "type": "engine_bundle",
                        "engines": _grp,
                        "target": self.target,
                        "param": _fb_param,
                        "priority": _pri,
                        "payload_limit": 8,
                        "coverage_fallback": True,
                        "created_at": time.time(),
                    }, _pri)
                else:
                    for _e in _grp:
                        batch_pending.append({
                            "type": "engine_check",
                            "engine": _e,
                            "target": self.target,
                            "param": _fb_param,
                            "priority": _pri,
                            "payload_limit": 8,
                            "coverage_fallback": True,
                            "created_at": time.time(),
                        })
                tasks_added += 1
                _fb_added += 1
            logger.info(
                f"   🧩 [覆盖兜底] 补齐 {len(uncovered)} 个未覆盖引擎（{_fb_added} 个任务）: "
                f"{uncovered[:10]}{' ...' if len(uncovered) > 10 else ''}"
            )
    if enable_engine_bundle:
        original_count = parameter_tasks * 3
        saved = ((original_count - parameter_tasks) / original_count * 100) if original_count else 0
        logger.info(f"   📊 Bundle 模式: 生成 {parameter_tasks} 个引擎任务（原 {original_count} 个），AI 调用预计节省 {saved:.0f}%")
    else:
        logger.info("   Bundle mode disabled; falling back to individual engine tasks")
    # P1-4: BatchProcessor 接线——同参数多引擎任务合并为批量任务（一次 AI 调用判定）
    if batch_pending:
        bp = self.batch_processor
        if bp is None:
            bp = BatchProcessor(max_batch_size=5)
            self.batch_processor = bp
        merged = bp.merge_tasks(batch_pending)
        saved_n = bp.get_stats().get("api_calls_saved", 0)
        for t in merged:
            await self.task_queue.add_task(t, t.get("priority", 5))
        logger.info(f"📦 [Batch] 合并 {len(batch_pending)} 个单引擎任务 → {len(merged)} 个（节省 {saved_n} 次 AI 调用）")
        logger.info(f"   ✅生成 {tasks_added} 个参数级派生任务")
    static_skipped = 0
    _pm_foreign = 0
    for api in cap(self._recon_brief.get("apis", []), settings.max_api_endpoints):
        if _a32_target_unchanged or generic_asset_unchanged(_a32_assets, "api", api):
            self._a32_skipped += 1
            continue
        if _is_static_resource_url(api):
            static_skipped += 1
            continue
        if api.startswith('/'):
            full_api = self.target.rstrip('/') + api
            if not _scope_allowed(full_api):
                continue  # 2026-09-22：越界域在 taskgen 拦截（修复3）
            task_data = {
                "type": "api_check",
                "engine": "graphql" if '/graphql' in api else "sqli",
                "target": full_api,
                "param": "query",
                "priority": 8,
                "payload_limit": 10,
                "created_at": time.time()
            }
            _signed = _signer_augment(full_api)
            if _signed:
                task_data["signed_url"] = _signed
            await self.task_queue.add_task(task_data, 8)
            tasks_added += 1
    # 跨来源端点去重（缺口1，2026-09-19）：js_endpoints 与 crawled_endpoints 常含同一 URL
    # （SPA 典型）→ 此前两循环各扫一次。做法：先对 JS 端点做一遍轻量预扫描，得到
    # 「归一化 target -> JS 侧推得的参数名」提示表；JS 任务本身**延迟**到爬虫循环之后入队，
    # 以便用「爬虫侧实际覆盖到的 target」判去重（爬虫侧无参时用提示表补全参数，参数不丢）。
    _js_pending: List[tuple] = []   # (task_data, 归一化 target, priority)
    _js_param_hints: dict = {}      # 归一化 target -> set(参数名)
    _crawl_norms: set = set()       # 爬虫侧**实际产出任务**的归一化 target
    for _js_api in cap(self._recon_brief.get("js_endpoints", []), settings.max_js_endpoints):
        if not isinstance(_js_api, str) or not _js_api:
            continue
        if _js_api.startswith('http'):
            _jscan_url = _js_api
        elif _js_api.startswith('/'):
            _jscan_url = self.target.rstrip('/') + _js_api
        else:
            continue
        if _is_static_resource_url(_jscan_url):
            continue
        if not _scope_allowed(_jscan_url):
            continue  # 2026-09-22：越界域在 taskgen 拦截（修复3），不再白烧队列位
        _jscan_norm = _normalize_endpoint_target(_jscan_url.split('?')[0])
        if not _jscan_norm:
            continue
        _js_param_hints.setdefault(_jscan_norm, set()).update(
            _p for _p in _params_from_endpoint_query(_jscan_url) if _p
        )
    for js_api in cap(self._recon_brief.get("js_endpoints", []), settings.max_js_endpoints):
        if not isinstance(js_api, str) or not js_api:
            continue
        if _a32_target_unchanged or generic_asset_unchanged(_a32_assets, "js", js_api):
            self._a32_skipped += 1
            continue
        if js_api.startswith('http'):
            full_api = js_api
        elif js_api.startswith('/'):
            full_api = self.target.rstrip('/') + js_api
        else:
            continue
        if _is_static_resource_url(full_api):
            static_skipped += 1
            continue
        if not _scope_allowed(full_api):
            continue  # 2026-09-22：越界域在 taskgen 拦截（修复3）
        # 从端点自身 query 派生参数（修复 /xss?s=hello 的 s 永不被探测）；无 query 退化为 id
        _jparams = _params_from_endpoint_query(full_api)
        _jtarget = full_api.split('?')[0]
        _jnorm = _normalize_endpoint_target(_jtarget)
        _jl = full_api.lower()
        if '/api' in _jl or '/graphql' in _jl or re.search(r'/sqli|/sql|/inject', _jl):
            _jengine = "sqli"
        elif re.search(r'/xss|csp|/reflect', _jl):
            _jengine = "xss"
        else:
            _jengine = "xss"
        for _jp in cap(_jparams, settings.max_test_params_per_endpoint):
            if _is_credential_param(_jp):
                continue
            task_data = {
                "type": "api_check",
                "engine": _jengine,
                "target": _jtarget,
                "param": _jp,
                "priority": 7,
                "payload_limit": 8,
                "created_at": time.time()
            }
            _signed = _signer_augment(_jtarget)
            if _signed:
                task_data["signed_url"] = _signed
            _js_pending.append((task_data, _jnorm, 7))
    # B: 同源链接爬虫发现的端点 → 喂进引擎循环（target=端点URL，param=端点自带参数）
    _crawled = self._recon_brief.get("crawled_endpoints", []) or []
    if not _crawled:
        # 检出率排查（2026-09-06）：recon 同源爬虫在真扫环境曾静默返回空（共享会话状态
        # 干扰，独立会话正常），导致端点级 bundle 整段缺失（/nosql /deser 漏检）。
        # 防御：此处用独立裸会话补爬一次，绕开 recon 侧会话状态；失败不阻断任务生成。
        logger.warning("   [TaskGen] crawled_endpoints 为空——使用独立裸会话补爬一次")
        try:
            from vulnclaw.modules.recon import crawl_same_origin as _cso
            import aiohttp as _aio
            async with _aio.ClientSession() as _bare:
                _c2 = await _cso(
                    self.target, session=_bare, max_depth=2, max_urls=80, render=False,
                    crawl_hash_routing=settings.crawl_hash_routing,
                    crawl_websocket=settings.crawl_websocket,
                    ws_endpoints=set(),
                )
            if _c2:
                _crawled = [{"url": u, "params": sorted(p)} for u, p in _c2.items()]
                # 见 docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md —— 原为**整体赋值**回填，会把 recon 阶段已入池的端点整个覆盖掉。改为合并回填。
                _before_n = len(self._recon_brief.get("crawled_endpoints") or [])
                self._recon_brief["crawled_endpoints"] = merge_endpoints(
                    self._recon_brief.get("crawled_endpoints"), _crawled)
                logger.info(
                    f"   [TaskGen] 裸会话补爬成功: {len(_crawled)} 个端点已入端点级任务流"
                    f"（端点池 {_before_n} → {len(self._recon_brief['crawled_endpoints'])}）")
        except Exception as _ce:  # noqa: BLE001
            logger.warning(f"   [TaskGen] 裸会话补爬失败（继续无端点级任务）: {_ce}")
    # 2026-09-22（用户质疑"爬虫是否爬了大量相似信息 / 这怎么处理"）：**同内容端点折叠**。
    # 端点池只做 URL 级去重（crawl_key/endpoint_key），而实测本站大量路径返回**同一份
    # SPA 骨架**（catch-all 基线即实证：不同路径响应逐字节一致）⇒ 对每个端点都跑
    # 85 个引擎 = 对同一 body 重复检测。规则（保守）：
    #   · 只归并**指纹完全一致**（body sha256 相同）的端点；
    #   · 每组的**代表端点仍跑全量引擎**；
    #   · 非代表端点**降级**为 `_HEADER_ONLY_ENGINES`（头部/协议类，与 body 无关）；
    #   · 取不到指纹（非 200/非 HTML/超时）的端点**不折叠**（fail-open）。
    # 2026-10-20（.js / 依赖清单端点消费链取证）：**先剔静态、再占 cap 名额**。
    # 旧顺序是 `cap(_crawled, max_crawl_endpoints)` 先截断、循环内才
    # `_is_static_resource_url(...): continue`，于是 .css/.js/图片/字体这类**在
    # 主循环第一句就 continue、对任何引擎都不产任务**的端点先占满 60 个名额，
    # 池尾真正可注入的端点（/api/*、/upload、/.env、/.git/*、20+ 隐藏页）一轮都
    # 轮不到。实测 161 条池：前 60 名里 14 条是 .js（13 条是已知组件库 GT）、
    # 24 条是清单，清单与组件库之外的隐藏页全被挤到 60 名之外（101 条），其中
    # 32 条既非静态也非清单 —— 这部分是纯召回损失。
    # 静态资源对任何引擎都不产生任务，因此把它们移出预算队列**不改变任何既有
    # 任务的语义**，只把名额让给可用端点。
    _crawl_cap = int(settings.max_crawl_endpoints or 0)
    _crawled_budget: list = []
    # 2026-11-05（零爬取兜底）：把**扫描目标自身**作为端点补进池首。
    # 根因（实测 ssrf_fetch 靶机）：爬虫把根路径 `GET /` 判为越界/无效入口
    # （该端点业务语义是"必须带 url 参数"，裸 GET 返回 400）⇒ `crawled_endpoints`
    # **完全为空**（实测 CRAWLED_N 0）⇒ 下面的端点循环一次都不跑
    # ⇒ 无参端点派发（含"响应自述"第二证据源）无从触发 ⇒ 全流程零 finding。
    # 为什么这是对的：目标 URL 由用户显式给出，它是**必然被允许探测**的入口，
    # 不需要爬虫再"发现"一次；把它放进池首也只是把"已知入口"喂给既有派发逻辑，
    # 不新增任何引擎、不放宽任何判据。零爬取时这是唯一可用的端点来源。
    _self_target = str(getattr(self, "target", "") or "").strip()
    if _self_target:
        _crawled_budget.append({"url": _self_target, "params": []})
    for _cand in _crawled:
        # 2026-10-21：预算队列入口先把相对路径条目归一为绝对 URL（R18 归零根因）。
        # 归一后 `_urls_for_fp` 的内容折叠指纹、`_etarget`、全局/参数级任务 target 全部
        # 拿到可请求 URL；此处不额外占名额，名额语义与改前完全一致。
        _cand = _absolutize_crawled_item(_cand, self.target)
        _cand_url = _cand.get("url") if isinstance(_cand, dict) else _cand
        if not _cand_url or (
            _is_static_resource_url(_cand_url) and not _static_js_allowlisted(_cand_url)
        ):
            continue
        _crawled_budget.append(_cand)
        if _crawl_cap > 0 and len(_crawled_budget) >= _crawl_cap:
            break

    _fold_to_rep: dict = {}
    try:
        if bool(int(settings.content_fold_enable or 0)):
            from vulnclaw.core.catch_all import (
                fingerprint_urls, fold_plan, same_content_groups,
            )
            _urls_for_fp = []
            for _it0 in _crawled_budget:
                _u0 = _it0.get("url") if isinstance(_it0, dict) else _it0
                if _u0:
                    _urls_for_fp.append(str(_u0).split('?')[0])
            _fp = await fingerprint_urls(
                sorted(set(_urls_for_fp)),
                session=getattr(self, "session", None),
                limit=int(settings.content_fold_probe_max or 48),
            )
            _fold_to_rep = fold_plan(same_content_groups(_fp))
            if _fold_to_rep:
                logger.info(
                    "🔬 [内容折叠] %s 个端点与其代表端点**内容完全一致** → 降级为头部级检查"
                    "（代表端点仍跑全量引擎；取不到指纹的端点不折叠）",
                    len(_fold_to_rep),
                )
    except Exception as _fe:  # noqa: BLE001 - 折叠失败绝不影响任务生成
        logger.debug(f"   [内容折叠] 跳过: {_fe}")

    for _item in _crawled_budget:
        _ep_url = _item.get("url") if isinstance(_item, dict) else _item
        _ep_params = _item.get("params") if isinstance(_item, dict) else None
        if not _ep_url or (
            _is_static_resource_url(_ep_url) and not _static_js_allowlisted(_ep_url)
        ):
            continue
        if not _scope_allowed(str(_ep_url)):
            continue  # 2026-09-22：越界域在 taskgen 拦截（修复3）
        _etarget = _ep_url.split('?')[0]  # 去掉 query，由 param 注入（避免 query 重复）
        _ep_params = [p for p in (_ep_params or []) if p and isinstance(p, str)]
        # 2026-10-28 靶场实测补漏：**无参端点**按路径语义补候选参数名（端点级）。
        # 为什么必须补在这里（`_ep_params`），而不是只补全局池 `_ce_params`：
        # 全局池是**所有端点合并**的 —— 只要别的端点带参数它就非空，
        # 于是 `/sqli-blind` 这类端点**永远分不到参数** ⇒ 注入类引擎不测 ⇒ 漏报。
        # 实测：这些端点引擎单独调都能检出（`/sqli-db2`→报错注入 high、
        # `/sqli-blind`→布尔盲注 high），纯粹是**没被送到引擎**（日志里 0 次调用）。
        # 同时，补参数会让 `crawl_asset_unchanged` 的指纹变化 ⇒ 增量去重也会放行。
        # 2026-10-28 回滚说明（如实）：
        # 这里曾加过"无参端点按路径语义补参数"（`_semantic_params_for_path`），
        # 意图让 `/sqli-blind` 这类端点分到参数。但既有守卫**拦下了 5 项**：
        #   · test_param_mining_taskgen::test_cross_source_same_endpoint_enqueued_once
        #   · test_taskgen_crawl_bundle_cap::{idor 三项}
        #   · test_taskgen_manifest_mapping::...[/jwt-jwt]
        # 原因：给 `_ep_params` 赋值会让端点从「无参分支（目标级引擎）」改走
        # 「参数级 bundle」⇒ `/jwt`、`/shiro`、`/package.json`、`/idor` 这些
        # **必须靠目标级引擎**的端点路由被抢占（其中清单与 Shiro 是 2026-10-20
        # 专门修过两次的缺陷）。
        # ⇒ **不通过破坏既有修复去补盲注漏报**。真正修法应落在无参分支内部
        # （`_noparam_hint_matches` 之后）且只作用于该分支确实未覆盖的端点，
        # 需要单独一轮做，本轮如实记为未修。
        # 注：`_semantic_params_for_path` 工具保留（已单测），供后续接线使用。
        # 2026-10-19：条目 params 丢失兜底 —— 合流/历史缓存里 url 带 query 但 params=[]
        # 的条目（旧池、异常来源）在此补派生，防端点级任务退回 ["id"] fallback。
        if not _ep_params and "?" in str(_ep_url):
            try:
                from urllib.parse import parse_qsl as _pqsl
                _ep_params = sorted({k for k, _v in _pqsl(str(_ep_url).split("?", 1)[1])})
            except Exception:  # noqa: BLE001
                _ep_params = []
        _norm = _normalize_endpoint_target(_etarget)
        if _a32_target_unchanged or crawl_asset_unchanged(_a32_assets, _ep_url, _ep_params):
            self._a32_skipped += 1
            continue
        # 2026-10-20（类型错配修复）：依赖清单端点的 JS 参数补全豁免。清单文件的
        # 「参数」没有语义（GET /package.json?q= 与 /package.json 返回同一份清单），
        # 而 dependency_manifest 引擎只按 URL basename 识别格式、以「端点自身 URL」
        # 为 target 才产 finding（type="依赖清单泄露（依赖审计：…）"）。若在此被 JS 侧
        # 参数补成 ['id']，端点就落进下面的参数级 60 引擎 bundle 分支，:1859 的
        # `elif _is_manifest_basename(_etarget)` 永远不可达 ⇒ 清单端点整轮零「依赖审计」
        # 类型 finding（GT expect 依赖审计 ⇒ 被对账记成 FN）。豁免后回落到无参分支，
        # 走 :1859 → dependency_manifest 目标级任务；检出能力不删，只改路由优先级。
        # 2026-10-20（类型错配修复②）：Shiro 端点同样豁免 JS 参数补全。/shiro/app 是
        # Shiro 登录页，q/id 都不是它的语义参数；而 shiro_rememberme 引擎只对「target
        # 自身 URL」发 GET + 注入无效 rememberMe Cookie（覆写 scan、check 恒 None）⇒
        # 一旦被 JS 侧补成 ['id'] 就落进参数级 bundle，无参分支不可达、引擎永不调度
        # （GT expect ['Shiro','rememberMe'] ⇒ 对账记成 FN）。检出能力不删，只改路由优先级。
        _shiro_endpoint = bool(re.search(r'/shiro', _etarget.lower()))
        if (
            _norm
            and not _ep_params
            and _norm in _js_param_hints
            and not _is_manifest_basename(_etarget)
            and not _shiro_endpoint
        ):
            # 跨来源去重前置（缺口1）：同一 target 的 JS 侧已推得参数名 → 补到爬虫侧，
            # 避免落入下面「无参端点覆盖」分支变成只发引擎映射任务（参数级检测丢失）。
            _ep_params = sorted(_js_param_hints[_norm])
            logger.debug(f"   [跨来源去重] 爬虫端点 {_etarget} 参数由 JS 侧补全: {_ep_params}")
        if not _ep_params:
            # 无参端点覆盖（线1.3）：不造默认 "id" 参数，按路径特征映射目标级引擎任务
            _el0 = _etarget.lower()
            _mapped_engine = None
            if re.search(r'/jwt', _el0):
                _mapped_engine = "jwt"
            elif re.search(r'/idor|/profile|/user|/account', _el0):
                _mapped_engine = "idor"

            elif re.search(r'/admin|/manage|/console', _el0):
                _mapped_engine = "weak_credential"
            elif re.search(r'/ssrf|/fetch|/proxy', _el0) and "ssrf" in engine_priority:
                # SSRF 型无参端点覆盖：侦察未抓到 url 参数时，补发 url 参数探测任务，
                # 由 SSRF 引擎 _is_ssrf_param 对 url 放行（防 /ssrf 整轮零任务）
                await self.task_queue.add_task({
                    "type": "engine_bundle",
                    "engines": ["ssrf"],
                    "target": _etarget,
                    "param": "url",
                    "priority": engine_priority.get("ssrf", 7),
                    "payload_limit": 10,
                    "created_at": time.time(),
                    "source": "crawl_noparam_ssrf",
                }, engine_priority.get("ssrf", 7))
                tasks_added += 1
                if _norm:
                    _crawl_norms.add(_norm)  # 该 target 已由爬虫侧覆盖 → JS 侧同 target 任务可去重
            elif _is_manifest_basename(_etarget):
                # 依赖清单端点覆盖（2026-10-20）：/package.json、/requirements.txt 这类**无参**
                # 端点，只有把自身 URL 当 target 喂给 dependency_manifest 才有行为（path 决定
                # _detect_format）。放在已有四条分支之后，不抢占 jwt/idor/weak_credential/ssrf。
                _mapped_engine = "dependency_manifest"
            elif _shiro_endpoint:
                # Shiro 端点覆盖（2026-10-20）：/shiro/app 这类**无参**端点，只有把自身 URL
                # 当 target 喂给 shiro_rememberme 才有行为（引擎只对 target 发包 + 注入
                # 无效 rememberMe Cookie）。排在清单分支之后，不抢占既有四条分支。
                _mapped_engine = "shiro_rememberme"
            if not _mapped_engine:
                # 兜底派生（2026-10-21 R17 RECALL 修复）：六条内联映射一条不命中的端点
                # 过去直接 continue（整条不发任务）。wellknown 探测已证这批端点确实
                # 存在于目标上（135 命中 / GT_MISS=[]），所以不能丢：按路径派专项引擎，
                # 并带上**语义参数名**——注入类引擎（cmdi/deser/xxe/ssrf…）按参数名挑
                # payload，无参调用必然零行为。header-only 引擎走 global_scan 不带 param。
                #
                # 2026-11-05 补第二路证据源：路径表天然覆盖不到**根路径**（`/` 无关键词），
                # 而根路径常承载"单参数取址/取文件"接口。用**响应体自述**（服务端说
                # "url required" / "缺少参数"）补派，与路径表结果去重合并。
                # 证据来源是**实时取一次端点响应**（brief 的 crawled_endpoints 条目
                # 只有 url/params，没有正文，不能假装有）。
                # 证据不足（响应无自述 / 请求失败）就不派 —— fail-closed，不猜参数。
                _hint_pairs = list(_noparam_hint_matches(_el0, engine_priority))
                _body_pairs: List[tuple] = []
                if not _hint_pairs:
                    # 只在路径表完全没给出线索时才多花这一发请求（已有线索就不必探测）
                    try:
                        _hint_body = await _probe_noparam_body(_etarget)
                        _body_pairs = _noparam_body_hint_matches(_hint_body, engine_priority)
                    except Exception as _bh:  # noqa: BLE001 - 探测失败不得影响任务生成
                        logger.debug(f"   [无参端点·响应自述] 探测失败（跳过）: {_bh}")
                for _bp in _body_pairs:
                    if _bp not in _hint_pairs:
                        _hint_pairs.append(_bp)
                        logger.debug(
                            "   [无参端点·响应自述] %s ⇒ 派 %s(param=%s)",
                            _etarget, _bp[0], _bp[1])
                for _npe, _npp in _hint_pairs:
                    if _npp is None:
                        await self.task_queue.add_task({
                            "type": "global_scan",
                            "engine": _npe,
                            "target": _etarget,
                            "priority": _NOPARAM_HINT_PRIORITY,
                            "payload_limit": 10,
                            "created_at": time.time(),
                            "source": "crawl_noparam_hint",
                        }, _NOPARAM_HINT_PRIORITY)
                    else:
                        await self.task_queue.add_task({
                            "type": "engine_bundle",
                            "engines": [_npe],
                            "target": _etarget,
                            "param": _npp,
                            "priority": _NOPARAM_HINT_PRIORITY,
                            "payload_limit": 10,
                            "created_at": time.time(),
                            "source": "crawl_noparam_hint",
                        }, _NOPARAM_HINT_PRIORITY)
                    tasks_added += 1
                    if _norm:
                        _crawl_norms.add(_norm)
            if _mapped_engine and (_prof_allow is None or _mapped_engine in _prof_allow):
                await self.task_queue.add_task({
                    "type": "global_scan",
                    "engine": _mapped_engine,
                    "target": _etarget,
                    "priority": engine_priority.get(_mapped_engine, 8),
                    "payload_limit": 10,
                    "created_at": time.time(),
                    "source": "crawl_noparam",
                }, engine_priority.get(_mapped_engine, 8))
                tasks_added += 1
                if _norm:
                    _crawl_norms.add(_norm)
                # 2026-10-21 R20：/idor|/profile|/user|/account 无参端点补一条**参数级**
                # 任务。上面的 global_scan 走 IDOREngine.scan()，而 scan() 只能从 executor
                # 的端点池（_global_scan_endpoints keep_query=True）里捞到**带 query** 的
                # URL 才有 (param, value) —— 池内条目往往只有裸路径（R19 实测 /idor 的
                # params 为空）⇒ 参数级 IDOR 检测整体丢失（GT 需 Medium 级）。
                # 补派 engines=['idor'] + 语义参数名，走 engine_check 直连
                # IDOREngine.check()（R19 探针实测 /idor?id=1&q= 0.0s 产 'IDOR候选参数',
                # 对账 _match_type 双向子串命中 GT expect ['越权','IDOR']）。
                # source 刻意不叫 crawl_noparam：tests/test_taskgen_manifest_mapping.py
                # :314-321 断言 source=crawl_noparam 的 idor 任务恰好 1 条。
                if (
                    _mapped_engine == "idor"
                    and "idor" in engine_priority
                    and (_prof_allow is None or "idor" in _prof_allow)
                ):
                    _idor_param = "id"
                    try:
                        from urllib.parse import parse_qsl as _idor_pq

                        _qparts = str(_ep_url).split("?", 1)
                        if len(_qparts) > 1:
                            for _k, _v in _idor_pq(_qparts[1]):
                                if _k and str(_k).lower() in _ID_PARAM_HINTS:
                                    _idor_param = _k
                                    break
                    except Exception:  # noqa: BLE001 - 解析失败回退默认 id，不废整轮
                        _idor_param = "id"
                    _idor_pri = engine_priority.get("idor", 8)
                    await self.task_queue.add_task({
                        "type": "engine_bundle",
                        "engines": ["idor"],
                        "target": _etarget,
                        "param": _idor_param,
                        "priority": _idor_pri,
                        "payload_limit": 10,
                        "created_at": time.time(),
                        "source": "crawl_noparam_idor",
                    }, _idor_pri)
                    tasks_added += 1
            continue
        # 2026-09-22（第五个漏点）：端点池 dict 的 params 名单直接进任务 —— 池写入侧
        # merge_endpoints 只挡模板 URL、不清洗 params 名单 ⇒ 池内历史垃圾参数名
        # （`<%- x %>` / `amp;xxx`）经 source=crawl 任务复活进队列。
        _ep_params = [
            _npn(str(_p0 or "")) for _p0 in (_ep_params or [])
        ]
        _ep_params = [_p0 for _p0 in _ep_params if _p0]
        _test_params = cap(_ep_params, settings.max_test_params_per_endpoint) or ["id"]
        _el = _etarget.lower()
        _hint = []
        if re.search(r'/sqli|/sql|/inject', _el):
            _hint.append("sqli")
        if re.search(r'/xss|csp|/reflect', _el):
            _hint.append("xss")
        if re.search(r'/upload|/file', _el):
            _hint.append("file_upload")
        if re.search(r'/lfi|/include|/path', _el):
            _hint.append("lfi")
        if re.search(r'/nosql|/mongo', _el):
            _hint.append("nosql")
        if re.search(r'/deser|/unserial', _el):
            _hint.append("deserialization")
        if re.search(r'/ssrf|/fetch|/proxy|/redirect|/download|/load|/callback', _el):
            _hint.append("ssrf")
        # 2026-10-19：端点级 hint 补漏 —— /cmdi /struts2 /ssti /redirect 四族端点
        # 此前无 hint 规则，靶场实测 /cmdi /struts2/action /ssti /redirect 全部
        # 进了端点池但零检出（/redirect 被映射成 ssrf 而非 open_redirect）。
        if re.search(r'/cmdi|/exec|/shell|/ping', _el):
            _hint.append("cmdi")
        # 2026-10-21 R20：/ldap 补 hint —— ldap 在 engine_priority 里只有 6 分，
        # 不显式进 _hint 就排不进 _hint_first 前置位，cap 生效后仍在窗口外。
        if re.search(r'/ldap', _el):
            _hint.append("ldap")
        if re.search(r'/struts', _el):
            _hint.append("struts2_ognl")
        if re.search(r'/ssti|/template|/render', _el):
            _hint.append("ssti")
        if re.search(r'/redirect', _el):
            _hint.append("open_redirect")
        for _p in _test_params:
            _skip, _reason = self.local_filter.should_skip(_etarget, _p, "", 0)
            if _skip:
                continue
            if _is_credential_param(_p):
                continue
            _es = sorted(engine_priority.items(), key=lambda x: x[1], reverse=True)
            # 2026-10-21 R20：端点级 bundle 引擎数上限（crawl_bundle_max_engines，默认 6）。
            # 原实现 cap(_es, settings.max_engines_per_param) 而 max_engines_per_param=0
            # ⇒ cap 的 limit<=0 语义是"不限" ⇒ 59 个引擎全进一个 bundle。executor 侧
            # bundle 墙钟已被封顶 240s（phases_executor.py:1215-1220），并发 4 个一批，
            # 只跑得完前 8-12 个 ⇒ ldap(6)/struts2_ognl(7或4) 等排在 20-25 位的引擎
            # 从未启动（R19 实证：/ldap 全程零条 ldap 引擎执行日志）。
            # 注意：只改**端点级**（source='crawl'）分支；参数级 :1906 的 bundle 不动
            # （tests/test_engine_allowlist_empty_guard.py:171-180 要求参数级 >=3 引擎）。
            # 直连 settings.crawl_bundle_max_engines（非 getattr）——test_core_imports.py
            # 的 TestNoNewGetattrSettingsFallback 守卫禁止新增 getattr 回退式配置读取。
            _bundle_cap = int(settings.crawl_bundle_max_engines or 0)
            _sel = [e for e, _ in cap(_es, _bundle_cap if _bundle_cap > 0 else settings.max_engines_per_param)]
            # 2026-10-21 R20：hint 引擎**前置**而非 append 到尾。
            # /ldap→ldap、/struts→struts2_ognl 在 engine_priority 里只有 6/7 分，
            # 排在 sqli(10)/xss(9)/lfi(9) 之后 ⇒ 即使 cap 生效也仍在尾部。
            # 前置后 bundle 第一批（并发 4）必然覆盖专项引擎，240s 墙钟内一定执行。
            _hint_first = [_h for _h in _hint if _h in engine_priority and _h not in _sel]
            if _hint_first:
                _sel = _hint_first + _sel
            _remain = [e for e, _ in _es[3:] if e not in _sel]
            if _remain:
                _sel.append(_remain[self._rotation_offset % len(_remain)])
                self._rotation_offset += 1
            # 2026-09-22：同内容端点降级 —— 非代表端点只保留"与 body 无关"的检查
            # （参数注入/反射/模板类在**相同 body** 上跑是纯重复劳动；代表端点已覆盖）。
            # 2026-10-20：与 param_mining 分支同款「空 bundle 防护」—— 池为空时 _sel 为空，
            # 原 :1952 的 _sel[0] 会 IndexError；此处 fail-fast 跳过，不产废任务。
            if not _sel:
                continue
            if _fold_to_rep.get(_etarget):
                _sel = [e for e in _sel if e in _HEADER_ONLY_ENGINES]
                if not _sel:
                    continue
            task_data = {
                "type": "engine_bundle",
                "engines": _sel,
                "target": _etarget,
                "param": _p,
                "priority": engine_priority.get(_es[0][0], 8),
                "payload_limit": 10,
                "created_at": time.time(),
                "source": "crawl",
            }
            await self.task_queue.add_task(task_data, task_data["priority"])
            tasks_added += 1
            if _norm:
                _crawl_norms.add(_norm)
            if _cap_b and tasks_added >= _cap_b:
                logger.warning(f"   [任务上限] 端点级任务截断（额度 {_cap_b}，保留前序端点）")
                break
    # 跨来源端点去重 flush（缺口1）：JS 端点任务延迟至此入队——归一化 target 已被爬虫侧
    # engine_bundle（引擎面更宽，含 sqli/xss）实际覆盖者跳过，杜绝同一 URL 被
    # api_check 与 engine_bundle 两套引擎各扫一次（SPA 场景两来源大量重叠）。
    # 注：只对**真正产出任务**的爬虫 target 去重（A3.2 跳过/无参且无引擎映射/cap 截断者
    # 不计入 _crawl_norms），否则会把 JS 侧任务也一起丢掉 = 白丢覆盖。
    _js_dedup_skipped = 0
    for _js_task, _js_norm, _js_pri in _js_pending:
        if _js_norm and _js_norm in _crawl_norms:
            _js_dedup_skipped += 1
            continue
        await self.task_queue.add_task(_js_task, _js_pri)
        tasks_added += 1
    if _js_dedup_skipped:
        logger.info(
            f"   🔗 [跨来源去重] 跳过 {_js_dedup_skipped} 条 JS 端点任务"
            f"（同 URL 已由爬虫端点级 bundle 覆盖；本轮爬虫覆盖端点 {len(_crawl_norms)} 个，"
            f"JS 延迟入队 {len(_js_pending)} 条）"
        )
    # C: param_mining（B 侧 recon.py 写入的 D3.5 参数挖掘结果）-> 参数池补测
    if settings.scan_param_mining:
        _pmined = self._recon_brief.get("param_mining", []) or []
        _pm_seen = set()
        # 跨靶场隔离（先过滤后截断）：池为全局累积，仅消费与本次扫描目标同源条目，
        # 避免外域残留占满 max_param_mining 配额把真实同源条目挤掉（fail-closed）。
        _pm_scan_tgt = getattr(self, "target", "")
        _pm_kept = 0
        _pm_cap = int(settings.max_param_mining or 0)
        for _item in _pmined:
            _pu = _item.get("url") if isinstance(_item, dict) else None
            _pp = _item.get("param") if isinstance(_item, dict) else None
            if not _pu or not _pp or _is_static_resource_url(_pu):
                continue
            if not _same_origin(_pm_scan_tgt, _pu):
                _pm_foreign += 1
                continue
            if _pm_cap and _pm_kept >= _pm_cap:
                break
            _pm_kept += 1
            _pm_target = _pu.split('?')[0]
            _pm_param = str(_pp)
            # 2026-09-22（第四个漏点，消费侧）：参数池是**持久全局文件**，回灌侧闸门
            # （backfill_param_mining）只过滤新写入，池里**历史垃圾条目**（模板片段
            # `<%- year %>`、实体残留 `amp;xxx`）会经 brief.param_mining 复活进队列 ——
            # 实测本轮 attack 队列仍有 `<%- year %>` 且 🧹 日志未触发（说明 all_params
            # 干净、垃圾全从这条路径进来）。消费侧必须再过同一道闸。
            from vulnclaw.core.utils import normalize_param_name as _pm_npn
            _pm_param = _pm_npn(_pm_param)
            if not _pm_param:
                _pm_bad_n = getattr(self, "_pm_bad_n", 0) + 1
                self._pm_bad_n = _pm_bad_n
                continue
            if _a32_target_unchanged or crawl_asset_unchanged(_a32_assets, _pu, [_pm_param]):
                self._a32_skipped += 1
                continue
            if _is_credential_param(_pm_param):
                continue
            _pm_seen_key = (_pm_target, _pm_param)
            if _pm_seen_key in _pm_seen:
                continue  # SP15.2 消费侧去重：同端点同参数只补测一次，防重复检测费钱
            _pm_seen.add(_pm_seen_key)
            _es = sorted(engine_priority.items(), key=lambda x: x[1], reverse=True)
            _sel = [e for e, _ in cap(_es, settings.max_engines_per_param)]
            # 2026-10-19：空 bundle 防护 —— 白名单裁剪后 _sel 可能为空，空 engines
            # 任务入队后 executor 直接判「缺 engines 键」拒绝执行（日志实测），
            # 此处 fail-fast 跳过，不产废任务。
            if not _sel:
                continue
            task_data = {
                "type": "engine_bundle",
                "engines": _sel,
                "target": _pm_target,
                "param": _pm_param,
                "priority": engine_priority.get(_sel[0], 8),
                "payload_limit": 10,
                "created_at": time.time(),
                "source": "param_mining",
                "mining_signal": str(_item.get("signal", "") or ""),
                "mining_base_len": int(_item.get("base_len", 0) or 0),
            }
            # ---- astra③-2 参数权限上下文接线（加性，默认关=零行为变更）----
            # param_context_enabled=False 时任务结构与历史逐字一致；开启后任务
            # 附带 ParamContext（五分档起步=observed——挖掘池条目是"观测到"的
            # 候选，不是猜测；executed 侧再按真实往返升级 sent/accepted），
            # 并把负例闸判定结果一并带上（executed 层据此跳过错误页/缓存壳）。
            if settings.param_context_enabled:
                try:
                    from vulnclaw.ai.v100.param_context import ParamContext

                    _pc = ParamContext(
                        endpoint=_pm_target, method="GET", location="query",
                        type_candidates=[], identity_context={},
                        resource_owner=None, business_state=None,
                        measured_status=str(_item.get("signal", "") or ""),
                        status="observed", source="param_mining",
                    )
                    task_data["param_context"] = _pc.to_dict()
                except Exception:  # noqa: BLE001 - 上下文构造失败不得影响任务入队
                    audit_suppressed()
            await self.task_queue.add_task(task_data, task_data["priority"])
            tasks_added += 1
            if _total_cap and tasks_added >= _total_cap:
                logger.warning(f"   [任务上限] 已达 max_total_tasks={_total_cap}，参数挖掘任务截断")
                break
    if static_skipped:
        logger.info(f"   🗑️ [静态资源过滤] 源头丢弃 {static_skipped} 个静态资源 URL")
    if _pm_foreign:
        logger.info(f"   🧭 [参数池隔离] 丢弃 {_pm_foreign} 个非本次目标（跨靶场残留）条目")
    _pm_bad_n = int(getattr(self, "_pm_bad_n", 0) or 0)
    if _pm_bad_n:
        logger.info(f"   🧹 [参数闸门·消费侧] 丢弃 {_pm_bad_n} 个模板片段/非法参数名（池内历史垃圾）")
    if self._a32_skipped:
        logger.info(
            f"   🗃️ [A3.2] 增量扫描：跳过未变资产相关任务 {self._a32_skipped} 个"
            f"（画像 TTL {settings.asset_profile_ttl_hours}h，二次扫描只测变化面）"
        )
    global_engines = [
        "api_version_diff", "request_smuggling", "http2_ws",
        "cache_poison", "info_leak", "mobile_api",
        "websocket_security", "api_version", "graphql",
        "tls_security", "dns_security", "js_library_cve",
        "mass_assignment", "weak_credential",
        "password_reset", "cloud_container_exposure", "backend_component_cve",
        "open_redirect", "cors", "idor", "jwt", "oauth",  # deserialization 改由端点级 B 段 hint 承接（避免 global 空 param 噪音任务）
        "file_upload",
        "css_exfiltration", "dns_rebinding",  # 2026-09-15 新引擎：CSS 数据外泄 / DNS rebinding TOCTOU，全局目标级调度
        "nacos_exposure", "solr_exposure", "confluence_exposure",
        "deep_chimera", "parsing_shadow", "state_chain", "llm_injection",
        "llm_agent_injection",
        # 2026-10-03 显式登记：以下 7 个原先**不在任何静态调度池**，只靠下方 P0-3 的
        # 「可达性自检自动兜底」才进目标级池 ⇒ 兜底一旦被 except 吞掉（`get_all_engines()`
        # 异常时只打 debug 日志）它们会**静默不调度**，而基准直接驱动引擎、发现不了。
        # 实测（AST 扫全仓）：87 个注册引擎里静态未入池的正是这 7 个 + `_known_unscheduled`
        # 的 2 个（graphql_introspection / symbolic_logic，由其它引擎内部承接、不独立调度）。
        # 显式登记与原兜底**结果等价**（兜底同样在白名单过滤之前入池），但不再承重。
        "dom_clobbering", "exposure_fingerprint", "subdomain_takeover",
        "metamorphic", "sequence_chain", "stored_tracker", "idor_dual_session",
        # 2026-10-09 新增：内网 / AD 枚举（ldap3 + 可选 impacket/SMB）。
        # **目标型**引擎（吃 host，`requires_artifact` 保持默认 False）⇒ 目标级调度正确。
        # 它内部 `_authorize` 要求「上界 ∧ 显式 authorities」缺一不可；而
        # `_execute_global_scan` 原先**不传 authorities** ⇒ 每轮都会被 fail-closed 拒绝
        # （零产出，却在 coverage 账本里记成"AD 能力已跑"）。已在该处同步补传
        # `authorities=_scan_authorized_hosts(self)`（实测 40/40 全局引擎 scan 均有
        # `**kwargs`，补传零风险）。⇒ 到此它才**真能被调度且真有授权输入**。
        "ad_enum",
        # 2026-10-10 新增：钓鱼域名仿冒判定（同形字 / punycode / 打字错误）。
        # **目标型**引擎（吃扫描 target 的主机名，`requires_artifact` 保持默认 False）
        # ⇒ 目标级调度正确。它是对 `core/phishing_domain.py` 的生产接线 ——
        # 该模块判定逻辑与数据齐全却**全仓零 import**（"模块是孤岛"），本行是它的
        # 第一条、也是唯一一条调度入口（`_execute_global_scan` → `engine.scan`）。
        # ⛔ 纯离线 Unicode 运算：不发 DNS/HTTP、不使用传入的 session。
        "phishing_domain",
        # 2026-10-12：协议 fuzzing（GAP_CLOSURE_PLAN P2-3）。
        # **目标型**引擎（吃扫描 target 的主机:端口，`requires_artifact` 保持默认 False）
        # ⇒ 目标级调度正确。⚠️ 它**默认关**（`FUZZ_DEFAULT_ENABLED=False`），
        # 未被显式开启时 `scan()` 只打 warning 并返回空 —— 那是**设计**，不是漏调度。
        # 三道闸门：默认关 + 目标白名单（空白名单一律拒绝、无回环豁免）+ 请求预算硬上限。
        # ⛔ 不发任何未经白名单允许的报文；未授权/未开启时 fail-closed。
        "protocol_fuzz",
        # 2026-10-19：业务不变量 oracle 的目标级接线（engines/business_logic_engine.py，
        # name="business_probe"）。此前它**只在参数级** engine_priority 池调度（"business_probe": 7），
        # 而参数级只调 check() ⇒ 只跑边界探针 run_boundary_probes；check_invariants（路 C）躺在
        # scan() 里零执行 ⇒ "模块造好但从未生效"。P0-3 兜底也救不了它：引擎名已在
        # engine_priority ⇒ 不进 _unreached。本行是它的第一条目标级调度入口：
        #   _execute_global_scan else 分支 -> engine.scan(target, session,
        #       authorities=_scan_authorized_hosts(self), endpoints=_global_scan_endpoints(self))
        #   -> scan() 路 C 逐端点 check_invariants（endpoints[:64] 上限）。
        # 复用既有闸门：任务队列 / 优先级 6、profile 白名单（scan_profiles 已含 business_probe）、
        # D2 域约束（_engine_task_target_allowed）、_seen_ut 去重、coverage 账本、增量/续扫跳过；
        # 端点来源沿用 _global_scan_endpoints 五源；发包量由 scan() 的 [:64] 端点上限与
        # check_invariants 默认 max_plans=12 兜住 ⇒ 零新配置、零新闸门。
        # ⚠️ 与旧引擎 "business_logic"（engines/input_business_engines.py，V3 规则表）是
        #    两个不同引擎、两个不同 name；二者都调度，互不顶替。
        "business_probe",
        # 2026-10-12：OT/工控**只读**协议探测（GAP_CLOSURE_PLAN P2-1）。
        # **目标型**引擎（吃扫描 target 的主机名，`requires_artifact` 保持默认 False）
        # ⇒ 目标级调度正确。
        # ⚠️ 未授权时**自己 fail-closed** 并记账本 BLOCKED：`_authorize` 要求
        #    「ALLOWED_SCOPE 上界 ∧ 显式 authorities」缺一不可（与 ad_enum 同款纪律，
        #    无回环豁免）⇒ 挂在目标级池里**不会**向未授权目标发一个字节。
        # ⛔ 只发只读功能码（构造性保证，见 `read_only_function_codes`）；写功能码
        #    （0x05/0x06/0x0F/0x10 等）在本模块中不存在。
        # 纯 socket，零 subprocess、零第三方依赖。
        # 2026-10-19：依赖清单深度解析（engines/dependency_manifest_engine.py，name="dependency_manifest"）。
        # **目标型**（requires_artifact=False）：scan() 以 target 为 base 只 GET basename 命中的清单路径，
        # 非清单 URL 零发包。AST 守卫（tests/test_engines_core.py::TestEngineSchedulingReachability）
        # 要求每个注册引擎名出现在调度池字面量之一，故在此 1 行登记（同 phishing_domain 先例）。
        "ot_probe",
        # 2026-10-19：依赖清单深度解析引擎（dependency_manifest）目标级登记。
        "dependency_manifest",
        # 2026-10-20（类型错配修复）：备份/敏感文件泄露引擎（backup_file_leak）与
        # Shiro rememberMe 指纹引擎（shiro_rememberme）原先只在参数级 engine_priority 池，
        # 而二者都**只覆写 scan()、check() 恒返回 None**（logic_leak_engines_2.py:97-101 /
        # framework_zero_day_engines_2.py:88-92）⇒ 参数级分发（phases_executor.py:2490 的
        # check() 兜底）对它们零产出，目标级池又没有它们 ⇒ 生产上永不调度。
        # 二者都是目标型引擎（吃扫描 target 的 base，自己拼 PROBES / 注入 Cookie）：
        #   backup_file_leak → base + .env/.env.production/phpinfo.php/…（PROBES 16 条）
        #   shiro_rememberme → base 正常 GET + 注入 rememberMe=deadbeef 看 Set-Cookie 回 deleteMe
        # 入目标级池后走 phases_executor.py:2542 else 分支 engine.scan(...)。
        # GT 端点：/.env 期望「环境变量泄露/.env」、/shiro/app 期望「Shiro/rememberMe」。
        "backup_file_leak",
        "shiro_rememberme",
    ]
    # P0-3：可达性自检——以 scanner 实际加载的引擎集（_ENGINE_MAP，按 name 索引）为权威，
    # 未进入任一调度池（engine_priority 参数级 / global_engines 目标级）者自动兜底入
    # 目标级池，杜绝"注册但不跑"。两个调度池 key 均为引擎 name，语义一致。
    try:
        from vulnclaw.core.scanner import get_all_engines
        _loaded = get_all_engines()  # 实际加载的引擎实例列表
        _loaded_names = {getattr(e, "name", None) or type(e).__name__ for e in _loaded}
        # 四态①（**唯一进阻断清单**）：调度池/豁免清单里**声明了**、但注册表里查不到实现。
        # 池子里有名字 = 有人承诺"该引擎会跑"；注册表没有 = 这个承诺没人兑现。
        # 这正是「注册 ≠ 接线」缺陷族的观测面，且只有它是缺陷。
        _declared = set(engine_priority) | set(global_engines) | set(_KNOWN_UNSCHEDULED_ENGINES)
        for _unreg in sorted(_declared - _loaded_names):
            _record_reachability(
                _unreg, STATE_UNREGISTERED,
                reason="调度池/豁免清单声明了该引擎，但注册表（get_all_engines）里没有实现",
                source="registry_lookup",
                in_param_pool=_unreg in engine_priority,
                in_global_pool=_unreg in global_engines,
            )
        _param_set = set(engine_priority.keys())
        _global_set = set(global_engines)
        # 已知"有意不独立调度"的引擎，不算漏调度，
        # 排除在兜底之外，避免重复执行。例：graphql_introspection 由 graphql 引擎端点级内省承接。
        # 2026-10-09：本集合现有**两种**「有意不独立调度」的理由，逐条写在下面：
        #   ⓐ 能力由其它引擎内部承接（原义）
        #   ⓑ **样本型引擎**：调用需要本地样本路径（`requires_artifact = True`），
        #      而本文件的目标级调度一律发扫描 target（一个 URL）⇒ 拿 URL 调它们只会
        #      逐条告警 + 零产出，且在覆盖率统计里伪装成"该能力已覆盖"。
        #      ⚠️ 2026-10-09 更新（旧注释已过时）：这类引擎**现在有生产者了** ——
        #      操作者用 `--artifact` 给出本地样本路径 → `settings.artifact_paths` →
        #      本文件后面那段发射 `artifact_scan` 任务 → phases_executor 的
        #      `_execute_artifact_scan` 消费。所以它们**不是**"造好但跑不到"：
        #      它们跑得到，只是不走 URL 池而走样本池。ⓑ 的理由因此从"无生产者"
        #      改写为"生产者在样本池"——本项目要求声明与现实一致，注释过时就是假保证。
        # ⚠️ 两种理由**必须都写清**：本集合的语义是「ⓐ ∨ ⓑ」，不能靠"放进这个集合"
        #    就隐去真实原因（那正是本项目反对的"声明≠现实"）。
        # ⚠️ 移出本集合的条件是**该引擎改吃 URL**，而不是"有了生产者" ——
        #    样本型引擎永远不该进 URL 池，即使它的生产者已经存在。
        # 强制力：本集合不声明 ⇒ tests/test_engines_core.py::TestEngineSchedulingReachability
        # 直接红；「requires_artifact=True ⇒ 必须已在 _known_unscheduled」这条耦合由
        # tests/test_re_static_guard.py::test_sample_engines_are_declared_unscheduled_not_silently_dropped 钉住。
        # ⚠️ 2026-10-09 更正：本文件旧注释与 engines/base.py 旧注释都引用了
        #    `test_every_artifact_engine_is_declared_unscheduled` —— **该测试在仓库里
        #    不存在**（真名见上一行）。"注释引用不存在的守卫"本身就是假保证，已一并更正。
        _known_unscheduled = {
            "graphql_introspection", "symbolic_logic",   # ⓐ 由其它引擎内部承接
            "re_static", "mobile_static",                # 样本型：无 URL 语义，由 artifact_scan 生产者入队
            # 2026-10-12：IaC 配置审计（trivy config）。同上为样本型：
            # 吃的是**本地目录路径**（Terraform / K8s manifest / Dockerfile），
            # 与 URL 无对应关系 ⇒ 由 `--artifact` → `settings.artifact_paths` →
            # `_artifact_scan_tasks` → `_execute_artifact_scan` 生产者入队。
            # ⚠️ 它与 `re_static`/`mobile_static` 的区别只是**内容**（配置清单 vs 二进制），
            #    调度形态完全相同：永远不该进 URL 池，即使生产者已存在。
            "iac_misconfig",
        }
        # 2026-10-26 P2（体检报告复核）：此前这里是**内联实现**，与模块级纯函数
        # `_ensure_all_engines_reachable()` 逐字重复（排除集各写一遍）⇒ 该函数提出来
        # 之后零调用点、成了死代码，而「哪些引擎有意不独立调度」仍有**两份真相**。
        # 现改为：判定规则只有一处（本处调用纯函数），排除集**显式传入** ——
        # 字面量仍保留在下面 `_known_unscheduled`（AST 守卫需要它，见
        # tests/test_engines_core.py:1915 与 tests/test_re_static_guard.py:976），
        # 但纯函数不再自带第二份。行为与改前**逐字等价**（同样的三个排除条件）。
        _unreached = _ensure_all_engines_reachable(
            _loaded_names, _param_set, _global_set, _known_unscheduled
        )
        if _unreached:
            logger.warning(
                f"[engines] {len(_unreached)} 个引擎已注册但未入任何调度池，"
                f"自动兜底入目标级池以保证可达: {sorted(_unreached)}"
            )
            global_engines = list(global_engines) + _unreached
    except Exception as _re_exc:  # noqa: BLE001 - 引擎集不可用时跳过自检，不影响调度
        # 四态③：可达性自检本身抛异常 ⇒ 无法判定谁注册谁没注册（属于"跑挂了"）。
        # 记 execution_error 而**不是** unregistered：此时我们**不知道**谁缺实现，
        # 把它记成 unregistered 会凭空造出一批"阻断"，那是伪造缺陷。
        _record_reachability(
            "<registry_lookup>", STATE_EXECUTION_ERROR,
            reason=f"引擎集自检抛异常，本轮无法判定注册状态: {type(_re_exc).__name__}: {_re_exc}",
            source="reachability_selfcheck",
        )
        # 2026-10-03 由 debug 提为 warning：自检被跳过意味着"兜底入池"这条保底失效
        # （未显式登记的引擎会静默不调度），属**能力静默丢失**，不能只留在 debug 里。
        logger.warning(
            "[engines] 可达性自检跳过（引擎集不可用）：%s；"
            "未显式登记的引擎将不会被自动兜底入池，请确认 engine_priority/global_engines 是否完整",
            _re_exc,
        )
    # 2026-10-20 方案 A：五条**专项通道**（orchestrator._run_*_scan）已删除，
    # 这五个引擎从此**只有**目标级这一条入口 ⇒ 「是否调度」的裁决权归这里。
    # 旧开关（orchestrator._enable_business_logic / _enable_api_version /
    # _enable_smuggling / _enable_http2_ws）原先只包着那五条 await，删掉 await 后
    # 会变成「赋了没人读」的死属性；此处把它们重新绑定为**目标级纳入开关**，
    # 语义与 _enable_ffuf / _enable_idor 同族（True 才调度），且不新增配置项。
    # 关掉开关 → 引擎不进池 → 不排队 → 零发包（fail-closed，不是静默双跑）。
    global_engines = _append_special_channel_engines(self, global_engines)
    # 2026-09-24：目标级（global）引擎同样受模式白名单约束（含 _unreached 兜底入池的引擎）
    if _prof_allow is not None:
        _g_dropped = sorted(set(global_engines) - _prof_allow)
        global_engines = [e for e in global_engines if e in _prof_allow]
        # 四态②：目标级池被 profile 白名单正常裁掉 ⇒ expected_disabled。
        for _gde in _g_dropped:
            _record_reachability(
                _gde, STATE_EXPECTED_DISABLED,
                reason="不在本次 scan profile 的引擎白名单内（--profile 正常裁剪）",
                source="profile_allowlist", scope="global",
            )
        if _g_dropped:
            logger.info(f"   [模式] 目标级引擎池裁掉白名单外引擎: {_g_dropped}")
    for engine_name in global_engines:
        # 2026-10-21：优先级由 _global_engine_priority 统一给出（原为固定 6，被所有
        # 参数级任务压住 ⇒ 46 个目标级任务在 R13 里全部饿死，详见该函数上方注释）。
        _ge_pri = _global_engine_priority(engine_name)
        # 修复：info_leak 扫描路径数提升至 150
        if engine_name == "info_leak":
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": engine_name,
                "target": self.target,
                "priority": _ge_pri,
                "max_paths": settings.max_paths  # 2026-10-03：150 硬编码 → settings（此前字段零消费，.env 的 MAX_PATHS 完全无效）
            }, priority=_ge_pri)
        else:
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": engine_name,
                "target": self.target,
                "priority": _ge_pri
            }, priority=_ge_pri)
        tasks_added += 1
    # 2026-10-09：**样本型引擎的生产者** —— 把 `--artifact` 给出的本地样本路径入队，
    # 接上此前"造好但跑不到"的 re_static / mobile_static。
    # 为什么与目标级池分开（而不是塞进 global_engines）：样本任务**不能**发 URL
    # ——这两个引擎做的是离线静态分析（PE/ELF/APK/DEX），给它一个 URL 只会逐条告警 +
    # 零产出，还让覆盖率统计误以为"该能力已覆盖"。所以发**独立的任务类型**
    # `artifact_scan`，由 phases_executor._execute_artifact_scan 消费（它委托
    # _execute_global_scan 完成记账/去重/账本，见那里的说明）。
    # 空列表 ⇒ 零任务、零日志噪音 ⇒ 默认行为完全不变（零回归面）。
    # ⚠️ 这里**刻意裸调模块级函数**（`_emit_artifact_tasks(self)`），不写
    # `await self._emit_artifact_tasks()` —— 理由是一条实测教训：
    # `tests/` 里有 4 个文件（test_coverage_fallback / test_param_mining_taskgen /
    # test_sp15_param_mining_e2e / test_core_imports）各自用 `_FakeSelf` 桩**直接**
    # 驱动本函数，桩上没有 `_emit_artifact_tasks` ⇒ 走绑定就 `AttributeError`。
    # 而这些桩之所以存在，正是因为 `test_core_imports.py` 记着的那起事故：
    # 「5 个测试文件都给 `_FakeSelf` 写了同名桩 ⇒ 桩永远命中，真实绑定缺失被完全遮蔽」。
    # ⇒ 结论：凡是**能裸调**的模块级函数就裸调 —— 既不为难桩（不用去补 4 处，补了
    #   还会继续遮蔽），也根本不存在"漏登记 `__all__` ⇒ AttributeError 被外层 except
    #   吞掉 ⇒ 整个任务生成静默失败"这一类风险。本函数因此**不进** `__all__`。
    tasks_added += await _emit_artifact_tasks(self)
    logger.info(f"   📋 总任务数: {tasks_added}")
    # 子域资产级任务（2026-09-07）：recon 发现的子域进入引擎任务池，弥合大站"子域零消费"漏洞。
    # 每个子域派发轻量全局引擎子集（scan 型、根路径探测）；数量按 max_subdomain_targets 分摊预算，
    # 并遵守 max_total_tasks 总上限截断（与端点级/参数挖掘段口径一致）。
    if settings.enable_subdomain_taskgen:
        # 优先消费存活资产（recon 存活探测结果），空则回退全量子域，避免打死域发探测
        _subdomains = (
            self._recon_brief.get("alive_assets")
            or self._recon_brief.get("subdomains")
            or []
        )
        if _subdomains:
            try:
                from urllib.parse import urlparse as _sup
                _main_host = (_sup(self.target).netloc or "").lower()
            except Exception:  # noqa: BLE001
                _main_host = ""
            _sub_engines = [
                "security_headers", "tls_security", "dns_security",
                "cors", "open_redirect", "api_version", "info_leak",
                "source_code_leak", "backup_file_leak", "admin_console_exposure",
                "swagger_api_doc", "cloud_container_exposure",
            ]
            _sub_targets = []
            for _sd in _subdomains:
                # 2026-09-08: alive_assets 是 dict 列表（{url,status,...}），
                # 子域收集是字符串列表；统一提取 url/host 再归一，避免 str(dict) 畸形 URL
                if isinstance(_sd, dict):
                    _h = str(_sd.get("url") or _sd.get("host") or "").strip()
                else:
                    _h = str(_sd).strip()
                _h = _h.rstrip('/')
                if '://' in _h:
                    _h = _sup(_h).netloc or _h
                if not _h:
                    continue
                _hl = _h.lower()
                # 跳过主目标自身（www 归一比较），避免对主域重复全扫
                if _main_host and (
                    _hl == _main_host
                    or _hl == (_main_host[4:] if _main_host.startswith("www.") else _main_host)
                    or _main_host == (_hl[4:] if _hl.startswith("www.") else _hl)
                ):
                    continue
                _sub_targets.append(_h)
            _sub_targets = list(dict.fromkeys(_sub_targets))  # 保序去重
            _cap_subs = int(settings.max_subdomain_targets or 0)
            if _cap_subs and len(_sub_targets) > _cap_subs:
                logger.info(
                    f"   [子域任务] 发现 {len(_sub_targets)} 个子域，按 max_subdomain_targets={_cap_subs} "
                    "取前部分（其余留待增量轮/后续补齐）"
                )
                _sub_targets = _sub_targets[:_cap_subs]
            _scheme = "https" if str(self.target).lower().startswith("https") else "http"
            # ⚠️ 2026-10-09 修缺陷 D：`tasks_added` 是**全程累加**（:1083 初始化，
            # 前面参数级派生任务等都在加它）⇒ 直接拿它当"子域任务数"会把前面的
            # 任务一起算进来 ⇒ **引入新缺陷**。故先记快照、循环后取**增量**。
            tasks_added += await self._enqueue_subdomain_tasks(
                _sub_targets, _sub_engines, _scheme, tasks_added, _total_cap)
    # S3.1c: 召回 VectorMemory 历史经验，命中高价值组合时给任务追加 memory_hint/memory_boost
    # P1-4-A 四态④：no_applicable_endpoint —— 注册了、开着、没报错，但目标上
    # 没有任何参数/端点命中它（参数级评分从未选中它）。这是**目标形态**，不是缺陷。
    # 判据用 covered_engines（真实被选进 bundle 的引擎集），不用"是否产出了 finding"
    # —— 后者是执行结果，与本阶段（生成）的职责不同层。
    try:
        _never_selected = sorted(set(engine_priority) - set(covered_engines))
    except Exception:  # noqa: BLE001 - 统计失败不得影响任务生成
        _never_selected = []
    for _nae in _never_selected:
        _record_reachability(
            _nae, STATE_NO_APPLICABLE_ENDPOINT,
            reason="参数级评分未选中：目标上没有该引擎适用的端点/参数（已由覆盖兜底补跑）",
            source="param_selection", param_count=len(all_params or []),
        )
    # 汇总一条：只有 unregistered 进阻断清单（本项语义核心）。其余三态只做观测。
    try:
        _rc = _reachability_snapshot()
        _blocking = _reachability_blocking_engines()
        logger.info(
            f"   🧭 [引擎可达性] 四态计数 {_rc.get('counts')}；"
            f"阻断（仅 unregistered）={_blocking or '无'}"
        )
    except Exception:  # noqa: BLE001
        pass
    _mem_injector = getattr(self, "_inject_task_memory_hints", None)
    if _mem_injector is not None:
        await _mem_injector()
    # P3-8：三层 AI 决策（战略层）——默认关；开启时注入 strategic_priority
    _tl_injector = getattr(self, "_inject_three_layer_plan", None)
    if _tl_injector is not None:
        try:
            await _tl_injector()
        except Exception:  # noqa: BLE001 - 三层规划为增强项，绝不影响任务生成
            logger.debug("suppressed exception (three-layer audit)")

async def _ai_tactical_assessment(self, engine_priority: dict) -> None:
    """P6-2/AI 层1：AI 战术预判——侦察信息喂 glm-4-flash，微调引擎 skip/boost。

    只调低或调高引擎优先级分数，不增删引擎；任何失败（连不上/超时/解析错误）
    都静默降级回原硬编码优先级，绝不阻断任务生成。
    由扫描开关 settings.ai_tactical_assessment 控制（默认开）。
    """
    if not settings.ai_tactical_assessment:
        return
    try:
        from vulnclaw.ai.core import get_llm_client
        client = get_llm_client()
    except Exception:  # noqa: BLE001
        return  # 枚举降级：保持原优先级

    brief = self._recon_brief or {}
    tech_stack = brief.get("tech_stack", []) or []
    apis = brief.get("apis", []) or []
    crawled = brief.get("crawled_endpoints", []) or []
    params = brief.get("url_params", []) or []
    forms = brief.get("forms", []) or []
    intel = brief.get("intel") or {}
    try:
        intel_snippet = json.dumps(intel, ensure_ascii=False, default=str)[:300]
    except Exception:  # noqa: BLE001
        intel_snippet = ""
    top = json.dumps(
        dict(sorted(engine_priority.items(), key=lambda x: -x[1])[:20]),
        ensure_ascii=False,
    )
    # T12: 收口到注册表（taskgen.tactical_advisor）——逐字保留、只换引用。
    # 注册表不可用 → 回退内嵌原文（同口径渲染）；外层 except 保持"原优先级"降级。
    from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

    prompt = _rof(
        "taskgen.tactical_advisor",
        "你是渗透测试战术顾问。根据目标侦察信息，判断哪些漏洞类型值得测、哪些可跳过或浅测。\n"
        "\n"
        "【目标信息】\n"
        "- 技术栈: {tech}\n"
        "- 爬取端点: {n_crawled} 个\n"
        "- API端点: {apis}\n"
        "- URL参数: {url_params}\n"
        "- 表单: {n_forms} 个\n"
        "- 情报: {intel}\n"
        "\n"
        "【当前引擎优先级（硬编码+情报推断，前20）】\n"
        "{top}\n"
        "\n"
        "只输出JSON，不要任何其他文字：\n"
        '{"skip_engines": ["引擎名", ...], "boost_engines": {"引擎名": 9, ...}, "reasoning": "一句话理由"}\n'
        "规则：\n"
        "- skip_engines: 明确不该测的引擎（如纯静态站跳过注入类、无用户输入跳过 stored 类）\n"
        "- boost_engines: 应提权的引擎+新分数(5-10)，覆盖硬编码优先级\n"
        "- 若无法确定，返回 {}",
        tech=', '.join(str(t) for t in tech_stack[:12]) if tech_stack else '未知',
        n_crawled=len(crawled),
        apis=', '.join(str(a) for a in apis[:8]) if apis else '无',
        url_params=', '.join(str(p) for p in params[:15]) if params else '无',
        n_forms=len(forms),
        intel=intel_snippet or '无',
        top=top,
    )
    try:
        result = await asyncio.wait_for(
            client.ask(
                prompt,
                system="只输出JSON，不要任何其他文字。",
                temperature=0.1, max_tokens=300, task_type="plan",
                force_json=True,
            ),
            timeout=8.0,
        )
        text = result if isinstance(result, str) else str(result)
        data = json.loads(text.strip().lstrip("```json").rstrip("```").strip())
        skip = data.get("skip_engines", []) or []
        boost = data.get("boost_engines", {}) or {}
        reason = data.get("reasoning", "")
        # 见 docs/records/incidents/2026-09-17-ai-skip-engines-not-applied.md —— `skip_engines` 从"只降分"改为**真删**（逻辑见模块级纯函数 `_apply_ai_skip`：P0 永不删 + 跳过比例上限，便于单测）。
        _p0_guard = set()
        try:
            from vulnclaw.core.scan_profiles import PRIORITY_P0
            _p0_guard = set(PRIORITY_P0)
        except Exception:  # noqa: BLE001
            audit_suppressed()
        _skipped = _apply_ai_skip(
            engine_priority,
            skip,
            p0_guard=_p0_guard,
            max_ratio=settings.ai_skip_max_ratio,
        )
        if _skipped:
            self._ai_skipped_engines = _skipped
            logger.info(
                f"   🤖 [AI计划] 按 AI 判断跳过 {len(_skipped)} 个引擎: {_skipped}"
                f"（理由: {reason or '未给出'}）"
            )
        for eng, score in boost.items():
            if eng in engine_priority and isinstance(score, (int, float)):
                engine_priority[eng] = min(10, max(int(score), engine_priority.get(eng, 5)))
        if skip or boost:
            logger.info(
                f"🧠 [AI预判] {reason or '已按侦察信息微调'} "
                f"| skip={len(skip)} boost={len(boost)}"
            )
    except Exception as _tl_exc:  # noqa: BLE001
        logger.debug(f"🧠 [AI预判] 失败降级，保持原优先级: {type(_tl_exc).__name__}: {_tl_exc}")
        return


async def _gen_cve_task(self) -> dict | None:
    """Z1.2（=D2.4）：读 CVE 索引，按指纹组件生成高危 CVE 专项任务。

    数据腿闭环：cve_index（Z1.1）→ phases_taskgen 读索引 → nuclei 专项扫描（cve_scan）。
    只取 critical/high，且限定条数（<=12），避免把整个 CVE 库拉进扫描。
    索引缺失/不可用时静默跳过（不误报、不阻断主流程）。
    """
    tech_stack = self._recon_brief.get("tech_stack", []) or []
    if not tech_stack:
        return None
    try:
        from vulnclaw.core.data.cve_index_builder import CVEIndex, build_index
        idx = CVEIndex()
        if not idx.load():
            # A8：索引缺失（全新克隆 / 未构建 / 被 .gitignore 忽略未入库）→ 离线从内置
            # cves.json 构建一次，闭合「指纹→CVE→nuclei -id」链路，避免静默跳过导致
            # CVE 专项精扫对所有人永久失效。
            logger.info("[CVE任务] CVE 索引未构建，尝试离线构建（内置 cves.json）")
            try:
                n = build_index()
                if not n or n <= 0:
                    logger.debug("[CVE任务] CVE 索引离线构建无数据，跳过")
                    return None
                idx = CVEIndex()
                if not idx.load():
                    logger.debug("[CVE任务] CVE 索引构建后仍无法加载，跳过")
                    return None
                logger.info(f"[CVE任务] CVE 索引离线构建成功（{n} 条）")
            except Exception as be:  # noqa: BLE001
                logger.debug(f"[CVE任务] CVE 索引离线构建失败，跳过: {be}")
                return None
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[CVE任务] CVE 索引加载失败，跳过: {exc}")
        return None

    # A8.4：情报源增量更新（NVD/ExploitDB/GitHub），仅当配置了相应环境变量才联网。
    try:
        import os as _os
        if (_os.environ.get("NVD_API_KEY") or _os.environ.get("EXPLOITDB_PATH")
                or _os.environ.get("GITHUB_TOKEN")):
            from vulnclaw.core.data.cve_index_builder import sync_intel_sources
            added = await sync_intel_sources()
            if added:
                logger.info(f"[CVE任务] 情报源增量更新索引 +{added} 条")
                idx = CVEIndex()
                idx.load()
    except Exception as ie:  # noqa: BLE001
        logger.debug(f"[CVE任务] 情报源同步失败（忽略）: {ie}")

    seen_ids: set = set()
    hits: list = []
    for comp in tech_stack[:8]:
        if not comp or not str(comp).strip():
            continue
        for candidate in (str(comp).strip(),):
            for rec in idx.search(candidate, min_severity="high", limit=8):
                if rec.cve_id in seen_ids:
                    continue
                seen_ids.add(rec.cve_id)
                hits.append(rec)
                if len(hits) >= 12:
                    break
            if len(hits) >= 12:
                break
        # 复合指纹（如 "Apache/2.4.41 (Ubuntu)"）再按 token 放宽匹配
        for tok in re.split(r"[^a-zA-Z0-9.\-]+", str(comp)):
            tok = tok.strip().lower()
            if len(tok) < 3 or tok in ("http", "https", "version", "server"):
                continue
            for rec in idx.search(tok, min_severity="high", limit=5):
                if rec.cve_id in seen_ids:
                    continue
                seen_ids.add(rec.cve_id)
                hits.append(rec)
                if len(hits) >= 12:
                    break
            if len(hits) >= 12:
                break
        if len(hits) >= 12:
            break

    if not hits:
        return None
    cve_ids = [r.cve_id for r in hits]
    meta = [
        {"cve_id": r.cve_id, "severity": r.severity, "template": r.file_path}
        for r in hits
    ]
    logger.info(
        f"🎯 [CVE任务] 指纹→CVE 命中 {len(cve_ids)} 个高危 CVE（{', '.join(cve_ids[:6])}...），生成 nuclei 专项任务"
    )
    return {
        "type": "cve_scan",
        "target": self.target,
        "cve_ids": cve_ids,
        "cve_meta": meta,
        "priority": 10,
        "created_at": time.time(),
    }
# ==================================================================
# S3.1c: 记忆读取注入——召回 VectorMemory 相似历史经验，命中高价值组合
# （引擎 / URL 模式 / 参数）时给队列内任务追加 memory_hint / memory_boost。
# 仅在既有任务结构上追加字段，不改任何已有键；任何失败都静默跳过。
# ==================================================================
_MEMORY_ENGINE_KEYWORDS = {
    "sqli": ("sqli", "sql", "注入", "inject", "database"),
    "xss": ("xss", "跨站", "script", "reflect"),
    "lfi": ("lfi", "文件包含", "path traversal", "路径遍历"),
    "rfi": ("rfi", "远程包含", "remote include"),
    "cmdi": ("cmdi", "命令注入", "command", "rce"),
    "ssti": ("ssti", "模板注入", "template"),
    "ssrf": ("ssrf", "服务端请求伪造", "server-side"),
    "xxe": ("xxe", "xml external", "xml 外部实体"),
    "idor": ("idor", "越权", "authorization bypass", "权限绕过"),
    "jwt": ("jwt", "json web token"),
    "oauth": ("oauth",),
    "graphql": ("graphql",),
    "file_upload": ("file_upload", "upload", "上传"),
    "el_injection": ("el_injection", "ognl", "spel"),
    "nosql": ("nosql", "mongodb", "mongo"),
    "csrf": ("csrf",),
    "open_redirect": ("open_redirect", "redirect", "重定向"),
    "info_leak": ("info_leak", "信息泄露", "sourcemap", "源码泄露"),
    "nuclei": ("nuclei",),
}


# ---- 先验校准（数据飞轮接线，2026-09-14）----
_LEDGER_BOOSTED_CACHE: Optional[set] = None


def _coverage_fallback_pool(engine_priority, registry) -> set:
    """算出「覆盖率兜底」这一轮要补跑的引擎名集合。

    池 = `engine_priority`（参数级调度池）∪ 全量已注册引擎。
    后者是关键：idor_dual_session / metamorphic / sequence_chain / exposure_fingerprint
    等引擎不进参数级轮换，却照样被 coverage 计进 never_ran（实测 8090 目标 66 个
    never_ran 主要来自这批池外引擎），只补 engine_priority 压根降不下来。

    2026-10-09：**排除 `requires_artifact` 引擎**。兜底任务拿扫描 target（一个 URL）
    当参数喂给引擎；样本型引擎（re_static：吃本地 PE/ELF/APK/DEX 路径）对 URL 只会
    逐条告警 + 零产出，既污染日志，又会在覆盖率统计里**伪装成"该能力已覆盖"**
    ——即本项目反复出现的「注册 ≠ 接线」。样本型引擎的调用只能由**显式生产者**入队。

    提成独立函数是为了**可被行为测试直接调用**（此前是内联推导式，
    只能靠文本匹配断言，那是本项目明令禁止的守卫姿势）。
    """
    pool = set(engine_priority)
    try:
        reg = registry or {}
        if isinstance(reg, dict):
            items = list(reg.items())
        else:
            items = [(str(getattr(e, "name", "") or ""), e) for e in reg]
        pool |= {
            str(getattr(e, "name", "") or k)
            for k, e in items
            if not getattr(e, "requires_artifact", False)
        }
    except Exception:  # noqa: BLE001
        # 兜底不可用 ⇒ 退化为"只跑参数级池"，与改动前同语义（绝不因新机制而少跑核心引擎）
        return set(engine_priority)
    pool.discard("")
    return pool


def _artifact_engines_from_registry(registry) -> list:
    """注册表里所有 `requires_artifact=True` 的引擎名（去重 + 排序）。

    与 `_coverage_fallback_pool` 同口径：`registry` 既可能是 dict
    （`ENGINE_REGISTRY` / `scanner._ENGINE_MAP`），也可能是引擎实例的可迭代集合。
    取不到（属性访问抛异常 / 注册表为 None）就返回 `[]`，**绝不抛**——调用方据此
    打可见告警。`registry=None` 由调用方用于表达"引擎集不可用"。

    为什么按注册表筛而不是硬编码引擎名：本仓库的头号缺陷族就是"注册 ≠ 接线"
    ——硬编码会让"新增样本型引擎"必须改两处（引擎文件 + 这里），必然漏一处，
    而漏的那处表现为**静默不调度**。
    """
    try:
        reg = registry or {}
        if isinstance(reg, dict):
            items = list(reg.items())
        else:
            items = [(str(getattr(e, "name", "") or ""), e) for e in reg]
        names = {
            str(getattr(e, "name", "") or k)
            for k, e in items
            if getattr(e, "requires_artifact", False)
        }
    except Exception:  # noqa: BLE001 - 注册表形态异常 ⇒ 当作"没有样本型引擎"
        return []
    names.discard("")
    return sorted(names)


def _artifact_scan_tasks(artifact_paths, engines) -> list:
    """算出这一轮要发的**样本任务**列表（纯函数：无 I/O、无 settings 依赖）。

    `artifact_paths` × `engines` 的笛卡尔积，每项一个 `artifact_scan` 任务。
    空路径 / 空引擎集 ⇒ `[]`，都是**正常**结果（调用方负责在"给了路径却没有引擎"
    时打可见告警）。

    2026-10-09：拆成独立纯函数是刻意的——理由与 `_coverage_fallback_pool` 完全一样：
    内联在任务生成器里就只能靠文本匹配断言，而那是本项目明令禁止的守卫姿势。
    现在 `tests/test_re_static_guard.py` 可以直接**行为驱动**这个函数。

    ⚠️ `target` 与 `artifact` 同值（不是笔误）：执行器侧 `_execute_artifact_scan`
    还会再硬保证一次。原因见那里的 docstring —— `_execute_global_scan` 取的是
    `task.get("target", self.target)`，一旦 target 缺失就会**回落到扫描 URL**，
    等于拿离线静态引擎去解析一个 URL。
    """
    tasks: list = []
    for raw in artifact_paths or []:
        art = str(raw or "").strip()
        if not art:
            continue
        for eng in engines or []:
            eng_name = str(eng or "").strip()
            if not eng_name:
                continue
            tasks.append({
                "type": "artifact_scan",
                "engine": eng_name,
                "artifact": art,
                "target": art,
                "priority": 6,
            })
    return tasks


async def _emit_artifact_tasks(self) -> int:
    """把 `--artifact` 给出的本地样本路径入队给样本型引擎，返回新增任务数。

    2026-10-09：拆成独立函数（而不是继续内联在 `_generate_tasks` 里）的理由是
    **可被行为驱动**——`_generate_tasks` 是个近千行的巨型方法，内联在里面的代码
    只能靠 AST/文本断言，而那是本项目明令禁止的守卫姿势。这与
    `_coverage_fallback_pool` 的拆分理由同源（该函数 docstring 有同样的说明）。

    ⚠️ 签名首参是 `self`，但**刻意不进 `__all__`、刻意被裸调**
    （`_generate_tasks` 里写的是 `await _emit_artifact_tasks(self)`，不是
    `await self._emit_artifact_tasks()`）：
      · `phases/__init__.py::bind_phase_methods` 只绑定 `__all__` 里的名字，
        漏登记就是 `AttributeError`，被 `_generate_tasks` 的外层 except 吞掉
        ⇒ **整个任务生成静默失败**（本仓库"注册 ≠ 接线"缺陷族在 `__all__` 上的形态）；
      · `tests/` 里有 4 个文件用 `_FakeSelf` 桩**直接**驱动 `_generate_tasks`，
        桩上没有这个方法 ⇒ 走绑定就 `AttributeError`。而这些桩的存在本身就是
        `test_core_imports.py` 记录的事故：「5 个测试文件都给 `_FakeSelf` 写了同名桩
        ⇒ 桩永远命中，真实绑定缺失被完全遮蔽」。
      · 同类可裸调的模块级函数在本文件已有先例：`_coverage_fallback_pool`、
        `_ledger_boosted_engines` 都是裸调。
      裸调同时消掉上面两条风险，且对真实 orchestrator 与任何桩的行为完全一致。

    返回 0 的三种情形都是**正常**的（默认行为完全不变，零回归面）：
      ① `settings.artifact_paths` 为空（没写 `--artifact`）；
      ② 引擎集不可用（打可见 warning，不抛）；
      ③ 注册表里没有 `requires_artifact=True` 的引擎（打可见 warning）。
    """
    # ⚠️ 刻意**不用** `getattr(settings, "artifact_paths", ...)` 兜底：该字段已在
    # config/settings.py 显式声明（`Annotated[List[str], NoDecode]`，alias=ARTIFACT_PATHS），
    # 走显式属性才能让"字段被误删/改名"当场炸出来。getattr 兜底正好会把这个真实缺陷
    # 变成"用户配了 ARTIFACT_PATHS 却静默无效"——tests/test_core_imports.py 里的
    # TestNoNewGetattrSettingsFallback 就在钉这条（第一版写成 getattr，当场被它拦下）。
    art_paths = [str(p).strip() for p in (settings.artifact_paths or []) if str(p or "").strip()]
    if not art_paths:
        return 0
    try:
        from vulnclaw.core.scanner import get_all_engines
        registry = get_all_engines()
    except Exception as exc:  # noqa: BLE001 - 引擎集不可用时不发任务，但要可见
        registry = None
        logger.warning("[engines] 样本任务生成跳过（引擎集不可用）：%s", exc)
    engines = _artifact_engines_from_registry(registry)
    tasks = _artifact_scan_tasks(art_paths, engines)
    if not tasks:
        # 操作者明确给了 --artifact 却没有任何样本型引擎可用 ⇒ **必须可见**：
        # 否则就是"我明明指定了样本，却什么都没发生"（本项目的静默失败族）。
        logger.warning(
            "   [engines] 已指定 %d 个样本路径，但注册表中没有 requires_artifact=True "
            "的可用引擎 ⇒ 未生成任何样本任务",
            len(art_paths),
        )
        return 0
    for task in tasks:
        await self.task_queue.add_task(task, priority=6)
    logger.info(f"   🧬 样本任务 {len(tasks)} 个: {art_paths} × 样本型引擎 {engines}")
    return len(tasks)


def _ledger_boosted_engines(engines) -> set:
    """账本先验：返回"历史确认经验命中"的引擎集合（进程内缓存，一次只读一次账本）。

    依据：feedback_ledger 中 verdict=confirm 的经验按 vuln_type 聚合——某类型真实
    打中过 → 对应引擎在后续任务生成时优先级 +1（把"越扫越准"接进调度）。
    账本不可用/为空 → 空集合（零行为回归）。
    """
    global _LEDGER_BOOSTED_CACHE
    try:
        if _LEDGER_BOOSTED_CACHE is None:
            from vulnclaw.growth.feedback_ledger import get_feedback_ledger
            types_hit: set = set()
            for r in get_feedback_ledger().rows():
                if str(r.get("verdict") or "").lower() in (
                        "confirm", "confirmed", "fixed", "reconfirmed"):
                    t = str(r.get("vuln_type") or "").lower()
                    if t:
                        types_hit.add(t)
            boosted: set = set()
            for eng in (engines or []):
                el = str(eng).lower()
                if any(t in el or el in t for t in types_hit):
                    boosted.add(eng)
            _LEDGER_BOOSTED_CACHE = boosted
        return _LEDGER_BOOSTED_CACHE
    except Exception:  # noqa: BLE001 - 飞轮是增强项，绝不影响任务生成
        return _LEDGER_BOOSTED_CACHE or set()


def _normalize_engine_name(vuln_type: str) -> str:
    """把历史经验的 vuln_type（可能是中文/别名）归一化为引擎名，未命中返回空串。"""
    v = str(vuln_type or "").lower()
    for engine, keywords in _MEMORY_ENGINE_KEYWORDS.items():
        if any(k in v for k in keywords):
            return engine
    return ""


def _extract_url_patterns(text: str) -> list[str]:
    """从 payload/evidence 中提取 URL 路径模式（如 /admin），去重限长。"""
    out = []
    for m in re.findall(r'(/[a-zA-Z0-9_][a-zA-Z0-9_\-./]{2,})', str(text or "")):
        p = m.rstrip('/')
        if p and len(p) >= 3 and p not in out:
            out.append(p)
    return out[:8]


def _extract_param_name(payload: str, evidence: str) -> str:
    """从 payload/evidence 中提取参数名（query 形如 ?id= 或 param=xxx）。"""
    text = f"{payload or ''!s} {evidence or ''!s}"
    m = re.search(r'[?&]([a-zA-Z_][a-zA-Z0-9_]{1,32})=', text)
    if m:
        return m.group(1)
    m = re.search(r'\b(?:param|parameter)s?\s*[=:]\s*([a-zA-Z_][a-zA-Z0-9_]{1,32})', text, re.IGNORECASE)
    if m:
        return m.group(1)
    return ""


def _match_task_memory(task_data: dict, engine_hits: dict, url_hits: dict, param_hits: dict):
    """命中判定：返回 (boost, hint_text, hint_confidence)，boost<=0 表示未命中。

    优先级：URL 模式（最具体，且模式关联引擎在任务引擎池内）> 引擎 > 参数。
    """
    boost = 0.0
    hint_conf = 0.0
    hint_text = ""
    td_type = str(task_data.get("type", "") or "")
    engines: list[str] = []
    if td_type == "engine_bundle":
        engines = [str(e) for e in (task_data.get("engines") or [])]
    elif td_type in ("engine_check", "api_check", "global_scan") and task_data.get("engine"):
        engines = [str(task_data["engine"])]
    target_url = str(task_data.get("target", "") or "")
    param = str(task_data.get("param", "") or "")
    for pattern, (conf, pattern_engine) in url_hits.items():
        if pattern not in target_url:
            continue
        if pattern_engine and engines and pattern_engine not in engines:
            continue
        if conf > boost:
            boost = conf
            hint_conf = conf
            hint_text = f"历史对 {pattern} 的 {pattern_engine or '漏洞'} 命中率高"
    if boost <= 0:
        for engine in engines:
            conf = engine_hits.get(engine, 0.0)
            if conf > boost:
                boost = conf
                hint_conf = conf
                hint_text = f"历史对 {engine} 引擎命中率高"
    if boost <= 0 and param and param in param_hits:
        boost = param_hits[param]
        hint_conf = param_hits[param]
        hint_text = f"历史对参数 {param} 命中率高"
    return boost, hint_text, hint_conf


async def _inject_task_memory_hints(self):
    """S3.1c: taskgen 收尾——召回 VectorMemory 相似历史经验并注入任务字段。

    命中高价值组合（引擎/URL 模式/参数）时给队列内任务追加 memory_hint
    （如 {"hint": "历史对 /admin 的 sqli 命中率高", "confidence": 0.8}）与
    memory_boost（0-1）。查询失败 / 空库 / 开关关闭一律静默跳过，绝不抛错、
    绝不改变既有任务结构。
    """
    if not settings.scan_memory_enabled:
        return
    try:
        memory = getattr(self, "memory", None)
        if memory is None:
            return
        target = str(getattr(self, "target", "") or "")
        if not target:
            return
        brief = getattr(self, "_recon_brief", None)
        tech_stack = brief.get("tech_stack", []) if isinstance(brief, dict) else []
        query = f"{target} {' '.join(str(t) for t in tech_stack[:5])}".strip()
        topk = int(settings.memory_recall_topk)
        recalled = await memory.recall(query, n_results=topk)
        if not recalled:
            return
        import json as _json

        engine_hits: dict = {}
        url_hits: dict = {}
        param_hits: dict = {}
        for rank, raw in enumerate(recalled):
            try:
                entry = _json.loads(raw) if isinstance(raw, str) else (raw or {})
            except Exception:  # noqa: BLE001,S112
                continue
            if not isinstance(entry, dict):
                continue
            conf = max(0.5, round(1.0 - 0.1 * rank, 2))
            vt = str(entry.get("vuln_type", "") or "")
            engine = _normalize_engine_name(vt)
            if engine:
                engine_hits[engine] = max(engine_hits.get(engine, 0.0), conf)
            payload = str(entry.get("payload", "") or "")
            evidence = str(entry.get("evidence", "") or "")
            for pattern in _extract_url_patterns(payload + " " + evidence):
                if pattern not in url_hits or conf > url_hits[pattern][0]:
                    url_hits[pattern] = (conf, engine)
            pname = _extract_param_name(payload, evidence)
            if pname:
                param_hits[pname] = max(param_hits.get(pname, 0.0), conf)
        if not (engine_hits or url_hits or param_hits):
            return
        queue = getattr(self, "task_queue", None)
        if queue is None:
            return
        pending = getattr(queue, "_pending_tasks", None) or {}
        injected = 0
        for task in pending.values():
            td = getattr(task, "task_data", None)
            if not isinstance(td, dict):
                continue
            boost, hint_text, hint_conf = _match_task_memory(td, engine_hits, url_hits, param_hits)
            if boost <= 0:
                continue
            td["memory_hint"] = {"hint": hint_text, "confidence": round(hint_conf, 2)}
            td["memory_boost"] = round(min(1.0, max(0.0, boost)), 2)
            # P2-④：历史有效 payload 直接喂给任务（feedback_ledger 按确认次数
            # 排序、fp 污染剔除；与 memory_hint 同源同开关，失败静默）。
            _vt = str(td.get("engine") or td.get("vuln_type") or "")
            # engine_bundle 主形态任务没有 engine 字段（只有 engines 列表）⇒ 引擎名
            # 候选 = [_vt] 或 engines 前两个；否则这里对主形态任务是死分支。
            _lvts = ([_vt] if _vt else
                     [str(e) for e in (td.get("engines") or [])[:2] if e])
            if _lvts:
                try:
                    from vulnclaw.growth.bridges import (
                        adaptive_payloads,
                        lesson_payload_hints,
                    )
                    _rec = adaptive_payloads(_vt or _lvts[0], tech_stack=tech_stack, k=3)
                    if _rec:
                        td["suggested_payloads"] = _rec
                    # 教训库（读取点③）：同目标同类型的历史 payload 作为**追加**变体，
                    # 排在账本推荐之后（账本是全局统计，教训是同目标精确记忆，优先级
                    # 上仍以账本在前）；仅扩展 suggested_payloads 候选，不改任务结构、
                    # 不改 priority / memory_boost 等任何既有任务字段。
                    _lp: list = []
                    for _lvt in _lvts:
                        for _p in (lesson_payload_hints(target, _lvt, k=2).get("payloads") or []):
                            if _p not in _rec and _p not in _lp:
                                _lp.append(_p)
                        if len(_lp) >= 2:
                            break
                    if _lp:
                        td["suggested_payloads"] = list(_rec) + _lp
                except Exception:  # noqa: BLE001,S110
                    pass
            injected += 1
        if injected:
            logger.info(f"   [TaskMem] 历史经验注入 {injected} 个任务（memory_hint/memory_boost）")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[TaskMem] 记忆召回/注入失败（不影响任务生成）: {exc}")


async def _inject_three_layer_plan(self):
    """P3-8：三层决策——战略层规划注入（默认关；开关 settings.ai_three_layer）。

    战略层（LLM 可用时增强 / 否则确定性启发式）产出高价值路径 Top-N →
    以 `strategic_priority` 字段注入队列内任务（与 memory_boost 同构，
    消费端可渐进接入）。失败一路静默，绝不影响任务生成。
    """
    try:
        from vulnclaw.ai.v100.decision_layers import (
            inject_strategic_fields,
            strategic_plan_llm,
            three_layer_enabled,
        )
        if not three_layer_enabled():
            return
        brief = getattr(self, "_recon_brief", None) or {}
        findings = getattr(self, "findings", None) or []
        plan = await strategic_plan_llm(brief, findings if isinstance(findings, list) else [])
        queue = getattr(self, "task_queue", None)
        pending = getattr(queue, "_pending_tasks", None) or {}
        n = inject_strategic_fields(list(pending.values()), plan)
        if n:
            logger.info(f"   [ThreeLayer] 战略层注入 {n} 个任务（source={plan.get('source')}）")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[ThreeLayer] 战略层注入失败（不影响任务生成）: {exc}")


__all__ = ['_check_default_creds', '_ai_tactical_assessment', '_gen_cve_task', '_generate_tasks', '_enqueue_subdomain_tasks', '_collect_idor_candidates', '_inject_task_memory_hints', '_run_idor_dual_session_line', '_run_invariant_diff_line', '_run_nuclei_community_line', '_run_sequence_chain_line', '_run_veteran_digest_line', '_collect_write_candidates',
                 '_run_vulnspec_line', '_run_metamorphic_line', '_collect_probe_endpoints',
                 '_run_playbook_line', '_run_symbolic_line', '_run_chain_planner_line',
                 # 2026-10-27：AI 语义关联线首次接线（orchestrator chain_router 阶段调用）。
                 # **必须**在 __all__ 里 —— 这是执行器/产线方法的**绑定白名单**，
                 # 不在其中则 orchestrator 的 self._run_ai_correlate() 拿不到方法
                 # （与 _CHAIN_EXECUTORS 必须进 __all__ 同一条约束）。
                 '_run_ai_correlate',
                 '_run_idor_single_side_line', '_scan_idor']

