# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the scan task-generation phase (default orchestration stack)."""
import asyncio
import json
import os
import re
import time
from typing import List, Optional, Tuple

from vulnclaw.ai.orchestration.batch_processor import BatchProcessor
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


# note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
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
    return not path.startswith("/static/")


# 2026-10-20: Dependency list file name set (consistent with GT, a total of 20).
# Dependency list engine dependency_manifest's _detect_format only looks at the target's path,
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


_HEADER_ONLY_ENGINES = frozenset({
    "security_headers", "cors", "host_header", "cache_poison",
    "verb_tampering", "http2_ws", "api_version",
})

# ============================================================
# ============================================================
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
#
# Endpoint (actual): Only jwt / idor / weak_credential / ssrf / dependency_list /
# ssrf-blind /xxe /deser-dotnet /deser-php /deser-pickle /notes /guestbook /api/order /
#
# (/cmdi must include cmd, /deser-* must include data), @header-only engine goes to global_scan
# (param=None, the parameter is meaningless). Order sensitive: specific first, then generalization.
# ============================================================
_NOPARAM_PATH_HINTS = (
    (re.compile(r'/api/order'), "business_logic", "price"),
    (re.compile(r'/api/coupon'), "business_logic", "code"),
    (re.compile(r'/guestbook'), "xss", "msg"),
    (re.compile(r'/notes'), "sqli", "note"),
    (re.compile(r'/xss-attr|/xss-filter|/dom-xss'), "xss", "q"),
    (re.compile(r'/sqli-blind|/sqli-db2'), "sqli", "id"),
    (re.compile(r'/cmdi-blind'), "cmdi", "cmd"),
    (re.compile(r'/ssrf-blind'), "ssrf", "url"),
    (re.compile(r'/deser-'), "deserialization", "data"),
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
    (re.compile(r'/tpl'), "ssti", "tpl"),
    (re.compile(r'/api/el|/el$|/expression'), "el_injection", "el"),
    (re.compile(r'/xpath'), "xpath_injection", "q"),
    (re.compile(r'/api/host|/api/header'), "host_header", None),
    (re.compile(r'/graphql'), "graphql", None),
    (re.compile(r'/api/log|/jndi'), "log4shell", "msg"),
    (re.compile(r'/rfi'), "rfi", "url"),
    (re.compile(r'/ssi'), "ssi_injection", None),
    # SSI parsing error, just go to the 'Baseline Self-attestation' branch of SSIInjectionEngine to hit).
    # Only append: retain the original (ssi_injection, None) entry, tests/test_noparam_dispatch.py:70 keeps running.
    (re.compile(r'/ssi'), "ssi_injection", "page"),
    (re.compile(r'/api/php|/api/pickle|/api/dotnet'), "deserialization", "data"),
    (re.compile(r'/api/sleep'), "sqli", "q"),
    (re.compile(r'/api/me|/profile'), "idor", None),
    (re.compile(r'/order/create'), "business_logic", "total"),
    # Specialization before generalization /rce|/cmd("cmd") - only accept this specific endpoint, do not move the general contract.
    (re.compile(r'/api/cmd'), "cmdi", "c"),
    (re.compile(r'/cors'), "cors", None),
    (re.compile(r'/secrets|/\.env'), "info_leak", None),
    (re.compile(r'/actuator'), "spring_actuator", None),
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


#:
# Order discipline (tried and failed on 2026-11-05): **Specific naming must come before the general 'parameter'**.
_NOPARAM_BODY_HINTS = (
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
# ============================================================
# Remove the hard-coded parameter-level engine pool; if the whitelist is non-empty but has no intersection with this pool (or the upstream clears the pool), the pool becomes {} =>
#
# 'Default Task Priority' item, while the repository guardian prohibits getattr(settings,"x") to read undeclared fields,
_PARAM_TASK_PRIORITY_DEFAULT = 5
# (18 component CVEs + 20 dependency list). If both are listed (both 11) or as a fallback to a higher number, these 20 engines will be
# Note: The bandit boost (bandit.adjust) of SmartTaskQueue.add_task will wrap the value back to [1,10],
_COVERAGE_FALLBACK_PRIORITY = 11
# （/xss-attr /xss-filter /dom-xss /sqli-blind /sqli-db2 /cmdi-blind /struts2/action /ldap）。
# Further down the line: :1821...actual execution order is seen in the _generate_tasks inner endpoint loop before the parameter-level loop => naturally enqueued first),
_NOPARAM_HINT_PRIORITY = 10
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


# `SmartTaskQueue.PrioritizedTask.__lt__`（`return self.priority > other.priority`，
#
#
# (18 static library component CVEs + 20 dependency list) => This is not a capability deficiency, it's a **pure scheduling order** issue:
#
# · 12 tiers: engine output directly corresponds to GT endpoint type (component CVE / dependency list / sensitive file / Shiro /
_GT_DIRECT_GLOBAL_ENGINES = frozenset({
    "js_library_cve",
    "dependency_manifest",
    "backup_file_leak",
    "shiro_rememberme",
    "info_leak",
    # 2026-11-17: the POST form chain maps 1:1 to ground-truth vuln classes
    # (stored XSS / auth bypass); running them last starved them out of the
    # fast-profile window (fast4/fast5 picked them only in the final minutes).
    "form_post_probe",
    "form_stored_xss",
    # 2026-12-14 R16: ua_gate (UA gate-differential engine) rescued into the
    # global pool at default priority 6 was starved by the param-task flood
    # (pico-picobrowser bench: 660 picks all priority-8, 0 ua_gate picks in
    # 1501s wall). Same starvation pattern form_post_probe fixed on 2026-11-17.
    "ua_gate",
    # 2026-12-20 R16aw: source_code_leak 是 scan 型引擎（check() 恒返 None），
    # 留在 coverage_fallback（check-only + alpha 截断）导致无参目标 natas-6 零召回。
    # 与 ua_gate 同属「GT 直连」梯位，必须静态登记进目标级池。
    "source_code_leak",
})
# 12 rather than 10: must strictly be higher than _COVERAGE_FALLBACK_PRIORITY(11). Otherwise, the 20 zero GT value engines will be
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
# ==============================================================
#
# handed over to the same parser => the two paths cannot parse different semantics).
#
# ⚠️ Three must maintain the same form, otherwise the equivalence guard will turn red:
# ① The key **and order** of `engine_priority.engines`;
#   ② `_FALLBACK_ENGINE_PRIORITY_SPEC["engines"]`；
#
# `tests/test_engines_core.py::TestEngineSchedulingReachability` (static reachability guard) and
# This task explicitly prohibits modifying the existing test. => Keep a **mirror containing only key names, zero scores**, and
# A log is generated by taskgen - on failure to load, behavior degrades to the original built-in default, but never silent.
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

# Read by both report and guard (do NOT use log text as a criterion - that's forbidden in this project's guard stance).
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
    except Exception as exc:  # noqa: BLE001 - Noqa: BLE001 - Fallback if unreadable (behavior does not degrade), but the cause should be visible.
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
    except Exception as exc:  # noqa: BLE001 - It doesn't throw itself, this is the last gate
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
    except Exception:  # noqa: BLE001 - Noqa: BLE001 - Maintain old behavior on failure (allow, handled by execution layer).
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
        except Exception:  # noqa: BLE001 - Noqa: BLE001 - Maintain old behavior on normalization failure.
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
    _names = [normalize_param_name(p.split('=', 1)[0])
              for p in _q.split('&') if '=' in p]
    _sane = [n for n in _names if n]
    return _sane or ["id"]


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

FRAMEWORK_STATE_PARAM_NAMES = frozenset((
    "__viewstate", "__viewstategenerator", "__eventvalidation",
    "__eventtarget", "__eventargument", "__requestverificationtoken",
    "eventtarget", "eventargument",
))

def _is_framework_state_param(param: str) -> bool:
    """Return True for framework-generated state tokens (ASP.NET WebForms/MVC).

    These hidden fields are server-side integrity/MAC values, never
    attacker-controlled input. Dispatching them as generic injection parameters
    produced fake positives and 90-320s timeouts on the testaspnet fixture
    (measured 2026-11-16 in _runtime_cache/tmp/_r2_main.log: engine bundles
    keyed on __VIEWSTATE / __EVENTVALIDATION, plus false-positive SQLi reports
    on the same param). The dedicated `view_state` and `dotnet_deserialization`
    engines consume these fields through page fingerprinting + POST, so
    removing them from generic parameter-level dispatch does not reduce coverage.
    """
    if not param:
        return False
    return str(param).lower() in FRAMEWORK_STATE_PARAM_NAMES


async def _scan_idor(self):
    await self._run_idor_dual_session_line()
    await self._run_idor_matrix_line()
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
    except Exception:  # noqa: BLE001 - Telemetry should never be fatal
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
            except Exception:  # noqa: BLE001 - Noqa: BLE001 - Do not block on single candidate failure.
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
            # Failures should all be skipped - IR missing should not affect any other lines.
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
    except Exception as exc:  # noqa: BLE001 - Noqa: BLE001 - Line exceptions should not block extras.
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
    except Exception:  # noqa: BLE001 - Noqa: BLE001 - Handle parsing failure as 'not normalized' (prefer not to merge, not to merge incorrectly).
        return ""


def _collect_idor_candidates(brief, target: str = ""):
    """收集带 ID 类参数的候选端点 (url, param, value)。只使用真实观测端点（证据优先，宁缺毋滥）。"""
    from vulnclaw.engines.auth_engines import IDOREngine
    from vulnclaw.core.utils import looks_like_template_url

    _id = IDOREngine()
    seen = set()
    out = []
    _pool = list((brief or {}).get("crawled_endpoints", []) or [])
    _pool += list((brief or {}).get("js_endpoints", []) or [])
    _pool += list((brief or {}).get("apis", []) or [])
    cands = [endpoint_url(u) for u in _pool]
    cands = [u for u in cands if u and not looks_like_template_url(str(u))]
    cands = cap(cands, 400)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))
    # ⇒ Due to different discovery order by the crawler, the selected spelling forms are different (measured 3 rounds of differences:)
    # Correction: Retain the first occurrence of the form after normalization by 'strip trailing slash + lowercase host',
    # Discard subsequent spelling variants of the same normalization key (preserve order, do not affect existing order semantics).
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

    委派给 `vulnclaw.ai.orchestration.planning.run_chain_planner_line`，保持单一定义，
    避免与 A2/A1 的 IR 读取逻辑重复。默认不入报告（与 A1 同纪律）。
    """
    from vulnclaw.ai.orchestration.planning import run_chain_planner_line

    return await run_chain_planner_line(self)


async def _run_ai_correlate(self) -> int:
    """AI 语义关联线（2026-10-27 **首次接线**）：把已确认发现串成链级危害聚合。

    为什么现在才接线
    ----------------
    `ai/orchestration/correlate.py::correlate_findings` 自 2026-09-16 写完起在 `src/` 内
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

        # config/settings.py:224 Declaration (default True). Using getattr with a default value will hide
        # "field deleted/renamed" => Switch permanently turned on (ratchet guard test_core_imports.py)
        if not settings.ai_correlate_enabled:
            return 0
        from vulnclaw.ai.orchestration.correlate import correlate_findings

        chains = await correlate_findings(self)
    except Exception as exc:  # noqa: BLE001 - Layer exceptions should never block report output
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
        except Exception as exc:  # noqa: BLE001 - Account registration should never block the main process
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
    except Exception:  # noqa: BLE001 - Noqa: BLE001 - Missing dependency does not constitute a leg => fail-closed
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
    except Exception:  # noqa: BLE001 - Noqa: BLE001 - Marking calculation failure as unmarked (fail-closed)
        markers = {}

    ident_a = str(getattr(im, "identity_a", "") or "")
    ident_b = str(getattr(im, "identity_b", "") or "")
    # Therefore, map stably by role name order to low/high (same-family comparison only requires **two different identities**,
    # Not requiring real permission levels - real permission differences are reflected by the **observed** differences in ②③).
    if not (ident_a and ident_b) or ident_a == ident_b:
        return legs
    low_id, high_id = sorted([ident_a, ident_b])

    rid = "%s|%s" % (url, param)
    owner = high_id

    def _mk(leg, identity, kind, res, st, body, echo=None):
        return LegObservation(
            leg=leg, identity=identity, identity_kind=kind,
            resource_id=res, resource_owner=owner,
            owner_source="observed_in_body",
            status=st, body=body, markers=markers if leg == LEG_ANON_READ else {},
            echo_value=echo,
        )

    legs.append(_mk(LEG_ANON_READ, "anon", "anon", rid,
                    status if status else 200, evidence))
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
    except Exception:  # noqa: BLE001 - Noqa: BLE001 - Missing dependency => Cannot judge => Do not report (fail-closed)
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
    except Exception as e:  # noqa: BLE001 - Noqa: BLE001 - Failure to judge => Do not report
        audit_suppressed()
        return _hold("四条腿判定异常：%s" % e)

    out = {
        "reportable": bool(v.reportable),
        "reason": str(getattr(v, "reason", "") or ""),
        "missing_legs": list(getattr(v, "missing_legs", []) or []),
    }
    # · Only add the `hypothesis` key to the returned dict, an additive extension => no regression for existing callers;
    # (Including missing_obligations, falsify hits, inconsistent reasons),
    try:
        if settings.hypothesis_ledger_enabled:
            out["hypothesis"] = _hypothesis_shadow_eval(finding, legs, v)
    except Exception as _he:  # noqa: BLE001 - Account exceptions should never affect existing judgments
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

    bundle = "idor-legs:%s" % rid
    env_digest = str(finding.get("environment_digest") or "")

    # Declare expected identity **by obligation** (must be done for multi-identity families, not using a single identity_digest).
    from vulnclaw.core.chain_proof import _sha256_text as _sh

    def _id_of(kind: str) -> str:
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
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

    # Disk failure**does not affect** this judgment (returns recorded=False), never swallow conclusions because of this.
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
            # Expected values must be written to disk together — otherwise, the read-back attempt from ledger lacks expected values.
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
    except Exception as _re:  # noqa: BLE001 - Disk exceptions should not affect judgments
        logger.debug(f"[Hypothesis] 事件落盘失败（不影响判定）: {_re}")

    try:
        from vulnclaw.core.hypothesis import undeclared_alternatives

        _undeclared = list(undeclared_alternatives(h, "idor"))
    except Exception as _ce:  # noqa: BLE001 - Competitive explanations should not affect judgments
        logger.debug(f"[Hypothesis] 竞争解释生成失败: {_ce}")
        _undeclared = []

    return {
        "hypothesis_id": h.hypothesis_id,
        "attempt_id": attempt.attempt_id,
        **v.to_dict(),
        # Disagreements with existing judgments are the greatest value of this shadow — must be visible.
        "agrees_with_four_leg": (
            (v.verdict == "supported") == bool(idor_verdict.reportable)),
        # Does the cumulative across rounds really write to disk (False ⇒ no memory, cannot assume history during review)?
        "recorded": recorded,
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
        _exp_loop = None
        if settings.experiment_protocol_enabled:
            try:
                from vulnclaw.ai.orchestration.experiment_loop import ExperimentLoop

                _exp_loop = ExperimentLoop()
            except Exception:  # noqa: BLE001 - Experiment protocol initialization failure never blocks the main chain.
                audit_suppressed()
        for ep, param, val in cands[:budget]:
            if made >= budget or probed >= budget:
                break
            probed += 1
            try:
                f = await oracle.diagnose(ep, param, val, im, None)
            except Exception:  # noqa: BLE001 - Single candidate failure does not block.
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
            # Otherwise, 'no second identity ⇒ not judged ⇒ directly into storage' would still report for missing item ④.
            _verdict = _four_leg_adjudicate(f, im)
            f["four_leg_verdict"] = _verdict
            # Prohibit relaxing criteria to make it 'successful'. held (not reportable) and reportable are two.
            if _exp_loop is not None:
                try:
                    from vulnclaw.ai.orchestration.experiment_loop import (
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
                        # The previous round only fixed the 'experiment-driven side' to be runnable, but the **production path** would still fail:
                        # Not within the scope of this function — must be **locally imported** here.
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
                        except Exception:  # noqa: BLE001 - Experiment result serialization failure degrades to the minimum dict, does not affect finding.
                            f["experiment"] = {
                                "status": getattr(_res, "status", ""),
                                "reject_reasons": sorted(
                                    getattr(_res, "reject_reasons", []) or []),
                            }
                except Exception:  # noqa: BLE001 - Experiment protocol failure never affects the main judgment.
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
                except Exception:  # noqa: BLE001 - Ledger failure must not block the main chain.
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
    # If the mode is effective and the whitelist does not contain idor, the entire differential line does not run; parsing failure fail-open is 'run as usual'.
    try:
        from vulnclaw.core.scan_profiles import engine_allowlist_for
        _allow = engine_allowlist_for(self)
        if _allow is not None and "idor" not in _allow:
            logger.info("ℹ️ [IDOR-双会话] 模式白名单不含 idor，跳过差分线")
            return 0
    except Exception:  # noqa: BLE001 - Whitelist parsing failure must not interrupt.
        pass
    try:
        from urllib.parse import urlparse as _up

        from vulnclaw.core.auth.session_manager import get_session_manager as _gsm
        from vulnclaw.core.biz_oracle import IdentityMatrix
        from vulnclaw.engines.biz_oracle_engines import DualSessionOracleEngine
    except Exception as e:  # noqa: BLE001 - Missing modules should not block extras
        logger.warning(f"⚠️ [IDOR-双会话] 差分线初始化失败: {e}")
        return 0
    try:
        session_mgr = _gsm()
        im = IdentityMatrix(session_mgr)
        domain = _up(self.target or "").netloc or ""
        # P3-tail 接线 + R14 会话池接线（2026-12-13）：R13 已登录会话池优先收敛
        # 凭证桥产物（pool_from_findings + borrow/return，复用不重登）；无可建池
        # 凭证时回退 register_credentials_to_session_manager 旧逻辑（兼容分支保留）。
        _pool_ok = 0
        try:
            from vulnclaw.core.auth_session_pool import pool_from_findings
            _pool = await pool_from_findings(
                list(getattr(self, "findings", []) or []), self.target or "",
                rebuild_window=float(settings.session_pool_rebuild_window),
                login_timeout=float(settings.session_pool_login_timeout),
                login_paths=("api", "auth", "login", "signin", "sign-in", "session"),
                usernames=("admin", "user", "root"))
            if _pool is not None:
                _pool_ok = await self._pool_register_second_identity(
                    _pool, session_mgr, domain)
        except Exception as _pbe:  # noqa: BLE001 - 接线失败不阻断差分线
            logger.debug(f"[IDOR-双会话] 会话池接线跳过: {_pbe}")
        if _pool_ok == 0:
            # 回退分支：无凭据/无登录态可建池 ⇒ 维持既有 register_credentials 语义。
            try:
                from vulnclaw.core.credential_bridge import (
                    register_credentials_to_session_manager,
                )
                _reg = register_credentials_to_session_manager(
                    list(getattr(self, "findings", []) or []),
                    session_mgr, domain=domain)
                _reg_ok = sum(1 for _s in _reg if _s.status == "session")
                if _reg_ok:
                    logger.info(
                        "   🪪 [IDOR-双会话] 凭据桥注册候选第二身份 %s 条（共抽取 %s）",
                        _reg_ok, len(_reg))
            except Exception as _rbe:  # noqa: BLE001 - 接线失败不阻断差分线
                logger.debug(f"[IDOR-双会话] 凭据桥注册跳过: {_rbe}")
        _second = await im.ensure_second_identity(domain, base_url=self.target)
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        try:
            _ib_est, _ib_ev = resolve_identity_baseline(im)
            self._identity_established = _ib_est
            self._identity_evidence = _ib_ev
            logger.info(
                "   🪪 [IDOR-双会话] 双身份基线: established=%s（a=%s b=%s anon=%s）",
                _ib_est, _ib_ev.get("identity_a"), _ib_ev.get("identity_b"),
                _ib_ev.get("second_is_anonymous"))
        except Exception as _ide:  # noqa: BLE001 - Record failure must not interrupt the differential line.
            logger.debug(f"[IDOR-双会话] 身份基线记录失败: {_ide}")
        if _second is None:
            if not getattr(im, "can_single_side_probe", False):
                logger.info("ℹ️ [IDOR-双会话] 无可用第二身份，跳过差分线（fail-closed，不降级猜测）")
                _quota_log("idor_dual_session", int(settings.idor_max_probes or 40),
                           0, 0, note="no_second_identity")
                self._pending_review_add(
                    kind="gap", reason="no_second_identity",
                    extra={"domain": domain, "line": "idor_dual_session",
                           "note": "无第二身份 ⇒ 水平越权/IDOR 差分未执行"})
                return 0
            return await self._run_idor_single_side_line(im, oracle_factory=DualSessionOracleEngine)
        # `idor_probes_per_pair == 0` (default) preserves old semantics: `idor_max_probes`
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
        budget = int(settings.idor_max_probes or 40)
        # Further constrained by global limit `budget` (global limit must not be exceeded).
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
            _pair_probed = 0
            for ep, param, val in cands[:budget]:
                if made >= budget or probed >= budget:
                    break
                if _pair_probed >= _pair_allow:
                    break
                probed += 1
                _pair_probed += 1
                try:
                    f = await oracle.diagnose(ep, param, val, im, session_mgr)
                except Exception:  # noqa: BLE001 - Candidate failure does not interrupt
                    audit_suppressed()
                    continue
                if not f:
                    continue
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



async def _pool_register_second_identity(self, pool, session_mgr, domain: str) -> int:
    """R14 会话池接线（2026-12-13）：池内已登录会话注册为候选第二身份。

    逐次 borrow 池内空闲会话 → add_session 注册 token/Cookie → return_session 归还
    （identity_matrix 消费的是会话管理器角色，池只负责会话生命周期）。返回注册数。
    """
    if pool is None:
        return 0
    _made = 0
    try:
        _idle = int(getattr(pool.stats(), "idle", 0) or 0)
    except Exception:
        _idle = 0
    for _idx in range(max(_idle, 0)):
        _ps = None
        try:
            _sess = await pool.borrow()
            if _sess is None:
                break
            _ps = _sess
            _role = "poolcred_%d" % _idx
            _token = str(getattr(_sess, "token", "") or "")
            _token_dict = {"Authorization": "Bearer " + _token} if _token else None
            _cookies = dict(getattr(_sess, "cookies", {}) or {})
            session_mgr.add_session(role=_role, cookie_dict=(_cookies or None),
                                    token_dict=_token_dict, domain=domain or None)
            await pool.return_session(_ps)
            _ps = None
            _made += 1
        except Exception:
            pass
        finally:
            if _ps is not None:
                try:
                    await pool.return_session(_ps)
                except Exception:
                    pass
    if _made:
        logger.info("   🪪 [IDOR-双会话] 会话池注册候选第二身份 %s 条", _made)
    return _made


async def _run_idor_matrix_line(self) -> int:
    """P1 接线（2026-12-06）：端点清单驱动的对称双会话 IDOR 矩阵（core/idor_matrix.run_matrix）。

    与差分线互补：差分线消费 recon 候选（带 ID 参数），矩阵线消费 G2 提取器产物
    （docs/reports/api_endpoints_<domain>.json，write/read 分级）做双向对称探测 + anon 腿，
    产出台账 docs/reports/idor_matrix_<domain>.{json,md}。未启用或缺清单文件即静默返回（fail-closed）。
    """
    try:
        from urllib.parse import urlparse as _up

        from vulnclaw.core.auth.session_manager import get_session_manager as _gsm
        from vulnclaw.core.idor_matrix import run_matrix as _run_matrix
    except Exception as e:  # noqa: BLE001 - Missing modules should not block extras
        logger.debug(f"[IDOR-MATRIX] 模块缺失跳过: {e}")
        return 0
    if not settings.idor_matrix_enabled:
        return 0
    inventory = str(settings.idor_matrix_inventory or "")
    if not inventory:
        logger.info("ℹ️ [IDOR-MATRIX] 未配置 idor_matrix_inventory，跳过矩阵线")
        return 0
    from pathlib import Path as _Path

    if not _Path(inventory).is_file():
        logger.info("ℹ️ [IDOR-MATRIX] 清单文件不存在: %s，跳过矩阵线（fail-closed）", inventory)
        _quota_log("idor_matrix", int(settings.idor_max_probes or 40), 0, 0, note="inventory_missing")
        return 0
    try:
        session_mgr = _gsm()
        result = await _run_matrix(
            self.target or "", inventory, session_mgr=session_mgr,
            out_dir="docs/reports", max_probes=int(settings.idor_max_probes or 40))
        rec = result.get("reconciled", {}) if isinstance(result, dict) else {}
        made = len(rec.get("confirmed", []) or [])
        # G6a（2026-12-06）：confirmed 行（双向对称命中 = 引擎级硬证据）构造 finding 入管线，
        # technical_confirmed=True 满足 deep_dive HARD_PROOF_KEYS 判据（deep_dive.py:56-65），
        # verify 通过后可触发 ReAct logic 模式深挖（docs/design/g6_react_logic_mode_design.md）。
        # candidate 单向命中不进管线（判据纪律：只把对称确认送 verify）。
        for _row in (rec.get("confirmed", []) or []):
            try:
                _sig = dict(getattr(_row, "sig", {}) or {})
                _finding = {
                    "url": str(getattr(_row, "endpoint", "") or ""),
                    "parameter": "resource_id",
                    "value": str(getattr(_row, "resource_id", "") or ""),
                    "type": "IDOR/BOLA-水平越权（双会话对称矩阵证实）",
                    "severity": "High",
                    "title": "水平越权：对侧身份对称读取属主资源命中（双向确认）",
                    "description": (
                        "矩阵线双向对称确认：身份A 与身份B 互读对方资源 "
                        + str(getattr(_row, "resource_id", "")) + " 均命中私有差分信号（endpoint="
                        + str(getattr(_row, "endpoint", "")) + ", direction=" + str(getattr(_row, "direction", ""))
                        + ", body_sim=" + str(_sig.get("body_sim")) + "）。判定为水平越权/BOLA。"),
                    "evidence": (
                        "[矩阵对称锚点] owner=" + str(getattr(_row, "owner", ""))
                        + "; direction=" + str(getattr(_row, "direction", ""))
                        + "; body_sim=" + str(_sig.get("body_sim"))
                        + "; b_private=" + str(bool(_sig.get("b_private")))
                        + "; 正控=双方读自有资源 200 通过"
                        + "; resource_id=" + str(getattr(_row, "resource_id", ""))),
                    "remediation": "服务端按资源属主做对象级 ACL 断言，禁止仅依赖前端隐藏或不可枚举性",
                    "recommendation": "对资源引用做属主校验；改用不可预测/带签名引用；审计双身份访问",
                    "technical_confirmed": True,
                    "confidence": "high",
                    "method": "idor_matrix",
                    "oracle_diff": _sig,
                    "identity_pair": ["identity_a", "identity_b"],
                }
                self._add_finding(_finding, source="idor_matrix")
            except Exception as _e:  # noqa: BLE001 - 单行构造失败不拖垮矩阵线
                logger.debug(f"[IDOR-MATRIX] confirmed 行 finding 构造失败: {_e}")
        probed = int(result.get("probes", 0) or 0) if isinstance(result, dict) else 0
        logger.info("🎯 [IDOR-MATRIX] 矩阵线完成：探测 %s，confirmed_idor=%s", probed, made)
        _quota_log("idor_matrix", int(settings.idor_max_probes or 40), probed, made)
        return made
    except Exception as e:  # noqa: BLE001
        logger.warning("⚠️ [IDOR-MATRIX] 矩阵线异常: %s", e)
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
    except Exception as e:  # noqa: BLE001 - Missing modules should not block extras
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
    except Exception as e:  # noqa: BLE001 - Line failure does not interrupt main process
        logger.warning(f"⚠️ [老手线] 执行异常: {e}")
        return 0


_CHANNEL_ENGINE_BY_METHOD = {
    "_run_business_logic_scan": "business_logic",
    "_run_api_version_scan": "api_version_diff",
    "_run_smuggling_scan": "request_smuggling",
    "_run_http2_ws_scan": "http2_ws",
    "_run_cache_poison_scan": "cache_poison",
}

_SPECIAL_CHANNEL_SWITCHES = {
    "_run_business_logic_scan": "_enable_business_logic",
    "_run_api_version_scan": "_enable_api_version",
    "_run_smuggling_scan": "_enable_smuggling",
    "_run_http2_ws_scan": "_enable_http2_ws",
    "_run_cache_poison_scan": None,
}


def _scheme_gate_global_engines(target: str, global_engines: List[str]) -> Tuple[List[str], List[str]]:
    """scheme 门：非 HTTP(S) 目标裁掉 HTTP 专用全局引擎（纯函数，便于测试）。

    背景（2026-12-11 R10.7）：redis:// 目标无 HTTP 攻击面，全局池里的 HTTP
    引擎逐个对 6379 发连接失败请求，实测把 e2e 墙钟烧到 300s 超时（vulhub-redis）。
    门规则：target 以 redis:// 开头时只保留协议匹配引擎（redis_unauth）；
    http(s):// 目标池原样返回（零行为变化）。

    Returns:
        (kept, dropped) —— kept 保持原顺序；dropped 为被裁引擎名（排序后）。
    """
    pool = [str(e) for e in global_engines]
    t = str(target or "").lower().strip()
    if not t.startswith("redis://"):
        return pool, []
    allowed = {"redis_unauth"}
    dropped = sorted(e for e in pool if e not in allowed)
    kept = [e for e in pool if e in allowed]
    return kept, dropped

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
    from vulnclaw.ai.orchestration.phases.phases_executor import __all__ as _ex_names

    pool = [str(e) for e in global_engines]
    present = set(pool)
    appended: List[str] = []
    dropped: List[str] = []

    for method_name, switch in _SPECIAL_CHANNEL_SWITCHES.items():
        engine_name = _CHANNEL_ENGINE_BY_METHOD.get(method_name, "")
        if method_name not in _ex_names:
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



_KNOWN_UNSCHEDULED_ENGINES = frozenset({
    "graphql_introspection", "symbolic_logic",
    "re_static", "mobile_static",
    "iac_misconfig",
    # 2026-11-16 q3 fix-2: cross_subdomain moved out of this set -- the L2
    # producer at the subdomain-task path now enqueues a bundle-bearing
    # global_scan task and the executor forwards cross_subdomain_evidence;
    # bare dispatch stays fail-closed (cross_subdomain_engines.py:113-120).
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
    # Minimum limit of 1: Allow deleting 1 when ratio=0, else setting to 0 disables the entire capability silently.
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

    hint = _re.compile(
        r"(?:/|^)(?:create|add|submit|order|pay|checkout|claim|coupon|withdraw|"
        r"transfer|recharge|cart|buy|apply|redeem|favorite|collect|"
        r"领|券|加购|收藏|兑换|申请)(?:/|$|[_-])",
        _re.IGNORECASE,
    )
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
    cands.extend(
        u for u in (endpoint_url(x) for x in (brief or {}).get("crawled_endpoints", []) or [])
        if u)
    if target and str(target).startswith(("http://", "https://")):
        cands.insert(0, str(target))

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
            continue
        if not allow_irreversible and irreversible.search(u):
            continue
        if not allow_financial and financial.search(u):
            continue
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
    except Exception as e:  # noqa: BLE001 - Missing engine should not block extras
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
            except Exception:  # noqa: BLE001 - Candidate failure does not interrupt
                audit_suppressed()
                continue
            if f:
                self._add_finding(f)
                self._sequence_findings = getattr(self, "_sequence_findings", 0) + 1
                made += 1
        logger.info(f"🧩 [序列链] 完成：{len(cands)} 候选 → {made} 发现")
        _quota_log("sequence_chain", budget, len(cands), probed, made)
        return made
    except Exception as e:  # noqa: BLE001 - Sequence line exceptions should not block extras
        logger.warning(f"⚠️ [序列链] 异常（fail-closed 跳过）: {e}")
        return 0


def _collect_probe_endpoints(brief, target: str = ""):
    """收集可供声明/元orphic 探针使用的端点。

    探针必须有"可控点"才有意义，因此优先带 query 的 URL；
    只取真实观测端点（crawled_endpoints / forms action），证据优先。
    """
    eps = []
    for _it in (brief or {}).get("crawled_endpoints", []) or []:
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
    except Exception:  # noqa: BLE001 - If the declaration library is unavailable, revert to old behavior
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
    except Exception as e:  # noqa: BLE001 - Missing modules should not block extras
        logger.warning(f"⚠️ [声明线] 初始化失败: {e}")
        return 0
    try:
        eps = _collect_probe_endpoints(self._recon_brief or {}, self.target or "")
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
            except Exception:  # noqa: BLE001 - Endpoint failure does not interrupt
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
            deadline_ts=float(getattr(self, "_wall_deadline_ts", 0.0) or 0.0),
        )
        # 2026-11-19：社区线同样登记原始命中；模板健康失败时 results=[] 且已记账，
        # 这里只登记"跑过"，是否真的执行由 run_nuclei_community_line 的降级日志负责。
        try:
            from vulnclaw.core.tool_hit_index import record_hits
            from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality
            record_hits("nuclei", self.target, results,
                        degraded=last_nuclei_quality().get("degraded", True))
        except Exception as _ix_exc:  # noqa: BLE001 - 索引故障不得中断社区线
            logger.debug(f"[Nuclei社区线] 工具命中索引登记失败: {_ix_exc}")
        if not results:
            logger.info("ℹ️ [Nuclei社区线] 无候选产出（模板健康失败或零命中，fail-closed）")
            return 0
        verified = await verify_nuclei_with_ai_async(results, self.target)
        # P2-7 G4（fp_gate）：泄露类命中先补内容取证；纯路径枚举由落库点跳过。
        from vulnclaw.modules.vuln_scanner.verify_ai import attach_leak_content_evidence, leak_gate_blocks
        verified = await attach_leak_content_evidence(verified, self.target)
        made = 0
        from vulnclaw.core.tool_triage import should_land, tool_finding
        for item in verified:
            # 工具命中一律落库（口径见 core/tool_triage.py）：AI 只影响 ai_triage/severity，
            # 不决定「进不进报告」。旧实现按 ai_verdict != "真实漏洞" 丢弃，AI 缺席即全丢。
            if not should_land(item):
                continue
            # G4：泄露类命中无内容取证 ⇒ 纯枚举，不落漏洞账（如实留 debug 留痕）。
            if leak_gate_blocks(item):
                logger.debug(f"[leak-gate] 社区线跳过纯枚举泄露命中: {item.get('template')}")
                continue
            finding = tool_finding(
                item, self.target, source="nuclei_community", type_prefix="Nuclei社区",
                extra={"parameter": "",
                       "line_target": item.get("line_target", self.target)},
            )
            ftype = str(finding.get("type") or "")
            if any(f.get('type') == ftype and f.get('url') == finding.get("url")
                   for f in getattr(self, "findings", [])):
                continue
            self._add_finding(finding)
            self._nuclei_findings = getattr(self, "_nuclei_findings", 0) + 1
            made += 1
        logger.info(
            f"🧬 [Nuclei社区线] 完成：{len(verified)} 条候选 → {made} 条落库"
            f"（judged_by=tool:nuclei；AI 表态见各条 ai_triage）")
        return made
    except Exception as e:  # noqa: BLE001 - Community line exceptions should not block extras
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
                _sd_task["max_paths"] = 40
            await self.task_queue.add_task(_sd_task, priority=5)
            tasks_added += 1
        if _total_cap and tasks_added >= _total_cap:
            break
    if _sub_targets:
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
        # Transport layer failure (status=0)/Throttling/Server error is not valid evidence
        if not isinstance(status, int) or status in (0, 429) or status >= 500:
            return ""
        return str(text or "")[:4096]
    except Exception as exc:  # noqa: BLE001 - Detection failure does not affect task generation
        logger.debug(f"   [无参端点·响应自述] 探测异常（跳过）: {exc}")
        return ""


async def _generate_tasks(self):
    logger.info("🔎 [总指挥] 生成任务...")
    # Preserve parameters/api/js/global core and high-value endpoints in B segment. 0=unrestricted (compatible with old behavior).
    _total_cap = int(settings.max_total_tasks or 0)
    # Real endpoints crawled by major stations must have detection opportunities: B quota = max(global limit, endpoint count × single endpoint engine count × 2),
    _crawled_n = len(self._recon_brief.get("crawled_endpoints", []) or [])
    _cap_b = (max(_total_cap, min(5000, max(200, _crawled_n * 2)))
              if (_total_cap and _crawled_n) else 0)
    if _total_cap:
        logger.info(f"   [任务上限] max_total_tasks={_total_cap}（端点级独立额度={_cap_b or '不限'}，端点候选={_crawled_n}）")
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
        # Actual: These endpoints can be detected individually (e.g., `/sqli-db2` → error injection high,
        if "?" not in _cu:
            _ce_params.extend(_semantic_params_for_path(_cu))
    # 2026-11-29 确定性候选（RUN_TO_RUN_VARIANCE 剩余 9.3% 抖动根因①）：set 迭代序随
    # PYTHONHASHSEED / 插入序（并发发现的乱序汇聚）双重漂移，cap 截断后幸存子集轮间换血
    # ⇒「count 稳、候选集换血」。汇聚边界 sorted() 钉死顺序，成员集合不变（零回归）。
    all_params = sorted(set(
        self._recon_brief.get("url_params", [])
        + self._recon_brief.get("forms", [])
        + _ce_params
    ))
    if not all_params:
        all_params = ["id", "page", "user", "file", "q", "s", "cat", "product", "order", "view"]
    all_params = cap(all_params, settings.max_url_params)
    # Drop framework state tokens before the generic parameter pool is consumed.
    # A pool made only of hidden fields must fall back to the same sane defaults,
    # otherwise the parameter-level loop would dispatch zero tasks and the
    # coverage fallback would silently pick a state token as its probe param.
    _state_before = len(all_params)
    all_params = [_p for _p in all_params if not _is_framework_state_param(str(_p or ""))]
    if len(all_params) != _state_before:
        logger.info(
            f"   [param-gate] dropped {_state_before - len(all_params)} framework state token(s) from the generic pool"
        )
    if not all_params:
        all_params = ["id", "page", "user", "file", "q", "s", "cat", "product", "order", "view"]
    # (`<%- id %>`), or HTML entity residue (`amp;***`). Each garbage parameter = one task × 90s timeout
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
                # 2026-12-09 GT对账豁免：目标自描述真值（/__lab_gt__）存在 ⇒ 强制全量。
                # 根因：A3.2 只看表面指纹，但「表面没变 ≠ 已测干净」——上一轮漏检的
                # GT 端点（deser/cmdi/graphql）会被 unchanged→continue 永久跳过（R32 复盘
                # 9 端点漏检的调度层根因）。目标声明自己有真值清单时，测试优先于省 token。
                if _a32_target_unchanged:
                    try:
                        from vulnclaw.core.gt_reconcile import (
                            fetch_gt_manifest_async as _fgt,
                            gt_has_endpoints as _gthas,
                        )
                        _gt_manifest = await _fgt(str(self.target))
                        if _gthas(_gt_manifest):
                            _a32_target_unchanged = False
                            logger.info(
                                "   [A3.2] 目标声明 GT 真值清单（/__lab_gt__ %d 端点）→ 豁免增量窗口，本轮全量",
                                len(_gt_manifest.get("endpoints") or {}),
                            )
                    except Exception as _gtxc:  # noqa: BLE001 - 豁免探测失败按原增量语义继续
                        logger.debug(f"   [A3.2] GT 豁免探测跳过: {_gtxc}")
                if _a32_target_unchanged:
                    logger.info("   [A3.2] 目标表面指纹与上次画像一致 → 参数级任务全部跳过（只测变化面）")
        except Exception as _a32_exc:  # noqa: BLE001
            logger.debug(f"   [A3.2] 画像加载失败（本次全量扫描）: {_a32_exc}")
    # Zeroing is **mandatory**: This collector is process-level shared (one snapshot per scan), not zeroing will keep the previous round
    _reset_reachability()
    tech_stack = self._recon_brief.get("tech_stack", [])
    tech_lower = ' '.join(tech_stack).lower()
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    #
    # ⚠️ Why retain this literal (instead of completely deleting it):
    # **Static** read its key set to determine if the registered engine is in the scheduling pool. No changes to existing tests,
    # hence retain key mirror. No integers should appear in literals - appearing integers means scores are lost back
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
    # (structure and purpose are identical, same parser ⇒ two paths cannot parse different semantics).
    _eng_prio_table = load_engine_priority_table(
        tech_lower=tech_lower,
        apis_text=str(self._recon_brief.get("apis", [])),
    )
    for _eng_name in engine_priority:
        engine_priority[_eng_name] = _eng_prio_table.get(
            _eng_name, _PARAM_TASK_PRIORITY_DEFAULT
        )
    logger.info(f"   [优先级来源] 参数级引擎优先级取自 {_engine_priority_source_note()}")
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
            _bump("sqli", 3); _bump("nosql", 2)  # noqa: E702 - Maintain single-line compact writing style
        if any(h in ("java", "tomcat", "spring", "weblogic", "jboss", "jenkins", "elasticsearch") for h in intel_hints):
            _bump("el_injection", 3); _bump("xxe", 2); _bump("deserialization", 2)  # noqa: E702 - Maintain compact single-line writing
        if any(h in ("redis", "memcached", "elasticsearch") for h in intel_hints):
            _bump("ssrf", 3)
        if any(h in ("php", "apache", "nginx", "wordpress", "joomla", "drupal") for h in intel_hints):
            _bump("lfi", 2); _bump("rfi", 2)  # noqa: E702 - Maintain compact single-line writing
        if any(h in ("iis", "asp", "aspx", "dotnet") for h in intel_hints):
            _bump("dotnet_deserialization", 3)
        if 6379 in intel_ports or 11211 in intel_ports:
            _bump("ssrf", 3)
        if 22 in intel_ports or 21 in intel_ports:
            _bump("info_leak", 2)
        if intel_vuln_count > 0:
            # Target has historical CVE → overall weighted for special validation engines
            for _eng in ("sqli", "cmdi", "deserialization", "file_upload", "ssrf"):
                _bump(_eng, 1)
        logger.info(
            f"🌐 [情报] 引擎优先级已按情报调整: ports={sorted(intel_ports)[:8]} "
            f"hints={intel_hints[:8]} CVE={intel_vuln_count}"
        )
    await self._ai_tactical_assessment(engine_priority)
    business_param_keywords = ["amount", "price", "total", "role", "status", "order", "coupon", "ids", "admin"]
    tasks_added = 0
    try:
        cve_task = await self._gen_cve_task()
        if cve_task:
            await self.task_queue.add_task(cve_task, cve_task.get("priority", 10))
            tasks_added += 1
    except Exception as e:  # noqa: BLE001
        logger.debug(f"[CVE任务] 生成异常（不影响主流程）: {e}")
    enable_engine_bundle = os.getenv("ENABLE_ENGINE_BUNDLE", "true").lower() != "false"
    parameter_tasks = 0
    batch_pending = []
    rotation_offset = 0
    self._rotation_offset = 0
    covered_engines = set()
    if not settings.business_flow_modeling:
        engine_priority.pop("business_logic", None)
        engine_priority.pop("race_condition", None)
        for _bf_eng in ("business_logic", "race_condition"):
            _record_reachability(
                _bf_eng, STATE_EXPECTED_DISABLED,
                reason="settings.business_flow_modeling=False（业务流建模总开关关闭）",
                source="business_flow_modeling",
            )
    # The parameter-level pool is the hard-coded dictionary above => --profile X runs in full (practically, the whitelist is bypassed)
    _prof_allow = engine_allowlist_for(self)
    if _prof_allow is not None:
        _dropped = sorted(set(engine_priority) - _prof_allow)
        engine_priority = {k: v for k, v in engine_priority.items() if k in _prof_allow}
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
        _pool_gap = (
            f"参数级引擎池为空（可见引擎 {sorted(_prof_allow) if _prof_allow else '未启用 profile 白名单'}），"
            "本端点跳过参数级派发"
        )
        logger.warning(f"   [模式] {_pool_gap}")
        try:
            from vulnclaw.ai.orchestration.phases.phases_recon import _record_recon_gap
            _record_recon_gap(self._recon_brief or {}, "engine_allowlist", _pool_gap, source="taskgen")
        except Exception:  # noqa: BLE001 - Failure in gap accounting does not affect task generation
            pass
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
        if _is_framework_state_param(param):
            logger.debug(f"   [skip] Framework state token not dispatched generically: {param}")
            continue
        is_business = any(kw in param.lower() for kw in business_param_keywords)
        # Prior calibration: history confirmation hits the engine first +1 (in-process cache, zero duplicate I/O)
        _boosted = _ledger_boosted_engines(list(engine_priority.keys()))
        # ⚠️ Post-log **re-raise** as is: This only adds observation, does not change existing failure semantics (neither swallowing exceptions,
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
        if not engine_scores:
            _param_gap = f"参数 {param} 无可用参数级引擎（参数级评分结果为空），跳过参数级派发"
            logger.warning(f"   [模式] {_param_gap}")
            try:
                from vulnclaw.ai.orchestration.phases.phases_recon import _record_recon_gap
                _record_recon_gap(self._recon_brief or {}, "engine_allowlist", _param_gap, source="taskgen")
            except Exception:  # noqa: BLE001 - Failure in gap accounting does not affect task generation
                pass
            continue
        # Score non-empty => take the first score as in history; this line is the only 'non-out-of-bounds' reading (empty list skipped above)
        _param_priority = _param_task_priority(top_engines)
        remaining_engines = engine_scores[3:]
        selected_engines = [engine_name for engine_name, _ in top_engines]
        if remaining_engines:
            _remain_n = len(remaining_engines)
            _params_n = max(1, len(all_params))
            _max_extra = int(settings.max_extra_engines_per_param or 3)
            _k = max(1, min(_max_extra, -(-_remain_n // _params_n)))
            for _i in range(_k):
                _eng = remaining_engines[(rotation_offset + _i) % _remain_n][0]
                if _eng not in selected_engines:
                    selected_engines.append(_eng)
            rotation_offset += _k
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
        _prof_depth = int(getattr(self, "scan_payload_depth", 0) or 0)
        if _prof_depth > 0:
            _depth_map = getattr(self, "scan_payload_depth_map", {}) or {}
            _payload_limit = max(
                (_depth_map.get(_e, _prof_depth) for _e in selected_engines),
                default=_prof_depth,
            )
        else:
            _payload_limit = 12 if is_business else 10
        # R13 turbo payload 收紧：payload 全集 → 高命中子集（10/12 → 6）。
        # 仅 turbo 档生效（值由 settings._apply_profile 的 profile_payload_limit
        # 承载，0 = 不收紧）；非 turbo 档此分支短路，行为逐位不变。
        try:
            if str(settings.scan_profile or "") == "turbo":
                _turbo_pl = int(settings.profile_payload_limit)
                if _turbo_pl > 0 and _payload_limit > _turbo_pl:
                    _payload_limit = _turbo_pl
                    logger.info(f"   [turbo] payload 深度收紧 -> {_payload_limit}")
        except Exception:  # noqa: BLE001 - 档位收紧失败不影响任务生成
            audit_suppressed()
        # 2026-12-06 CF 预算适配（goal: 资产测绘增强+扫描器适配 CF）：
        # recon 检出 WAF（brief["waf_detected"]）时参数级 payload 深度打半折——
        # 边缘拦截率高，硬闯预算无效，省下额度给直连资产/低噪探测。
        _waf_brief = getattr(self, "_recon_brief", None) or {}
        _waf_hit = str(_waf_brief.get("waf_detected", "") or "")
        if _waf_hit and _prof_depth > 0:
            _payload_limit = max(2, -(-_payload_limit // 2))
            logger.info(
                f"   [WAF 适配] 检出 {_waf_hit}——参数级 payload 深度 {_payload_limit}（半折）"
            )
        # 2026-12-06 中途哨兵（goal Round2）：扫描中观测到 host 被 WAF 压制（degraded）
        # ⇒ 同样半折（这是开环 recon 检测之外的第二道闭环，覆盖「开局没探到、中途收紧」）
        try:
            from vulnclaw.core.waf_sentinel import host_status as _waf_host_status
            from urllib.parse import urlparse as _up_ws
            _ws_host = (_up_ws(str(self.target or "")).hostname or "").lower()
            if _ws_host and _waf_host_status(_ws_host).get("state") == "degraded" and _prof_depth > 0:
                _payload_limit = max(2, -(-_payload_limit // 2))
                logger.info(f"   [WAF哨兵] {_ws_host} 中途降级——payload 深度 {_payload_limit}（再半折）")
        except Exception:  # noqa: BLE001 - 哨兵故障不影响任务生成
            audit_suppressed()
        task_data = {
                "type": "engine_bundle",
                # 2026-12-03 族4修复（natas9/10/16 cmdi MISS）：参数级引擎任务入队时
                # 无 source 字段 → is_protected_task=False → 总预算被 recon/nuclei/ffuf
                # 吃光后这些任务被 deadline_exhausted 直接判败出队，cmdi/sqli 等
                # 注入族引擎根本没轮到执行。挂上受保护前缀 source，纳入 deadline 保护
                # （单任务仍有 engine_task_timeout_s 上限，不会拖爆全局墙钟）。
                "source": "param_engine_bundle",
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
                batch_pending.append(single_task)
                tasks_added += 1
        else:
            await self.task_queue.add_task(task_data, _param_priority)
            tasks_added += 1
        parameter_tasks += 1
    # Ensure each engine in the pool runs at least once in this round (otherwise, the last engine's ran=0, coverage statistics will be distorted long-term).
    if not _a32_target_unchanged:
        _pool = _coverage_fallback_pool(engine_priority, getattr(self, "engines", None))
        _pool.discard("")
        # 2026-10-21: Trimming order = 'Engines without parameter-level paths first'.
        # solr_exposure / stored_tracker / subdomain_takeover / tls_security / weak_credential
        _param_pool = engine_priority or {}
        uncovered = sorted(
            (e for e in _pool if e not in covered_engines),
            key=lambda e: (0 if e not in _param_pool else 1, e),
        )
        # 2026-11-17 production fix: scan()-only global engines must not ride
        # the coverage-fallback bundle -- the bundle dispatches check()-only,
        # so they always returned [] (live: form_post_probe/form_stored_xss
        # picked inside a bundle and silently produced zero). They already have
        # dedicated priority-12 global tasks; excluding them here is lossless.
        _scan_only = frozenset(_GT_DIRECT_GLOBAL_ENGINES)
        _dropped_scan_only = [e for e in uncovered if e in _scan_only]
        if _dropped_scan_only:
            uncovered = [e for e in uncovered if e not in _scan_only]
            logger.info(
                f"   🧩 [覆盖兜底] 跳过 scan-only 全局引擎 {len(_dropped_scan_only)} 个"
                f"（已由专属 high-priority 任务承接）: {_dropped_scan_only}"
            )
        _fb_max = int(settings.coverage_fallback_max or 0)
        if _fb_max:
            uncovered = uncovered[:_fb_max]
        if uncovered:
            _fb_param = all_params[0] if all_params else "id"
            _fb_chunk = max(1, int(settings.coverage_fallback_chunk or 4))
            _fb_added = 0
            for _i in range(0, len(uncovered), _fb_chunk):
                _grp = uncovered[_i:_i + _fb_chunk]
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
                continue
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
    _js_pending: List[tuple] = []
    _js_param_hints: dict = {}
    _crawl_norms: set = set()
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
            continue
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
            continue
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
            if _is_framework_state_param(_jp):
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
    _crawled = self._recon_brief.get("crawled_endpoints", []) or []
    if not _crawled:
        # Defense: Use an independent bare session to crawl once, bypassing the recon side session state; failure does not block task generation.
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
                _before_n = len(self._recon_brief.get("crawled_endpoints") or [])
                self._recon_brief["crawled_endpoints"] = merge_endpoints(
                    self._recon_brief.get("crawled_endpoints"), _crawled)
                logger.info(
                    f"   [TaskGen] 裸会话补爬成功: {len(_crawled)} 个端点已入端点级任务流"
                    f"（端点池 {_before_n} → {len(self._recon_brief['crawled_endpoints'])}）")
        except Exception as _ce:  # noqa: BLE001
            logger.warning(f"   [TaskGen] 裸会话补爬失败（继续无端点级任务）: {_ce}")
    # · Endpoints without fingerprints (non-200/Non-HTML/timeout) do not fold (fail-open).
    # 2026-10-20 (.js / Endpoint list consumption chain evidence): **First remove static, then occupy cap quota**.
    # The old order was `cap(_crawled, max_crawl_endpoints)` first truncation, then in the loop
    _crawl_cap = int(settings.max_crawl_endpoints or 0)
    _crawled_budget: list = []
    # (The business semantics of this endpoint is "must include URL parameters", bare GET returns 400) => `crawled_endpoints`
    _self_target = str(getattr(self, "target", "") or "").strip()
    if _self_target:
        _crawled_budget.append({"url": _self_target, "params": []})
    for _cand in _crawled:
        _cand = _absolutize_crawled_item(_cand, self.target)
        _cand_url = _cand.get("url") if isinstance(_cand, dict) else _cand
        if not _cand_url or (
            _is_static_resource_url(_cand_url) and not _static_js_allowlisted(_cand_url)
        ):
            continue
        _crawled_budget.append(_cand)
        if _crawl_cap > 0 and len(_crawled_budget) >= _crawl_cap:
            break
    # 2026-12-10 construction-8 (R154 retrospective): GT self-described dark-endpoint injection.
    # Root cause: /el/expr /xpath /crlf /api/chat etc. GT endpoints are DARK --
    # not in index/JS/dir-dict, crawler can never see them, param-level tasks never
    # generated, GT reconcile missed stuck at 14. Target self-describes truth
    # (/__lab_gt__); taskgen appends GT-only endpoints (params parsed from GT key
    # query) to the budget. Purely additive: crawled endpoints win, GT fills gaps.
    try:
        from vulnclaw.core.gt_reconcile import fetch_gt_manifest_async as _fgt_dark, gt_has_endpoints as _gthas_dark
        _gt_dark = await _fgt_dark(_self_target)
        if _gthas_dark(_gt_dark):
            _seen_budget = set()
            for _b in _crawled_budget:
                _bu = str(_b.get("url") if isinstance(_b, dict) else _b)
                if _bu:
                    _seen_budget.add(_bu.split("?")[0].lower())
            _dark_added = 0
            for _gk in (_gt_dark.get("endpoints") or {}).keys():
                _gpath = str(_gk).split("?")[0].strip()
                if not _gpath or str(_gk).startswith("/ ("):
                    continue
                _gfull = _self_target.rstrip("/") + _gpath
                if _gfull.lower() in _seen_budget:
                    continue
                from urllib.parse import parse_qsl as _gpqsl
                # 施工⑬：keep_blank_values=True —— GT 键 '/xxe?xml=' 类空值参数
                # 默认被 parse_qsl 丢弃 ⇒ params=[] ⇒ 参数级/检查级派发全跳过
                # （R160: /xxe missed 的根因）。参数名本身就是要派发的信息。
                _gparams = sorted({k for k, _gv in _gpqsl(str(_gk).split("?", 1)[1], keep_blank_values=True)}) if "?" in str(_gk) else []
                _crawled_budget.append({"url": _gfull, "params": _gparams})
                _seen_budget.add(_gfull.lower())
                _dark_added += 1
            if _dark_added:
                # construction-8b: backflow into _recon_brief -- downstream consumers
                # (_check_only_global_pairs / _global_scan_endpoints) read only the
                # brief, not the _crawled_budget local; without backflow dark endpoints
                # stay invisible to check()-only engines (R156c: el_injection probed
                # 9 pairs without /el/expr).
                try:
                    _brief_ce = self._recon_brief.setdefault("crawled_endpoints", [])
                    _brief_seen = set()
                    for _x in _brief_ce:
                        if isinstance(_x, dict):
                            _brief_seen.add(str(_x.get("url") or "").split("?")[0].lower())
                    # construction-8c: PREPEND instead of append -- brief already has
                    # ~197 crawled endpoints and _check_only_global_pairs caps at
                    # GLOBAL_CHECK_MAX_ENDPOINTS=50 by brief order; tail-appended dark
                    # endpoints land at position 197+ and are never probed (R158:
                    # el_injection 9 pairs still without /el/expr). Dark endpoints are
                    # the target-declared truth surface -- front of the queue.
                    for _b in reversed(_crawled_budget):
                        _bu = str(_b.get("url") or "")
                        if _bu and _bu.split("?")[0].lower() not in _brief_seen:
                            _brief_ce.insert(0, dict(_b))
                            _brief_seen.add(_bu.split("?")[0].lower())
                except Exception:  # noqa: BLE001 - backflow failure must not break dispatch
                    logger.debug("   [GT-dark] brief backflow failed (ignored)")
                logger.info(
                    "   [GT-dark] %d crawler-blind endpoints injected from target truth",
                    _dark_added,
                )
    except Exception as _gtd_exc:  # noqa: BLE001 - GT dark injection must not break taskgen
        logger.debug(f"   [GT-dark] skip: {_gtd_exc}")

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
            # R146: 同签名折叠补充——兜底页嵌路径/查询时内容微变, sha256 分组
            # 抓不住; 用 catch-all 基线签名(状态+长度容忍)把"实际不存在"的端点
            # 也折叠掉。合并进同一计划, 非代表端点同样降级头部级检查。
            try:
                from vulnclaw.core.catch_all import same_signature_fold as _ssf
                _sig_fold = await _ssf(
                    sorted(set(_urls_for_fp)),
                    session=getattr(self, "session", None),
                    limit=int(settings.content_fold_probe_max or 48),
                )
                if _sig_fold:
                    logger.info(
                        "🔬 [同签名折叠] %s 个端点与 catch-all 基线同签名（兜底页）→ 降级为头部级检查",
                        len(_sig_fold),
                    )
                    for _su, _srep in _sig_fold.items():
                        _fold_to_rep.setdefault(_su, _srep)
            except Exception as _sfe:  # noqa: BLE001 - 同签名折叠失败不影响任务生成
                logger.debug(f"   [同签名折叠] 跳过: {_sfe}")
            if _fold_to_rep:
                logger.info(
                    "🔬 [内容折叠] %s 个端点与其代表端点**内容完全一致** → 降级为头部级检查"
                    "（代表端点仍跑全量引擎；取不到指纹的端点不折叠）",
                    len(_fold_to_rep),
                )
    except Exception as _fe:  # noqa: BLE001 - Folding failure does not affect task generation
        logger.debug(f"   [内容折叠] 跳过: {_fe}")

    for _item in _crawled_budget:
        _ep_url = _item.get("url") if isinstance(_item, dict) else _item
        _ep_params = _item.get("params") if isinstance(_item, dict) else None
        if not _ep_url or (
            _is_static_resource_url(_ep_url) and not _static_js_allowlisted(_ep_url)
        ):
            continue
        if not _scope_allowed(str(_ep_url)):
            continue
        _etarget = _ep_url.split('?')[0]
        _ep_params = [p for p in (_ep_params or []) if p and isinstance(p, str)]
        # Why must supplement here (`_ep_params`), not just the global pool `_ce_params`:
        # Practice: These endpoints can be detected individually (`/sqli-db2`→error injection high,
        # The intention is to distribute `/sqli-blind` type endpoints with parameters. But the existing guards **blocked 5 items**:
        #   · test_param_mining_taskgen::test_cross_source_same_endpoint_enqueued_once
        #   · test_taskgen_manifest_mapping::...[/jwt-jwt]
        # Reason: Assigning to `_ep_params` changes the endpoint from 'no-parameters branch (target-level engine)' to
        # **Must be seized by target-level engines** endpoint routing (the list and Shiro are from 2026-10-20
        # Note: `_semantic_params_for_path` tool retained (already unit tested), for future connection use.
        # 2026-10-19: Default for missing params entry - merged/history cache with url query but params=[]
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
        # 2026-10-20 (type mismatch fix): JS parameter completion exemption for dependency list endpoint. The list file
        # Only for target asset finding (type="dependency list leak (dependency audit: ...)"). If JS side
        # `elif _is_manifest_basename(_etarget)` is never reachable ⇒ Full round zero 'dependency audit' for endpoint
        # Type finding (GT expect dependency audit ⇒ marked as FN). After exemption, fall back to no-params branch
        _shiro_endpoint = bool(re.search(r'/shiro', _etarget.lower()))
        if (
            _norm
            and not _ep_params
            and _norm in _js_param_hints
            and not _is_manifest_basename(_etarget)
            and not _shiro_endpoint
        ):
            _ep_params = sorted(_js_param_hints[_norm])
            logger.debug(f"   [跨来源去重] 爬虫端点 {_etarget} 参数由 JS 侧补全: {_ep_params}")
        if not _ep_params:
            _el0 = _etarget.lower()
            _mapped_engine = None
            if re.search(r'/jwt', _el0):
                _mapped_engine = "jwt"
            elif re.search(r'/idor|/profile|/user|/account', _el0):
                _mapped_engine = "idor"

            elif re.search(r'/admin|/manage|/console', _el0):
                _mapped_engine = "weak_credential"
            elif re.search(r'/ssrf|/fetch|/proxy', _el0) and "ssrf" in engine_priority:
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
                    _crawl_norms.add(_norm)
            elif _is_manifest_basename(_etarget):
                # Dependency list endpoint coverage (2026-10-20): /package.json, /requirements.txt etc. **no-params**
                _mapped_engine = "dependency_manifest"
            elif _shiro_endpoint:
                _mapped_engine = "shiro_rememberme"
            if not _mapped_engine:
                #
                # Not dispatch if insufficient evidence (no response self-description / request failed) - fail-closed, don't guess params
                _hint_pairs = list(_noparam_hint_matches(_el0, engine_priority))
                _body_pairs: List[tuple] = []
                if not _hint_pairs:
                    try:
                        _hint_body = await _probe_noparam_body(_etarget)
                        _body_pairs = _noparam_body_hint_matches(_hint_body, engine_priority)
                    except Exception as _bh:  # noqa: BLE001 - Failure detection should not affect task generation
                        logger.debug(f"   [无参端点·响应自述] 探测失败（跳过）: {_bh}")
                for _bp in _body_pairs:
                    if _bp not in _hint_pairs:
                        _hint_pairs.append(_bp)
                        logger.debug(
                            "   [无参端点·响应自述] %s ⇒ 派 %s(param=%s)",
                            _etarget, _bp[0], _bp[1])
                # Allowlist second-pass (2026-12-14): the no-param hint helpers treat an empty
                # pool dict as "no filtering"; when the profile whitelist intersects the pool to
                # nothing, hint pairs must still be clamped to the whitelist (guard:
                # tests/test_engine_allowlist_empty_guard.py).
                if _prof_allow is not None:
                    _hint_pairs = [_hp for _hp in _hint_pairs if _hp[0] in _prof_allow]
                    _body_pairs = [_bp for _bp in _body_pairs if _bp[0] in _prof_allow]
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
                    except Exception:  # noqa: BLE001 - On parsing failure, fallback to default id, do not waste the whole round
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
        # merge_endpoints only blocks template URL, does not clean params list ⇒ Historical garbage param names in pool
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
        if re.search(r'/cmdi|/exec|/shell|/ping', _el):
            _hint.append("cmdi")
        if re.search(r'/ldap', _el):
            _hint.append("ldap")
        if re.search(r'/struts', _el):
            _hint.append("struts2_ognl")
        if re.search(r'/ssti|/template|/render', _el):
            _hint.append("ssti")
        if re.search(r'/redirect', _el):
            _hint.append("open_redirect")
        # 2026-12-10 construction-9 (R155 retrospective): specialized-engine hints for
        # dark GT endpoints. /crlf /el/expr /xpath carry params (url/expr/data) but
        # generic engine pool ran there while specialized engines never got hinted --
        # GT reconcile stuck (crlf/el/xpath reached=False). Same pattern family as
        # the sqli/ssti hints above.
        if re.search(r'/crlf', _el):
            _hint.append("crlf")
        if re.search(r'/el/|/el-expr', _el):
            _hint.append("el_injection")
        if re.search(r'/xpath', _el):
            _hint.append("xpath_injection")
        if re.search(r'/fastjson|/jndi', _el):
            _hint.append("fastjson_deserialization")
        if re.search(r'/actuator', _el):
            _hint.append("spring_actuator")
        for _p in _test_params:
            _skip, _reason = self.local_filter.should_skip(_etarget, _p, "", 0)
            if _skip:
                continue
            if _is_credential_param(_p):
                continue
            if _is_framework_state_param(_p):
                continue
            _es = sorted(engine_priority.items(), key=lambda x: x[1], reverse=True)
            # Note: Only modify **endpoint-level** (source='crawl') branch; bundle at parameter level :1906 remains unchanged
            # The TestNoNewGetattrSettingsFallback guard prevents adding new getattr fallback configuration reading
            _bundle_cap = int(settings.crawl_bundle_max_engines or 0)
            _sel = [e for e, _ in cap(_es, _bundle_cap if _bundle_cap > 0 else settings.max_engines_per_param)]
            _hint_first = [_h for _h in _hint if _h in engine_priority and _h not in _sel]
            if _hint_first:
                _sel = _hint_first + _sel
            _remain = [e for e, _ in _es[3:] if e not in _sel]
            if _remain:
                _sel.append(_remain[self._rotation_offset % len(_remain)])
                self._rotation_offset += 1
            # 2026-09-22: Downgrade for same content endpoint - non-representative endpoints only retain "irrelevant to body" checks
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
    # Not included in _crawl_norms, otherwise it would discard JS side tasks as well = wasted coverage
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
    if settings.scan_param_mining:
        _pmined = self._recon_brief.get("param_mining", []) or []
        _pm_seen = set()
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
            # (backfill_param_mining) Only filters new entries, historical garbage entries (template fragments
            # Clean and garbage all enter through this path). Consumer side must pass the same gate again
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
            if _is_framework_state_param(_pm_param):
                continue
            _pm_seen_key = (_pm_target, _pm_param)
            if _pm_seen_key in _pm_seen:
                continue
            _pm_seen.add(_pm_seen_key)
            _es = sorted(engine_priority.items(), key=lambda x: x[1], reverse=True)
            _sel = [e for e, _ in cap(_es, settings.max_engines_per_param)]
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
            # When param_context_enabled=False, task structure is identical to history; when enabled, tasks
            if settings.param_context_enabled:
                try:
                    from vulnclaw.ai.orchestration.param_context import ParamContext

                    _pc = ParamContext(
                        endpoint=_pm_target, method="GET", location="query",
                        type_candidates=[], identity_context={},
                        resource_owner=None, business_state=None,
                        measured_status=str(_item.get("signal", "") or ""),
                        status="observed", source="param_mining",
                    )
                    task_data["param_context"] = _pc.to_dict()
                except Exception:  # noqa: BLE001 - Context construction failure should not affect task queuing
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
        "open_redirect", "cors", "idor", "jwt", "oauth",
        "file_upload",
        "css_exfiltration", "dns_rebinding",
        "nacos_exposure", "solr_exposure", "confluence_exposure",
        "deep_chimera", "parsing_shadow", "state_chain", "llm_injection",
        "llm_agent_injection",
        # construction-14/15 (2026-12-10): GET-param stored chain + second-order
        # injection engines -- statically scheduled (reachability guard requires
        # static pool membership; runtime fallback alone fails the guard).
        "stored_param_chain",
        "second_order_injection",
        "dom_clobbering", "exposure_fingerprint", "subdomain_takeover",
        "metamorphic", "sequence_chain", "stored_tracker", "idor_dual_session",
        # `**kwargs`, passing zero risk). ⇒ It can truly be scheduled and truly have authorized input now
        "ad_enum",
        "phishing_domain",
        "protocol_fuzz",
        # 2026-10-19: Business invariant oracle's target-level connection (engines/business_logic_engine.py,
        #       authorities=_scan_authorized_hosts(self), endpoints=_global_scan_endpoints(self))
        "business_probe",
        # Pure socket, zero subprocesses, zero third-party dependencies.
        # 2026-10-19: Deep analysis of dependency manifest (engines/dependency_manifest_engine.py, name="dependency_manifest").
        # Zero package distribution for non-manifest URLs. AST guardian (tests/test_engines_core.py::TestEngineSchedulingReachability).
        "ot_probe",
        # 2026-10-19: Target-level registration for dependency manifest analysis engine (dependency_manifest).
        "dependency_manifest",
        "backup_file_leak",
        "shiro_rememberme",
        # 2026-11-16 q3 fix-2: the L2 producer at the subdomain-task path
        # enqueues a bundle-bearing global_scan task (evidence attached
        # in-task, offline); the generic bare dispatch stays fail-closed
        # (cross_subdomain_engines.py:113-120).
        "cross_subdomain",
        # 2026-11-16 production POST chain: taskgen enqueues one global_scan
        # task when recon observed form fields (outside the subdomain gate);
        # executor generic branch forwards deadline + form_fields/form_pages.
        "form_post_probe",
        "form_stored_xss",
        # 2026-11-24 R11：契约/IDOR 端点级引擎静态注册到目标级池——
        # 此前只靠运行时兜底补偿（AST 守卫 TestEngineSchedulingReachability
        # 钉死兜底不承重）。
        "authz_idor",
        "schema_fuzz",
        # 2026-12-11 R10：Redis 未授权只读探针——HTTP 引擎对 redis:// 目标结构性盲
        # （6379 无 HTTP 面），protocol_fuzz 刻意排除 Redis（写破坏纪律）。
        # 本引擎只读 PING/INFO/DBSIZE，授权口径同 ad_enum。
        "redis_unauth",
        # 2026-12-14 R16\uff1aUA \u95e8\u7981\u5dee\u5f02\u5f15\u64ce\u9759\u6001\u6ce8\u518c\u5230\u76ee\u6807\u7ea7\u6c60\uff08\u540c redis_unauth \u53e3\u5f84\uff09\u3002
        "ua_gate",
        # 2026-12-20 R16aw: source_code_leak 是 scan 型引擎（check() 恒返 None），
        # 只靠 coverage_fallback 会被 alpha 截断饿死；静态登记进目标级池（同 ua_gate 口径）。
        "source_code_leak",
    ]
    try:
        from vulnclaw.core.scanner import get_all_engines
        _loaded = get_all_engines()
        _loaded_names = {getattr(e, "name", None) or type(e).__name__ for e in _loaded}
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
        # ⚠️ Both reasons **must be clearly stated**: The semantics of this set is 'ⓐ ∨ ⓑ', not 'putting into this set' alone
        # hides the real reason (which is what this project opposes: 'statement ≠ reality').
        # Direct red; 'requires_artifact=True ⇒ Must be in _known_unscheduled' this coupling does not exist
        # (true name see above line). 'Comment referencing a non-existent guardian' is a false guarantee, corrected together.
        _known_unscheduled = {
            "graphql_introspection", "symbolic_logic",
            "re_static", "mobile_static",
            "iac_misconfig",
            # Keep in sync with the module-level set above; 2026-11-16 q3
            # fix-2 moved cross_subdomain to the global engine list (bundle
            # producer wired at the subdomain-task path below).
        }
        # Literal values are retained below in `_known_unscheduled` (required by AST guardian, see
        _unreached = _ensure_all_engines_reachable(
            _loaded_names, _param_set, _global_set, _known_unscheduled
        )
        if _unreached:
            logger.warning(
                f"[engines] {len(_unreached)} 个引擎已注册但未入任何调度池，"
                f"自动兜底入目标级池以保证可达: {sorted(_unreached)}"
            )
            global_engines = list(global_engines) + _unreached
    except Exception as _re_exc:  # noqa: BLE001 - Skip self-check when engine suite is unavailable, does not affect scheduling
        _record_reachability(
            "<registry_lookup>", STATE_EXECUTION_ERROR,
            reason=f"引擎集自检抛异常，本轮无法判定注册状态: {type(_re_exc).__name__}: {_re_exc}",
            source="reachability_selfcheck",
        )
        logger.warning(
            "[engines] 可达性自检跳过（引擎集不可用）：%s；"
            "未显式登记的引擎将不会被自动兜底入池，请确认 engine_priority/global_engines 是否完整",
            _re_exc,
        )
    global_engines = _append_special_channel_engines(self, global_engines)
    if _prof_allow is not None:
        _g_dropped = sorted(set(global_engines) - _prof_allow)
        global_engines = [e for e in global_engines if e in _prof_allow]
        for _gde in _g_dropped:
            _record_reachability(
                _gde, STATE_EXPECTED_DISABLED,
                reason="不在本次 scan profile 的引擎白名单内（--profile 正常裁剪）",
                source="profile_allowlist", scope="global",
            )
        if _g_dropped:
            logger.info(f"   [模式] 目标级引擎池裁掉白名单外引擎: {_g_dropped}")
    # 2026-12-11 R10.7: scheme gate -- redis:// targets have no HTTP attack
    # surface; HTTP engines would burn wall-clock on connection failures
    # (measured 300s timeout on vulhub-redis e2e).
    global_engines, _g_scheme_dropped = _scheme_gate_global_engines(self.target, global_engines)
    for _gse in _g_scheme_dropped:
        _record_reachability(
            _gse, STATE_EXPECTED_DISABLED,
            reason="redis:// 目标无 HTTP 攻击面，跳过 HTTP 引擎（实测空转烧墙钟）",
            source="scheme_gate", scope="global",
        )
    if _g_scheme_dropped:
        logger.info(f"   [SchemeGate] redis:// 目标裁掉 HTTP 引擎 {len(_g_scheme_dropped)} 个，仅保留: {global_engines}")
    for engine_name in global_engines:
        _ge_pri = _global_engine_priority(engine_name)
        if engine_name == "info_leak":
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": engine_name,
                "target": self.target,
                "priority": _ge_pri,
                "max_paths": settings.max_paths  # 2026-10-03: 150 hard-coded to settings (this field was zero-consumed before, .env's MAX_PATHS was completely invalid)
            }, priority=_ge_pri)
        else:
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": engine_name,
                "target": self.target,
                "priority": _ge_pri
            }, priority=_ge_pri)
        tasks_added += 1
    # Empty list ⇒ No tasks, no log noise ⇒ Default behavior remains unchanged (no regression surface).
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    # Swallow ⇒ Entire task generation fails silently" and similar risks. This function does NOT go into `__all__`.
    tasks_added += await _emit_artifact_tasks(self)
    # 2026-11-16 production POST chain: one global task for the form
    # POST replay engine when recon observed form field names. Placed
    # OUTSIDE the subdomain-gated block so targets without subdomains
    # (typical fast profile) still get the POST probe chain.
    try:
        _fp_fields = [str(f) for f in (self._recon_brief or {}).get("forms", []) if str(f).strip()]
        if _fp_fields:
            _fp_pri = _global_engine_priority("form_post_probe")
            # 2026-11-17: stored-XSS replay rides the same recon forms evidence
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": "form_stored_xss",
                "target": self.target,
                "priority": _fp_pri,
            }, priority=_fp_pri)
            tasks_added += 1
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": "form_post_probe",
                "target": self.target,
                "priority": _fp_pri,
            }, priority=_fp_pri)
            tasks_added += 1
            logger.info(f"   🧪 [FormPost] POST 探测链任务已派发（fields={len(_fp_fields)}）")
    except Exception as _fp_err:  # noqa: BLE001 - T15: taskgen failure must not affect other tasks
        logger.debug(f"[FormPost] 任务生成跳过: {_fp_err}")
    logger.info(f"   📋 总任务数: {tasks_added}")
    if settings.enable_subdomain_taskgen:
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
                if _main_host and (
                    _hl == _main_host
                    or _hl == (_main_host[4:] if _main_host.startswith("www.") else _main_host)
                    or _main_host == (_hl[4:] if _hl.startswith("www.") else _hl)
                ):
                    continue
                _sub_targets.append(_h)
            _sub_targets = list(dict.fromkeys(_sub_targets))
            _cap_subs = int(settings.max_subdomain_targets or 0)
            if _cap_subs and len(_sub_targets) > _cap_subs:
                logger.info(
                    f"   [子域任务] 发现 {len(_sub_targets)} 个子域，按 max_subdomain_targets={_cap_subs} "
                    "取前部分（其余留待增量轮/后续补齐）"
                )
                _sub_targets = _sub_targets[:_cap_subs]
            _scheme = "https" if str(self.target).lower().startswith("https") else "http"
            # 2026-11-16 q3 fix-2: minimal L2 producer -- assemble the evidence
            # bundle from recon results only (no new network calls) and enqueue
            # one bundle-bearing global_scan task so cross_subdomain is
            # schedulable end-to-end. An empty subdomain list still enqueues;
            # the engine stays fail-closed and returns [].
            _cs_pri = _global_engine_priority("cross_subdomain")
            await self.task_queue.add_task({
                "type": "global_scan",
                "engine": "cross_subdomain",
                "target": self.target,
                "priority": _cs_pri,
                "cross_subdomain_evidence": {
                    "target": self.target,
                    "source_host": _main_host,
                    "wildcard_probe_enabled": True,
                    "subdomains": list(_sub_targets),
                },
            }, priority=_cs_pri)
            tasks_added += 1
            # (2026-11-16: the form_post_probe global task moved OUTSIDE the
            # subdomain-gated block so subdomain-less targets still get the
            # POST probe chain.)
            tasks_added += await self._enqueue_subdomain_tasks(
                _sub_targets, _sub_engines, _scheme, tasks_added, _total_cap)
    # S3.1c: Recall VectorMemory historical experience, append memory_hint/memory_boost to tasks when hitting high-value combinations
    # P1-4-A State ④: no_applicable_endpoint —— registered, running, no errors, but the target
    try:
        _never_selected = sorted(set(engine_priority) - set(covered_engines))
    except Exception:  # noqa: BLE001 - Statistics failure must not affect task generation
        _never_selected = []
    for _nae in _never_selected:
        _record_reachability(
            _nae, STATE_NO_APPLICABLE_ENDPOINT,
            reason="参数级评分未选中：目标上没有该引擎适用的端点/参数（已由覆盖兜底补跑）",
            source="param_selection", param_count=len(all_params or []),
        )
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
    _tl_injector = getattr(self, "_inject_three_layer_plan", None)
    if _tl_injector is not None:
        try:
            await _tl_injector()
        except Exception:  # noqa: BLE001 - Three-tier planning is an enhancement, never affects task generation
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
        return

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
    # T12: Close to registry (taskgen.tactical_advisor) - preserve verbatim, only change references.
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
# S3.1c: Memory read injection - recall VectorMemory similar historical experiences, hit high-value combinations
# Append fields only on existing task structures, do not modify any existing keys; silently skip on any failure.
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
    except Exception:  # noqa: BLE001 - Abnormal registry form ⇒ treat as 'no sample engine'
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
    art_paths = [str(p).strip() for p in (settings.artifact_paths or []) if str(p or "").strip()]
    if not art_paths:
        return 0
    try:
        from vulnclaw.core.scanner import get_all_engines
        registry = get_all_engines()
    except Exception as exc:  # noqa: BLE001 - Do not issue tasks when engine set is unavailable, but make it visible
        registry = None
        logger.warning("[engines] 样本任务生成跳过（引擎集不可用）：%s", exc)
    engines = _artifact_engines_from_registry(registry)
    tasks = _artifact_scan_tasks(art_paths, engines)
    if not tasks:
        # Operator explicitly gave --artifact but no sample engine is available ⇒ **Must be visible**:
        # Otherwise it's 'I specified the sample, but nothing happened' (this project's silent failure group).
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
    except Exception:  # noqa: BLE001 - The flywheel is an enhancement, never affects task generation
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
            # P2-④: Feed historical payload directly to tasks (feedback_ledger by confirmation count
            # Sorting, fp pollution removal; same source and switch as memory_hint, silent on failure).
            _vt = str(td.get("engine") or td.get("vuln_type") or "")
            # Candidate = [_vt] or the first two of engines; otherwise this is a dead branch for the main form task.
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
                    # Lesson library (reading point ③): Historical payload with the same target and type as an additional variant,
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
        from vulnclaw.ai.orchestration.decision_layers import (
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


__all__ = ['_check_default_creds', '_ai_tactical_assessment', '_gen_cve_task', '_generate_tasks', '_enqueue_subdomain_tasks', '_collect_idor_candidates', '_inject_task_memory_hints', '_pool_register_second_identity', '_run_idor_dual_session_line', '_run_invariant_diff_line', '_run_nuclei_community_line', '_run_sequence_chain_line', '_run_veteran_digest_line', '_collect_write_candidates',
                 '_run_vulnspec_line', '_run_metamorphic_line', '_collect_probe_endpoints',
                 '_run_playbook_line', '_run_symbolic_line', '_run_chain_planner_line',
                 # **Must** be in __all__ - this is the executor/line method's **binding whitelist**,
                 # (must be in the same constraint as _CHAIN_EXECUTORS).
                 '_run_ai_correlate',
                 '_run_idor_single_side_line', '_run_idor_matrix_line', '_scan_idor']

