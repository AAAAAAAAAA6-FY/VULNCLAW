# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

# core/gt_reconcile.py
"""GT 覆盖对账守卫（2026-12-09）：端点级「该测的测了没有」机器判定。

背景（R32 复盘）：测试全绿但实扫漏检 9 个 GT 端点 —— coverage.json 只有
引擎×资产（裸基址）账，回答不了「已知注入端点上注入引擎到底跑没跑」。
本模块以目标自描述真值（/__lab_gt__，scripts/local_lab.py 提供）为锚：

1. fetch_gt_manifest_async(base_url)：拉目标真值清单（宽容：路由不存在/超时
   → None，绝不抛——对账是增强证据，不是扫描前置条件）。
2. gt_has_endpoints(manifest)：真值是否存在端点（供 A3.2 豁免判定）。
3. reconcile(manifest, coverage_rows, findings)：端点×引擎对账表 +
   reached/discovered/confirmed 三态。落盘跟随报告层；本模块无 IO 副作用。
"""
import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from vulnclaw.core.logger import logger

try:
    from vulnclaw.core.utils import get_shared_session  # noqa: F401 - tests patch this symbol
except Exception:  # noqa: BLE001 - 循环导入保护：运行时兜底在函数内完成
    get_shared_session = None  # type: ignore[assignment]

GT_ROUTE = "/__lab_gt__"
GT_FETCH_TIMEOUT = 8.0

# GT expect 关键词 → 判定所需引擎名集合（对账矩阵；与 GT 签名族对齐）。
# 顺序即优先级：先长词后短词（如 "struts" 先于 "s" 类误配）。
_EXPECT_TOKEN_TO_ENGINES = [
    ("xss-filter", {"xss", "dom_xss", "deep_chimera"}),
    ("dom-xss", {"dom_xss", "deep_chimera", "dom_clobbering"}),
    ("存储xss", {"xss", "dom_xss", "deep_chimera"}),
    ("xss", {"xss", "dom_xss", "deep_chimera"}),
    ("sqli", {"sqli"}),
    ("sql注入", {"sqli"}),
    ("sql 转储", {"backup_file_leak"}),
    ("ssti", {"ssti"}),
    ("模板注入", {"ssti"}),
    ("ssrf", {"ssrf"}),
    ("xxe", {"xxe"}),
    ("实体注入", {"xxe"}),
    ("cmdi", {"cmdi"}),
    ("命令注入", {"cmdi"}),
    ("反序列化", {"deserialization", "dotnet_deserialization",
                "php_deserialization", "pickle_deserialization"}),
    ("deserialization", {"deserialization", "dotnet_deserialization",
                         "php_deserialization", "pickle_deserialization"}),
    (".net", {"dotnet_deserialization"}),
    ("pickle", {"pickle_deserialization"}),
    ("php对象注入", {"php_deserialization"}),
    ("nosql", {"nosql"}),
    ("ldap", {"ldap"}),
    ("open redirect", {"open_redirect"}),
    ("开放重定向", {"open_redirect"}),
    ("redirect", {"open_redirect"}),
    ("cors", {"cors"}),
    ("越权", {"idor", "authz_idor", "business_logic", "business_probe"}),
    ("idor", {"idor", "authz_idor", "business_logic", "business_probe"}),
    ("fastjson", {"fastjson_jndi", "deserialization"}),
    ("jndi", {"log4shell", "fastjson_jndi"}),
    ("log4j", {"log4shell"}),
    ("struts2", {"struts2_ognl", "product_cve"}),
    ("struts", {"struts2_ognl", "product_cve"}),
    ("ognl", {"struts2_ognl", "product_cve"}),
    ("shiro", {"shiro_rememberme", "product_cve"}),
    ("rememberme", {"shiro_rememberme", "product_cve"}),
    ("graphql", {"graphql"}),
    ("crlf", {"crlf"}),
    ("依赖审计", {"dependency_manifest", "sca"}),
    ("组件", {"dependency_manifest", "sca", "backend_component_cve", "js_library_cve"}),
    ("cve", {"dependency_manifest", "sca", "backend_component_cve", "js_library_cve"}),
    ("信息泄露", {"info_leak", "sensitive_info"}),
    ("密钥泄露", {"secret_leak", "sensitive_info", "info_leak", "auth_enumeration"}),
    ("源码泄露", {"source_leak", "git_leak"}),
    ("git", {"source_leak", "git_leak", "source_code_leak", "info_leak"}),
    ("备份", {"backup_file_leak"}),
    ("phpinfo", {"phpinfo", "backup_file_leak", "source_code_leak", "info_leak"}),
    ("环境变量", {"env_leak", "sensitive_info", "info_leak", "backup_file_leak"}),
    (".env", {"env_leak", "sensitive_info", "info_leak", "backup_file_leak"}),
    ("未授权", {"unauthorized_access", "actuator", "info_leak", "spring_actuator", "exposure_fingerprint"}),
    ("actuator", {"actuator", "unauthorized_access", "spring_actuator", "exposure_fingerprint"}),
    ("lfi", {"lfi"}),
    ("xpath", {"xpath_injection"}),
    ("el表达式", {"el_injection"}),
    ("rfi", {"rfi", "lfi"}),
    ("业务逻辑", {"business_logic", "business_probe"}),
    ("二次注入", {"sqli", "business_logic"}),
    ("domxss", {"dom_xss", "deep_chimera"}),
    ("llm", {"llm_security", "prompt_injection", "llm_injection", "llm_agent_injection"}),
    ("schemafuzz", {"schema_fuzz", "api_security", "business_probe"}),
    ("schema-fuzz", {"schema_fuzz", "api_security", "business_probe"}),
    ("schema fuzz", {"schema_fuzz", "api_security", "business_probe"}),
    ("swagger", {"api_security", "openapi_leak", "info_leak", "exposure_fingerprint"}),
    ("openapi", {"api_security", "openapi_leak", "info_leak", "exposure_fingerprint"}),
    ("prometheus", {"actuator", "info_leak", "exposure_fingerprint"}),
    ("监控指标", {"actuator", "info_leak", "exposure_fingerprint"}),
    ("trace", {"http_method_abuse", "xst"}),
    ("xst", {"http_method_abuse", "xst"}),
    ("verb", {"http_method_abuse"}),
    ("csrf", {"csrf"}),
    ("dom_clobbering", {"dom_clobbering"}),
]


def _norm_path(ep_key: str) -> str:
    """GT 键 → 纯路径（去 query 与尾部括号注解，供与 coverage asset 前缀比对）。"""
    s = str(ep_key or "").split("?")[0].strip().lower()
    s = re.sub(r"\s*\(.*\)$", "", s).strip()
    return s


def gt_has_endpoints(manifest: Optional[Dict[str, Any]]) -> bool:
    """真值清单是否携带端点集（A3.2 豁免判定：有真值 ⇒ 本轮全量，不跳过）。"""
    if not isinstance(manifest, dict):
        return False
    eps = manifest.get("endpoints")
    return isinstance(eps, dict) and len(eps) > 0


async def fetch_gt_manifest_async(base_url: str) -> Optional[Dict[str, Any]]:
    """异步相位拉取真值清单（编排主流程在事件环内，走这里）。

    失败语义：路由不存在 / 超时 / 解析失败 → None（对账降级 no-op，
    绝不构成扫描失败——对账是增强证据，不是前置条件）。
    """
    base = str(base_url or "").strip().rstrip("/")
    if not base:
        return None
    url = base + GT_ROUTE
    try:
        # 局部别名绕开 UnboundLocalError：函数内 import 会把名字变局部变量，
        # 直接 `if get_shared_session is None` 会读到未赋值局部名（实测踩坑）。
        _gss = get_shared_session
        if _gss is None:
            from vulnclaw.core.utils import get_shared_session as _gss
        session = await _gss(target=base)
        async with session.get(url) as resp:
            if resp.status != 200:
                return None
            text = await resp.text()
        return json.loads(text)
    except Exception as _e:  # noqa: BLE001 - 对账证据获取失败不构成扫描失败
        logger.debug(f"GT manifest 拉取跳过: {_e}")
        return None


def _engines_for(expect_tokens: List[str]) -> set:
    """GT expect 关键词 → 引擎名集合（长词优先，避免 'el' 命中 'model' 类误配）。"""
    out: set = set()
    for tok in expect_tokens:
        low = str(tok).lower()
        for key, engines in _EXPECT_TOKEN_TO_ENGINES:
            if key in low:
                out |= engines
    return out


def reconcile(
    manifest: Dict[str, Any],
    coverage_rows: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """端点×引擎 对账（纯函数，无 IO 副作用）。

    返回::

        {
          "target": ..., "endpoints": [
             {"path", "expect", "engines", "ran", "reached",
              "discovered", "confirmed"}, ...
          ],
          "summary": {"gt_endpoints", "reached", "discovered",
                      "confirmed", "missed", "blocked_events"},
        }
    """
    eps = (manifest or {}).get("endpoints") or {}
    # 覆盖账本：asset 路径 → {engine: status}（ran 覆盖低优先态）
    cov: Dict[str, Dict[str, str]] = {}
    for row in coverage_rows or []:
        if not isinstance(row, dict):
            continue
        asset = str(row.get("asset") or "")
        try:
            path = urlparse(asset).path.lower() if "://" in asset else asset.lower()
        except Exception:  # noqa: BLE001 - 非标准 asset URL 解析失败时回退原文小写，对账继续
            path = asset.lower()
        # 施工⑫：资产尾注剥除 —— finding 级 asset 带 ' (登录态越权)' 类标注
        # （executor 记账原样拼接），urlparse 不会剥掉它 ⇒ 精确匹配永远失败。
        # 与 _norm_path 的 GT 键尾注剥除同构。
        path = re.sub(r"\s*\(.*\)$", "", path).strip()
        if not path:
            continue
        m = cov.setdefault(path, {})
        eng = str(row.get("engine") or "")
        st = str(row.get("status") or "")
        if not eng:
            continue
        if st == "ran" or eng not in m:
            m[eng] = st

    # 发现事实：finding URL 路径 → 已确认
    hit_paths: set = set()
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        u = str(f.get("url") or f.get("target") or "")
        if not u:
            continue
        try:
            hit_paths.add(urlparse(u).path.lower())
        except Exception:  # noqa: BLE001 - 脏 URL 解析失败跳过该条，不阻断 GT 对账
            pass

    rows_out: List[Dict[str, Any]] = []
    missed: List[str] = []
    blocked_n = 0
    reached_n = 0
    confirmed_n = 0
    for ep_key, meta in eps.items():
        if not isinstance(meta, dict):
            continue
        path = _norm_path(ep_key)
        if not path:
            continue
        expect = [str(t) for t in (meta.get("expect") or [])]
        need = _engines_for(expect)
        ran: set = set()
        blocked_here: set = set()
        discovered = False
        for cpath, engmap in cov.items():
            # 精确匹配或子路径：/xss-filter 不得误归属到 /xss（纯 startswith 会串账）。
            # 施工⑥b：.min.js 归一——靶场 GT 写 .min.js，引擎侧资产归一为非 min
            # 名（js_library_cve 实测 jquery-1.7.1.min.js → jquery-1.7.1.js），
            # 双向剥 .min 后缀再比对一次。
            _p_alt = path.replace(".min.js", ".js")
            if (cpath == path or cpath.startswith(path + "/") or cpath.startswith(path + "?")
                    or cpath == _p_alt or cpath.startswith(_p_alt + "/")):
                discovered = True
                for eng, st in engmap.items():
                    if st == "ran":
                        ran.add(eng)
                    elif st in ("blocked", "failed", "skipped"):
                        blocked_here.add(eng)
        ran_hit = (ran & need) if need else ran
        # 空 expect（安全对照端点）：discovered 即视为 reached（无特定引擎要求）。
        reached = discovered and (bool(ran_hit) or not need)
        # 施工⑪：动态 GT 键兜底 —— /api/schema-fuzz-target、/api/order/alice-101
        # 这类键尾段是靶场随机生成的业务 ID，静态资产对不上。回退策略：按
        # 「父路径 + 该路径任一引擎 ran」判 reached（查父路径 /api、/api/order）。
        if not reached and not discovered:
            _parent = path.rsplit("/", 1)[0]
            if _parent and _parent != path:
                _parent_hit = False
                _parent_ran = set()
                for _cp2, _em2 in cov.items():
                    if _cp2.startswith(_parent + "/") or _cp2 == _parent:
                        _parent_hit = True
                        _parent_ran |= {e for e, st2 in _em2.items() if st2 == "ran"}
                if _parent_hit:
                    discovered = True
                    ran_hit = (ran | _parent_ran & need) if need else (_parent_ran | ran)
                    reached = discovered and (bool(ran_hit) or not need)
        if reached:
            reached_n += 1
        confirmed = path in hit_paths
        if not confirmed:
            # 施工⑭：读回路径确认 —— 存储链 finding 落在 /guestbook/list 这类
            # 回读路径上，GT 键是写入路径 /guestbook。子路径命中也算 confirmed
            # （发现事实存在于该端点的存储链上）。
            for _hp in hit_paths:
                if _hp == path or _hp.startswith(path + "/"):
                    confirmed = True
                    break
        if confirmed:
            confirmed_n += 1
        if not reached:
            missed.append(path)
        blocked_n += len(blocked_here)
        rows_out.append({
            "path": path, "expect": expect, "engines": sorted(need),
            "ran": sorted(ran_hit),
            "reached": reached, "discovered": discovered,
            "confirmed": confirmed,
        })
    return {
        "target": str((manifest or {}).get("target") or ""),
        "endpoints": rows_out,
        "summary": {
            "gt_endpoints": len(rows_out),
            "reached": reached_n,
            "discovered": sum(1 for r in rows_out if r["discovered"]),
            "confirmed": confirmed_n,
            "missed": missed,
            "blocked_events": blocked_n,
        },
    }


def log_reconcile_warning(result: Dict[str, Any]) -> None:
    """对账摘要进日志：missed 端点终端 WARNING（回归 24h 内必被抓的机制）。"""
    try:
        s = (result or {}).get("summary") or {}
        missed = s.get("missed") or []
        logger.warning(
            "[GT-Reconcile] endpoint coverage %d/%d (confirmed %d); missed: %s",
            int(s.get("reached") or 0), int(s.get("gt_endpoints") or 0),
            int(s.get("confirmed") or 0),
            ", ".join(missed[:12]) + ("..." if len(missed) > 12 else ""),
        )
    except Exception:  # noqa: BLE001 - 对账摘要输出失败不影响对账结果（仅展示）
        pass


__all__ = [
    "GT_ROUTE", "fetch_gt_manifest_async", "gt_has_endpoints",
    "reconcile", "log_reconcile_warning",
]
