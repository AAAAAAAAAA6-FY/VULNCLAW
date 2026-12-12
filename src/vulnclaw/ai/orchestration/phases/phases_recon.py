# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

import asyncio
import json
import os
import re
import time
from urllib.parse import urljoin, urlparse

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.auth.session_manager import get_session_manager
from vulnclaw.core.settings import settings
from vulnclaw.core.target_capacity_probe import get_safe_concurrency
from vulnclaw.core.utils import async_get, cap, limit_response_size, merge_endpoints, normalize_param_name
from vulnclaw.modules.vuln_scanner import run_arjun


def _crawl_registry(orch) -> set:
    """本次目标内「本仓爬虫已真实抓取过」的 URL 登记簿（跨爬虫去重，2026-09-19）。

    存在原因：一条 recon 里有多套爬虫（同源 BFS / 迭代探索器 / 兜底 HTTP / 外部
    katana 等），此前各自维护 `visited`，**同一页面会被不同爬虫重复请求**——
    纯属对目标的额外流量与时间浪费。

    刻意只登记**我们自己抓取过的** URL（同源 BFS / 迭代探索器）：这些页面的参数
    已随 `results` 进入 crawled_endpoints，跳过重复抓取不丢信息。
    **不登记**外部工具（katana/rad/gau…）的输出——它们只产 URL 不产参数，
    若登记会让迭代探索器跳过这些页面、参数提取丢失（得不偿失）。
    按目标存放（挂在 orchestrator 上），多目标扫描互不串味。
    """
    reg = getattr(orch, "_crawled_by_us", None)
    if reg is None:
        reg = set()
        orch._crawled_by_us = reg
    return reg


# 2026-12-06 资产测绘增强（goal: 资产测绘增强+扫描器适配 CF）：
# WAF 预检 + 源站发现前置线。设计（Musk 删减）：不新增引擎（目录发现制会拉 full 注册连锁），
# 编排层轻量函数——a) 主目标响应头 WAF 指纹 -> brief["waf_detected"] b) 子域头 50 个 A 记录解析
# c) CF IP 段判定 d) 非 CF IP -> brief["origin_candidates"]（直连源站候选，供引擎 --resolve 直打）。
# fail-soft：任何异常不影响主侦察流程。
_CF_IP_NETS = (
    "104.16.0.0/13", "172.64.0.0/13", "162.159.0.0/16",
    "188.114.96.0/20", "198.41.128.0/17", "141.101.64.0/18",
)

_WAF_HEADER_FINGERPRINTS = {
    "cloudflare": ("cf-ray", "__cf_bm", "cf-cache-status", "cf_clearance"),
    "aws_waf": ("x-amzn-requestid",),
    "sucuri": ("x-sucuri-id",),
    "imperva": ("x-iinfo",),
    "akamai": ("x-akamai-transformed",),
    "varnish": ("x-varnish",),
}


def _ip_in_nets(ip, nets) -> bool:
    try:
        import ipaddress
        _a = ipaddress.ip_address(ip)
        return any(_a in ipaddress.ip_network(_n) for _n in nets)
    except Exception:  # noqa: BLE001
        return False


async def _waf_origin_discovery(self, brief: dict) -> None:
    """WAF 预检 + 源站发现（2026-12-06 goal）。主目标头指纹 -> 子域 DNS 分类 -> 直连候选。
    产物写 brief：waf_detected / origin_candidates。fail-soft 不影响主流程。
    """
    try:
        # --- a) 主目标 WAF 头指纹（复用 _recon 已缓存响应，不二次请求）---
        _cache = getattr(self, "_normal_response_cache", None)
        _entry = _cache.get(self.target) if isinstance(_cache, dict) else None
        _headers = _entry[2] if isinstance(_entry, tuple) and len(_entry) >= 3 else None
        _waf_name = ""
        if isinstance(_headers, dict):
            _lk = {str(_k).lower(): str(_v) for _k, _v in _headers.items()}
            for _n, _keys in _WAF_HEADER_FINGERPRINTS.items():
                if any(_k in _lk for _k in _keys):
                    _waf_name = _n
                    break
            if not _waf_name and "cloudflare" in str(_lk.get("server", "")).lower():
                _waf_name = "cloudflare"
        if _waf_name:
            brief["waf_detected"] = _waf_name
            logger.info("   [WAF 预检] 检测到 %s——payload 大概率被边缘拦截；预算偏向直连资产/低噪探测", _waf_name)
        else:
            brief["waf_detected"] = ""

        # --- b/c) 子域 DNS 解析 + CF IP 段分类 ---
        _subs = [str(_s) for _s in (brief.get("subdomains") or [])][:50]
        if not _subs:
            return
        import dns.resolver  # 局部导入对齐 recon.py:1228 模式
        _resolver = dns.resolver.Resolver()
        _resolver.timeout = 4
        _resolver.lifetime = 6
        _origin = []
        _cf_count = 0
        for _sub in _subs:
            _host = _sub.strip().split("//")[-1].split("/")[0].split(":")[0]
            if not _host:
                continue
            try:
                _answers = _resolver.resolve(_host, "A")
                _ips = [str(_r) for _r in _answers][:3]
            except Exception:  # noqa: BLE001 - NXDOMAIN/NoAnswer/Timeout 吞
                continue
            if not _ips:
                continue
            if all(_ip_in_nets(_ip, _CF_IP_NETS) for _ip in _ips):
                _cf_count += 1
                continue
            # d) 非 CF IP -> 直连候选（HTTP 快速验证 4s，一次）
            _ok = False
            try:
                _resp = await async_get("https://" + _host, session=None, timeout=4, no_retry=True)
                _ok = bool(_resp and _resp[0] > 0)
            except Exception:  # noqa: BLE001
                _ok = False
            _origin.append({"host": _host, "ips": _ips, "http_alive": _ok})
        brief["origin_candidates"] = cap(_origin, 20)
        _alive_n = sum(1 for _o in _origin if _o.get("http_alive"))
        logger.info("   [源站发现] 子域 %d 个走 CF / %d 个直连候选（HTTP 存活 %d 个）", _cf_count, len(_origin), _alive_n)
    except Exception as _woe:  # noqa: BLE001 - fail-soft：资产增强不中断主侦察
        logger.debug("[WAF 预检/源站发现] 跳过: %s", _woe)

def backfill_param_mining(brief: dict, pool_path: str | None = None) -> None:
    """SP15.2 合流桥接（A 侧）：B 侧 D3.5 挖掘结果从池文件回灌 brief["param_mining"]。

    仅当 enable_param_mining 开启且池文件有候选时回灌；由 recon.brief_param_mining()
    幂等合并（已有条目优先、强信号优先截断）。默认关/无文件/坏行均静默降级。
    """
    if not settings.enable_param_mining:
        return
    try:
        from vulnclaw.modules.recon import brief_param_mining, param_candidates_for_host, param_pool_path
    except Exception:  # noqa: BLE001
        return
    path = pool_path if pool_path is not None else param_pool_path()
    pool = []
    _bad_names = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as _pf:
            for _line in _pf:
                _line = _line.strip()
                if not _line:
                    continue
                try:
                    _it = json.loads(_line)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(_it, dict) and _it.get("url") and _it.get("param"):
                    _clean = normalize_param_name(str(_it.get("param") or ""))
                    if not _clean:
                        _bad_names += 1
                        continue
                    _it["param"] = _clean
                    pool.append(_it)
    except FileNotFoundError:
        return
    except Exception:  # noqa: BLE001
        return
    # Due to actual testing, 900 candidates from '127.0.0.1:8090' residue led to queue overflow + same parameter run 20~68 times.
    if pool:
        pool = param_candidates_for_host(pool, str(brief.get("target") or "") or "")
    if _bad_names:
        logger.info(
            f"   [SP15.2] 参数名卫生闸门已剔除 {_bad_names} 条"
            f"（模板片段/HTML 实体残留/页面文本单词，见 is_sane_param_name）")
    if pool and callable(brief_param_mining):
        brief["param_mining"] = brief_param_mining(brief, pool)


# ---------------------------------------------------------------------------
# 2026-11-18 实扫修：GET 表单的 action 从来没有变成端点
# ---------------------------------------------------------------------------
_FORM_BLOCK_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_FORM_ACTION_RE = re.compile(r"\baction\s*=\s*[\x22\x27]([^\x22\x27]*)[\x22\x27]", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"\bmethod\s*=\s*[\x22\x27]([^\x22\x27]*)[\x22\x27]", re.IGNORECASE)
_FORM_INPUT_TAG_RE = re.compile(r"<input\b([^>]*)>", re.IGNORECASE)
_FORM_NAME_ATTR_RE = re.compile(r"\bname\s*=\s*[\x22\x27]([^\x22\x27]+)[\x22\x27]", re.IGNORECASE)
_FORM_TYPE_ATTR_RE = re.compile(r"\btype\s*=\s*[\x22\x27]([^\x22\x27]+)[\x22\x27]", re.IGNORECASE)
_FORM_NON_PARAM_TYPES = ("submit", "reset", "button", "image", "file")


def _extract_form_specs(text: str, base_url: str) -> list:
    """把每张 <form> 解析成 {action, method, inputs}（纯函数，无 IO，可单测）。

    为什么需要（2026-11-18 真实扫描，demo.testfire.net）：
      首页搜索表单是 method=get action=/search.jsp，而端点池里只有
      「当前页 + 参数」（index.jsp?content=.. 顺带 query），/search.jsp
      一条都没进池。后果：该页的 query 参数从未被任何引擎测过，而
      GET /search.jsp?query=<script>alert(1)</script> 是 curl 复现的真反射型 XSS
      ⇒ 真值漏报。旧实现只把 action 喂给表单 POST 引擎当 form_pages，
      GET 表单的 action 永远停在 form_actions 里、不进端点池。
    """
    out: list = []
    if not text:
        return out
    from urllib.parse import urljoin as _uj

    for _blk in _FORM_BLOCK_RE.finditer(text):
        _attrs, _body = _blk.group(1) or "", _blk.group(2) or ""
        _m = _FORM_ACTION_RE.search(_attrs)
        _a = (_m.group(1) if _m else "").strip()
        if _a.startswith(("javascript:", "#")):
            continue
        _mm = _FORM_METHOD_RE.search(_attrs)
        _method = (_mm.group(1) if _mm else "get").strip().lower() or "get"
        if _method not in ("get", "post"):
            _method = "get"
        try:
            _abs = _uj(base_url, _a) if _a else str(base_url or "")
        except Exception:  # noqa: BLE001 - 解析失败退回当前页，不丢表单
            _abs = str(base_url or "")
        if not _abs.startswith(("http://", "https://")):
            continue
        _inputs = []
        for _tag in _FORM_INPUT_TAG_RE.finditer(_body):
            _tattrs = _tag.group(1) or ""
            _nm = _FORM_NAME_ATTR_RE.search(_tattrs)
            if not _nm:
                continue
            _ty = _FORM_TYPE_ATTR_RE.search(_tattrs)
            _type = (_ty.group(1) if _ty else "text").strip().lower() or "text"
            if _type in _FORM_NON_PARAM_TYPES:
                continue
            _n = _nm.group(1).strip()
            if _n and _n not in _inputs:
                _inputs.append(_n)
        out.append({"action": _abs, "method": _method, "inputs": _inputs})
    return out


def _merge_form_specs(brief: dict, specs: list) -> int:
    """把多页解析出的 form specs 并入 brief（去重）：

      · 全部 action → brief[form_actions]（表单 POST 引擎的 form_pages 用）；
      · **GET** 表单 action + 输入名 → brief[crawled_endpoints]（引擎按参数派任务）。

    返回新增端点数。纯数据搬运，异常静默（并入失败不得影响主流程）。
    """
    if not specs:
        return 0
    try:
        _seen = set()
        for _s in (brief.get("form_specs") or []):
            _seen.add((str(_s.get("action") or ""), tuple(sorted(_s.get("inputs") or []))))
        _fresh = []
        for _s in specs:
            if not isinstance(_s, dict) or not _s.get("action"):
                continue
            _k = (str(_s.get("action")), tuple(sorted(_s.get("inputs") or [])))
            if _k in _seen:
                continue
            _seen.add(_k)
            _fresh.append(_s)
        if not _fresh:
            return 0
        brief["form_specs"] = list(brief.get("form_specs") or []) + _fresh
        brief["form_actions"] = list(dict.fromkeys(
            list(brief.get("form_actions") or []) + [str(_s["action"]) for _s in _fresh]))
        _gets = [_s for _s in _fresh
                 if str(_s.get("method") or "").lower() == "get" and (_s.get("inputs") or [])]
        if not _gets:
            return 0
        _eps = [{"url": str(_s["action"]), "params": list(_s.get("inputs") or [])}
                for _s in _gets]
        _before = len(brief.get("crawled_endpoints") or [])
        brief["crawled_endpoints"] = merge_endpoints(
            brief.get("crawled_endpoints"), _eps)
        return max(0, len(brief["crawled_endpoints"]) - _before)
    except Exception:  # noqa: BLE001 - 并入失败不得影响主流程
        return 0


async def produce_param_mining(brief: dict, session=None) -> None:
    """SP15.2-B 生产侧：对 brief["crawled_endpoints"] 主动挖参（写池 + 入 brief）。

    2026-10-30 事故修复：mine_hidden_params 原挂在 EndpointCollector.collect()
    尾部（recon.py SP14.1-B 钩子），而 V100 并发组2「静态端点收割」有 14s 时间片
    收口纪律，collect 每次都在外部工具步骤（cdncheck/gau/katana/rad）被掐 ⇒ 挖参
    钩子从未执行 ⇒ 池文件恒不存在 ⇒ taskgen 消费侧拿空 brief["param_mining"]
    ⇒ poc_meta_lab(8791) 全漏报（crawled_endpoints 4 个、params 全 []）。
    现在挖参独立成 _recon 主链步骤（同源爬虫端点合并之后、backfill 回灌之前），
    不再依赖 collect 尾部。异常走 T15 容错（warning 不中断主流程）。
    session：aiohttp 会话（None 时挖参函数自建裸会话）。
    """
    if not settings.enable_param_mining:
        logger.info("   🔎 [参数挖掘] 探测侧开关 ENABLE_PARAM_MINING=false，跳过生产侧挖参")
        return
    try:
        from vulnclaw.modules.recon import (
            append_param_candidates,
            brief_param_mining,
            mine_params_for_endpoints,
        )
    except Exception as e:  # noqa: BLE001
        logger.debug(f"参数挖掘导入失败（跳过生产侧挖掘）: {e}")
        return
    eps = brief.get("crawled_endpoints") or []
    urls = []
    _tgt = str(brief.get("target") or "").rstrip("/")
    for _e in eps:
        if isinstance(_e, dict):
            _u = str(_e.get("url") or "")
        elif isinstance(_e, str):
            _u = _e
        else:
            continue
        if _u.startswith("http"):
            urls.append(_u)
        elif _u.startswith("/") and _tgt.startswith("http"):
            urls.append(_tgt + _u)
    if not urls:
        logger.info(
            f"   🔎 [参数挖掘] crawled_endpoints 中无 http 端点（共 {len(eps)} 条），跳过生产侧挖参")
        return
    _pages: dict = {}

    def _on_html(_u, _text):
        _pages[str(_u)] = _text

    # 2026-11-19：`on_html` 是新增回调。若调用方（老 mock / 第三方封装）签名不接受它，
    # 直接传会 TypeError 并被 except 吞成「挖参失败 ⇒ 0 候选」，看起来像功能没用。
    # ⇒ 先探测签名，能收才传；不能收就退回旧调用形态（表单并入自然跳过，不静默报错）。
    _accepts_on_html = True
    try:
        import inspect as _insp
        _sig = _insp.signature(mine_params_for_endpoints)
        _accepts_on_html = (
            "on_html" in _sig.parameters
            or any(_p.kind is _p.VAR_KEYWORD for _p in _sig.parameters.values())
        )
    except Exception:  # noqa: BLE001 - 反射失败按老行为（传回调）处理
        _accepts_on_html = True
    try:
        _kw = {"on_html": _on_html} if _accepts_on_html else {}
        mined = await mine_params_for_endpoints(
            urls, session=session, max_endpoints=10, **_kw)
    except Exception as e:  # noqa: BLE001 - T15
        logger.warning(f"参数挖掘失败（不影响主流程）: {e}")
        return
    if not mined:
        return
    written = 0
    try:
        written = append_param_candidates(mined)
    except Exception as e:  # noqa: BLE001 - T15 (pool write failure does not affect brief merge)
        logger.warning(f"参数候选池写入失败: {e}")
    brief["param_mining"] = brief_param_mining(brief, mined)
    # 2026-11-18：挖参时顺手拿到的每页 HTML 里解析表单 —— GET 表单 action 变端点，
    # 全部 action 变 form_pages（POST 引擎用）。testfire 的 /doLogin 就靠这一步进池。
    try:
        _specs = []
        for _u, _txt in (_pages or {}).items():
            _specs.extend(_extract_form_specs(_txt, _u))
        _added = _merge_form_specs(brief, _specs)
        if _specs:
            logger.info(
                f"   📝 [表单端点] 挖参页面解析出 {len(_specs)} 张表单；"
                f"GET action 新增端点 {_added} 个（端点池 {len(brief.get('crawled_endpoints') or [])}）")
    except Exception as _mf_e:  # noqa: BLE001 - 表单并入失败不得影响主流程
        logger.debug(f"挖参页面表单并入失败（忽略）: {_mf_e}")
    logger.info(
        f"   🔎 [参数挖掘] {len(mined)} 个候选（入池 {written}），"
        f"已并入 brief['param_mining']（共 {len(brief['param_mining'])}）")


def _host_is_ip(target: str) -> bool:
    """判断目标 host 是否为 IP 地址（IP 靶机无需做子域枚举等外部侦察）。"""
    try:
        import ipaddress
        from urllib.parse import urlparse
        netloc = urlparse(target).netloc
        if netloc.startswith('['):
            end = netloc.find(']')
            host = netloc[1:end] if end != -1 else netloc[1:]
        else:
            host = netloc.split(':')[0]
        if not host:
            return False
        ipaddress.ip_address(host)
        return True
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        return False


async def _recon(self):
    logger.info("🔍 [侦察] 收集目标信息...")
    brief = {
        "target": self.target, "domain": urlparse(self.target).netloc,
        "status": 0, "tech_stack": [], "url_params": [], "forms": [], "form_actions": [],
        # 2026-11-18: per-form {action, method, inputs}；GET 表单的 action 也要进端点池
        "form_specs": [],
        "has_auth": False, "apis": [], "subdomains": [],
        "alive_assets": [], "nuclei_results": [], "js_endpoints": [],
        "crawled_endpoints": [], "open_ports": [], "found_dirs": [],
        # As of 2026-10-18 P0: 'Not fully tested' and 'None' must be distinguishable (gaps are recorded as is).
        "recon_gaps": [], "alive_assets_measured": None,
    }
    # As of 2026-09-08: Pre-mounting brief - recon stage timeout (_run_phase_timeboxed cancels coroutine) when,
    self._recon_brief = brief
    try:
        resp = await async_get(self.target, session=self.session, timeout=15)
        status, text, headers = resp
        brief["status"] = status
        brief["tech_stack"] = self._detect_tech(headers, text)
        if '?' in self.target:
            for part in self.target.split('?')[1].split('&'):
                if '=' in part:
                    brief["url_params"].append(part.split('=')[0])
        inputs = re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', text, re.IGNORECASE)
        brief["forms"] = cap(sorted(set(inputs)), settings.max_forms)  # 2026-11-29 确定性去重：截断幸存集不再随 set 迭代序漂移
        # 2026-11-17: form ACTION urls are the actual POST surfaces. Field names
        # alone cannot tell the engines where to post (live: the comment form
        # page was never in the crawled endpoint pool, so the POST chain skipped
        # it and the stored-XSS class was structurally unreachable).
        _actions = []
        for _m in re.finditer(r'<form[^>]+action=["\']([^"\']+)["\']', text, re.IGNORECASE):
            _a = _m.group(1).strip()
            if not _a or _a.startswith(("javascript:", "#")):
                continue
            try:
                from urllib.parse import urljoin as _uj
                _abs = _uj(self.target, _a)
            except Exception:  # noqa: BLE001
                _abs = ""
            if _abs.startswith(("http://", "https://")):
                _actions.append(_abs)
        brief["form_actions"] = cap(list(dict.fromkeys(_actions)), settings.max_forms)
        try:
            brief["form_specs"] = _extract_form_specs(text, self.target)
        except Exception as _fs_e:  # noqa: BLE001 - 表单解析失败不得影响侦察
            logger.debug(f"表单解析失败（忽略）: {_fs_e}")
        api_patterns = [
            r'["\'](/api/[^"\']+)["\']',
            r'["\'](/v[0-9]+/[^"\']+)["\']',
            r'["\'](/graphql[^"\']*)["\']'
        ]
        for pattern in api_patterns:
            matches = re.findall(pattern, text)
            brief["apis"].extend([m for m in matches if len(m) > 2])
        # As of 2026-09-19 contract fix: Originally wrote {"status":…, "text":…, "headers":…} (dict).
        # Additionally, there are more than ten that obtained an 'empty baseline' through `get_normal_text/status` (guarding truth/branch silent close).
        self._cache_normal_response(self.target, (status, text, headers))
        logger.info(f"   🔎 状态码: {status}, 技术栈: {brief['tech_stack']}")
        logger.info(f"   📋 参数: {len(brief['url_params'])} URL, {len(brief['forms'])} 表单")
        logger.info(f"   API endpoints: {len(brief['apis'])}")
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        logger.warning(f"侦察失败: {e}")
    if brief["status"] <= 0:
        # First detection failure (timeout/rejected/agent stuck) → Retry directly once (30s)
        try:
            resp2 = await async_get(self.target, timeout=30, proxy=None, no_retry=True)
            status2, text2, headers2 = resp2
            if status2 > 0:
                brief["status"] = status2
                brief["tech_stack"] = self._detect_tech(headers2, text2)
                # As above: Write the direct retry path as a tuple (contract unified, see comments above)
                self._cache_normal_response(self.target, (status2, text2, headers2))
                logger.info(f"   🔎 直连重试成功 状态码: {status2}, 技术栈: {brief['tech_stack']}")
        except Exception as e2:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
            logger.warning(f"侦察直连重试失败: {e2}")
    # Probing failure or timeout only alerts, does not affect the main process (probed=False → fallback to default value at consumption point).
    self._capacity_probe = None
    if settings.enable_target_probe:
        try:
            from vulnclaw.core.target_capacity_probe import run_capacity_probe
            _cap = await asyncio.wait_for(run_capacity_probe(self.target), timeout=settings.target_probe_timeout_s)
            if _cap and _cap.probed:
                from vulnclaw.core.utils import _global_rate_limit, clamp_qps_to_rps
                try:
                    _applied = clamp_qps_to_rps(_cap.safe_qps)
                    await _global_rate_limit.set_qps(_applied)
                except Exception as _rl_e:  # noqa: BLE001
                    logger.warning(f"🛡️ 应用探测 QPS 失败（沿用当前限流）: {_rl_e}")
                    _applied = _cap.safe_qps
                logger.info(f"🛡️ [容量探测] safe_qps={_cap.safe_qps:.1f}→应用{_applied:.2f}, safe_cc={_cap.safe_concurrency} ({_cap.signal}/{_cap.burst_ok})")
            self._capacity_probe = _cap
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"🛡️ 目标容量探测失败（沿用默认限流）: {e}")

    self._anti_scan_baseline = None
    if settings.enable_anti_scan_baseline:
        try:
            from vulnclaw.core.target_anti_scan_baseline import detect_anti_scan_baseline
            _bs = await asyncio.wait_for(
                detect_anti_scan_baseline(
                    self.target,
                    session=getattr(self, "session", None),
                    concurrency=2,
                    samples=settings.anti_scan_baseline_samples,
                ),
                timeout=int(settings.target_probe_timeout_s or 45),
            )
            if _bs and _bs.probed:
                logger.info(
                    f"🛡️ [反制基线] 目标动态特征峰值 uuid={_bs.sample_max_uuid} "
                    f"len={_bs.sample_max_len} → 阈值 uuid>{_bs.uuid_threshold} "
                    f"len>{_bs.min_text} ({_bs.fingerprint})"
                )
            self._anti_scan_baseline = _bs
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"🛡️ 反检测基线学习失败（沿用全局阈值）: {e}")
    if self._enable_deep_recon:
        await self._deep_recon(brief)
    try:
        arjun_params = await run_arjun(self.target, timeout=30)
        if arjun_params:
            brief["url_params"] = sorted(set(brief.get("url_params") or []) | set(arjun_params))
            logger.info(f"   Arjun found hidden parameters: {len(arjun_params)}")
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.debug(f"Arjun 执行失败: {e}")
    # B: Same-origin link crawler, supplement endpoint coverage (default depth 2/limit 80, same-origin + static filtering + timeout + deduplication).
    try:
        from vulnclaw.modules.recon import crawl_same_origin
        _render = bool(getattr(getattr(self, "_spa_detector", None), "is_spa", False))
        _crawl_session = self.session
        if settings.crawl_authed:
            logger.info("   🔐 认证后爬取: 已启用（使用认证会话爬取）")
        _ws = set()
        logger.info("   🕷️ [同源爬虫] 启动（depth=2, max_urls=80）...")
        _crawled = await crawl_same_origin(
            self.target, session=_crawl_session, max_depth=2, max_urls=80, render=_render,
            crawl_hash_routing=settings.crawl_hash_routing,
            crawl_websocket=settings.crawl_websocket,
            ws_endpoints=_ws,
            crawled_by_us=_crawl_registry(self),
        )
        logger.info(f"   🕷️ [同源爬虫] 返回端点数: {len(_crawled or {})}")
        if not _crawled:
            # Single retry hit instantaneous network window timeout (Timeout after 10s on 2026-11-04 re-scan,
            _retry_waits = (2, 5)
            for _attempt, _wait in enumerate((0,) + _retry_waits, start=1):
                if _wait:
                    logger.warning(
                        f"   🕷️ [同源爬虫] 第 {_attempt} 次尝试前等待 {_wait}s 后重试"
                    )
                    await asyncio.sleep(_wait)
                try:
                    import aiohttp as _aio
                    async with _aio.ClientSession(
                        timeout=_aio.ClientTimeout(total=30)
                    ) as _bare:
                        _crawled = await crawl_same_origin(
                            self.target, session=_bare, max_depth=2, max_urls=80,
                            render=False,
                            crawl_hash_routing=settings.crawl_hash_routing,
                            crawl_websocket=settings.crawl_websocket,
                            ws_endpoints=_ws,
                            crawled_by_us=_crawl_registry(self),
                        )
                    logger.info(
                        f"   🕷️ [同源爬虫] 第 {_attempt} 次裸会话重试返回端点数: "
                        f"{len(_crawled or {})}"
                    )
                    if _crawled:
                        break
                except Exception as _re:  # noqa: BLE001
                    logger.warning(
                        f"   🕷️ [同源爬虫] 第 {_attempt} 次裸会话重试失败: {_re}"
                    )
            if not _crawled:
                logger.warning(
                    "   🕷️ [同源爬虫] 3 次裸会话重试全部失败——放弃重试，"
                    "保留告警链路"
                )
        if _crawled:
            def _rank(u: str) -> int:
                _l = u.lower(); _s = 0  # noqa: E702 - Maintain compact single-line writing style
                if '?' in _l:
                    _s += 3
                if any(k in _l for k in ('/api/', '/admin', '/login', '/console', '/config', '/user', '/account', '/dashboard', '/manage')):
                    _s += 2
                if _l.endswith(('.js', '.json', '.php', '.asp', '.aspx', '.jsp')):
                    _s += 1
                return _s + min(_l.count('/'), 5)
            _eps = [{"url": u, "params": p} for u, p in _crawled.items()]
            _eps.sort(key=lambda e: _rank(e["url"]), reverse=True)
            # See docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md —— Originally `= _eps` would discard all endpoints from previous sources; and different sources write in different forms (dict/raw string), only str consumer (IDOR/constant/race/probe/playbook) takes 0 candidates. Changed to merge_endpoints (deduplication, ordered, parameter union, uniform dict form).
            _before_n = len(brief.get("crawled_endpoints") or [])
            brief["crawled_endpoints"] = merge_endpoints(
                brief.get("crawled_endpoints"), _eps)
            logger.info(
                f"   🕷️ 同源链接爬虫发现 {len(_crawled)} 个可注入端点（已按价值排序）；"
                f"端点池 {_before_n} → {len(brief['crawled_endpoints'])}"
                f"（合并保留前序来源的端点）")
        if _ws:
            brief["ws_endpoints"] = sorted(_ws)
            logger.info(f"   🔌 发现 {len(_ws)} 个 WebSocket 端点（已纳入全局 WS 安全扫描）")
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        # Failure detection found: This failure was silently swallowed (debug level), causing a complete missing of endpoint-level bundle.
        logger.warning(f"同源链接爬虫失败（不影响主流程，但端点覆盖受损）: {e}", exc_info=True)
        # See docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md —— Originally `= []`: The crawler would discard all endpoints from previous sources on failure (same root cause as the above coverage incident). Changed to only alert, do not move existing materials.
        logger.warning(
            f"   🕷️ [同源爬虫] 失败但**保留已有端点池** "
            f"{len(brief.get('crawled_endpoints') or [])} 条")
    # 2026-11-18 修：GET 表单的 action 也要成为端点
    # 实测（demo.testfire.net）：搜索表单 method=get action=/search.jsp，端点池里只有
    # 当前页 + query（index.jsp?content=..），/search.jsp 从未被请求 ⇒ 该页 query 参数
    # 一次都没被引擎测过，curl 复现的真反射型 XSS 因此漏报。
    try:
        _get_forms = [
            _s for _s in (brief.get("form_specs") or [])
            if str(_s.get("method") or "").lower() == "get" and (_s.get("inputs") or [])
        ]
        if _get_forms:
            _feps = [
                {"url": str(_s["action"]), "params": list(_s.get("inputs") or [])}
                for _s in _get_forms
            ]
            _fp_before = len(brief.get("crawled_endpoints") or [])
            brief["crawled_endpoints"] = merge_endpoints(
                brief.get("crawled_endpoints"), _feps)
            logger.info(
                f"   📝 [表单端点] {len(_get_forms)} 张 GET 表单的 action 并入端点池"
                f"（{_fp_before} → {len(brief['crawled_endpoints'])}）")
    except Exception as _fe:  # noqa: BLE001 - 并入失败不得影响主流程
        logger.warning(f"表单 action 并入端点池失败（不影响主流程）: {_fe}")

    session_mgr = get_session_manager()
    if session_mgr:
        cookies = session_mgr.get_cookies_for_url(self.target)
        brief["has_auth"] = bool(cookies)
    try:
        from vulnclaw.modules.intelligence import enrich_brief_with_intel
        await enrich_brief_with_intel(brief, domain=brief.get("domain", ""))
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.debug(f"情报补全跳过: {e}")
    try:
        await produce_param_mining(brief, session=self.session)
    except Exception as e:  # noqa: BLE001 - T15: Production-side parameter extraction failure must not interrupt the main process
        logger.warning(f"生产侧参数挖掘异常（不影响主流程）: {e}")
    backfill_param_mining(brief)
    self._recon_brief = brief
    logger.info("=" * 60)
    logger.info("📊 侦察汇总")
    logger.info(f"   Subdomains: {len(brief.get('subdomains', []))}")
    _alive_m = brief.get("alive_assets_measured")
    if _alive_m is False:
        logger.warning("   ⚠️ Alive assets: 本轮**未测完**（缺口已记入 recon_gaps；此处的 0 表示未测，不是没有）")
    else:
        logger.info(f"   Alive assets: {len(brief.get('alive_assets', []))}")
    logger.info(f"   Nuclei findings: {len(brief.get('nuclei_results', []))}")
    logger.info(f"   JS endpoints: {len(brief.get('js_endpoints', []))}")
    logger.info(f"   🕷️ Crawled endpoints: {len(brief.get('crawled_endpoints', []))}")
    logger.info(f"   Open ports: {len(brief.get('open_ports', []))}")
    if brief.get("intel", {}).get("ports"):
        logger.info(
            f"   🌐 Intel: 端口 {len(brief['intel']['ports'])} 个, "
            f"CVE {len(brief['intel'].get('vulns', []))} 个, "
            f"服务提示 {', '.join(brief['intel'].get('service_hints', [])[:8])}"
        )
    logger.info(f"   Found directories: {len(brief.get('found_dirs', []))}")
    if brief.get("recon_gaps"):
        _gap_txt = ", ".join(
            f"{g.get('step')}:{str(g.get('reason'))[:36]}"
            for g in brief["recon_gaps"][:8]
        )
        logger.warning(f"   ⚠️ 侦察缺口 {len(brief['recon_gaps'])} 项: {_gap_txt}")
    logger.info(f"   Parameters: {len(brief.get('url_params', [])) + len(brief.get('forms', []))}")
    if self._collaborator_domain:
        logger.info(f"   📡 Collaborator: {self._collaborator_domain}")
    model_stats = await self._get_model_stats()
    logger.info(f"   AI calls: {model_stats.get('total_calls', 0)}")
    for m, count in model_stats.get('per_model', {}).items():
        logger.info(f"      {m}: {count}")
    logger.info("=" * 60)
    _mem_writer = getattr(self, "_persist_recon_memory", None)
    if _mem_writer is not None:
        await _mem_writer()
async def _deep_recon(self, brief: dict):
    logger.info("   🚀 [深度侦察] 启动...")
    domain = brief["domain"]
    # 2026-09-20 (fixed after diagnostic evidence): Hard-coded 600s budgeted before, and inner nuclei consumes 600s in one go
    # (NUCLEI_RUN_TIMEOUT)⇒ Skip remaining stages after timeout, actual ******* one round API endpoint 0 / directory 0 /
    # Record **which steps were truly completed**, timeout alert directly points out gaps (not just 'skip remaining stages');
    _budget = float(settings.deep_recon_timeout_s or 600)
    self._deep_recon_deadline = time.time() + _budget
    # 2026-11-19：组1 要按预算决定"跑哪些步骤"，把预算存下来供 _deep_recon_plan 用
    self._deep_recon_budget_s = _budget
    self._deep_recon_done = []
    logger.info(f"   🚀 [深度侦察] 预算 {_budget:.0f}s（DEEP_RECON_TIMEOUT_S 可调）")
    try:
        await asyncio.wait_for(self._deep_recon_internal(brief, domain), timeout=_budget)
        logger.info(f"   ✅ [深度侦察] 完成（步骤: {self._deep_recon_done}）")
    except TimeoutError:
        _all = ("subdomains", "nuclei", "js", "ports", "ffuf", "collaborator", "alive")
        _left = [s for s in _all if s not in self._deep_recon_done]
        logger.warning(
            f"   ⚠️ [深度侦察] 超时 ({_budget:.0f}s)：已完成 {self._deep_recon_done or '无'}，"
            f"**未完成** {_left}（这些素材缺失会直接降低本轮检出）。已采集部分保留并继续扫描；"
            f"重跑可调大 DEEP_RECON_TIMEOUT_S 或调小 NUCLEI_RUN_TIMEOUT。"
        )
        _record_recon_gap(brief, "deep_recon_budget", f"预算 {_budget:.0f}s 到点，未完成 {_left}")
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.warning(f"   ⚠️ [深度侦察] 异常: {e}")
        _record_recon_gap(brief, "deep_recon", f"异常: {e}")

_GAP_SRC = "deep_recon"


def _record_recon_gap(brief, step, reason, source: str = _GAP_SRC) -> None:
    """在 brief["recon_gaps"] 里如实记一条「本步没测完」的缺口（异常零传播）。

    刻意**只记事实**（哪个步骤、为什么没测完），不据此推断该步骤的结论：
    例如 alive 超时只意味着「存活资产本轮没测完」，不等于「目标没有存活资产」。
    与既有 WARNING 文案并存：日志给人看，本字段给机器/报告看。
    """
    try:
        gaps = brief.setdefault("recon_gaps", [])
        entry = {"source": source, "step": step, "reason": str(reason)[:300]}
        if entry not in gaps:
            gaps.append(entry)
    except Exception:  # noqa: BLE001 - Failure in gap accounting does not affect the main reconnaissance process
        pass

def _budget_slice(deadline, ratio: float, floor: float = 5.0):
    """从「深度侦察剩余预算」切一个子时间片；返回 None 表示本段不额外限速。

    为什么必须有它（2026-10-18 P0 实测事故）：外层 `_deep_recon` 的 `asyncio.wait_for`
    到点发的是 `asyncio.CancelledError`（Python 3.8+ 起继承 BaseException，**穿透
    `except Exception`**）。任何串行 await 的单步（alive 就是串行的，不在并发组1 的
    gather 保护内）被取消都会冒泡出 `run_group1()`，于是之后的并发组2（静态端点收割 +
    爬虫 `recon_iterative`）整段不可达 —— 靶场首页 17 个链接一次都没进过端点池，
    standard 档 RECALL 仅 1/72=1.4%，95 个检测引擎全部盲打。

    修法**不是**调大 DEEP_RECON_TIMEOUT_S（那只是把同一个断点往后挪），而是让每组自己
    先切片：组内到点 → 本地 TimeoutError → 就地兜底、如实记缺口、绝不冒泡；外层预算只当
    最后一道保险。`ratio` 是本组可占的剩余预算份额，后续阶段因此一定还留得下额度。
    """
    if not deadline:
        return None
    remaining = float(deadline) - time.time()
    if remaining <= floor:
        return max(remaining, 0.5)
    slice_s = remaining * float(ratio)
    return slice_s if slice_s >= floor else max(remaining, floor)


async def _track_deep_step(self, name: str, coro):
    """包装一个深度侦察步骤：成功/失败/超时都在 `_deep_recon_done` 记账。

    用途：超时告警能如实点名"哪些步骤没跑完"（此前只有一句"跳过剩余阶段"，无法定位）。
    **唯一例外**：被取消（外层预算到点的 `CancelledError`）时**不**记账 —— 该步骤根本没
    跑完，记成「已完成」会让超时告警谎报覆盖度、把真实缺口掩盖掉（2026-10-18 P0）。
    注意：只有 CancelledError 免记账；普通异常（RuntimeError 等）**仍要记账**，因为该步骤
    确实尝试跑过了，契约守卫 tests/test_core_imports.py::test_deep_recon_tracks_completed_steps
    依赖这一点。
    """
    cancelled = False
    try:
        return await coro
    except asyncio.CancelledError:
        cancelled = True
        logger.warning(
            f"      ⚠️ [深度侦察] 步骤 {name} 因预算到点被取消（本步缺口如实保留，不记为已完成）"
        )
        _record_recon_gap(getattr(self, "_recon_brief", None) or {}, name, "预算到点被取消")
        raise
    finally:
        if not cancelled:
            try:
                self._deep_recon_done.append(name)
            except Exception:  # noqa: BLE001 - Failure in accounting does not affect step results
                pass


_LIVENESS_PROBE_TIMEOUT_S = 8.0


async def _probe_target_liveness(target, session=None,
                                 timeout: float = _LIVENESS_PROBE_TIMEOUT_S):
    """对**单个目标 URL** 做一次轻量存活探测 → (reachable, detail, status)。

    为什么必须有它（2026-10-19 实测事故，_runtime_cache/tmp/r7_standard.log）：
    目标 http://127.0.0.1:8090 的靶场已死，但 recon 里没有任何一步测过"目标还活着吗" ——
    recon_alive 被 `if not subs: return []` 门控（单目标没有子域名 ⇒ 永不探测），
    recon_nuclei 又没有前置检查 ⇒ 盲跑模板跑满 599s，整轮 20 分钟扫描被 recon 独吞。

    刻意**不走 alive_scan**：它内部的 clean_subdomain 会剥掉 scheme/端口/路径
    （http://127.0.0.1:8090 → 127.0.0.1），探的就不是同一个服务了。这里直接用
    async_get 打**原样 URL**；async_get 失败不抛异常而是返回 status=0，
    所以一次探测最多花 timeout 秒，绝不冒泡出本函数。
    """
    _t = str(target or "").strip()
    if not _t:
        return False, "无目标 URL", 0
    try:
        status, body, _headers = await async_get(
            _t, session=session, timeout=float(timeout),
            no_retry=True, no_dedup=True)
    except Exception as e:  # noqa: BLE001 - Probing failure is treated as unreachable, never bubbled up
        return False, f"{type(e).__name__}: {e}", 0
    try:
        _code = int(status or 0)
    except (TypeError, ValueError):
        _code = 0
    if _code > 0:
        return True, f"HTTP {_code}", _code
    _why = str(body or "").strip().replace("\n", " ")[:120]
    return False, _why or "无响应", 0


def _deep_recon_plan(budget_s: float) -> dict:
    """按深侦察预算决定「并发组1」跑哪些步骤（纯函数，可单测）。

    2026-11-19 实测（testfire、fast 档）：`_apply_scan_profile` 把内层 DEEP_RECON_TIMEOUT_S
    压到 `ceil-300`（fast ⇒ **60s**），组1 只分到 36s，却要塞 5 个并发步骤。结果日志：
    已完成 `['js','ports','alive']`，未完成 `['subdomains','nuclei','ffuf','collaborator']`
    —— 三个昂贵步骤既跑不完、又把 js/ports 的带宽挤掉。

    短预算下**明确跳过** subdomains（外部 API）/nuclei（模板引擎）/ffuf（目录爆破），
    并如实记缺口：比"挤在一起谁都跑不完"更诚实，也让 js/ports 拿到完整切片。
    阈值 300s：standard/deep 档（内层 ≥600s）行为逐位不变。
    """
    # 2026-11-19 修正：**必须区分「预算未知(0)」与「预算很小」**。
    # 旧写法 `budget<300` 会把「未知=0」也判成短预算 ⇒ 离线单测/桩对象（不设
    # _deep_recon_budget_s）里 nuclei/ffuf/subdomains 被静默跳过，实际是行为回归：
    # tests/test_recon_liveness_gate.py、test_recon_timeout_wiring.py 立刻红。
    # ⇒ 只有拿到**明确且偏小**的预算才降级；未知一律按全量跑（老行为）。
    _b = float(budget_s or 0.0)
    cheap = 0.0 < _b < 300.0
    return {
        "subdomains": not cheap,
        "nuclei": not cheap,
        "ffuf": not cheap,
        "js": True,
        "ports": True,
        "cheap": cheap,
    }


def _deep_recon_scheme_gate(target: str) -> dict:
    """scheme 门：非 http(s) 目标（redis:// 等）裁掉 HTTP 型深度侦察步骤（纯函数，可单测）。

    背景（2026-12-11 R10.10）：redis:// 目标无 HTTP 攻击面，深度侦察的 nuclei/js/
    ffuf/ports 对它全部空转——实测 vulhub-redis e2e FFUF 烧 435s 零结果、同源爬虫
    3 次重试全失败。子域枚举对 IP 目标已有早退；alive 的 liveness 探测对 redis 也
    无意义但轻量（0.15 切片），保留不裁（行为面最小）。

    Returns: {"nuclei": bool, "ffuf": bool, "js": bool, "ports": bool,
              "http_like": bool} —— http_like=True 表示 http(s) 目标，全部放行。
    """
    t = str(target or "").lower().strip()
    http_like = t.startswith("http://") or t.startswith("https://") or (":" not in t)
    return {"nuclei": http_like, "ffuf": http_like, "js": http_like,
            "ports": http_like, "http_like": http_like}

async def _deep_recon_internal(self, brief: dict, domain: str):
    subs = []
    alive = []
    _liveness_cache: list = []
    # 6s timeout + A-class basic retry burns 36s, similar to nuclei 599s 'blindly hitting dead targets' defect.
    _main_dead: list = []

    async def _main_liveness(timeout: float = _LIVENESS_PROBE_TIMEOUT_S):
        if _liveness_cache:
            return _liveness_cache[0]
        _res = await _probe_target_liveness(
            self.target, session=getattr(self, "session", None), timeout=timeout)
        _liveness_cache.append(_res)
        return _res

    async def recon_subdomains():
        try:
            from vulnclaw.modules.recon import get_subdomains_async
            if _host_is_ip(self.target):
                logger.info("      📥 [1/10] 目标为 IP 地址，跳过子域名枚举（无意义且会挂起外部 API）")
                return []
            logger.info(f"      📥 [1/10] 收集子域名... start_ts={time.time():.3f}")
            return await asyncio.wait_for(
                get_subdomains_async(domain, compliant=False),
                timeout=settings.recon_template_timeout_s
            )
        except TimeoutError:
            logger.warning("      Subdomain collection timeout (120s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"      ⚠️ 子域名收集失败: {e}")
        return []
    async def recon_alive():
        try:
            from vulnclaw.modules.recon import alive_scan
            if not subs:
                # "No subdomain" ≠ "No target" (accident on 2026-10-19): Single target/IP target host
                logger.info(f"      💚 [2/10] 无子域名 ⇒ 直接探测主目标存活: {self.target} "
                            f"start_ts={time.time():.3f}")
                _ok, _detail, _code = await _main_liveness()
                if not _ok:
                    logger.info(f"         ⚠️ 主目标不可达（{_detail}）⇒ 存活资产 0 个")
                    if not _main_dead:
                        _main_dead.append(str(_detail or "不可达"))
                    return []
                logger.info(f"         ✅ 主目标存活（{_detail}）")
                return [{
                    "url": self.target, "status": _code, "title": "",
                    "technologies": [], "server": "", "content_type": "",
                    "content_length": 0,
                }]
            logger.info(f"      💚 [2/10] 存活探测 (全部 {len(subs)} 个子域名)...")
            loop = asyncio.get_running_loop()
            alive_list = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: alive_scan(subs, False)),
                timeout=settings.recon_enum_timeout_s
            )
            # Fingerprint enhancement (EHole, optional external tool): Missing, timeout, or exception all silently skipped
            try:
                from vulnclaw.modules.recon import enrich_alive_fingerprints
                alive_list = await asyncio.wait_for(
                    enrich_alive_fingerprints(alive_list), timeout=150)
            except TimeoutError:
                logger.debug("EHole 指纹增强超时，跳过")
            except Exception as e:  # noqa: BLE001
                logger.debug(f"EHole 指纹增强跳过: {e}")
            return alive_list
        except TimeoutError:
            logger.warning("      Alive scan timeout (180s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"      ⚠️ 存活探测失败: {e}")
        return []
    async def run_group1():
        nonlocal subs, alive
        group1_start = time.time()
        logger.info(f"      🚀 [并发组1] 启动 1-7 步骤 start_ts={group1_start:.3f}")
        _g1_slice = _budget_slice(getattr(self, "_deep_recon_deadline", None), 0.6, floor=20.0)
        # 2026-11-19：短预算下主动跳过昂贵步骤（见 _deep_recon_plan 的实测记录）。
        # 用 noop 占位而不是删元素：下游按下标读结果（group1_results[0] 是 subdomains），
        # 位置必须稳定。
        _plan = _deep_recon_plan(float(getattr(self, "_deep_recon_budget_s", 0.0) or 0.0))
        # 2026-12-11 R10.10: scheme gate -- non-http(s) targets (redis:// etc.)
        # get their HTTP-shaped deep recon steps no-op'd (measured: FFUF burned
        # 435s on vulhub-redis with zero results; same-origin crawler 3x failed).
        _scheme_flags = _deep_recon_scheme_gate(str(getattr(self, "target", "") or ""))
        if not _scheme_flags["http_like"]:
            for _sn in ("nuclei", "ffuf", "js", "ports"):
                if _plan.get(_sn, True):
                    _plan[_sn] = False
                    _record_recon_gap(brief, _sn,
                                      "scheme 门：非 http(s) 目标跳过 HTTP 型侦察步骤（实测空转）")
            logger.warning(
                "      ⏭️ [SchemeGate] 非 http(s) 目标裁掉深度侦察 HTTP 步骤: nuclei/ffuf/js/ports（alive 保留）")
        _skipped = [n for n in ("subdomains", "nuclei", "ffuf") if not _plan.get(n, True)]
        if _skipped:
            logger.warning(
                f"      ⏭️ [并发组1] 短预算模式：跳过 {_skipped}"
                f"（让 js/ports/alive 拿到完整切片；缺口如实记账）")
            for _s in _skipped:
                _record_recon_gap(brief, _s, "短预算模式主动跳过（深侦察预算 < 300s）")

        async def _noop_step():
            return []

        _g1_calls = [
            self._track_deep_step(_n, _f()) if _plan.get(_n, True) else _noop_step()
            for _n, _f in (("subdomains", recon_subdomains), ("nuclei", recon_nuclei),
                           ("js", recon_js), ("ports", recon_ports), ("ffuf", recon_ffuf))
        ]
        try:
            if _g1_slice:
                group1_results = await asyncio.wait_for(
                    asyncio.gather(*_g1_calls, return_exceptions=True),
                    timeout=_g1_slice,
                )
            else:
                group1_results = await asyncio.gather(*_g1_calls, return_exceptions=True)
            group1_elapsed = time.time() - group1_start
            logger.info(f"      ✅ [并发组1] 完成，耗时 {group1_elapsed:.2f}s")
        except TimeoutError:
            group1_elapsed = time.time() - group1_start
            _done1 = getattr(self, "_deep_recon_done", None) or "无"
            logger.warning(
                f"      ⚠️ [并发组1] 达到本组时间片 {_g1_slice:.0f}s 仍未结束（收口让位给组2）。"
                f"已完成 {_done1 or '无'}，"
                f"未完成步骤缺口如实保留（不记为已完成）。"
            )
            _g1_all = ("subdomains", "nuclei", "js", "ports", "ffuf", "collaborator")
            for _g1s in _g1_all:
                # 短预算下主动跳过的步骤已经有了自己的缺口记录，不要再按"时间片到点"重复记一次
                if not _plan.get(_g1s, True):
                    continue
                if _g1s not in (getattr(self, "_deep_recon_done", None) or []):
                    _record_recon_gap(brief, _g1s, f"并发组1 时间片 {_g1_slice:.0f}s 到点未跑完")
            group1_results = []
        subs_result = group1_results[0] if group1_results else None
        subs = subs_result if isinstance(subs_result, list) else []
        brief["subdomains"] = subs
        logger.info(f"         ✅发现 {len(subs)} 个子域名")
        alive_start = time.time()
        # 'alive' is a **serial await** (not within the gather protection at :424): It previously caused TimeoutError
        # Single-step timeout only indicates 'this step is not finished', record the gap as true (the finally in _track_deep_step is responsible for accounting)
        _alive_slice = _budget_slice(getattr(self, "_deep_recon_deadline", None), 0.15, floor=1.0)
        try:
            if _alive_slice:
                alive_result = await asyncio.wait_for(
                    self._track_deep_step("alive", recon_alive()), timeout=_alive_slice)
            else:
                alive_result = await self._track_deep_step("alive", recon_alive())
        except asyncio.TimeoutError:
            alive_result = None
            logger.warning("      ⚠️ [深度侦察] alive 单步超时：存活资产本轮未测完（缺口如实保留），继续后续阶段")
            _record_recon_gap(brief, "alive", "alive 单步时间片到点：存活资产本轮未测完")
            brief["alive_assets_measured"] = False
        except Exception as _alive_e:  # noqa: BLE001 - Single-step exception must not interrupt the whole reconnaissance
            alive_result = None
            logger.warning(f"      ⚠️ [深度侦察] alive 异常（不影响主流程）: {_alive_e}")
            _record_recon_gap(brief, "alive", f"alive 异常：{_alive_e}")
            brief["alive_assets_measured"] = False
        alive = alive_result if isinstance(alive_result, list) else []
        brief["alive_assets"] = alive
        if brief.get("alive_assets_measured") is None:
            brief["alive_assets_measured"] = True
        logger.info(f"         ✅发现 {len(alive)} 个存活资产，耗时 {time.time() - alive_start:.2f}s")
        await _waf_origin_discovery(self, brief)
        for index, result in enumerate(group1_results[1:], start=3):
            if isinstance(result, Exception):
                logger.warning(f"      ⚠️ 步骤 {index} 异常（不影响主流程）: {result}")
    async def recon_nuclei():
        try:
            from vulnclaw.modules.vuln_scanner import run_nuclei_async, verify_nuclei_with_ai_async
            _dl = float(getattr(self, "_deep_recon_deadline", time.time() + 600))
            _rem = max(90.0, (_dl - time.time()) * 0.5)
            _drn = float(settings.deep_recon_nuclei_timeout_s or 600)
            _nuc_to = float(min(int(settings.nuclei_run_timeout or 600), _rem, _drn))
            # Accessibility gate (accident on 2026-10-19): nuclei and subdomains in concurrent group 1
            # Spend ≤8s to explore the main target first: If unreachable, close locally (record the gap and write the cause and time consumption)
            _probe_t0 = time.time()
            _probe_to = float(min(_LIVENESS_PROBE_TIMEOUT_S, max(3.0, _rem)))
            _reachable, _probe_detail, _probe_code = await _main_liveness(_probe_to)
            _probe_cost = time.time() - _probe_t0
            if not _reachable:
                logger.info(f"      ⏭️ [3/10] 跳过 Nuclei：主目标不可达（{_probe_detail}），"
                            f"可达性探测耗时 {_probe_cost:.2f}s"
                            f"（省下原预算 {_nuc_to:.0f}s，不再盲跑模板）")
                _record_recon_gap(brief, "nuclei",
                                  f"主目标不可达（{_probe_detail}）：nuclei 未跑，"
                                  f"探测耗时 {_probe_cost:.2f}s")
                return
            logger.info(f"      🔬 [3/10] Nuclei CVE 扫描... 预算 {_nuc_to:.0f}s "
                        f"（定向 critical,high；全量扫描在本环境覆盖率≈4%，已限时）start_ts={time.time():.3f}")
            results = await asyncio.wait_for(run_nuclei_async(
                self.target, severity="critical,high", timeout=int(_nuc_to),
                tech_stack=brief.get("tech_stack", [])), timeout=_nuc_to + 30)
            brief["nuclei_results"] = cap(results, settings.max_nuclei_results)
            # 2026-11-19：把**原始**工具命中登记进共享索引（先于 AI 过滤），
            # 供暴露面引擎复用同一次 nuclei 运行（core/tool_hit_index.py）。
            # 顺序很重要：先登记再 verify，AI 是否可用都不影响"工具跑过"这个事实。
            try:
                from vulnclaw.core.tool_hit_index import record_hits
                from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality
                _q = last_nuclei_quality()
                # 切片如实描述这一行的**实际过滤条件**：整库跑 + -severity critical,high。
                # 不写切片 ⇒ require_slices 永远对不上 ⇒ 引擎一律退回自研（安全但零收益）；
                # 写错（例如只写 http/cves 而实际跑了整库）是"过度声明覆盖"，更危险。
                # 切片只写**实际过滤条件**。原来还写了 "http/cves" —— 那是错的：
                # 无显式目录时 _select_nuclei_template_dirs 会把 http/ 展开成全部二级目录，
                # 并在 nuclei_include_cve_templates=False（默认）时**剔除 cves**
                # （cve_nuclei.py:199-217）⇒ 声明 cves 属"过度声明覆盖"，比漏记更危险。
                record_hits("nuclei", self.target, results,
                            slices=("severity:critical,high",),
                            degraded=_q.get("degraded", True))
            except Exception as _ix_exc:  # noqa: BLE001 - 索引故障不得中断 recon
                logger.debug(f"[recon] 工具命中索引登记失败: {_ix_exc}")
            # 2026-11-19：**暴露面板线**（与 CVE 线分开跑）。原因：CVE 线用 -severity
            # critical,high，而 panels/exposures 模板多为 medium/low/info —— 被过滤掉就
            # 等于「工具从没看过这一类」。这里单独跑三个目录，并把**实际请求过的切片**
            # 如实登记，暴露面引擎据 require_slices 判断「工具覆盖过我」才接手。
            _panel_slices = ("http/exposed-panels", "http/misconfiguration", "http/exposures")
            _panel_to = int(max(60, min(float(_nuc_to) * 0.5, 180)))
            try:
                _panel_res = await asyncio.wait_for(run_nuclei_async(
                    self.target, severity="critical,high,medium,low,info",
                    timeout=_panel_to, template_dirs=list(_panel_slices),
                    # 刻意**不**排除 info：panels/exposures 里很多真实暴露（.env、备份、
                    # 面板入口）就是 info/low 级；排除它们会让引擎看到「覆盖了但没命中」
                    # ⇒ 闭嘴 ⇒ 假干净。噪声由引擎的模板子串切片兜住，不会全量进报告。
                    exclude_severity="",
                ), timeout=_panel_to + 20)
                from vulnclaw.core.tool_hit_index import record_hits as _rec_hits
                from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality as _quality
                _pq = _quality()
                _rec_hits("nuclei", self.target, _panel_res, slices=_panel_slices,
                          degraded=_pq.get("degraded", True))
                logger.info(
                    "      🧩 [暴露面板线] %d 条命中入索引（slices=%d，预算 %ss）",
                    len(_panel_res or []), len(_panel_slices), _panel_to)
            except Exception as _panel_exc:  # noqa: BLE001 - 面板线失败不得中断 recon
                logger.warning(
                    "      ⚠️ [暴露面板线] 未完成（暴露面引擎将走自研兜底）: %s", _panel_exc)
            # 2026-11-22 **medium 档定向线**（第四条 nuclei 线）：把 medium 档事实真正交给工具判。
            # 为什么需要这一条：今天的每一条线都漏掉了 medium —— CVE 线只有 critical,high（不含 medium），
            # 暴露面板线只覆盖 http/exposed-panels / http/misconfiguration / http/exposures 三个暴露目录，
            # 低档文件线与 TLS 索引线只有 low,info ⇒ 而 http/vulnerabilities（183 条 medium）、
            # http/default-logins（10）、http/iot（7）、http/cnvd（2）、http/fuzzing（1）、http/takeovers（1）
            # 这些 medium 模板**没有任何一条线会加载** ⇒ 这类事实「工具从没看过这一类」。
            # 为什么不含 http/cves：它独占 1637 条 medium 模板，默认就被 _select_nuclei_template_dirs 剔除
            # （cve_nuclei.py:199-217）且整目录量太大 ⇒ 超出本线预算（定向 CVE 由 -id 复扫承担）。
            # 为什么 severity 用单 token 'medium'：档位收窄逻辑只在 severity 精确等于
            # 'critical,high,medium,low' 时触发（cve_nuclei.py:839-848）⇒ 写成多 token 会被按档位改写、
            # medium 可能被收窄掉；单 token ⇒ 不被改写，medium 一定加载。
            _med_slices = ("http/vulnerabilities", "http/default-logins", "http/iot",
                           "http/cnvd", "http/fuzzing", "http/takeovers")
            _med_to = int(max(60, min(float(_nuc_to) * 0.4, 180)))
            try:
                _med_res = await asyncio.wait_for(run_nuclei_async(
                    self.target, severity="medium", timeout=_med_to,
                    template_dirs=list(_med_slices),
                    # 本线只判 medium，别的档位不归它管 ⇒ 不排除任何档位。
                    exclude_severity="",
                ), timeout=_med_to + 20)
                from vulnclaw.core.tool_hit_index import record_hits as _rec_hits
                from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality as _q_med
                _rec_hits("nuclei", self.target, _med_res, slices=_med_slices,
                          degraded=_q_med().get("degraded", True))
                logger.info(
                    "      🧩 [medium 定向线] %d 条命中入索引（slices=%d，预算 %ss）",
                    len(_med_res or []), len(_med_slices), _med_to)
            except Exception as _med_exc:  # noqa: BLE001 - medium 线失败不得中断 recon
                logger.warning(
                    "      ⚠️ [medium 定向线] 未完成（medium 类事实走自研兜底）: %s", _med_exc)
            # 2026-11-23 **net 多协议面线**（第五条 nuclei 线，盘点清单「多协议面」最小可用版）。
            # 模板库实测（2026-11-23）：thirdparty/nuclei-templates/ 下只有 cve_index/ 与
            # cves.json——network/ 在 thirdparty 下**不存在**；net 模板真身在运行时模板库
            # ~/nuclei-templates/network/（282 条 yaml：detection 155 / cves 58 / misconfig 16 /
            # jarm 16 / honeypot 13 / enumeration 8 / exposures 7 / c2 5 / default-login 2 /
            # vulnerabilities 1 / backdoor 1）。
            # 为什么需要这一条：现有四条线只挂 http/ 与 ssl/ 切片，network/ 下的多协议探测面
            # （FTP banner / Redis 暴露 / 服务指纹…）没有任何一条线会加载 ⇒ 这类事实
            # 「工具从没看过这一类」。本线挂五类**真实存在**的服务面目录；不含 network/cves
            # （58 条网络 CVE 超预算，定向复扫由 -id 承担，与 medium 线剔除 http/cves 同一
            # 取舍）；jarm/honeypot/c2/backdoor 噪声大且低频，最小可用版先不纳入。
            # severity 沿用暴露面板线口径（五档全量 + exclude_severity=""；五 token 不会触发
            # 档位收窄，cve_nuclei.py:839-848）。⚠ net 模板吃 origin host:port（不是 URL）；
            # net 线需要可达 TCP 服务，无服务时 nuclei 自然零命中（不构成覆盖断言，只登记
            # 「工具看过这一面」）；多数模板自身钉扎服务端口（21/6379/23…），nuclei 以
            # origin host 为锚点按模板端口探测。
            _net_slices = ("network/detection", "network/exposures", "network/misconfig",
                           "network/default-login", "network/enumeration")
            _net_to = int(max(45, min(float(_nuc_to) * 0.3, 120)))
            try:
                from urllib.parse import urlparse as _net_urlparse
                _nt_raw = str(self.target or "").strip()
                if "://" in _nt_raw:
                    _np = _net_urlparse(_nt_raw)
                    _nh = (_np.hostname or "").strip()
                    _nport = _np.port or (443 if (_np.scheme or "").lower() == "https" else 80)
                    _net_target = f"{_nh}:{_nport}" if _nh else ""
                elif _nt_raw and "/" not in _nt_raw and ":" in _nt_raw:
                    _net_target = _nt_raw  # 裸 host:port 直通（net 模板原生输入形态）
                else:
                    _net_target = ""
                if _net_target:
                    _net_res = await asyncio.wait_for(run_nuclei_async(
                        _net_target, severity="critical,high,medium,low,info",
                        timeout=_net_to, template_dirs=list(_net_slices),
                        # net 线全档都判 ⇒ 不排除任何档位（与面板线对齐传空串）；
                        # per_call_timeout=30：TCP 探测（banner 读取/多 payload）比 HTTP 慢，
                        # 压 15s 会误伤慢启动服务；30s 是本线护栏上限（口径 ≤30）。
                        exclude_severity="",
                        per_call_timeout=30,
                    ), timeout=_net_to + 20)
                    from vulnclaw.core.tool_hit_index import record_hits as _rec_net
                    from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality as _q_net
                    _rec_net("nuclei", self.target, _net_res, slices=_net_slices,
                             degraded=_q_net().get("degraded", True))
                    logger.info(
                        "      🌐 [net 多协议面线] %d 条命中入索引（slices=%d，target=%s，预算 %ss）",
                        len(_net_res or []), len(_net_slices), _net_target, _net_to)
                else:
                    logger.info("      🌐 [net 多协议面线] 跳过：target 解析不出 origin host:port")
            except Exception as _net_exc:  # noqa: BLE001 - net 线失败不得中断 recon
                logger.warning(
                    "      ⚠️ [net 多协议面线] 未完成（多协议面走自研兜底）: %s", _net_exc)
            # 2026-11-20 **TLS 索引线**（第三条 nuclei 线，只入索引不落 finding）。
            # 为什么需要：`ssl/` 里 38 个模板的档位只有 low(6) 与 info(32)，CVE 线的
            # `-severity critical,high` + `-exclude-severity info` 会把它们**全部滤掉**
            # ⇒ 证书过期这条事实从未被工具真正判过；而面板线显式目录不含 ssl。
            # 只在 https 目标上跑：对 http 目标做 TLS 握手会大面积报错（degraded 率飙升）。
            # 2026-11-21：并入文件粒度模板（isfile 已放行）——shiro-detect（info）与
            # oob-param-based-interaction（info，SSRF 引擎 OOB 通道的背书依据）。
            # 这两个都是 info 档 ⇒ severity 得含 info；背书交给各引擎，这里只入索引不落 finding。
            # 2026-11-23：发现并修复 exclude_severity 漏传——默认 "info" 曾把本线全部
            # info 档模板在运行时排掉（守卫 test_tls_line_runs_info_templates 钉死）。
            # 2026-11-22 批次9：dast/ 切片已移除——nuclei 的 dast 模板需 -dast 才执行，
            # 而生产链的 args 构造从不传 -dast（src/vulnclaw/modules/vuln_scanner/cve_nuclei.py），
            # 那两条切片恒不加载 = 假覆盖。crlf 改用同 matcher 的通用模板
            # http/vulnerabilities/generic/crlf-injection-generic.yaml（severity=low）。
            _tls_slices = ("ssl", "severity:low", "tech/shiro-detect", "http/vulnerabilities/generic",
                           "http/takeovers", "http/vulnerabilities/smuggling", "http/miscellaneous")
            if str(self.target or "").lower().startswith("https://"):
                _tls_to = int(max(30, min(float(_nuc_to) * 0.25, 60)))
                try:
                    _tls_res = await asyncio.wait_for(run_nuclei_async(
                        self.target, severity="low,info", timeout=_tls_to,
                        # 2026-11-23 修复：此前漏传 exclude_severity ⇒ 默认 "info" 被
                        # -exclude-severity info 追加 ⇒ ssl/ 32 个 info 档模板与
                        # shiro-detect/oob-param（info）在这条线恒不执行——切片已登记、
                        # 注释承诺了、运行时全被排掉（ssl-audit-s1 审计发现）。与低档线
                        # /面板线对齐传空串；per_call_timeout=15 与低档线同款防挂起。
                        exclude_severity="",
                        per_call_timeout=15,
                        template_dirs=["ssl", "http/technologies/shiro-detect.yaml",
                                       "http/vulnerabilities/generic/oob-param-based-interaction.yaml",
                                       "http/vulnerabilities/generic/cors-misconfig.yaml",
                                       "http/vulnerabilities/generic/crlf-injection-generic.yaml",
                                       "http/takeovers/godaddy-parked-domain.yaml",
                                       "http/takeovers/uptimerobot-takeover.yaml",
                                       "http/vulnerabilities/generic/host-header-injection.yaml",
                                       "http/vulnerabilities/generic/cache-poisoning.yaml",
                                       "http/vulnerabilities/generic/cache-poisoning-xss.yaml",
                                       # 2026-11-23 收尾：xss-uri-reflected（low）——xss 引擎疑似行背书依据
                                       "http/vulnerabilities/generic/xss-uri-reflected.yaml",
                                       "http/vulnerabilities/smuggling/cl-te-http-smuggling.yaml",
                                       "http/vulnerabilities/smuggling/cl-te-http-smuggling.yaml",
                                       "http/vulnerabilities/smuggling/te-cl-http-smuggling.yaml",
                                       "http/miscellaneous/oauth-authorization-server-exposure.yaml",
                                       # 2026-11-22 misc-plan-retry 实测：整目录纳入 http/miscellaneous
                                       # （47 模板/53 请求/~7s；oauth 单文件被目录覆盖）。
                                       "http/miscellaneous"],
                    ), timeout=_tls_to + 20)
                    from vulnclaw.core.tool_hit_index import record_hits as _rec_tls
                    from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality as _q_tls
                    _rec_tls("nuclei", self.target, _tls_res, slices=_tls_slices,
                             degraded=_q_tls().get("degraded", True))
                    logger.info(
                        "      🔐 [TLS 索引线] %d 条命中入索引（slices=%s，预算 %ss）",
                        len(_tls_res or []), list(_tls_slices), _tls_to)
                except Exception as _tls_exc:  # noqa: BLE001 - TLS 线失败不得中断 recon
                    logger.warning(
                        "      ⚠️ [TLS 索引线] 未完成（TLS 引擎将走自研兜底）: %s", _tls_exc)
            else:
                # 2026-11-22 **低档文件线（http 目标）**：crlf-injection（通用模板
                # http/vulnerabilities/generic/crlf-injection-generic.yaml，severity=low）
                # 游离于三条既有线之外，与 takeover 的 2 个低档盲点（godaddy=medium、
                # uptimerobot=low 被 CVE 线滤掉）一起补上。这些事实不依赖 TLS ⇒ http 目标也要有。
                # https 目标的同样文件由上面分支顺带覆盖（template_dirs 共享）。
                # ⚠ dast/ 目录的模板（open-redirect / open-redirect-bypass / crlf-injection）
                #   已全部移除：nuclei 需要 -dast 才执行 dast 模板，生产链从不传该开关
                #   ⇒ 写进 template_dirs 只是恒不执行的假切片。
                _lo_to = int(max(30, min(float(_nuc_to) * 0.25, 60)))
                _lo_dirs = ["http/vulnerabilities/generic/crlf-injection-generic.yaml",
                            "http/takeovers/godaddy-parked-domain.yaml",
                            "http/takeovers/uptimerobot-takeover.yaml",
                            "http/vulnerabilities/generic/host-header-injection.yaml",
                            "http/vulnerabilities/generic/cache-poisoning.yaml",
                            "http/vulnerabilities/generic/cache-poisoning-xss.yaml",
                            # 2026-11-23 收尾：xss-uri-reflected（low）——xss 引擎疑似行背书依据
                            "http/vulnerabilities/generic/xss-uri-reflected.yaml",
                            # 2026-11-23 收尾：cors-misconfig（info）——cors 引擎反射行背书依据
                            "http/vulnerabilities/generic/cors-misconfig.yaml",
                            "http/vulnerabilities/smuggling/cl-te-http-smuggling.yaml",
                            "http/vulnerabilities/smuggling/te-cl-http-smuggling.yaml",
                            # 2026-11-22 批次8：http-trace（http/miscellaneous/，info）——
                            # verb_tampering 的 TRACE/Allow 通道背书依据。_lo_slices 已声明
                            # http/miscellaneous 但文件不加载 ⇒ 该切片"满足"而模板永不跑（假覆盖）。
                            "http/miscellaneous/http-trace.yaml",
                            # 2026-11-22 misc-plan-retry 实测：整目录纳入 http/miscellaneous
                            # ⇒ 47 模板 / 53 请求 / 正常目标 ~7s（相对基线 +52 请求 +1.4s）；
                            # 逐文件白名单请求数完全相同、只多 47 行维护 ⇒ 选整目录。
                            # ⚠ 唯一真实风险：/security.txt 类路径挂起会掐掉整条线
                            #   （nuclei -o 只在结束时写盘，超时=结果全丢）⇒ 封顶靠
                            #   NUCLEI_PER_HOST_TIMEOUT=15（实测最坏 36.1s < wait_for 80s）。
                            "http/miscellaneous"]
                _lo_slices = ("http/vulnerabilities/generic", "http/takeovers",
                              "http/vulnerabilities/smuggling", "http/miscellaneous")
                try:
                    _lo_res = await asyncio.wait_for(run_nuclei_async(
                        self.target, severity="low,info", timeout=_lo_to,
                        template_dirs=_lo_dirs,
                        exclude_severity="",
                        # 2026-11-22：单请求超时压到 15s（misc-plan-retry 实测）——
                        # 目录含 /security.txt 等经典挂起路径，不压则整条线被掐且结果全丢。
                        per_call_timeout=15,
                    ), timeout=_lo_to + 20)
                    from vulnclaw.core.tool_hit_index import record_hits as _rec_lo
                    from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality as _q_lo
                    _rec_lo("nuclei", self.target, _lo_res, slices=_lo_slices,
                            degraded=_q_lo().get("degraded", True))
                    logger.info(
                        "      🔐 [低档文件线] %d 条命中入索引（slices=%s，预算 %ss）",
                        len(_lo_res or []), list(_lo_slices), _lo_to)
                except Exception as _lo_exc:  # noqa: BLE001 - 低档线失败不得中断 recon
                    logger.warning(
                        "      ⚠️ [低档文件线] 未完成（crlf/takeover 引擎走自研兜底）: %s", _lo_exc)
            if results:
                logger.info(f"      🔬 AI正在过滤 {len(results)} 条nuclei结果...")
                from vulnclaw.modules.vuln_scanner.verify_ai import attach_leak_content_evidence, leak_gate_blocks
                from vulnclaw.core.tool_triage import should_land, tool_finding
                for item in await attach_leak_content_evidence(
                        await verify_nuclei_with_ai_async(results, self.target), self.target):
                    # 2026-11-19：不再按 ai_verdict == "真实漏洞" 丢弃工具命中。
                    # 旧判据在 AI 降级/未配置时（verify_ai.py:512-525 写「待复核（…）」）
                    # 会把全部 nuclei 命中丢光；反向又给 AI 幻觉盖章。现在一律落库，
                    # 带 judged_by="tool:nuclei" + template_id，AI 表态进 ai_triage
                    # （口径见 core/tool_triage.py）。AI 说疑似误报 ⇒ 降档 + noise_reason，不消失。
                    if not should_land(item):
                        continue
                    # P2-7 G4（fp_gate）：泄露类命中须有内容取证，纯路径枚举不落漏洞账。
                    if leak_gate_blocks(item):
                        logger.debug(f"[leak-gate] 跳过纯枚举泄露命中: {item.get('template')}")
                        continue
                    self._add_finding(tool_finding(item, self.target, source="nuclei"))
                    self._nuclei_findings += 1
            else:
                logger.info("      Nuclei found no high-severity issues")
        except TimeoutError:
            logger.warning("      Nuclei scan timeout (150s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"      ⚠️ Nuclei 扫描失败: {e}")
    async def recon_js():
        try:
            from vulnclaw.modules.collectors import analyze_js_deep
            logger.info(f"      📜 [4/10] JS 深度分析... start_ts={time.time():.3f}")
            resp = await async_get(self.target, session=self.session, timeout=10)
            text = resp[1] if isinstance(resp, tuple) else await resp.text()
            text = limit_response_size(text, 50000) if len(text) > 50000 else text
            js_urls = cap([u for u in re.findall(r'<script[^>]+src=["\']([^"\']+)', text)
                       if u and not u.startswith("data:")], settings.max_js_files)
            semaphore = asyncio.Semaphore(4)
            async def analyze_one(js_url):
                async with semaphore:
                    try:
                        if not js_url.startswith(("http://", "https://", "/")):
                            return {}
                        full_url = js_url if js_url.startswith(("http://", "https://")) else urljoin(self.target, js_url)
                        js_resp = await async_get(full_url, session=self.session, timeout=10)
                        content = js_resp[1] if isinstance(js_resp, tuple) else await js_resp.text()
                        content = limit_response_size(content, 50000) if len(content) > 50000 else content
                        return await asyncio.wait_for(
                            analyze_js_deep(content, base_url=self.target, source_url=full_url), timeout=25)
                    except TimeoutError:
                        logger.debug(f"         ⚠️ JS 分析超时（单JS）: {js_url[:100]}")
                        return {}
                    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        logger.debug(f"         ⚠️ JS 分析失败 {js_url[:100]}: {e}")
                        return {}
            results = await asyncio.gather(*(analyze_one(u) for u in js_urls))
            brief["js_endpoints"] = cap(
                list({ep for r in results for ep in (r.get("api_endpoints") or [])}), settings.max_js_endpoints)
            logger.info(f"         ✅发现 {len(brief['js_endpoints'])} 个 API 端点")
            sm_urls = {r.get("source_map_url") for r in results if r.get("source_map_url")}
            for sm in sm_urls:
                self._add_finding({
                    "url": sm, "parameter": "", "method": "GET",
                    "type": "信息泄露-SourceMap泄露", "severity": "Low",
                    "title": "前端 SourceMap 文件可公开访问",
                    "description": f"JS 资源暴露 sourceMappingURL={sm}，攻击者可据此还原前端源码"
                                   f"（路由、接口、硬编码密钥/令牌等敏感信息）。",
                    "evidence": f"sourceMappingURL: {sm}", "confidence": "high",
                    "source": "js_deep_analysis",
                })
            if sm_urls:
                logger.info(f"         🗺️ 发现 {len(sm_urls)} 个泄露的 SourceMap（已上报信息泄露）")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"      ⚠️ JS 分析失败: {e}")
    async def recon_ports():
        try:
            from vulnclaw.modules.recon import port_scan
            logger.info(f"      🔌 [5/10] 端口扫描... start_ts={time.time():.3f}")
            loop = asyncio.get_running_loop()
            ports = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: port_scan(domain, False)), timeout=90)
            brief["open_ports"] = [p for p in ports if p in [80, 443, 8080, 8443, 3000, 5000, 7000, 8000, 9000]]
            logger.info(f"         Open ports found: {len(brief['open_ports'])}")
        except TimeoutError:
            logger.warning("      Port scan timeout (90s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"      ⚠️ 端口扫描失败: {e}")
    async def recon_ffuf():
        if not self._enable_ffuf:
            return
        try:
            from vulnclaw.modules.vuln_scanner import run_ffuf_async
            logger.info(f"      📂 [6/10] 目录爆破... start_ts={time.time():.3f}")
            # 2026-10-20（F1）：Process budget must be explicitly passed down. Previously only passed concurrency ⇒
            _ffuf_budget = max(60, int(settings.recon_ffuf_timeout_s) - 30)
            dirs = await asyncio.wait_for(
                run_ffuf_async(
                    self.target,
                    concurrency=settings.recon_ffuf_concurrency,
                    timeout=_ffuf_budget,
                    # Degradation events can directly refer here (dir_brute has no second candidate, must be locatable).
                    call_site="phases_recon.recon_ffuf",
                ),
                timeout=settings.recon_ffuf_timeout_s,
            )
            brief["found_dirs"] = cap(dirs, settings.max_found_dirs)
            for item in cap(dirs, settings.max_found_dirs):
                path = item.get("path") or item.get("url") or item.get("endpoint") if isinstance(item, dict) else item
                if path and len(path) > 2:
                    self._add_finding({
                        "type": f"发现目录: {path}", "severity": "Info",
                        "evidence": f"Directory {path} is accessible",
                        "url": self.target.rstrip("/") + (path if path.startswith("/") else "/" + path),
                        "source": "ffuf", "confidence": "high",
                    })
            logger.info(f"         Directories found: {len(dirs)}")
        except TimeoutError:
            logger.warning(f"      Directory brute-force timeout ({settings.recon_ffuf_timeout_s}s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"      ⚠️ 目录爆破失败: {e}")
    # Group 1 failure/timing out **must not** starve Group 2: Group 2 contains static endpoint harvesting and crawler (recon_iterative),
    try:
        await run_group1()
    except Exception as _g1_e:  # noqa: BLE001 - Group 1 failure must not skip Group 2
        logger.warning(f"      ⚠️ [并发组1] 未完整结束（不影响组2 继续）: {_g1_e}")
        _record_recon_gap(brief, "group1", f"并发组1 未完整结束：{_g1_e}")
    async def recon_static_endpoints():
        logger.info("      🛰️[8/10] 静态端点收割...")
        try:
            from vulnclaw.modules.recon import EndpointCollector
            collector = EndpointCollector(
                session=self.session
            )
            # There was no outer timeout here before.
            # Consistent hard timeout discipline; timeouts are handled as 'static harvest failure, does not affect the main process'.
            #
            # Timeout value of 300s based on actual testing and budget constraints
            # This step is only part of recon [8/10], inner must be less than outer (this file has discipline)
            endpoints = await asyncio.wait_for(
                collector.collect(
                    target_domain=domain,
                    subdomains=brief.get("subdomains", []),
                    js_endpoints=brief.get("js_endpoints", []),
                    max_subdomains=settings.max_subdomains or 1000000
                ),
                timeout=300,
            )
            unique_endpoints = list(endpoints)
            logger.info(f"      📊 静态收割完成: {len(unique_endpoints)} 个唯一端点")
            if unique_endpoints:
                existing = brief.get("js_endpoints", [])
                brief["js_endpoints"] = cap(sorted(set(existing + unique_endpoints)), settings.max_js_endpoints)  # 2026-11-29 确定性去重
                logger.info(f"      📤 导入 {len(unique_endpoints[:1000])} 个静态端点注入迭代子池")
                # Consolidation (2026-09-07 major station fix): Static harvesting from multiple endpoints (historical/backup/alternative/crawler/JS)
                _MAX_CRAWLED = 2000
                _M = brief.get("crawled_endpoints") or []
                _seen = {e.get("url") for e in _M if isinstance(e, dict) and e.get("url")}
                _new = []
                for _u in unique_endpoints:
                    if _u in _seen or len(_new) >= _MAX_CRAWLED:
                        continue
                    _new.append({"url": _u, "params": []})
                    _seen.add(_u)
                if _new:
                    brief["crawled_endpoints"] = merge_endpoints(_M, _new)
                    logger.info(f"      🔗 合流 {len(_new)} 个静态端点 → crawled_endpoints（累计 {len(_M)} + {len(_new)}）")
        except TimeoutError:
            logger.warning("      ⚠️ 静态收割超时（300s 硬上限），跳过本步骤（不影响主流程）")
        except ImportError as e:
            logger.warning(f"      ⚠️ EndpointCollector 导入失败: {e}")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
            logger.warning(f"      ⚠️ 静态收割失败: {e}")
    async def recon_iterative():
        logger.info("      📦 [9/10] 启动盲点击多轮迭代（多轮，纯HTTP）...")
        try:
            seed_urls = [self.target]
            if brief.get("js_endpoints"):
                seed_urls.extend(cap([ep for ep in brief["js_endpoints"] if ep.startswith('/') or ep.startswith('http')], settings.max_crawl_seed_urls))
            if brief.get("apis"):
                seed_urls.extend(cap([ep for ep in brief["apis"] if ep.startswith('/') or ep.startswith('http')], settings.max_crawl_seed_urls))
            if brief.get("found_dirs"):
                def _dp(d):
                    if isinstance(d, dict): return d.get('path') or d.get('url') or d.get('endpoint') or ''  # noqa: E701 - Maintain single-line compact writing style
                    return d if isinstance(d, str) else str(d)
                seed_urls.extend([
                    self.target.rstrip('/') + ('/' + p if not p.startswith('/') else p)
                    for d in cap(brief["found_dirs"], settings.max_found_dirs)
                    for p in [_dp(d)] if p
                ])
            seed_urls = cap(sorted(set(seed_urls)), settings.max_crawl_seed_urls)  # 2026-11-29 确定性去重
            iterative_urls = await self._iterative_api_explorer(
                seed_urls, max_rounds=settings.max_crawl_rounds,
                crawled_by_us=_crawl_registry(self),
            )
            if iterative_urls:
                brief["js_endpoints"] = cap(sorted(set(brief.get("js_endpoints", []) + iterative_urls)), settings.max_iterative_urls)  # 2026-11-29 确定性去重
                logger.info(f"         ✅迭代发现 {len(iterative_urls)} 个新端点")
                _M2 = brief.get("crawled_endpoints") or []
                _seen2 = {e.get("url") for e in _M2 if isinstance(e, dict) and e.get("url")}
                _new2 = []
                for _u2 in iterative_urls:
                    if _u2 in _seen2 or len(_new2) >= 2000:
                        continue
                    _new2.append({"url": _u2, "params": []})
                    _seen2.add(_u2)
                if _new2:
                    brief["crawled_endpoints"] = merge_endpoints(_M2, _new2)
                    logger.info(f"      🔗 合流 {len(_new2)} 个迭代端点 → crawled_endpoints")
            else:
                logger.info("         ⛔ 迭代未发现新端点")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
            logger.warning(f"      ⚠️ 多轮迭代异常（不影响主流程）: {e}")

    async def recon_wellknown():
        """有界 well-known 路径主动探测（2026-10-20 攻击面可见性 P0）。

        真值靶场实测：首页 <script>/<link> 计数为 0、全站对 /static/ 的引用数为 0、
        /robots.txt 与 /sitemap.xml 均 404 ⇒ 纯爬虫 + 字典法**结构性**看不见 A/B/C 三类端点。
        本步骤按 modules/recon.py 的模块级有界常量清单主动探测可达性，只把
        200/204/301/302/401/403 的路径并入 crawled_endpoints（TaskGen / JsLibraryCveEngine /
        DependencyManifestEngine 共用的端点池）。限速走共享 session（settings.rps），
        不新开 subprocess、不新造配置项。
        """
        _added5 = 0
        try:
            from vulnclaw.modules.recon import probe_wellknown_paths
            _probe_budget = max(20, min(int(_static_slice or 0) or 300, 600))
            _wk = await probe_wellknown_paths(
                self.target, deadline_s=_probe_budget,
                max_candidates=None, concurrency=None,
                session=getattr(self, "session", None),
            )
            _paths = [p for p in (_wk.get("paths") or [])
                      if isinstance(p, str) and p.startswith("/")]
            _M5 = brief.get("crawled_endpoints") or []
            _seen5 = {e.get("url") for e in _M5 if isinstance(e, dict) and e.get("url")}
            _new5 = []
            for _u5 in _paths:
                if _u5 in _seen5 or len(_new5) >= 400:
                    continue
                _new5.append({"url": _u5, "params": []})
                _seen5.add(_u5)
            if _new5:
                _merged5 = merge_endpoints(_M5, _new5)
                brief["crawled_endpoints"] = _merged5
                _added5 = max(0, len(_merged5) - len(_M5))
            logger.info(
                f"      🔎 well-known 探测：候选 {_wk.get('candidates', 0)}，"
                f"命中 {_wk.get('hits', 0)}，新增端点 {_added5}"
                f"（耗时 {_wk.get('elapsed_s', 0)}s）"
            )
            if _wk.get("reason"):
                _record_recon_gap(brief, "well-known 探测", _wk.get("reason"))
        except Exception as _wk_e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
            logger.warning(f"      ⚠️ well-known 探测失败（不影响主流程）: {_wk_e}")
            _record_recon_gap(brief, "well-known 探测", f"异常: {_wk_e}")
        return _added5

    # 2026-10-25 P0 (same type as nuclei 599s): Do not blind attack group 2 when the target is proven dead
    # Incident type (tests/test_recon_liveness_gate.py::test_dead_target_skips_nuclei actual testing):
    # Slice, run 340 candidates (each with 6s timeout + A-class retry) against the same dead target to fill 36.00s.
    #
    # Skip group 2 only if both conditions are met, and must record the gap step by step and write WARNING, never silently.
    if _main_dead and not alive:
        _g2_t0 = time.time()
        _dead_why = str(_main_dead[0])[:120]
        logger.warning(
            f"      ⚠️ [并发组2] 跳过：主目标已证实不可达（{_dead_why}），"
            f"且本轮无存活资产 ⇒ 静态收割/爬虫/well-known 不再盲打死目标"
            "（缺口如实记录，不记为已完成）"
        )
        for _g2s in ("静态端点收割", "迭代爬虫", "well-known 探测"):
            _record_recon_gap(brief, _g2s, f"主目标不可达（{_dead_why}）：本步未跑（避免盲打死目标）")
        logger.info(f"      ✅ [并发组2] 完成，耗时 {time.time() - _g2_t0:.2f}s（已跳过）")
        return
    group2_start = time.time()
    logger.info(f"      🚀 [并发组2] 启动 8-9 步骤 start_ts={group2_start:.3f}")
    _dl = getattr(self, "_deep_recon_deadline", None)
    _iter_slice = _budget_slice(_dl, 1.0, floor=1.0)
    _static_slice = _budget_slice(_dl, 0.6, floor=1.0)

    async def _sliced(coro, sec, label):
        """给并发组2 的单个步骤套时间片：到点转成**本地** TimeoutError（不是 CancelledError），
        由 gather(return_exceptions=True) 收进结果并如实告警，绝不冒泡打断另一个步骤。"""
        if sec:
            try:
                return await asyncio.wait_for(coro, timeout=sec)
            except TimeoutError:
                logger.warning(
                    f"      ⚠️ [并发组2] 步骤 {label} 达到时间片 {sec:.0f}s 仍未结束（收口）。"
                    "已采集的端点/目录保留并继续；未跑完部分缺口如实记录。"
                )
                _record_recon_gap(getattr(self, "_recon_brief", None) or {}, label, f"组2 时间片 {sec:.0f}s 到点未跑完")
                return None
        return await coro

    # 2026-10-20 P0 (actual incident R12 06-08→06-14): The names of these three sub-tasks must follow the results,
    # otherwise cancellation or timeout only has numbers, which cannot be located later. The order corresponds to the actual parameters of gather.
    _group2_labels = ("静态端点收割", "迭代爬虫", "well-known 探测")
    try:
        group2_results = await asyncio.gather(
            _sliced(recon_static_endpoints(), _static_slice, _group2_labels[0]),
            _sliced(recon_iterative(), _iter_slice, _group2_labels[1]),
            _sliced(recon_wellknown(), _static_slice, _group2_labels[2]),
            return_exceptions=True,
        )
        for index, result in enumerate(group2_results, start=8):
            _slot = index - 8
            _label = _group2_labels[_slot] if 0 <= _slot < len(_group2_labels) else f"步骤 {index}"
            if isinstance(result, asyncio.CancelledError):
                logger.warning(
                    f"      ⚠️ [并发组2] 步骤 {_label} 被取消（CancelledError，不影响主流程）:"
                    "本步缺口如实记录；该步产出**不得**当作「跑完但零命中」。"
                )
                _record_recon_gap(brief, _label, "CancelledError: 探测子任务被取消")
            elif isinstance(result, BaseException):
                # Other BaseException (KeyboardInterrupt / SystemExit) **must throw upwards**:
                # Do not swallow Ctrl+C and process exit together when rescuing CancelledError (fail-fast contract).
                raise result
            elif isinstance(result, Exception):
                logger.warning(f"      ⚠️ 步骤 {index} 异常（不影响主流程）: {result}")
    except asyncio.CancelledError as _g2_c:
        # Instead, it will cause false alarm of timeout coverage (same stance as _track_deep_step).
        logger.warning(f"      ⚠️ [并发组2] 未跑完即被取消（CancelledError）: {_g2_c}")
        _record_recon_gap(brief, "group2", "CancelledError: 并发组2 整段被取消")
        raise
    except Exception as _g2_e:  # noqa: BLE001 - Group 2 failure must not interrupt main process
        logger.warning(f"      ⚠️ [并发组2] 未完整结束（不影响主流程）: {_g2_e}")
        group2_results = []
    logger.info(f"      ✅ [并发组2] 完成，耗时 {time.time() - group2_start:.2f}s")

    if settings.asset_surface_enabled:
        try:
            from vulnclaw.modules.asset_surface import enumerate_asset_surface
            _surface = await asyncio.wait_for(
                enumerate_asset_surface(self.target, domain=domain, brief=brief),
                timeout=int(settings.asset_surface_budget_s or 90) + 10,
            )
            if _surface and isinstance(_surface, dict):
                brief["asset_surface"] = _surface
                _eps = _surface.get("extra_scan_urls") or []
                if _eps:
                    _M4 = brief.get("crawled_endpoints") or []
                    _seen4 = {e.get("url") for e in _M4 if isinstance(e, dict) and e.get("url")}
                    _new4 = []
                    for _u4 in _eps:
                        if _u4 in _seen4 or len(_new4) >= 2000:
                            continue
                        _new4.append({"url": _u4, "params": []})
                        _seen4.add(_u4)
                    if _new4:
                        brief["crawled_endpoints"] = merge_endpoints(_M4, _new4)
                        logger.info(f"      \U0001F517 [B4] 合流 {len(_new4)} 个资产面端点 → crawled_endpoints")
                _sd = list(dict.fromkeys(_surface.get("subdomains_candidates") or []))
                if _sd:
                    brief["subdomains"] = list(
                        dict.fromkeys(list(brief.get("subdomains") or []) + _sd)
                    )
        except Exception as _be:  # noqa: BLE001
            logger.warning(f"      \u26A0\uFE0F [B4] 资产面枚举失败（不影响主流程）: {_be}")

async def _iterative_api_explorer(self, seed_urls: list[str], max_rounds: int = 8, crawled_by_us=None) -> list[str]:
    from vulnclaw.modules.recon import crawl_key

    discovered = set()
    queue = list(seed_urls)
    round_num = 0; visited = set()  # noqa: E702 - Maintain single-line compact writing style
    _skipped = 0
    logger.info(f"   Iterative API explorer started: {len(seed_urls)} seed URLs, max {max_rounds} rounds")
    while queue and round_num < max_rounds:
        round_num += 1
        next_queue = []
        batch = cap(queue, settings.max_crawl_batch)
        logger.info(f"      💚 第{round_num} 轮：处理 {len(batch)} 个URL")
        _cc = get_safe_concurrency() or int(settings.max_crawl_concurrency or 16)
        _sem = asyncio.Semaphore(_cc)

        async def _explore_one(u: str):
            nonlocal _skipped
            async with _sem:
                if u in visited:
                    return
                visited.add(u)
                _url = urlparse(self.target)._replace(path=u).geturl() if u.startswith('/') else u
                if crawled_by_us is not None and crawl_key(_url) in crawled_by_us:
                    _skipped += 1
                    return
                try:
                    # ⇒ Multi-round iterative exploration always has 0 new additions. Discovery must re-observe itself.
                    resp = await async_get(_url, session=self.session, timeout=10,
                                           no_dedup=True)
                    status, text = resp[0], resp[1]
                    if status != 200:
                        return
                    if crawled_by_us is not None:
                        crawled_by_us.add(crawl_key(_url))
                    discovered.add(_url)
                    if '<html' in text.lower() or '<a ' in text.lower():
                        hrefs = re.findall(r'href=["\']([^"\']+)["\']', text, re.IGNORECASE)
                        for h in hrefs:
                            if h.startswith('/') and not h.endswith(('.css', '.js', '.png', '.jpg', '.svg', '.ico', '.woff', '.woff2', '.ttf')):
                                full = urlparse(self.target)._replace(path=h).geturl()
                                if full not in visited:
                                    next_queue.append(full)
                    try:
                        data = json.loads(text)
                        strings = self._extract_strings_from_json(data)
                        for s in strings:
                            if isinstance(s, str) and s.startswith('/') and len(s) > 3:
                                if not s.endswith(('.css', '.js', '.png', '.jpg', '.svg', '.ico')):
                                    full = urlparse(self.target)._replace(path=s).geturl()
                                    if full not in visited:
                                        next_queue.append(full)
                            if isinstance(s, str) and self._is_likely_id(s):
                                base_path = urlparse(_url).path.rstrip('/')
                                if base_path and not base_path.endswith(('.css', '.js')):
                                    if not any(part in base_path for part in ['detail', 'view', 'get']):
                                        detail_url = urlparse(self.target)._replace(path=f"{base_path}/{s}").geturl()
                                        if detail_url not in visited:
                                            next_queue.append(detail_url)
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
                        audit_suppressed()
                    if isinstance(resp, tuple) and len(resp) > 2:
                        location = resp[2].get('Location', '')
                        if location and location.startswith('/'):
                            full = urlparse(self.target)._replace(path=location).geturl()
                            if full not in visited:
                                next_queue.append(full)
                except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt main process
                    logger.debug(f"         ⚠️ 探索 {_url} 失败: {e}")

        await asyncio.gather(*[_explore_one(u) for u in batch], return_exceptions=True)
        rest = list(queue[len(batch):])
        queue = cap(sorted(set(rest + next_queue)), settings.max_iterative_urls)  # 2026-11-29 确定性去重：next_queue 为并发乱序追加，截断幸存集不得随完成序漂移
        logger.info(f"      ✅第{round_num} 轮完成！发现 {len(queue)} 个新URL"
                    + (f"（跳过 {_skipped} 个已抓取 URL，未重复请求）" if _skipped else ""))
        try:
            from vulnclaw.core.utils import note_target_scale as _nts_round
            _nts_round(self.target, len(discovered) + len(queue))
        except Exception:  # noqa: BLE001 - Reporting failure does not affect the crawling results
            pass
    if queue:
        logger.warning(
            f"   ⚠️ [多轮迭代] 轮数用尽（MAX_CRAWL_ROUNDS={max_rounds}），仍有 "
            f"{len(queue)} 个已发现 URL 未处理（要更深可调大 MAX_CRAWL_ROUNDS）"
        )
    logger.info(f"   ✅ [多轮迭代] 完成，共发现 {len(discovered)} 个唯一URL"
                + (f"，跳过 {_skipped} 个已抓取 URL" if _skipped else ""))
    try:
        from vulnclaw.core.utils import note_target_scale as _nts
        _nts(self.target, len(discovered))
    except Exception:  # noqa: BLE001 - Failure to report does not affect the crawling results
        pass
    return sorted(discovered)  # 2026-11-29：set 迭代序确定化（候选来源顺序不再随轮漂移）
def _extract_strings_from_json(self, obj, depth=0) -> list[str]:
    if depth > 5:
        return []
    results = []
    if isinstance(obj, dict):
        for v in obj.values():
            results.extend(self._extract_strings_from_json(v, depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            results.extend(self._extract_strings_from_json(item, depth + 1))
    elif isinstance(obj, str):
        results.append(obj)
    return results
def _is_likely_id(self, value: str) -> bool:
    if re.match(r'^\d+$', value) and len(value) > 1:
        return True
    if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', value, re.IGNORECASE):
        return True
    if re.match(r'^[0-9a-f]{32,64}$', value, re.IGNORECASE):
        return True
    return False
_SERVER_TOKEN_MAP = {
    "nginx": "Nginx", "apache": "Apache", "iis": "IIS", "caddy": "Caddy",
    "litespeed": "LiteSpeed", "tomcat": "Tomcat", "jetty": "Jetty",
    "gunicorn": "Gunicorn", "uwsgi": "uWSGI", "basehttp": "Python",
    "http.server": "Python", "simplehttp": "Python", "kestrel": "Kestrel",
    "openresty": "OpenResty", "envoy": "Envoy", "haproxy": "HAProxy",
    "lighttpd": "Lighttpd", "traefik": "Traefik", "wildfly": "WildFly",
    "weblogic": "WebLogic", "websphere": "WebSphere", "express": "Node.js",
    "next.js": "Node.js", "node": "Node.js", "php": "PHP", "asp.net": "ASP.NET",
}

@staticmethod
def _normalize_tech_token(raw: str) -> str:
    """Server/X-Powered-By 原文 → 规范技术名（Round32）。

    版本号剥离后按 token 逐段匹配已知服务器/框架名；命中返回规范名，
    全部未命中返回 ""（原文噪音不入 tech_stack——bandit 键宁空勿脏）。
    例：'BaseHTTP/0.6 Python/3.14.6'→'Python'；'nginx/1.24.0'→'Nginx'；
    'PHP/8.2.12'→'PHP'；'SomeUnknown/9.9'→''。
    """
    import re as _re
    low = str(raw or "").lower()
    # 剥掉版本号尾巴，按非字母数字切段
    tokens = [t for t in _re.split(r"[^a-z0-9.+]+", low) if t]
    for tok in tokens:
        if tok in _SERVER_TOKEN_MAP:
            return _SERVER_TOKEN_MAP[tok]
    # 整串兜底（带点的键如 http.server / next.js / asp.net）
    if low in _SERVER_TOKEN_MAP:
        return _SERVER_TOKEN_MAP[low]
    return ""
def _detect_tech(self, headers: dict, text: str) -> list[str]:
    techs = []
    # Round32：Server/X-Powered-By 原文不再直塞 tech_stack——bandit v2 键的
    # tech 段拿原文做全等匹配，跨目标/版本永不复用=经验永不回流（实测
    # tech='basehttp/0.6 python/3.14.6' 52 键 190 fails 零复用）。先过规范化：
    # 已知服务器名→规范名，认不出的原文丢弃（bandit 键宁空勿脏）。
    for _hk in ("Server", "X-Powered-By"):
        _raw = str(headers.get(_hk, "") or "").strip()
        if not _raw:
            continue
        _norm = _normalize_tech_token(_raw)
        if _norm:
            techs.append(_norm)
    patterns = {
        "wordpress": "WordPress", "laravel": "Laravel", "django": "Django",
        "react": "React", "vue": "Vue", "angular": "Angular",
        "spring": "Spring", "php": "PHP", "java": "Java", "python": "Python",
        "ruby": "Ruby", "node.js": "Node.js", "go": "Go",
        "asp.net": "ASP.NET", "nginx": "Nginx", "apache": "Apache"
    }
    text_lower = text.lower()
    for kw, name in patterns.items():
        if kw in text_lower:
            techs.append(name)
    return sorted(set(techs))[:10]  # 2026-11-29：tech_stack 顺序确定化（引擎加权/资产画像输入不再随 hash seed 漂移）
async def _persist_recon_memory(self):
    """S3.1b: recon 收尾——把本次侦察发现（host/URL/技术栈/端口）写入 VectorMemory。

    与扫描收尾 _persist_scan_memory 互补，让 taskgen 阶段能召回同指纹历史经验。
    开关 scan_memory_enabled=False / 无 memory / 空 brief 一律静默跳过，绝不抛错。
    """
    if not settings.scan_memory_enabled:
        return
    try:
        memory = getattr(self, "memory", None)
        if memory is None:
            return
        brief = getattr(self, "_recon_brief", None)
        if not isinstance(brief, dict):
            return
        target = str(getattr(self, "target", "") or "")
        if not target:
            return
        tech_stack = brief.get("tech_stack") or []
        open_ports = brief.get("open_ports") or []
        apis = brief.get("apis") or []
        host = urlparse(target).netloc or target
        parts = []
        if tech_stack:
            parts.append("tech=" + ",".join(str(t) for t in tech_stack[:5]))
        if open_ports:
            parts.append("ports=" + ",".join(str(p) for p in open_ports[:10]))
        if apis:
            parts.append("apis=" + ",".join(str(a) for a in apis[:5]))
        evidence = " | ".join(parts)
        await memory.add_experience(
            target=target,
            vuln_type="recon_profile",
            payload=host,
            success=True,
            evidence=evidence[:500],
        )
        logger.info("   [ScanMemory] recon 写入 1 条侦察经验（tech/ports/apis）到 VectorMemory")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[ScanMemory] recon 写入失败（不影响侦察）: {exc}")


__all__ = ['_deep_recon', '_deep_recon_internal', '_detect_tech', '_extract_strings_from_json', '_is_likely_id', '_iterative_api_explorer', '_persist_recon_memory', '_recon', '_track_deep_step']


