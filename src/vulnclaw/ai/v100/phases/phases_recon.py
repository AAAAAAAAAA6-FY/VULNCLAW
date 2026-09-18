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
from vulnclaw.core.utils import async_get, cap, limit_response_size
from vulnclaw.modules.vuln_scanner import run_arjun


def backfill_param_mining(brief: dict, pool_path: str | None = None) -> None:
    """SP15.2 合流桥接（A 侧）：B 侧 D3.5 挖掘结果从池文件回灌 brief["param_mining"]。

    仅当 enable_param_mining 开启且池文件有候选时回灌；由 recon.brief_param_mining()
    幂等合并（已有条目优先、强信号优先截断）。默认关/无文件/坏行均静默降级。
    """
    if not getattr(settings, "enable_param_mining", False):
        return
    try:
        from vulnclaw.modules.recon import brief_param_mining, param_pool_path
    except Exception:  # noqa: BLE001
        return
    path = pool_path if pool_path is not None else param_pool_path()
    pool = []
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
                    pool.append(_it)
    except FileNotFoundError:
        return
    except Exception:  # noqa: BLE001
        return
    if pool and callable(brief_param_mining):
        brief["param_mining"] = brief_param_mining(brief, pool)
        logger.info(f"   [SP15.2] 参数池回灌 brief: {len(pool)} 条候选入 brief")
def _host_is_ip(target: str) -> bool:
    """判断目标 host 是否为 IP 地址（IP 靶机无需做子域枚举等外部侦察）。"""
    try:
        import ipaddress
        from urllib.parse import urlparse
        netloc = urlparse(target).netloc
        if netloc.startswith('['):  # IPv6 字面量 [addr]:port
            end = netloc.find(']')
            host = netloc[1:end] if end != -1 else netloc[1:]
        else:
            host = netloc.split(':')[0]
        if not host:
            return False
        ipaddress.ip_address(host)
        return True
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False


async def _recon(self):
    logger.info("🔍 [侦察] 收集目标信息...")
    brief = {
        "target": self.target, "domain": urlparse(self.target).netloc,
        "status": 0, "tech_stack": [], "url_params": [], "forms": [],
        "has_auth": False, "apis": [], "burp_params": [],
        "burp_cookies": {}, "burp_tokens": {}, "subdomains": [],
        "alive_assets": [], "nuclei_results": [], "js_endpoints": [],
        "crawled_endpoints": [], "open_ports": [], "found_dirs": [],
    }
    # 2026-09-08: brief 提前挂载——recon 阶段超时（_run_phase_timeboxed 取消协程）时，
    # 已收集的子域/存活资产/端口等仍被 taskgen 读取，避免大站"只扫主域自己"。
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
        brief["forms"] = cap(list(set(inputs)), settings.max_forms)
        api_patterns = [
            r'["\'](/api/[^"\']+)["\']',
            r'["\'](/v[0-9]+/[^"\']+)["\']',
            r'["\'](/graphql[^"\']*)["\']'
        ]
        for pattern in api_patterns:
            matches = re.findall(pattern, text)
            brief["apis"].extend([m for m in matches if len(m) > 2])
        self._normal_responses[self.target] = {"status": status, "text": text, "headers": headers}
        logger.info(f"   🔎 状态码: {status}, 技术栈: {brief['tech_stack']}")
        logger.info(f"   📋 参数: {len(brief['url_params'])} URL, {len(brief['forms'])} 表单")
        logger.info(f"   API endpoints: {len(brief['apis'])}")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"侦察失败: {e}")
    if brief["status"] <= 0:
        # 首次探测失败（超时/被拒，如走 Burp 代理卡住）→ 直连重试一次（30s）
        try:
            resp2 = await async_get(self.target, timeout=30, proxy=None, no_retry=True)
            status2, text2, headers2 = resp2
            if status2 > 0:
                brief["status"] = status2
                brief["tech_stack"] = self._detect_tech(headers2, text2)
                self._normal_responses[self.target] = {"status": status2, "text": text2, "headers": headers2}
                logger.info(f"   🔎 直连重试成功 状态码: {status2}, 技术栈: {brief['tech_stack']}")
        except Exception as e2:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"侦察直连重试失败: {e2}")
    # 挂载点：目标请求能力探测（首次存活探测成功之后、deep_recon 之前）。
    # 结果经模块注册表全局可读，下游消费点（爬虫/全局RPS/引擎并发）无需传参；
    # 探测失败/超时仅告警，绝对不影响主流程（probed=False → 消费点回退默认值）。
    self._capacity_probe = None
    if getattr(settings, "enable_target_probe", True):
        try:
            from vulnclaw.core.target_capacity_probe import run_capacity_probe
            _cap = await asyncio.wait_for(run_capacity_probe(self.target), timeout=settings.target_probe_timeout_s)
            if _cap and _cap.probed:
                from vulnclaw.core.utils import _global_rate_limit
                try:
                    await _global_rate_limit.set_qps(_cap.safe_qps)
                except Exception as _rl_e:  # noqa: BLE001
                    logger.warning(f"🛡️ 应用探测 QPS 失败（沿用当前限流）: {_rl_e}")
                logger.info(f"🛡️ [容量探测] safe_qps={_cap.safe_qps:.1f}, safe_cc={_cap.safe_concurrency} ({_cap.signal}/{_cap.burst_ok})")
            self._capacity_probe = _cap
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"🛡️ 目标容量探测失败（沿用默认限流）: {e}")

    # 挂载点：目标反检测基线学习（容量探测之后、deep_recon 之前）。
    # 采样目标"正常页面"动态特征 → 自动推导蜜罐/假404 判定阈值，
    # 让 Audible 类 SPA 大站免于被固定阈值误判为蜜罐而停摆（零手动）。
    self._anti_scan_baseline = None
    if getattr(settings, "enable_anti_scan_baseline", True):
        try:
            from vulnclaw.core.target_anti_scan_baseline import detect_anti_scan_baseline
            _bs = await asyncio.wait_for(
                detect_anti_scan_baseline(
                    self.target,
                    # 2026-09-08: 复用运行时会话（带 auth cookie 的共享 session），
                    # 采样内容与运行时一致，避免"登录态 426 UUID vs 未登录采样 2"失配。
                    session=getattr(self, "session", None),
                    concurrency=2,  # 采样受限并发，避免对目标造成扫描耦合压力
                    samples=getattr(settings, "anti_scan_baseline_samples", 6),
                ),
                timeout=int(getattr(settings, "target_probe_timeout_s", 45) or 45),
            )
            if _bs and _bs.probed:
                logger.info(
                    f"🛡️ [反制基线] 目标动态特征峰值 uuid={_bs.sample_max_uuid} "
                    f"len={_bs.sample_max_len} → 阈值 uuid>{_bs.uuid_threshold} "
                    f"len>{_bs.min_text} ({_bs.fingerprint})"
                )
            self._anti_scan_baseline = _bs
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"🛡️ 反检测基线学习失败（沿用全局阈值）: {e}")
    if self._enable_deep_recon:
        await self._deep_recon(brief)
    if self.burp_available and self.burp_client:
        await self._fetch_from_burp(brief)
    try:
        arjun_params = await run_arjun(self.target, timeout=30)
        if arjun_params:
            brief["burp_params"] = list(set(brief.get("burp_params", []) + arjun_params))
            logger.info(f"   Arjun found hidden parameters: {len(arjun_params)}")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"Arjun 执行失败: {e}")
    # B: 同源链接爬虫，补 endpoint 覆盖率（默认深度2/上限80，同源+静态过滤+超时+去重）。
    # 让 /sqli /xss 等真实漏洞端点进入引擎扫描队列（深度侦察里的盲点击爬虫仅 deep 模式才跑）。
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
        )
        logger.info(f"   🕷️ [同源爬虫] 返回端点数: {len(_crawled or {})}")
        if not _crawled:
            # 防御：真扫环境下曾出现"共享会话返回空但独立会话正常"的场景
            # （检出率排查 2026-09-06）。空结果时用裸会话重试一次，绕过共享会话的状态干扰。
            logger.warning("   🕷️ [同源爬虫] 首次返回空——使用独立裸会话重试一次")
            try:
                import aiohttp as _aio
                async with _aio.ClientSession() as _bare:
                    _crawled = await crawl_same_origin(
                        self.target, session=_bare, max_depth=2, max_urls=80, render=False,
                        crawl_hash_routing=settings.crawl_hash_routing,
                        crawl_websocket=settings.crawl_websocket,
                        ws_endpoints=_ws,
                    )
                logger.info(f"   🕷️ [同源爬虫] 裸会话重试返回端点数: {len(_crawled or {})}")
            except Exception as _re:  # noqa: BLE001
                logger.warning(f"   🕷️ [同源爬虫] 裸会话重试失败: {_re}")
        if _crawled:
            # D5: URL 价值排序——带参数/API/敏感路径的端点优先进入扫描队列
            def _rank(u: str) -> int:
                _l = u.lower(); _s = 0  # noqa: E702 - 保持单行紧凑写法
                if '?' in _l:
                    _s += 3
                if any(k in _l for k in ('/api/', '/admin', '/login', '/console', '/config', '/user', '/account', '/dashboard', '/manage')):
                    _s += 2
                if _l.endswith(('.js', '.json', '.php', '.asp', '.aspx', '.jsp')):
                    _s += 1
                return _s + min(_l.count('/'), 5)
            _eps = [{"url": u, "params": p} for u, p in _crawled.items()]
            _eps.sort(key=lambda e: _rank(e["url"]), reverse=True)
            brief["crawled_endpoints"] = _eps
            logger.info(f"   🕷️ 同源链接爬虫发现 {len(_crawled)} 个可注入端点（已按价值排序）")
        if _ws:
            brief["ws_endpoints"] = sorted(_ws)
            logger.info(f"   🔌 发现 {len(_ws)} 个 WebSocket 端点（已纳入全局 WS 安全扫描）")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        # 检出率排查发现：此失败曾静默吞掉（debug 级），导致端点级 bundle 整段缺失。
        # 升级为 warning + 堆栈，让真扫环境下的爬虫异常直接可见。
        logger.warning(f"同源链接爬虫失败（不影响主流程，但端点覆盖受损）: {e}", exc_info=True)
        brief["crawled_endpoints"] = []
    session_mgr = get_session_manager()
    if session_mgr:
        cookies = session_mgr.get_cookies_for_url(self.target)
        brief["has_auth"] = bool(cookies)
    if brief.get("burp_cookies"):
        brief["has_auth"] = True
    # P4-1: Shodan / Censys 情报补全（未配置 API Key 时自动跳过）
    try:
        from vulnclaw.modules.intelligence import enrich_brief_with_intel
        await enrich_brief_with_intel(brief, domain=brief.get("domain", ""))
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"情报补全跳过: {e}")
    backfill_param_mining(brief)
    self._recon_brief = brief
    if self.burp_available:
        self._collaborator_domain = await self._get_collaborator_domain()
    logger.info("=" * 60)
    logger.info("📊 侦察汇总")
    logger.info(f"   Subdomains: {len(brief.get('subdomains', []))}")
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
    logger.info(f"   Parameters: {len(brief.get('url_params', [])) + len(brief.get('forms', [])) + len(brief.get('burp_params', []))}")
    if self._collaborator_domain:
        logger.info(f"   📡 Collaborator: {self._collaborator_domain}")
    model_stats = await self._get_model_stats()
    logger.info(f"   AI calls: {model_stats.get('total_calls', 0)}")
    for m, count in model_stats.get('per_model', {}).items():
        logger.info(f"      {m}: {count}")
    logger.info("=" * 60)
    # S3.1b: recon 收尾——把侦察发现写入 VectorMemory（跨会话学习，供 taskgen 阶段召回）
    _mem_writer = getattr(self, "_persist_recon_memory", None)
    if _mem_writer is not None:
        await _mem_writer()
async def _deep_recon(self, brief: dict):
    logger.info("   🚀 [深度侦察] 启动...")
    domain = brief["domain"]
    try:
        await asyncio.wait_for(self._deep_recon_internal(brief, domain), timeout=600)
        logger.info("   ✅ [深度侦察] 完成")
    except TimeoutError:
        logger.warning("   ⚠️ [深度侦察] 超时 (600s)，跳过剩余阶段，继续扫描")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"   ⚠️ [深度侦察] 异常: {e}")
async def _deep_recon_internal(self, brief: dict, domain: str):
    subs = []
    alive = []
    async def recon_subdomains():
        try:
            from vulnclaw.modules.recon import get_subdomains_async
            if _host_is_ip(self.target):
                logger.info("      📥 [1/10] 目标为 IP 地址，跳过子域名枚举（无意义且会挂起外部 API）")
                return []
            logger.info(f"      📥 [1/10] 收集子域名... start_ts={time.time():.3f}")
            return await asyncio.wait_for(
                get_subdomains_async(domain, compliant=False),
                timeout=120
            )
        except TimeoutError:
            logger.warning("      Subdomain collection timeout (120s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 子域名收集失败: {e}")
        return []
    async def recon_alive():
        try:
            from vulnclaw.modules.recon import alive_scan
            if not subs:
                logger.info("      📡 [2/10] 跳过存活探测（无子域名）")
                return []
            logger.info(f"      💚 [2/10] 存活探测 (全部 {len(subs)} 个子域名)...")
            loop = asyncio.get_running_loop()
            alive_list = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: alive_scan(subs, False)),
                timeout=180
            )
            # 指纹增强（EHole，可选外部工具）：缺失/超时/异常一律静默跳过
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 存活探测失败: {e}")
        return []
    async def run_group1():
        nonlocal subs, alive
        group1_start = time.time()
        logger.info(f"      🚀 [并发组1] 启动 1-7 步骤 start_ts={group1_start:.3f}")
        group1_results = await asyncio.gather(
            recon_subdomains(), recon_nuclei(), recon_js(),
            recon_ports(), recon_ffuf(), recon_collaborator(),
            return_exceptions=True,
        )
        group1_elapsed = time.time() - group1_start
        logger.info(f"      ✅ [并发组1] 完成，耗时 {group1_elapsed:.2f}s")
        subs_result = group1_results[0]
        subs = subs_result if isinstance(subs_result, list) else []
        brief["subdomains"] = subs
        logger.info(f"         ✅发现 {len(subs)} 个子域名")
        alive_start = time.time()
        alive_result = await recon_alive()
        alive = alive_result if isinstance(alive_result, list) else []
        brief["alive_assets"] = alive
        logger.info(f"         ✅发现 {len(alive)} 个存活资产，耗时 {time.time() - alive_start:.2f}s")
        for index, result in enumerate(group1_results[1:], start=3):
            if isinstance(result, Exception):
                logger.warning(f"      ⚠️ 步骤 {index} 异常（不影响主流程）: {result}")
    async def recon_nuclei():
        try:
            from vulnclaw.modules.vuln_scanner import run_nuclei_async, verify_nuclei_with_ai_async
            logger.info(f"      🔬 [3/10] Nuclei CVE 扫描... start_ts={time.time():.3f}")
            results = await asyncio.wait_for(run_nuclei_async(
                self.target, severity="critical,high,medium,low", timeout=settings.nuclei_run_timeout,
                tech_stack=brief.get("tech_stack", [])), timeout=settings.nuclei_run_timeout + 30)
            brief["nuclei_results"] = cap(results, settings.max_nuclei_results)
            if results:
                logger.info(f"      🔬 AI正在过滤 {len(results)} 条nuclei结果...")
                for item in await verify_nuclei_with_ai_async(results, self.target):
                    if item.get("ai_verdict") == "真实漏洞":
                        self._add_finding({
                            "type": f"Nuclei: {item.get('info', '未知')}",
                            "severity": item.get("severity", "Medium"),
                            "evidence": item.get("matched", "")[:200],
                            "url": item.get("url", self.target), "source": "nuclei",
                            "confidence": "高", "ai_reason": item.get("ai_reason", ""),
                        })
                        self._nuclei_findings += 1
            else:
                logger.info("      Nuclei found no high-severity issues")
        except TimeoutError:
            logger.warning("      Nuclei scan timeout (150s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                        # 2026-09-08: scheme 白名单——仅 http(s):// 或 / 开头才允许；
                        # htttps://、tps://、data: 等畸形 scheme 直接跳过，不再进入 E5/请求层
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
                    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        logger.debug(f"         ⚠️ JS 分析失败 {js_url[:100]}: {e}")
                        return {}
            results = await asyncio.gather(*(analyze_one(u) for u in js_urls))
            brief["js_endpoints"] = cap(
                list({ep for r in results for ep in (r.get("api_endpoints") or [])}), settings.max_js_endpoints)
            logger.info(f"         ✅发现 {len(brief['js_endpoints'])} 个 API 端点")
            # D3: 将泄露的 SourceMap URL 上报为信息泄露类 finding。
            # 此前 JSDeepAnalyzer 仅 logger.info 打印 source_map_url，未进入最终报告，导致该暴露被漏报。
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 端口扫描失败: {e}")
    async def recon_ffuf():
        if not self._enable_ffuf:
            return
        try:
            from vulnclaw.modules.vuln_scanner import run_ffuf_async
            logger.info(f"      📂 [6/10] 目录爆破... start_ts={time.time():.3f}")
            dirs = await asyncio.wait_for(run_ffuf_async(self.target, concurrency=20), timeout=120)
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
            logger.warning("      Directory brute-force timeout (120s), skipping")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 目录爆破失败: {e}")
    async def recon_collaborator():
        if self.burp_available:
            logger.info(f"      📡 [7/10] 获取Collaborator... start_ts={time.time():.3f}")
            self._collaborator_domain = await self._get_collaborator_domain()
            if self._collaborator_domain:
                logger.info(f"         ✅{self._collaborator_domain}")
    await run_group1()
    async def recon_static_endpoints():
        logger.info("      🛰️[8/10] 静态端点收割...")
        try:
            from vulnclaw.modules.recon import EndpointCollector
            collector = EndpointCollector(
                session=self.session,
                burp_client=self.burp_client if self.burp_available else None
            )
            # ⚠️ 2026-09-17 编排加固：collect() 内部串联了 10+ 次外部工具调用
            #   （cdncheck → waybackurls/gau → waybackrobots → katana×N → gospider×N
            #    → fff → anew → unfurl），单次耗时累加可观。此前这里**没有外层超时**，
            #   任一环节卡住都会把 [8/10] 步骤乃至整个并发组拖住。
            #   现与本文件其它步骤（如子域收集处的 asyncio.wait_for(..., 120)）保持
            #   一致的硬超时纪律；超时按"静态收割失败、不影响主流程"处理。
            #
            #   超时值 300s 的依据（实测 + 预算约束）：
            #     ① recon 阶段自身的自适应预算是单目标 480s（`_recompute_phase_budget`），
            #        本步骤只是 recon 的 [8/10] 一步，**内层必须 < 外层**（该文件既有纪律）；
            #     ② 内部耗时主项是 katana：30 目标 ÷ 5 并发，配合我们在
            #        `_crawl_subdomains` 里给 run_tool 显式设的 45s 上限 ⇒ 约 6 波 × 45s
            #        ≈ 270s，其余步骤（cdncheck/gau/waybackurls/robots/fff/anew/unfurl）
            #        合计约数十秒。
            #     故 300s 既能容纳正常收完，也能在真正卡死时把本步骤干净切断
            #     （外层 recon 预算仍有 ~180s 余量给后续步骤）。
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
                brief["js_endpoints"] = cap(list(set(existing + unique_endpoints)), settings.max_js_endpoints)
                logger.info(f"      📤 导入 {len(unique_endpoints[:1000])} 个静态端点注入迭代子池")
                # 合流（2026-09-07 大站修复）：静态收割的多源端点（历史/备用/备选/gospider/robots/JS）
                # 过去只入迭代子池、从不进引擎任务池——大站爬出的数百端点被丢。现并入 crawled_endpoints，
                # TaskGen 端点级任务直接消费；总量护栏防任务爆炸。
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
                    brief["crawled_endpoints"] = _M + _new
                    logger.info(f"      🔗 合流 {len(_new)} 个静态端点 → crawled_endpoints（累计 {len(_M)} + {len(_new)}）")
            auto_import = os.getenv("ENABLE_BURP_IMPORT", "false").lower() == "true"
            if self.burp_available and self.burp_client and auto_import:
                try:
                    await collector.import_to_burp(endpoints, limit=200)
                    logger.info(f"      📥 导入 {min(200, len(unique_endpoints))} 个端点到Burp")
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.warning(f"      ⚠️ Burp导入失败: {e}")
            else:
                logger.info(f"      Burp import skipped: {len(unique_endpoints)} endpoints")
        except TimeoutError:
            logger.warning("      ⚠️ 静态收割超时（300s 硬上限），跳过本步骤（不影响主流程）")
        except ImportError as e:
            logger.warning(f"      ⚠️ EndpointCollector 导入失败: {e}")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                    if isinstance(d, dict): return d.get('path') or d.get('url') or d.get('endpoint') or ''  # noqa: E701 - 保持单行紧凑写法
                    return d if isinstance(d, str) else str(d)
                seed_urls.extend([
                    self.target.rstrip('/') + ('/' + p if not p.startswith('/') else p)
                    for d in cap(brief["found_dirs"], settings.max_found_dirs)
                    for p in [_dp(d)] if p
                ])
            seed_urls = cap(list(set(seed_urls)), settings.max_crawl_seed_urls)
            iterative_urls = await self._iterative_api_explorer(seed_urls, max_rounds=settings.max_crawl_rounds)
            if iterative_urls:
                brief["js_endpoints"] = cap(list(set(brief.get("js_endpoints", []) + iterative_urls)), settings.max_iterative_urls)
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
                    brief["crawled_endpoints"] = _M2 + _new2
                    logger.info(f"      🔗 合流 {len(_new2)} 个迭代端点 → crawled_endpoints")
            else:
                logger.info("         ⛔ 迭代未发现新端点")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 多轮迭代异常（不影响主流程）: {e}")
    group2_start = time.time()
    logger.info(f"      🚀 [并发组2] 启动 8-9 步骤 start_ts={group2_start:.3f}")
    group2_results = await asyncio.gather(
        recon_static_endpoints(), recon_iterative(), return_exceptions=True
    )
    for index, result in enumerate(group2_results, start=8):
        if isinstance(result, Exception):
            logger.warning(f"      ⚠️ 步骤 {index} 异常（不影响主流程）: {result}")
    logger.info(f"      ✅ [并发组2] 完成，耗时 {time.time() - group2_start:.2f}s")

    ## ===== B4 资产面枚举端（道3）：6 面并发 + 授权合并进目标池（2026-09-11） =====
    if getattr(settings, "asset_surface_enabled", True):
        try:
            from vulnclaw.modules.asset_surface import enumerate_asset_surface
            _surface = await asyncio.wait_for(
                enumerate_asset_surface(self.target, domain=domain, brief=brief),
                timeout=int(getattr(settings, "asset_surface_budget_s", 90) or 90) + 10,
            )
            if _surface and isinstance(_surface, dict):
                brief["asset_surface"] = _surface
                # 授权范围内新端点并入 crawled_endpoints（TaskGen 端点级任务直接消费）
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
                        brief["crawled_endpoints"] = _M4 + _new4
                        logger.info(f"      \U0001F517 [B4] 合流 {len(_new4)} 个资产面端点 → crawled_endpoints")
                # 移动端/新子域候选并入 subdomains（活存部分已被 B4 内部校验）
                _sd = list(dict.fromkeys(_surface.get("subdomains_candidates") or []))
                if _sd:
                    brief["subdomains"] = list(
                        dict.fromkeys(list(brief.get("subdomains") or []) + _sd)
                    )
        except Exception as _be:  # noqa: BLE001
            logger.warning(f"      \u26A0\uFE0F [B4] 资产面枚举失败（不影响主流程）: {_be}")

async def _iterative_api_explorer(self, seed_urls: list[str], max_rounds: int = 8) -> list[str]:
    discovered = set()
    queue = list(seed_urls)
    round_num = 0; visited = set()  # noqa: E702 - 保持单行紧凑写法
    logger.info(f"   Iterative API explorer started: {len(seed_urls)} seed URLs, max {max_rounds} rounds")
    while queue and round_num < max_rounds:
        round_num += 1
        next_queue = []
        batch = cap(queue, settings.max_crawl_batch)
        logger.info(f"      💚 第{round_num} 轮：处理 {len(batch)} 个URL")
        _cc = get_safe_concurrency() or int(getattr(settings, "max_crawl_concurrency", 0) or 16)
        _sem = asyncio.Semaphore(_cc)

        async def _explore_one(u: str):
            async with _sem:
                if u in visited:
                    return
                visited.add(u)
                _url = urlparse(self.target)._replace(path=u).geturl() if u.startswith('/') else u
                try:
                    resp = await async_get(_url, session=self.session, timeout=10)
                    status, text = resp[0], resp[1]
                    if status != 200:
                        return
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
                    except BaseException:  # noqa: BLE001 - T15: 需保证清理故捕获 BaseException（勿改语义，待单独评估）
                        audit_suppressed()
                    if isinstance(resp, tuple) and len(resp) > 2:
                        location = resp[2].get('Location', '')
                        if location and location.startswith('/'):
                            full = urlparse(self.target)._replace(path=location).geturl()
                            if full not in visited:
                                next_queue.append(full)
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug(f"         ⚠️ 探索 {_url} 失败: {e}")

        await asyncio.gather(*[_explore_one(u) for u in batch], return_exceptions=True)
        queue = cap(list(set(next_queue)), settings.max_crawl_batch)
        logger.info(f"      ✅第{round_num} 轮完成！发现 {len(queue)} 个新URL")
    logger.info(f"   ✅ [多轮迭代] 完成，共发现 {len(discovered)} 个唯一URL")
    return list(discovered)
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
async def _fetch_from_burp(self, brief: dict):
    logger.info("   🔌 [Burp] 获取历史数据...")
    try:
        history = await self.burp_client.get_history_since(0, limit=100)
        if history:
            logger.info(f"      Burp history entries: {len(history)}")
            params_found = set()
            for item in history[:50]:
                url = item.get('url', '')
                if '?' in url:
                    for part in url.split('?')[1].split('&'):
                        if '=' in part:
                            pname = part.split('=')[0]
                            if pname and pname not in self._safe_params:
                                params_found.add(pname)
            brief["burp_params"] = list(params_found)
            logger.info(f"      Burp hidden parameters: {len(params_found)}")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"Burp历史获取失败: {e}")
    try:
        _burp_domain = urlparse(self.target).netloc
        cookies = await self.burp_client.get_cookies_from_history(limit=100, target_domain=_burp_domain)
        if cookies:
            target_domain = _burp_domain
            for domain, cookie_dict in cookies.items():
                if target_domain in domain or domain in target_domain:
                    brief["burp_cookies"] = cookie_dict
                    logger.info(f"      🍪 Burp获取 {len(cookie_dict)} 个Cookie")
                    break
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        audit_suppressed()
    try:
        tokens = await self.burp_client.get_tokens_from_history(limit=100)
        if tokens:
            target_domain = urlparse(self.target).netloc
            for domain, token_dict in tokens.items():
                if target_domain in domain or domain in target_domain:
                    brief["burp_tokens"] = token_dict
                    logger.info(f"      🔑 Burp获取 {len(token_dict)} 个Token")
                    break
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        audit_suppressed()
    # 步骤2 修复：原逻辑把 Burp 知识库的 issue 类型定义（静态目录）
    # 当作目标漏洞加入 findings，属于严重误报，已移除。
    # 真实的 Burp 扫描结果应通过 send_to_scanner 提交后用
    # get_scan_issues(scan_id) 拉取（见 orchestrator 集成，步骤3）。
async def _get_collaborator_domain(self) -> str | None:
    if not self.burp_available:
        return None
    try:
        result = await self.burp.collaborator("get_domain")
        if result and result.get("domain"):
            self.burp._interactsh_domain = result["domain"]
            return result["domain"]
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        audit_suppressed()
    return None
async def _check_collaborator_callback(self):
    if not self._collaborator_domain:
        return
    try:
        logger.info(f"💚 [Collaborator] 检查回调: {self._collaborator_domain}")
        results = await self.burp.collaborator("check")
        if results and results.get("results"):
            logger.info(f"   Collaborator callbacks: {len(results['results'])}")
            for item in results["results"]:
                self._add_finding({
                    "type": "带外交互 (OOB)",
                    "severity": "High",
                    "evidence": f"收到 {item.get('type', 'unknown')} 回调: {item.get('data', '')[:100]}",
                    "url": self.target,
                    "source": "burp_collaborator",
                    "confidence": "high",
                })
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"Collaborator 回调检查失败: {e}")
def _detect_tech(self, headers: dict, text: str) -> list[str]:
    techs = []
    server = headers.get("Server", "")
    if server:
        techs.append(server)
    x_powered = headers.get("X-Powered-By", "")
    if x_powered:
        techs.append(x_powered)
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
    return list(set(techs))[:10]
async def _persist_recon_memory(self):
    """S3.1b: recon 收尾——把本次侦察发现（host/URL/技术栈/端口）写入 VectorMemory。

    与扫描收尾 _persist_scan_memory 互补，让 taskgen 阶段能召回同指纹历史经验。
    开关 scan_memory_enabled=False / 无 memory / 空 brief 一律静默跳过，绝不抛错。
    """
    if not getattr(settings, "scan_memory_enabled", True):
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


__all__ = ['_check_collaborator_callback', '_deep_recon', '_deep_recon_internal', '_detect_tech', '_extract_strings_from_json', '_fetch_from_burp', '_get_collaborator_domain', '_is_likely_id', '_iterative_api_explorer', '_persist_recon_memory', '_recon']

