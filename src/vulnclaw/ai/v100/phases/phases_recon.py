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
                    # 2026-09-22：参数名卫生闸门 —— 丢弃模板片段（`<%- year %>`、`{{x}}`）
                    # 与非法字符碎片；`amp;xxx` 这类 HTML 实体残留按修复后名字使用
                    # （原样放行 = 注入 `amp;xxx=payload`，不是真实参数 ⇒ 必然误报且白烧 90s/任务）。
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
    # 2026-09-22：宿主闸门 —— 池文件全局共享，若不按目标域过滤会把**其它目标/本地靶场**
    # 的历史候选回灌进来（实测 900 条 `127.0.0.1:8090` 残留 ⇒ 队列虚高 + 同一参数被跑 20~68 次）。
    if pool:
        pool = param_candidates_for_host(pool, str(brief.get("target") or "") or "")
    if _bad_names:
        logger.info(
            f"   [SP15.2] 参数名卫生闸门已剔除 {_bad_names} 条"
            f"（模板片段/HTML 实体残留/页面文本单词，见 is_sane_param_name）")
    if pool and callable(brief_param_mining):
        brief["param_mining"] = brief_param_mining(brief, pool)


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
            # 2026-10-30：well-known/静态收割常以**路径形态**入池（{"url": "/.env"}），
            # 只按 http 前缀提取会把 4 条全丢 ⇒ 生产侧挖参恒空转。路径拼 target 成完整 URL。
            urls.append(_tgt + _u)
    if not urls:
        logger.info(
            f"   🔎 [参数挖掘] crawled_endpoints 中无 http 端点（共 {len(eps)} 条），跳过生产侧挖参")
        return
    try:
        mined = await mine_params_for_endpoints(
            urls, session=session, max_endpoints=10)
    except Exception as e:  # noqa: BLE001 - T15
        logger.warning(f"参数挖掘失败（不影响主流程）: {e}")
        return
    if not mined:
        return
    written = 0
    try:
        written = append_param_candidates(mined)
    except Exception as e:  # noqa: BLE001 - T15（池写失败不影响 brief 合并）
        logger.warning(f"参数候选池写入失败: {e}")
    brief["param_mining"] = brief_param_mining(brief, mined)
    logger.info(
        f"   🔎 [参数挖掘] {len(mined)} 个候选（入池 {written}），"
        f"已并入 brief['param_mining']（共 {len(brief['param_mining'])}）")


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
        "has_auth": False, "apis": [], "subdomains": [],
        "alive_assets": [], "nuclei_results": [], "js_endpoints": [],
        "crawled_endpoints": [], "open_ports": [], "found_dirs": [],
        # 2026-10-18 P0：「没测完」与「没有」必须可区分（缺口如实记账）
        "recon_gaps": [], "alive_assets_measured": None,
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
        # 2026-09-19 契约修复：此处原写 `{"status":…, "text":…, "headers":…}`（dict）。
        # 唯一读者 `phases_executor._execute_engine_check` 把它当 `(status, text, headers)`
        # 传给 `engine.check(normal_resp=…)`，而引擎按「tuple 或 aiohttp 响应对象」二态兼容
        # —— dict 是无人兜的第三态：9 个引擎直接 TypeError（coverage.json 实测 ran=0/failed=n，
        # 如 xxe×4、nosql、ssti、el_injection、ssrf、jwt、container_security、crlf、deserialization），
        # 另有十余个经 `get_normal_text/status` 拿到**空基线**（守卫恒真/分支静默关闭）。
        self._cache_normal_response(self.target, (status, text, headers))
        logger.info(f"   🔎 状态码: {status}, 技术栈: {brief['tech_stack']}")
        logger.info(f"   📋 参数: {len(brief['url_params'])} URL, {len(brief['forms'])} 表单")
        logger.info(f"   API endpoints: {len(brief['apis'])}")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"侦察失败: {e}")
    if brief["status"] <= 0:
        # 首次探测失败（超时/被拒/代理卡住）→ 直连重试一次（30s）
        try:
            resp2 = await async_get(self.target, timeout=30, proxy=None, no_retry=True)
            status2, text2, headers2 = resp2
            if status2 > 0:
                brief["status"] = status2
                brief["tech_stack"] = self._detect_tech(headers2, text2)
                # 同上：直连重试路径同样写 tuple（契约统一，见上方注释）
                self._cache_normal_response(self.target, (status2, text2, headers2))
                logger.info(f"   🔎 直连重试成功 状态码: {status2}, 技术栈: {brief['tech_stack']}")
        except Exception as e2:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"侦察直连重试失败: {e2}")
    # 挂载点：目标请求能力探测（首次存活探测成功之后、deep_recon 之前）。
    # 结果经模块注册表全局可读，下游消费点（爬虫/全局RPS/引擎并发）无需传参；
    # 探测失败/超时仅告警，绝对不影响主流程（probed=False → 消费点回退默认值）。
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"🛡️ 目标容量探测失败（沿用默认限流）: {e}")

    # 挂载点：目标反检测基线学习（容量探测之后、deep_recon 之前）。
    # 采样目标"正常页面"动态特征 → 自动推导蜜罐/假404 判定阈值，
    # 让 Audible 类 SPA 大站免于被固定阈值误判为蜜罐而停摆（零手动）。
    self._anti_scan_baseline = None
    if settings.enable_anti_scan_baseline:
        try:
            from vulnclaw.core.target_anti_scan_baseline import detect_anti_scan_baseline
            _bs = await asyncio.wait_for(
                detect_anti_scan_baseline(
                    self.target,
                    # 2026-09-08: 复用运行时会话（带 auth cookie 的共享 session），
                    # 采样内容与运行时一致，避免"登录态 426 UUID vs 未登录采样 2"失配。
                    session=getattr(self, "session", None),
                    concurrency=2,  # 采样受限并发，避免对目标造成扫描耦合压力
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"🛡️ 反检测基线学习失败（沿用全局阈值）: {e}")
    if self._enable_deep_recon:
        await self._deep_recon(brief)
    try:
        arjun_params = await run_arjun(self.target, timeout=30)
        if arjun_params:
            brief["url_params"] = sorted(set(brief.get("url_params") or []) | set(arjun_params))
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
            crawled_by_us=_crawl_registry(self),
        )
        logger.info(f"   🕷️ [同源爬虫] 返回端点数: {len(_crawled or {})}")
        if not _crawled:
            # 防御：真扫环境下曾出现"共享会话返回空但独立会话正常"的场景
            # （检出率排查 2026-09-06）。空结果时用裸会话多轮重试（每轮新建独立
            # 裸会话，带退避 2s→5s，共 3 次尝试），绕过共享会话的状态干扰；
            # 单次重试曾撞上瞬时网络窗口超时（2026-11-04 复扫 Timeout after 10s，
            # 同时刻宿主直连与 async_get 12 连发全成功）⇒ 升级为带退避的多轮重试。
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
            # 见 docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md —— 原为 `= _eps` 整体赋值，会把前序来源已入池的端点全丢掉；且不同来源写出的形态不一（字典/裸字符串），只认 str 的消费方（IDOR/不变量/竞态/探针/playbook）随即全拿 0 候选。故改为 merge_endpoints（去重合并、保序、参数取并集、形态统一为字典）。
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        # 检出率排查发现：此失败曾静默吞掉（debug 级），导致端点级 bundle 整段缺失。
        # 升级为 warning + 堆栈，让真扫环境下的爬虫异常直接可见。
        logger.warning(f"同源链接爬虫失败（不影响主流程，但端点覆盖受损）: {e}", exc_info=True)
        # 见 docs/records/incidents/2026-09-21-burp-endpoint-pool-overwrite.md —— 原为 `= []`：爬虫一失败就把前序来源已入池的端点也扔掉（与上面覆盖事故同源）。改为只告警、不动已有素材。
        logger.warning(
            f"   🕷️ [同源爬虫] 失败但**保留已有端点池** "
            f"{len(brief.get('crawled_endpoints') or [])} 条")
    session_mgr = get_session_manager()
    if session_mgr:
        cookies = session_mgr.get_cookies_for_url(self.target)
        brief["has_auth"] = bool(cookies)
    # P4-1: Shodan / Censys 情报补全（未配置 API Key 时自动跳过）
    try:
        from vulnclaw.modules.intelligence import enrich_brief_with_intel
        await enrich_brief_with_intel(brief, domain=brief.get("domain", ""))
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"情报补全跳过: {e}")
    # SP15.2-B（2026-10-30）：生产侧参数挖掘——collect 尾部钩子被并发组2 的 14s
    # 时间片收口掐死（静态端点收割每次收口都在外部工具步骤，挖参钩子从未执行），
    # 池恒空 ⇒ taskgen 拿空 param_mining ⇒ 8791 靶场全漏报。改为在主链里对
    # crawled_endpoints（同源爬虫/静态收割已合并完）主动挖参，先于回灌执行。
    try:
        await produce_param_mining(brief, session=self.session)
    except Exception as e:  # noqa: BLE001 - T15：生产侧挖参失败不得中断主流程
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
    # S3.1b: recon 收尾——把侦察发现写入 VectorMemory（跨会话学习，供 taskgen 阶段召回）
    _mem_writer = getattr(self, "_persist_recon_memory", None)
    if _mem_writer is not None:
        await _mem_writer()
async def _deep_recon(self, brief: dict):
    logger.info("   🚀 [深度侦察] 启动...")
    domain = brief["domain"]
    # 2026-09-20（诊断实证后修复）：预算此前**硬编码 600s**，且内层 nuclei 单次就吃 600s
    # （NUCLEI_RUN_TIMEOUT）⇒ 超时后"跳过剩余阶段"，实测 pornbox 一轮 API 端点 0 / 目录 0 /
    # 子域 0，只剩首页素材，引擎全在空跑。现在：①预算可配（DEEP_RECON_TIMEOUT_S）；
    # ②记录**哪些步骤真跑完**，超时告警直接点名缺口（而不是只说"跳过剩余阶段"）；
    # ③nuclei 内部按剩余预算自我收敛（见 recon_nuclei），不再独占整段预算。
    _budget = float(settings.deep_recon_timeout_s or 600)
    self._deep_recon_deadline = time.time() + _budget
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
    except Exception:  # noqa: BLE001 - 缺口记账失败绝不影响侦察主流程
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
        # 预算几乎耗尽时仍给一个**极小切片**，而不是 None（= 不限速）：
        # 不限速的话本段会一路跑满，外层 wait_for 到点发 CancelledError 穿透
        # except Exception，后面那个并发组又不可达 —— 正是 2026-10-18 P0 的机制。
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
            except Exception:  # noqa: BLE001 - 记账失败绝不影响步骤结果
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
    except Exception as e:  # noqa: BLE001 - 探测失败一律按不可达处理，绝不冒泡
        return False, f"{type(e).__name__}: {e}", 0
    try:
        _code = int(status or 0)
    except (TypeError, ValueError):
        _code = 0
    if _code > 0:
        return True, f"HTTP {_code}", _code
    _why = str(body or "").strip().replace("\n", " ")[:120]
    return False, _why or "无响应", 0


async def _deep_recon_internal(self, brief: dict, domain: str):
    subs = []
    alive = []
    # 主目标本段侦察内只探一次：nuclei 在并发组1 里先跑、alive 在其后串行跑，
    # 两者共用同一次探测结果（目标已死时省掉第二次等待）。
    _liveness_cache: list = []
    # 单目标形态下「主目标已被判定不可达」的**证据**（一旦写入即代表真的测过）。
    # 见文件末尾并发组2 前的闸门：目标已死时不再对同一死目标做静态收割 / 爬虫 /
    # well-known 主动探测（2026-10-25 实测：死目标上 well-known 探测按 340 候选 ×
    # 6s 超时 + A 类保底重试白烧 36s，与 nuclei 599s 同型的「盲打已死目标」缺陷）。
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 子域名收集失败: {e}")
        return []
    async def recon_alive():
        try:
            from vulnclaw.modules.recon import alive_scan
            if not subs:
                # "没有子域名" ≠ "没有目标"（2026-10-19 实测事故）：单目标 / IP 靶机的
                # 子域名枚举本来就返回 []，旧代码在此直接 return [] ⇒ 存活探测 0.00s
                # 被跳过、目标死没死无人知晓，nuclei 于是盲跑满 599s。
                # 现在改为**对主目标本身**做一次轻量探测；命中就合成一条 alive 条目
                # （与 alive_scan 返回的 dict 形状一致，cve_nuclei / taskgen 都认这个形状）。
                logger.info(f"      💚 [2/10] 无子域名 ⇒ 直接探测主目标存活: {self.target} "
                            f"start_ts={time.time():.3f}")
                _ok, _detail, _code = await _main_liveness()
                if not _ok:
                    logger.info(f"         ⚠️ 主目标不可达（{_detail}）⇒ 存活资产 0 个")
                    # 2026-10-25：把「真的测过、且确实不可达」留成证据，供并发组2 收口。
                    # ⚠️ 只记**测过**的结论：`_main_liveness()` 有缓存，nuclei 闸门也调它，
                    # 一次探测结论两处复用（此处绝不新增第二次请求）。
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
        # 组1 自带时间片：它只允许吃掉「剩余预算」的一部分，剩下的一定留给组2。
        # 到点由本 wait_for 转成**本地** TimeoutError（不是 CancelledError），
        # 于是被下面已有的 except Exception 兜住、就地如实记缺口，绝不冒泡饿死组2。
        _g1_slice = _budget_slice(getattr(self, "_deep_recon_deadline", None), 0.6, floor=20.0)
        try:
            if _g1_slice:
                group1_results = await asyncio.wait_for(
                    asyncio.gather(
                        self._track_deep_step("subdomains", recon_subdomains()),
                        self._track_deep_step("nuclei", recon_nuclei()),
                        self._track_deep_step("js", recon_js()),
                        self._track_deep_step("ports", recon_ports()),
                        self._track_deep_step("ffuf", recon_ffuf()),
                        return_exceptions=True,
                    ),
                    timeout=_g1_slice,
                )
            else:
                group1_results = await asyncio.gather(
                    self._track_deep_step("subdomains", recon_subdomains()),
                    self._track_deep_step("nuclei", recon_nuclei()),
                    self._track_deep_step("js", recon_js()),
                    self._track_deep_step("ports", recon_ports()),
                    self._track_deep_step("ffuf", recon_ffuf()),
                    return_exceptions=True,
                )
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
                if _g1s not in (getattr(self, "_deep_recon_done", None) or []):
                    _record_recon_gap(brief, _g1s, f"并发组1 时间片 {_g1_slice:.0f}s 到点未跑完")
            group1_results = []
        subs_result = group1_results[0] if group1_results else None
        subs = subs_result if isinstance(subs_result, list) else []
        brief["subdomains"] = subs
        logger.info(f"         ✅发现 {len(subs)} 个子域名")
        alive_start = time.time()
        # alive 是**串行 await**（不在 :424 的 gather 保护内）：此前它超时会让 TimeoutError
        # 穿透 run_group1() 冒泡出去，导致 :573 之后的并发组2（含爬虫 recon_iterative）整段不可达
        # ⇒ 17 个首页链接一次都没进端点池，95 个检测引擎全部盲打。
        # 单步超时只表示「本步没测完」，如实记缺口（_track_deep_step 的 finally 已负责记账），
        # 绝不允许它冒泡打断整段侦察，也绝不当作「无存活资产」。
        # alive 单步也自带时间片：它内部是 run_in_executor + wait_for(recon_enum_timeout_s=180s)，
        # 外层取消打不断线程里的阻塞调用，只能等它自己到点。这里再切一刀且切片可中断，
        # 到点转成**本地** TimeoutError 被下面已有的 except 兜住，预算立刻让给组2。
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
        except Exception as _alive_e:  # noqa: BLE001 - 单步异常不得中断整段侦察
            alive_result = None
            logger.warning(f"      ⚠️ [深度侦察] alive 异常（不影响主流程）: {_alive_e}")
            _record_recon_gap(brief, "alive", f"alive 异常：{_alive_e}")
            brief["alive_assets_measured"] = False
        alive = alive_result if isinstance(alive_result, list) else []
        brief["alive_assets"] = alive
        if brief.get("alive_assets_measured") is None:
            brief["alive_assets_measured"] = True
        logger.info(f"         ✅发现 {len(alive)} 个存活资产，耗时 {time.time() - alive_start:.2f}s")
        for index, result in enumerate(group1_results[1:], start=3):
            if isinstance(result, Exception):
                logger.warning(f"      ⚠️ 步骤 {index} 异常（不影响主流程）: {result}")
    async def recon_nuclei():
        try:
            from vulnclaw.modules.vuln_scanner import run_nuclei_async, verify_nuclei_with_ai_async
            # 2026-09-20：nuclei 单次调用原样用 NUCLEI_RUN_TIMEOUT（生产 600s）= 独吞整段
            # 深度侦察预算，导致 JS/端口/目录等同组步骤全被截断。改为按**剩余预算**收敛：
            # 最多用一半剩余时间，且给同组步骤留下 ≥90s。
            _dl = float(getattr(self, "_deep_recon_deadline", time.time() + 600))
            _rem = max(90.0, (_dl - time.time()) * 0.5)
            # 见 docs/records/incidents/2026-09-21-nuclei-deep-recon-throughput.md —— 根因是**吞吐**不是模板（RATE_LIMIT=2 × 27k 模板 ⇒ 600s 覆盖率约 4%）⇒ nuclei 只在"定向"时跑（severity 收窄 critical,high）；240s 连 13,742 模板的元数据加载都不够故上调 600，安全性由下方 min(剩余×0.5, 本值) 保证，只是天花板。
            _drn = float(settings.deep_recon_nuclei_timeout_s or 600)
            _nuc_to = float(min(int(settings.nuclei_run_timeout or 600), _rem, _drn))
            # 可达性闸门（2026-10-19 实测事故）：nuclei 与 subdomains 同在并发组1，
            # 拿不到 alive 的结论，此前对**已死**目标照样按 _nuc_to≈599s 盲跑模板，
            # 独吞整段深度侦察预算（r7_standard.log：[并发组1] 599.83s，期间零网络活动）。
            # 先花 ≤8s 探一次主目标：不可达就地收口（如实记缺口 + 写明原因与耗时），
            # 可达则完全维持原逻辑（severity / 预算口径一律不变）。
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
            # 2026-10-20（F1）：必须把进程预算显式传下去。此前只传 concurrency ⇒
            # run_ffuf_async 内部取自身默认 timeout=120s，外层 wait_for 的 600s
            # 完全管不到**进程** ⇒ 563 条字典 @2rps≈282s 必被 120s 杀掉、
            # `-o json` 0B ⇒ 端点池只剩前几条（检出率塌陷的真因之一）。
            # 这里留 30s 余量：进程预算 = recon_ffuf_timeout_s - 30 < 外层 wait_for，
            # 保证**进程先自然结束/被 run_tool 收掉**，而不是外层 wait_for 抢跑杀掉。
            _ffuf_budget = max(60, int(settings.recon_ffuf_timeout_s) - 30)
            dirs = await asyncio.wait_for(
                run_ffuf_async(
                    self.target,
                    concurrency=settings.recon_ffuf_concurrency,
                    timeout=_ffuf_budget,
                    # 2026-10-25（清单4）：传调用点标注 ⇒ ffuf 不可用时账本里的
                    # 降级事件能直接指回这里（dir_brute 无第二候选，必须可定位）。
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
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ 目录爆破失败: {e}")
    # 并发组1 失败/超时**绝不允许**饿死并发组2：组2 含静态端点收割与爬虫（recon_iterative），
    # 是端点池的主要来源。此前组1 内 alive 单步串行 await 的 TimeoutError 冒泡即可让整段组2 不可达，
    # 实测三次真实扫描里首页 17 个链接一次都没进过端点池。组1 的缺口已在组内如实 WARNING，此处只兜底不掩盖。
    try:
        await run_group1()
    except Exception as _g1_e:  # noqa: BLE001 - 组1 失败不得跳过组2
        logger.warning(f"      ⚠️ [并发组1] 未完整结束（不影响组2 继续）: {_g1_e}")
        _record_recon_gap(brief, "group1", f"并发组1 未完整结束：{_g1_e}")
    async def recon_static_endpoints():
        logger.info("      🛰️[8/10] 静态端点收割...")
        try:
            from vulnclaw.modules.recon import EndpointCollector
            collector = EndpointCollector(
                session=self.session
            )
            # ⚠️ 2026-09-17 编排加固：collect() 内部串联了 10+ 次外部工具调用
            #   （cdncheck → gau → katana×N → rad×N → anew → unfurl），单次耗时累加可观。
            #   此前这里**没有外层超时**，
            #   任一环节卡住都会把 [8/10] 步骤乃至整个并发组拖住。
            #   现与本文件其它步骤（如子域收集处的 asyncio.wait_for(..., 120)）保持
            #   一致的硬超时纪律；超时按"静态收割失败、不影响主流程"处理。
            #
            #   超时值 300s 的依据（实测 + 预算约束）：
            #     ① recon 阶段自身的自适应预算是单目标 480s（`_recompute_phase_budget`），
            #        本步骤只是 recon 的 [8/10] 一步，**内层必须 < 外层**（该文件既有纪律）；
            #     ② 内部耗时主项是 katana：30 目标 ÷ 5 并发，配合我们在
            #        `_crawl_subdomains` 里给 run_tool 显式设的 45s 上限 ⇒ 约 6 波 × 45s
            #        ≈ 270s，其余步骤（cdncheck/gau/anew/unfurl）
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
                # 合流（2026-09-07 大站修复）：静态收割的多源端点（历史/备用/备选/爬虫/JS）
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
                    # 2026-10-19：改走 merge_endpoints（不再裸拼接）——params=[] 的裸条目
                    # 会按 URL query 派生参数名、与已有同名条目取并集；此前 _M+_new 绕过
                    # 派生，端点条目长期 params=[]（端点级任务断链根因之一）。
                    brief["crawled_endpoints"] = merge_endpoints(_M, _new)
                    logger.info(f"      🔗 合流 {len(_new)} 个静态端点 → crawled_endpoints（累计 {len(_M)} + {len(_new)}）")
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
            iterative_urls = await self._iterative_api_explorer(
                seed_urls, max_rounds=settings.max_crawl_rounds,
                crawled_by_us=_crawl_registry(self),
            )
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
                    # 2026-10-19：改走 merge_endpoints（同静态收割点，params 派生+并集）。
                    brief["crawled_endpoints"] = merge_endpoints(_M2, _new2)
                    logger.info(f"      🔗 合流 {len(_new2)} 个迭代端点 → crawled_endpoints")
            else:
                logger.info("         ⛔ 迭代未发现新端点")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            # 预算只允许**缩小**：模块常量 600 是上限，这里再按组2 时间片收口。
            _probe_budget = max(20, min(int(_static_slice or 0) or 300, 600))
            _wk = await probe_wellknown_paths(
                self.target, deadline_s=_probe_budget,
                max_candidates=None, concurrency=None,
                # 2026-11-05（爬虫 Session is closed 翻案·方案C）：本阶段其它探测
                # （反制基线 / 同源爬虫 / 参数挖掘）一律复用 self.session，唯独 well-known
                # 探测没传 ⇒ probe_wellknown_paths 内部 get_shared_session(base) 会按
                # target 归一化判定「切目标」把共享会话抽走，持有旧引用的爬虫全部毒哑。
                # 显式传运行时会话，让探针与爬虫共享同一连接池与 cookie 状态。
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
        except Exception as _wk_e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"      ⚠️ well-known 探测失败（不影响主流程）: {_wk_e}")
            _record_recon_gap(brief, "well-known 探测", f"异常: {_wk_e}")
        return _added5

    # 2026-10-25 P0（与 nuclei 599s 同型）：目标**已被证死**时不得再盲打组2。
    # 事故形态（tests/test_recon_liveness_gate.py::test_dead_target_skips_nuclei 实测）：
    # 127.0.0.1:8090 靶场已死，nuclei 闸门已在组1 里正确收口（0.00s），但组2 仍照跑
    # 静态收割 / 爬虫 / well-known 主动探测 ⇒ 其中 well-known 按本轮剩余预算拿到 36s
    # 切片，对着**同一个死目标**把 340 个候选（每个 6s 超时 + A 类保底重试）跑满 36.00s。
    # 结论：闸门只堵在组1 ⇒ 整段侦察仍不是「秒级返回」，缺陷只是换了个地方发生。
    #
    # 判据刻意收得很窄，只在**证据齐全**时收口（宁漏不误伤）：
    #   ① `_main_dead` 非空 —— recon_alive 真的对主目标探测过且明确不可达（不是"没测"）；
    #   ② `alive` 为空 —— 本轮没有任何存活资产可打（多目标形态下有活资产就照常跑）。
    # 满足两条才跳过组2，且**必须**逐步骤如实记缺口 + 写 WARNING，绝不静默。
    if _main_dead and not alive:
        _g2_t0 = time.time()  # group2_start 在其后赋值；收口分支自己取时间戳，避免未定义引用
        _dead_why = str(_main_dead[0])[:120]
        logger.warning(
            f"      ⚠️ [并发组2] 跳过：主目标已证实不可达（{_dead_why}），"
            f"且本轮无存活资产 ⇒ 静态收割/爬虫/well-known 不再盲打死目标"
            "（缺口如实记录，不记为已完成）"
        )
        for _g2s in ("静态端点收割", "迭代爬虫", "well-known 探测"):
            _record_recon_gap(brief, _g2s, f"主目标不可达（{_dead_why}）：本步未跑（避免盲打死目标）")
        logger.info(f"      ✅ [并发组2] 完成，耗时 {time.time() - _g2_t0:.2f}s（已跳过）")
        # 组2 与 B4 是整段侦察的最后两步；两者都已因「目标已证死」收口，
        # 直接结束 —— 死目标不再产生任何网络活动，这是本闸门的全部目的。
        return
    group2_start = time.time()
    logger.info(f"      🚀 [并发组2] 启动 8-9 步骤 start_ts={group2_start:.3f}")
    # 组1 只吃 60% 剩余预算，剩下一份明确留给组2 —— 这份预留就是「首页 17 个链接能进端点池」
    # 的保证。组2 自己也包 wait_for：到点是**本地** TimeoutError，就地如实记缺口，绝不冒泡。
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

    # 2026-10-20 P0（实测事故 R12 06-08→06-14）：这三条子任务的**名字**必须跟着结果走，
    # 否则取消/超时只有序号，事后无法定位是哪一步没跑完。顺序与下面 gather 的实参一一对应。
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
                # CancelledError 自 Py3.8 起继承 **BaseException**、不是 Exception
                # ⇒ 下面 isinstance(result, Exception) 与 except Exception 都看不见它
                # ⇒ 探测被取消时**日志与 recon_gaps 全无痕迹**（实测：那轮连「命中 0」都没打，
                # 事后无法区分「跑了但零命中」与「根本没跑完」）。此处只**留痕**、不改语义：
                # 结果仍是 CancelledError 实例，下游不会把它当成成功的产出。
                logger.warning(
                    f"      ⚠️ [并发组2] 步骤 {_label} 被取消（CancelledError，不影响主流程）:"
                    "本步缺口如实记录；该步产出**不得**当作「跑完但零命中」。"
                )
                _record_recon_gap(brief, _label, "CancelledError: 探测子任务被取消")
            elif isinstance(result, BaseException):
                # 其它 BaseException（KeyboardInterrupt / SystemExit）**必须继续向上抛**：
                # 救 CancelledError 不得顺手把 Ctrl+C 与进程退出一起吞掉（fail-fast 契约）。
                raise result
            elif isinstance(result, Exception):
                logger.warning(f"      ⚠️ 步骤 {index} 异常（不影响主流程）: {result}")
    except asyncio.CancelledError as _g2_c:
        # 整个 gather 的 await 被取消（外层预算回收）⇒ 记缺口并**原样重抛**：
        # _deep_recon 的 wait_for 要靠这个 CancelledError 收成 TimeoutError，吞掉它
        # 反而会让超时告警谎报覆盖度（与 _track_deep_step 同一立场）。
        logger.warning(f"      ⚠️ [并发组2] 未跑完即被取消（CancelledError）: {_g2_c}")
        _record_recon_gap(brief, "group2", "CancelledError: 并发组2 整段被取消")
        raise
    except Exception as _g2_e:  # noqa: BLE001 - 组2 失败不得中断主流程
        logger.warning(f"      ⚠️ [并发组2] 未完整结束（不影响主流程）: {_g2_e}")
        group2_results = []
    logger.info(f"      ✅ [并发组2] 完成，耗时 {time.time() - group2_start:.2f}s")

    ## ===== B4 资产面枚举端（道3）：6 面并发 + 授权合并进目标池（2026-09-11） =====
    if settings.asset_surface_enabled:
        try:
            from vulnclaw.modules.asset_surface import enumerate_asset_surface
            _surface = await asyncio.wait_for(
                enumerate_asset_surface(self.target, domain=domain, brief=brief),
                timeout=int(settings.asset_surface_budget_s or 90) + 10,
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
                        # 2026-10-19：改走 merge_endpoints（同静态收割点，params 派生+并集）。
                        brief["crawled_endpoints"] = merge_endpoints(_M4, _new4)
                        logger.info(f"      \U0001F517 [B4] 合流 {len(_new4)} 个资产面端点 → crawled_endpoints")
                # 移动端/新子域候选并入 subdomains（活存部分已被 B4 内部校验）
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
    round_num = 0; visited = set()  # noqa: E702 - 保持单行紧凑写法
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
                    # 本次扫描里同源 BFS / 本探索器已**真实抓取**过这一页（参数已随
                    # results 进入 crawled_endpoints）⇒ 不重复请求（消除多爬虫无用功），
                    # 也不算"新发现"。未登记过的 URL 一律照常抓，绝不因此漏页。
                    _skipped += 1
                    return
                try:
                    # no_dedup=True（同源爬虫同根因）：首页探针/同源 BFS 已登记过的 URL，
                    # 这里若命中 HTTP 去重会拿到 status=0 → `status != 200` 直接 return
                    # ⇒ 多轮迭代探索永远 0 新增。discovery 必须自己重新观测。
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
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 2026-09-19 完整性修复（原实现有两处**静默丢弃**已发现的 URL）：
        #   ① 本轮 batch 之外的队尾（`rest`）：原实现直接丢（`queue` 被 next_queue 整个覆盖）
        #      ⇒ 队列比 batch 长时，多出来的 URL 永远轮不到。
        #   ② 下一轮队列被 cap 到 max_crawl_batch（fast 档=30）：本轮新发现的 URL
        #      超出部分同样被丢。
        # 现：① 队尾顺延到下一轮；② 队列按迭代发现总量上限 MAX_ITERATIVE_URLS 约束
        # （0=不限制）。每轮**处理量**仍由 max_crawl_batch 限制 ⇒ 对目标的请求量不增，
        # 但"已发现的 URL"不再凭空消失。
        rest = list(queue[len(batch):])
        queue = cap(list(set(rest + next_queue)), settings.max_iterative_urls)
        logger.info(f"      ✅第{round_num} 轮完成！发现 {len(queue)} 个新URL"
                    + (f"（跳过 {_skipped} 个已抓取 URL，未重复请求）" if _skipped else ""))
        # 2026-10-22：预算档位自我锁死闭环修复 —— 每轮结束即**增量**上报目标规模。
        # 上报值 = 已发现唯一 URL + 已知待爬队列规模；不用最终 len(discovered)：
        # 被预算截断后的终态值偏小 ⇒ 后续阶段仍取最小档 300 ⇒ 自锁。
        # 每轮一次即天然节流（一轮最多 max_crawl_batch 页）。
        try:
            from vulnclaw.core.utils import note_target_scale as _nts_round
            _nts_round(self.target, len(discovered) + len(queue))
        except Exception:  # noqa: BLE001 - 上报失败绝不影响抓取结果
            pass
    if queue:
        logger.warning(
            f"   ⚠️ [多轮迭代] 轮数用尽（MAX_CRAWL_ROUNDS={max_rounds}），仍有 "
            f"{len(queue)} 个已发现 URL 未处理（要更深可调大 MAX_CRAWL_ROUNDS）"
        )
    logger.info(f"   ✅ [多轮迭代] 完成，共发现 {len(discovered)} 个唯一URL"
                + (f"，跳过 {_skipped} 个已抓取 URL" if _skipped else ""))
    # 2026-10-22：上报本轮爬到的 URL 数，供"按目标规模自动分档请求预算"使用。
    # 此前 V100 侦察链从未上报（modules/recon.py:2515 是旧链的唯一上报点）
    # ⇒ _TARGET_SCALE 恒 0 ⇒ effective budget 恒取最小档 300 ⇒ 72 端点扫到一半即
    # "已达单目标请求预算上限"被大面积跳过 —— 这就是 RECALL 1.4% 的第二个根因。
    try:
        from vulnclaw.core.utils import note_target_scale as _nts
        _nts(self.target, len(discovered))
    except Exception:  # noqa: BLE001 - 上报失败绝不影响抓取结果
        pass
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


