# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# dag/executor.py
import asyncio
import functools
import os
import time as _time_module
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse
from vulnclaw.core.logger import audit_suppressed, logger
from .graph import DAGNode, NodeType
from .context import DAGContext
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import cap


def _ctx_key(target_prefix: str, key: str) -> str:
    return f"{target_prefix}_{key}" if target_prefix else key


# ============================================================
#
#
#   - dag/scheduler.py：DAGScheduler.register_executor → run()
#
# ============================================================


class NodeScopeViolation(RuntimeError):
    """节点目标越界（不在 ``allowed_scope`` 内）⇒ fail-closed 拒绝执行。"""


_SCOPE_PARAM_KEYS = ("target", "url", "domain")


def _normalize_probe_url(value: Any) -> str:
    """``example.com`` → ``http://example.com``（``url_in_scope`` 吃 URL，不是裸 host）。"""
    v = str(value or "").strip()
    if not v:
        return ""
    return v if "://" in v else "http://" + v.lstrip("/")


def node_scope_probes(node: Any) -> List[Tuple[str, str]]:
    """列出该节点上需要做 scope 判定的 (字段名, URL) 对。"""
    probes: List[Tuple[str, str]] = []
    target = str(getattr(node, "target", "") or "").strip()
    if target:
        probes.append(("target", _normalize_probe_url(target)))
    params = getattr(node, "params", None)
    if isinstance(params, dict):
        for key in _SCOPE_PARAM_KEYS:
            raw = str(params.get(key) or "").strip()
            if raw:
                probes.append((f"params.{key}", _normalize_probe_url(raw)))
    return probes


def node_scope_violations(node: Any) -> List[str]:
    """返回该节点上**越界**的 (字段, URL) 描述列表；空列表 = 全部在 scope 内 / 未配置 scope。"""
    probes = node_scope_probes(node)
    if not probes:
        return []
    try:
        from vulnclaw.core.http_client import parse_scope, url_in_scope

        entries = parse_scope()
    except Exception as exc:  # noqa: BLE001 - Must fail-closed when determining as unavailable
        logger.error(f"[SCOPE] scope 判定不可用，按越界处理（fail-closed）: {exc}")
        return [f"scope_check_unavailable:{exc}"]

    if not entries:
        return []

    bad: List[str] = []
    for field, url in probes:
        try:
            ok = bool(url_in_scope(url, entries))
        except Exception:  # noqa: BLE001 - Single failure judgment treated as out-of-bounds
            ok = False
        if not ok:
            bad.append(f"out_of_scope:{field}={url}")
    return bad


def _reject_out_of_scope(node: Any, violations: List[str]) -> "NodeScopeViolation":
    """记 error 台账（死信 jsonl）并构造要抛出的异常。"""
    node_id = str(getattr(node, "node_id", "") or "")
    node_type = getattr(getattr(node, "node_type", None), "value", "?")
    detail = (
        f"目标越界（不在 allowed_scope 内），拒绝执行: {', '.join(violations)}"
    )
    logger.error(
        f"🚫 [SCOPE] 节点 {node_id}（{node_type}）{detail}"
        f" target={getattr(node, 'target', '')!r}"
    )
    # error Ledger: Records in node.error written by scheduler are traceable from the same source (DLQ is the only node-level failure ledger in this warehouse)
    try:
        write_dead_letter("scope_guard", {
            "ts": _time_module.strftime("%Y-%m-%d %H:%M:%S"),
            "node_id": node_id,
            "node_type": node_type,
            "target": getattr(node, "target", ""),
            "reason": "scope_violation",
            "state": "rejected",
            "error": detail,
        })
    except Exception:  # noqa: BLE001 - Ledger failure never affects rejection
        audit_suppressed()
    return NodeScopeViolation(detail)


def scope_guarded(fn):
    """给节点执行器包一层 fail-closed 的 scope 前置闸门。

    刻意**不改变**原函数的 `__name__`（functools.wraps）—— `tests/test_sprint2.py` /
    `tests/test_sprint3.py` 直接断言 `NODE_EXECUTORS[..].__name__`。
    """

    @functools.wraps(fn)
    async def _guarded(node: DAGNode, context: DAGContext):
        violations = node_scope_violations(node)
        if violations:
            raise _reject_out_of_scope(node, violations)
        return await fn(node, context)

    return _guarded


async def execute_recon_sub_node(node: DAGNode, context: DAGContext) -> Dict:
    """子域名收集（支持 P0-4 批量模式：subfinder -dL + 跨目标限并发）"""
    from vulnclaw.modules.recon import get_subdomains_async, get_subdomains_batch_async

    targets = node.params.get('targets')
    if targets:
        domains = [d for _, d in targets]
        logger.info(f"🔍 [RECON-SUB-BATCH] 批量子域名收集: {len(domains)} 个目标")
        results = await get_subdomains_batch_async(domains)
        total = 0
        for prefix, domain in targets:
            subs = list(results.get(domain, []))
            total += len(subs)
            await context.update(_ctx_key(prefix, 'recon_subdomains'), subs)
            logger.info(f"✅ [RECON-SUB-BATCH] {domain}: {len(subs)} 个子域名")
        return {'subdomains': results, 'count': total}

    domain = node.params.get('domain', urlparse(node.target).netloc)
    logger.info(f"🔍 [RECON-SUB] 子域名收集: {domain}")

    try:
        subdomains = await get_subdomains_async(domain, compliant=settings.compliant)
        await context.update(_ctx_key(node.params.get('prefix', ''), 'recon_subdomains'), subdomains)
        logger.info(f"✅ [RECON-SUB] 完成: {len(subdomains)} 个子域名")
        return {'subdomains': subdomains, 'count': len(subdomains)}
    except Exception as e:
        logger.error(f"❌ [RECON-SUB] 失败: {e}")
        raise


async def execute_recon_alive_node(node: DAGNode, context: DAGContext) -> Dict:
    """存活探测"""
    from vulnclaw.modules.recon import alive_scan

    prefix = node.params.get('prefix', '')
    subdomains = await context.get(_ctx_key(prefix, 'recon_subdomains'), [])
    logger.info(f"🔍 [RECON-ALIVE] 存活探测: {len(subdomains)} 个子域名")

    # → Must unload with loop.run_in_executor(None, ...);
    # Prohibit asyncio.to_thread: Calling interfaces requiring running loop in its child thread will trigger.
    #    RuntimeError: no running event loop。
    try:
        loop = asyncio.get_running_loop()
        alive = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: alive_scan(list(subdomains), False)),
            timeout=180,
        )
        await context.update(_ctx_key(prefix, 'recon_alive'), alive)
        logger.info(f"✅ [RECON-ALIVE] 完成: {len(alive)} 个存活")
        return {'alive': alive, 'count': len(alive)}
    except asyncio.TimeoutError:
        logger.warning("⚠️ [RECON-ALIVE] 超时 (180s)，跳过存活探测")
        alive = []
        await context.update(_ctx_key(prefix, 'recon_alive'), alive)
        return {'alive': alive, 'count': 0, 'timeout': True}
    except Exception as e:
        logger.error(f"❌ [RECON-ALIVE] 失败: {e}")
        raise


async def execute_recon_nuclei_node(node: DAGNode, context: DAGContext) -> Dict:
    """Nuclei CVE 扫描"""
    from vulnclaw.modules.vuln_scanner.cve_nuclei import run_nuclei_async

    logger.info(f"🔍 [RECON-NUCLEI] Nuclei 扫描: {node.target}")

    try:
        # 2026-10-20: Originally hardcoded timeout=120 (default of run_nuclei_async),
        # 2026-11-16 clamp: NUCLEI_RUN_TIMEOUT=20000 is a deep-recon
        # throughput decision (do not lower the global value); this DAG
        # recon node must not hold the whole scan wall clock hostage, so
        # cap it here (recon-aligned ceiling, still overridable via env).
        _nuc_to = min(int(settings.nuclei_run_timeout or 600), 600)
        results = await run_nuclei_async(node.target, timeout=_nuc_to)
        prefix = node.params.get('prefix', '')
        await context.update(_ctx_key(prefix, 'recon_nuclei'), results)
        logger.info(f"✅ [RECON-NUCLEI] 完成: {len(results)} 个结果")
        return {'nuclei_results': results, 'count': len(results)}
    except Exception as e:
        logger.error(f"❌ [RECON-NUCLEI] 失败: {e}")
        raise


async def execute_recon_js_node(node: DAGNode, context: DAGContext) -> Dict:
    """JS 深度分析"""
    from vulnclaw.modules.collectors import analyze_js_deep
    from vulnclaw.core.utils import async_get

    logger.info(f"🔍 [RECON-JS] JS 分析: {node.target}")

    try:
        resp = await async_get(node.target, session=None, timeout=15)
        text = resp[1] if resp and resp[0] == 200 else ""

        import re
        js_urls = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', text, re.I)
        js_endpoints = []
        for js_url in js_urls[:10]:
            try:
                if not js_url.startswith('http'):
                    parsed = urlparse(node.target)
                    js_url = f"{parsed.scheme}://{parsed.netloc}{js_url if js_url.startswith('/') else '/' + js_url}"
                js_resp = await async_get(js_url, session=None, timeout=10)
                if js_resp and js_resp[0] == 200:
                    result = await analyze_js_deep(js_resp[1], node.target, js_url)
                    js_endpoints.append(result)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()

        prefix = node.params.get('prefix', '')
        await context.update(_ctx_key(prefix, 'recon_js'), js_endpoints)
        logger.info(f"✅ [RECON-JS] 完成: {len(js_endpoints)} 个 JS 文件分析")
        return {'js_endpoints': js_endpoints, 'count': len(js_endpoints)}
    except Exception as e:
        logger.error(f"❌ [RECON-JS] 失败: {e}")
        raise


async def execute_recon_port_node(node: DAGNode, context: DAGContext) -> Dict:
    """端口扫描"""
    from vulnclaw.modules.recon import port_scan

    domain = node.params.get('domain', urlparse(node.target).netloc)
    logger.info(f"🔍 [RECON-PORT] 端口扫描: {domain}")

    # Moved RuntimeError handling to loop.run_in_executor(None, ...) with 90s total timeout,
    try:
        import socket
        try:
            ip = socket.gethostbyname(domain)
        except socket.gaierror:
            ip = domain

        loop = asyncio.get_running_loop()
        ports = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: port_scan(ip, True)),
            timeout=90,
        )
        prefix = node.params.get('prefix', '')
        await context.update(_ctx_key(prefix, 'recon_ports'), ports)
        logger.info(f"✅ [RECON-PORT] 完成: {len(ports)} 个开放端口")
        return {'ports': ports, 'count': len(ports)}
    except asyncio.TimeoutError:
        logger.warning("⚠️ [RECON-PORT] 超时 (90s)，跳过端口扫描")
        prefix = node.params.get('prefix', '')
        await context.update(_ctx_key(prefix, 'recon_ports'), [])
        return {'ports': [], 'count': 0, 'timeout': True}
    except Exception as e:
        logger.error(f"❌ [RECON-PORT] 失败: {e}")
        raise


async def execute_recon_ffuf_node(node: DAGNode, context: DAGContext) -> Dict:
    """目录爆破"""
    from vulnclaw.modules.vuln_scanner.directory_ffuf import run_ffuf_async

    logger.info(f"🔍 [RECON-FFUF] 目录爆破: {node.target}")

    try:
        # 2026-10-20: Originally hardcoded timeout=120 (default of run_ffuf_async),
        dirs = await run_ffuf_async(node.target, timeout=int(settings.recon_ffuf_timeout_s))
        prefix = node.params.get('prefix', '')
        await context.update(_ctx_key(prefix, 'recon_dirs'), dirs)
        logger.info(f"✅ [RECON-FFUF] 完成: {len(dirs)} 个目录")
        return {'dirs': dirs, 'count': len(dirs)}
    except Exception as e:
        logger.error(f"❌ [RECON-FFUF] 失败: {e}")
        raise


async def execute_recon_node(node: DAGNode, context: DAGContext) -> Dict:
    """执行侦察节点：调用现有 _deep_recon_internal 逻辑，返回 brief"""
    from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
    from vulnclaw.core.utils import get_shared_session

    prefix = node.params.get('prefix', '')
    logger.info(f"🔍 [RECON] 开始侦察: {node.target}")

    orchestrator = V100Orchestrator(
        target=node.target,
        session=await get_shared_session(target=node.target),
        max_tasks=node.params.get('max_tasks'),
        initial_qps=node.params.get('initial_qps')
    )

    brief = {}
    try:
        await orchestrator._recon()
        brief = orchestrator._recon_brief
        await context.set(_ctx_key(prefix, 'recon_brief'), brief)
        await context.set(_ctx_key(prefix, 'session'), orchestrator.session)
        await context.set(_ctx_key(prefix, 'orchestrator'), orchestrator)
        logger.info(f"✅ [RECON] 完成: {node.target}")
    except Exception as e:
        logger.error(f"❌ [RECON] 失败: {e}")
        raise

    return brief


async def execute_attack_node(node: DAGNode, context: DAGContext) -> Dict:
    """执行攻击节点：调用现有 _generate_tasks + _execute_with_limiting。

    当 scan.py 走"6 个拆分侦察节点 → attack"路径时，没有统一的 RECON_NODE 写入
    `orchestrator / recon_brief`，这里做一次兜底装配：现场创建 V100Orchestrator，
    把 context 里 6 个拆分侦察槽位 + 入口静态侦察信息合并回填到它的 _recon_brief，
    保证下游攻击/验证/报告节点的读取行为与完整侦察模式保持一致。
    """
    prefix = node.params.get('prefix', '')
    logger.info(f"⚔️ [ATTACK] 开始攻击: {node.target}")

    orchestrator = await context.get(_ctx_key(prefix, 'orchestrator'))
    if orchestrator is not None and (
        not hasattr(orchestrator, 'rate_limiter') or orchestrator.rate_limiter is None
    ):
        from vulnclaw.ai.orchestration.rate_limiter import get_rate_limiter
        orchestrator.rate_limiter = get_rate_limiter(getattr(orchestrator, 'initial_qps', 3))
        logger.info("[ATTACK] 兜底创建 rate_limiter (orchestrator 已存在但缺少 limiter)")
    if not orchestrator:
        from vulnclaw.ai.orchestration.orchestrator import V100Orchestrator
        from vulnclaw.core.utils import get_shared_session
        from vulnclaw.core.auth.session_manager import get_session_manager
        from urllib.parse import urlparse as _urlparse

        session = await context.get(_ctx_key(prefix, 'session'))
        if session is None:
            session = await get_shared_session(target=node.target)

        logger.info(
            "🧩 [ATTACK] 未在 context 中找到 orchestrator，"
            "使用拆分侦察槽位现场装配一个 V100Orchestrator 实例。"
        )
        orchestrator = V100Orchestrator(
            target=node.target,
            session=session,
            max_tasks=node.params.get('max_tasks'),
            initial_qps=node.params.get('initial_qps'),
        )

        # Directly jumps to _generate_tasks, manually fill in these two dependencies, otherwise the first line of taskgen
        try:
            from vulnclaw.ai.orchestration.local_filter import get_local_filter
            orchestrator.local_filter = get_local_filter()
        except Exception as _e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"[ATTACK] local_filter 初始化失败，降级为 noop: {_e}")
            from vulnclaw.ai.orchestration.local_filter import LocalFilter
            orchestrator.local_filter = LocalFilter()
        try:
            from vulnclaw.ai.orchestration.smart_queue import SmartTaskQueue
            try:
                from vulnclaw.core.settings import settings as _sq_settings
                _sq_budget = (float(_sq_settings.queue_budget_requests)
                              if _sq_settings.queue_budget_requests else None)
            except Exception:  # noqa: BLE001 - 配置不可用 ⇒ 预算关闭，行为与历史一致
                _sq_budget = None
            orchestrator.task_queue = SmartTaskQueue(
                max_size=2000,
                budget_reserve=_sq_budget,
            )
        except Exception as _e:
            logger.warning(f"[ATTACK] task_queue 初始化失败: {_e}")
            raise
        # Otherwise, self.rate_limiter.acquire on the first line of _run_one_task will throw directly
        # 'NoneType' object has no attribute 'acquire'。
        try:
            from vulnclaw.ai.orchestration.rate_limiter import get_rate_limiter
            from vulnclaw.ai.orchestration.batch_processor import BatchProcessor
            try:
                from vulnclaw.core.settings import settings as _settings
                configured_qps = int(_settings.orchestrator_initial_qps or 0)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                configured_qps = 0
            user_qps = getattr(orchestrator, "_user_initial_qps", None)
            if user_qps and int(user_qps) > 0:
                qps = int(user_qps)
            elif configured_qps > 0:
                qps = configured_qps
            else:
                qps = 6
            # Safety control: Even if the user's configuration is wrong, do not rush to an absurd value.
            qps = max(3, min(qps, 15))
            max_tasks_default = 200
            try:
                from vulnclaw.core.settings import settings as _settings2
                mt = int(_settings2.orchestrator_max_tasks or 0)
                if mt > 0:
                    max_tasks_default = mt
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()
            user_max = getattr(orchestrator, "_user_max_tasks", None)
            orchestrator.initial_qps = qps
            orchestrator.max_tasks = int(user_max) if user_max and int(user_max) > 0 else max_tasks_default
            orchestrator.rate_limiter = get_rate_limiter(qps)
            orchestrator.batch_processor = BatchProcessor(max_batch_size=5)
            # ★★★ Critical fix: balancer.init_clients adds exception protection, failing downgrades to rule-based mode ★★★
            try:
                orchestrator.balancer.init_clients(orchestrator.rate_limiter)
            except Exception as _be:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.warning(f"[ATTACK] balancer 初始化失败，降级为规则模式: {_be}")
                orchestrator.balancer = None
            logger.info(
                "[ATTACK] DAG 装配 QPS/max_tasks 兜底: initial_qps=%s, max_tasks=%s "
                "(ResourceGovernor llm≤7 会继续在全局卡上限)",
                orchestrator.initial_qps,
                orchestrator.max_tasks,
            )
        except Exception as _e:
            logger.warning(f"[ATTACK] rate_limiter/balancer 初始化失败: {_e}")
            raise

        subdomains = await context.get(_ctx_key(prefix, 'recon_subdomains'), [])
        alive = await context.get(_ctx_key(prefix, 'recon_alive'), [])
        nuclei = await context.get(_ctx_key(prefix, 'recon_nuclei'), [])
        js_endpoints = await context.get(_ctx_key(prefix, 'recon_js'), [])
        open_ports = await context.get(_ctx_key(prefix, 'recon_ports'), [])
        found_dirs = await context.get(_ctx_key(prefix, 'recon_dirs'), [])

        domain = node.params.get('domain') or _urlparse(node.target).netloc
        status, tech_stack, url_params, forms, apis = await _probe_static_recon(
            node.target, orchestrator, session
        )

        brief = {
            "target": node.target,
            "domain": domain,
            "status": status,
            "tech_stack": tech_stack,
            "url_params": url_params,
            "forms": forms,
            "has_auth": False,
            "apis": apis,
            "subdomains": list(subdomains or []),
            "alive_assets": list(alive or []),
            # Nuclei/FFUF is severity list / [{path, status_code}] externally, retain directly.
            "nuclei_results": (cap(nuclei, settings.max_nuclei_results) if isinstance(nuclei, list) else []),
            "js_endpoints": cap(js_endpoints or [], settings.max_js_endpoints),
            "open_ports": list(open_ports or []),
            "found_dirs": (cap(found_dirs, settings.max_found_dirs) if isinstance(found_dirs, list) else []),
        }

        session_mgr = get_session_manager()
        if session_mgr:
            try:
                cookies = session_mgr.get_cookies_for_url(node.target)
                if cookies:
                    brief["has_auth"] = True
            except Exception as _e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug(f"[ATTACK] 获取会话 Cookie 失败（忽略）: {_e}")
            brief["has_auth"] = True

        orchestrator._recon_brief = brief
        await context.set(_ctx_key(prefix, 'orchestrator'), orchestrator)
        await context.set(_ctx_key(prefix, 'session'), orchestrator.session)
        await context.set(_ctx_key(prefix, 'recon_brief'), brief)

    try:
        await orchestrator._generate_tasks()
        try:
            start_sv = getattr(orchestrator, "_start_stream_verify", None)
            if callable(start_sv):
                start_sv()
        except Exception as _sv_err:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("[ATTACK] 启动 stream-verify 失败（不影响攻击执行）: %s", _sv_err)
        await orchestrator._execute_with_limiting()

        findings = list(orchestrator.findings)
        await context.update(_ctx_key(prefix, 'findings'), findings)
        logger.info(f"✅ [ATTACK] 完成: {len(findings)} 个发现")
    except Exception as e:
        logger.error(f"❌ [ATTACK] 失败: {e}")
        raise

    return {'findings_count': len(findings)}


async def _probe_static_recon(target: str, orchestrator, session):
    """执行入口静态扫描（tech_stack / status / url_params / forms / apis），失败安全兜底。

    与 phases_recon._recon 的头部轻量流程对齐；攻击节点的 assembly 路径需要这份静态
    信息，否则 taskgen 会因 url_params 与 forms 为空而直接跳过"目标本身页面参数"的
    engine_bundle 生成。
    """
    import re as _re
    from vulnclaw.core.utils import async_get

    status = 0
    tech_stack = []
    url_params = []
    forms = []
    apis = []
    try:
        resp = await async_get(target, session=session, timeout=15)
        status, text, headers = resp
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"[ATTACK] 入口静态探测失败（跳过，不阻断攻击）: {e}")
        return status, tech_stack, url_params, forms, apis

    try:
        detect = getattr(orchestrator, '_detect_tech', None)
        if callable(detect):
            tech_stack = list(detect(headers, text) or [])[:10]
    except Exception as _e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.debug(f"[ATTACK] _detect_tech 异常: {_e}")

    if '?' in target:
        for part in target.split('?', 1)[1].split('&'):
            if '=' in part:
                name = part.split('=', 1)[0]
                if name:
                    url_params.append(name)
    if text:
        inputs = _re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', text, _re.I)
        forms = list(dict.fromkeys(inputs))[:30]
        api_patterns = [
            r'["\'](/api/[^"\']+)["\']',
            r'["\'](/v[0-9]+/[^"\']+)["\']',
            r'["\'](/graphql[^"\']*)["\']',
        ]
        for pat in api_patterns:
            for m in _re.findall(pat, text):
                if len(m) > 2:
                    apis.append(m)

    try:
        normal_cache = getattr(orchestrator, '_normal_responses', None)
        if isinstance(normal_cache, dict):
            # 2026-09-19 Contract fix: Same reason as phases_recon —— `_normal_responses` must be unified to
            # `(status, text, headers)` triplet, otherwise TypeError / empty baseline access on the engine side.
            _cache = getattr(orchestrator, '_cache_normal_response', None)
            if callable(_cache):
                _cache(target, (status, text, headers))
            else:
                normal_cache[target] = (status, text, headers)
                # At least add a timestamp at this time to avoid falling into the old pit of "perpetually stale".
                ts_map = getattr(orchestrator, '_normal_responses_ts', None)
                if isinstance(ts_map, dict):
                    ts_map[target] = _time_module.time()
    except Exception as _e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.debug(f"[ATTACK] 写入 normal_responses 缓存失败（忽略）: {_e}")

    return status, tech_stack, url_params, forms, apis


async def execute_verify_node(node: DAGNode, context: DAGContext) -> Dict:
    """执行验证节点：调用现有 _verify_all_findings"""
    prefix = node.params.get('prefix', '')
    logger.info("🔬 [VERIFY] 开始验证")

    orchestrator = await context.get(_ctx_key(prefix, 'orchestrator'))
    if not orchestrator:
        raise ValueError("Orchestrator not found in context, run ATTACK node first")

    try:
        stop_sv = getattr(orchestrator, "_stop_stream_verify", None)
        if callable(stop_sv):
            try:
                await stop_sv(wait_pending=True)
            except Exception as _sv_err:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug("[VERIFY] 收尾 stream-verify 失败（继续走传统 verify）: %s", _sv_err)
        await orchestrator._verify_all_findings()

        verified_findings = list(orchestrator.findings)
        await context.update(_ctx_key(prefix, 'verified_findings'), verified_findings)
        logger.info(f"✅ [VERIFY] 完成: {len(verified_findings)} 个验证后发现")
    except Exception as e:
        logger.error(f"❌ [VERIFY] 失败: {e}")
        raise

    return {'verified_count': len(verified_findings)}


async def execute_exploit_node(node: DAGNode, context: DAGContext) -> Dict:
    """执行利用节点：调用 SafeExploit.auto_exploit"""
    prefix = node.params.get('prefix', '')
    logger.info("💥 [EXPLOIT] 开始利用")

    from vulnclaw.core.exploit_verify import SafeExploit

    verified_findings = await context.get(_ctx_key(prefix, 'verified_findings'), [])
    session = await context.get(_ctx_key(prefix, 'session'))

    if not verified_findings:
        logger.info("ℹ️ [EXPLOIT] 无漏洞可利用")
        return {'exploited_count': 0}

    exploited = []
    for vuln in verified_findings[:10]:
        try:
            result = await SafeExploit.auto_exploit(vuln, session)
            if result.get('exploitable'):
                exploited.append({**vuln, 'exploit_result': result})
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"[EXPLOIT] 单个漏洞验证失败: {e}")

    await context.update(_ctx_key(prefix, 'exploited_findings'), exploited)
    logger.info(f"✅ [EXPLOIT] 完成: {len(exploited)} 个成功利用")

    return {'exploited_count': len(exploited)}


async def execute_report_node(node: DAGNode, context: DAGContext) -> Dict:
    """执行报告节点：调用 _generate_report"""
    prefix = node.params.get('prefix', '')
    logger.info("📄 [REPORT] 生成报告")

    orchestrator = await context.get(_ctx_key(prefix, 'orchestrator'))
    if not orchestrator:
        raise ValueError("Orchestrator not found in context")

    try:
        report = await orchestrator._generate_report()
        await context.set(_ctx_key(prefix, 'report'), report)
        logger.info("✅ [REPORT] 完成")
        return report
    except Exception as e:
        logger.error(f"❌ [REPORT] 失败: {e}")
        raise


async def execute_subgraph_node(node: DAGNode, context: DAGContext) -> Dict:
    """执行子图节点：动态展开子图"""
    logger.info(f"🔄 [SUBGRAPH] 动态展开: {node.node_id}")
    return {'subgraph_id': node.node_id, 'status': 'expanded'}


async def execute_code_scan_node(node: DAGNode, context: DAGContext) -> Dict:
    """Sprint 2: 代码扫描节点。

    流程：clone repo → Semgrep + CodeQL 并行扫描 → AI 审计 → 依赖扫描 → 结果写入 context。

    node.params 支持：
        - repo_url: str     Git 仓库 URL（可选，默认从 target URL 推导）
        - language: str     扫描语言（python/javascript/java/go）
        - semgrep_rules: str  自定义 Semgrep 规则集
        - enable_ai: bool   是否启用 AI 审计（默认 True）
        - enable_deps: bool 是否启用依赖扫描（默认 True）
    """
    import time as _time
    start = _time.time()
    target = node.target
    params = node.params or {}
    repo_url = params.get("repo_url", "")
    language = params.get("language", "python")
    semgrep_rules = params.get("semgrep_rules")
    enable_ai = params.get("enable_ai", True)
    enable_deps = params.get("enable_deps", True)

    logger.info(f"🔬 [CODE_SCAN] 开始代码扫描: {target} (lang={language})")

    from vulnclaw.code.repo_manager import get_repo_manager
    repo_mgr = get_repo_manager()
    if repo_url:
        repo_path = await repo_mgr.clone_repo(repo_url)
    else:
        repo_path = target

    from vulnclaw.code.engines.semgrep_adapter import SemgrepAdapter
    from vulnclaw.code.engines.codeql_adapter import CodeQLAdapter
    from vulnclaw.code.engines.trivy_adapter import TrivyAdapter
    from vulnclaw.code.engines.slither_adapter import SlitherAdapter
    from vulnclaw.code.engines.onchain_adapter import OnchainVerifyAdapter
    from vulnclaw.code.engines.solc_source_lint import SolcSourceLintEngine
    from vulnclaw.core.utils import get_tool_path

    semgrep = SemgrepAdapter()
    codeql = CodeQLAdapter(language=language)

    semgrep_task = asyncio.create_task(semgrep.scan(repo_path, rules=semgrep_rules))
    codeql_task = asyncio.create_task(codeql.scan(repo_path))

    # Trivy / Slither: Tool absence is not a reason for silence - 'Not scanned' must be associated with
    # Local solc version without matching pragma throws an exception with SKIPPED reason, retained by gather.
    optional_tasks = []
    trivy_bin = get_tool_path("trivy")
    if trivy_bin is None:
        logger.warning(
            "⚠️ [CODE_SCAN] Trivy 未安装（未找到 trivy 二进制），"
            "已跳过配置/IaC 扫描（不是「无风险」）"
        )
    else:
        optional_tasks.append((
            "trivy", asyncio.create_task(TrivyAdapter().scan(repo_path))))

    slither_entry = get_tool_path("slither")
    if slither_entry is None:
        logger.warning(
            "⚠️ [CODE_SCAN] Slither 未安装（项目 venv 中未找到 slither 入口），"
            "已跳过 Solidity 静态分析（不是「无风险」）"
        )
    else:
        optional_tasks.append((
            "slither", asyncio.create_task(SlitherAdapter().scan(repo_path))))

    # Onchain read-only verification (P2): adapter 内三门 fail-closed（ENABLE_SAST/RPC 配置/目标含 0x 地址），
    # 未配置时 scan 返回 []，不产生「Not scanned」噪音——与 trivy/slither 的缺工具告警语义不同。
    # 2026-12-14：不再依赖 cast 二进制（改为直连 JSON-RPC 只读 eth_call）。
    optional_tasks.append((
        "onchain", asyncio.create_task(OnchainVerifyAdapter().scan(repo_path))))

    # Solidity source lint (P0): 纯 regex 源码级扫描零外部依赖，适配器内 ENABLE_SAST 门 +
    # 无 .sol 时 fail-closed raise（SKIPPED 语义），gather return_exceptions 兜住。
    optional_tasks.append((
        "sollint", asyncio.create_task(SolcSourceLintEngine().scan(repo_path))))

    named_tasks = [
        ("semgrep", semgrep_task),
        ("codeql", codeql_task),
        *optional_tasks,
    ]
    gathered = await asyncio.gather(
        *(task for _name, task in named_tasks), return_exceptions=True)
    result_map = {
        name: result for (name, _task), result in zip(named_tasks, gathered)
    }
    semgrep_results = result_map["semgrep"]
    codeql_results = result_map["codeql"]
    trivy_results = result_map.get("trivy")
    slither_results = result_map.get("slither")
    onchain_results = result_map.get("onchain")
    sollint_results = result_map.get("sollint")

    all_findings = []
    for engine_name, engine_results in (
        ("Semgrep", semgrep_results),
        ("CodeQL", codeql_results),
        ("Trivy", trivy_results),
        ("Slither", slither_results),
        ("Onchain", onchain_results),
        ("SolLint", sollint_results),
    ):
        if isinstance(engine_results, list):
            all_findings.extend(engine_results)
        elif isinstance(engine_results, Exception):
            logger.warning(f"⚠️ [CODE_SCAN] {engine_name} 异常: {engine_results}")

    logger.info(
        f"📊 [CODE_SCAN] 原始发现: {len(all_findings)} "
        "(Semgrep + CodeQL + Trivy + Slither + Onchain + SolLint)"
    )

    diffs = []
    if enable_ai and all_findings:
        from vulnclaw.code.ai_auditor import AIAuditor
        auditor = AIAuditor(batch_size=5)
        all_findings, diffs = await auditor.audit_findings(all_findings)
        stats = auditor.get_stats()
        logger.info(f"🤖 [CODE_SCAN] AI 审计: {stats}")

    # Dependency scanning
    dep_findings = []
    if enable_deps:
        from vulnclaw.code.dependency_scanner import DependencyScanner
        dep_scanner = DependencyScanner()
        dep_findings = await dep_scanner.audit_dependencies(repo_path)

    total_findings = all_findings + dep_findings
    elapsed = _time.time() - start

    result = {
        "status": "success",
        "findings": total_findings,
        "diffs": diffs,
        "stats": {
            "semgrep_count": len(semgrep_results) if isinstance(semgrep_results, list) else 0,
            "codeql_count": len(codeql_results) if isinstance(codeql_results, list) else 0,
            "trivy_count": len(trivy_results) if isinstance(trivy_results, list) else 0,
            "slither_count": len(slither_results) if isinstance(slither_results, list) else 0,
            "dep_count": len(dep_findings),
            "ai_filtered": len(all_findings),
            "total": len(total_findings),
            "elapsed": round(elapsed, 2),
        },
    }

    # Write context (DAGContext.update is an asynchronous method, must await)
    await context.update("code_scan_findings", total_findings)
    await context.update("code_scan_diffs", diffs)
    await context.update("code_scan_stats", result["stats"])

    logger.info(f"✅ [CODE_SCAN] 完成: {len(total_findings)} 个漏洞, {len(diffs)} 个修复建议, {elapsed:.1f}s")
    return result


def resolve_dangerous_flag(node: Any, params: Dict[str, Any]) -> bool:
    """`params["dangerous"]` **只是申请，不是授权** —— 最终口径与本地路径完全一致。

    2026-10-03 安全加固：此前 `dangerous = params.get("dangerous", False)` 意味着
    **投递方给自己提权**（分布式场景里 params 来自 Redis 队列，任何能连上 Redis 的一方
    都能写 `{"dangerous": true}`）。现在改为：申请 ∧ 本地门卫放行 —— 门卫口径就是
    `core/danger_guard.guard.require_approval("exploit_chain", ...)`
    （COMPLIANCE_MODE 默认 ON ⇒ 硬拒绝；DANGEROUS_MODE=deny ⇒ 拒绝；
    只有操作者本机显式 `--dangerous`/allow 才为真）。

    与 `deepsec/exploit_chain.py::execute` 里的那道闸门是**同一次判定**（幂等重复调用，
    只会多一条审计记录），不改变任何既有语义。
    """
    requested = bool((params or {}).get("dangerous", False))
    if not requested:
        return False
    try:
        from vulnclaw.core.danger_guard import guard

        allowed = bool(guard.require_approval(
            "exploit_chain", f"node={getattr(node, 'node_id', '?')}"))
    except Exception as exc:  # noqa: BLE001 - Handle as rejected when the guard is unavailable
        logger.error(f"[EXPLOIT_DEEP] 危险操作门卫不可用，按拒绝处理: {exc}")
        return False
    if not allowed:
        logger.warning(
            "🚫 [EXPLOIT_DEEP] 投递方申请 dangerous=True，但本地门卫拒绝"
            "（COMPLIANCE_MODE 开启或 DANGEROUS_MODE=deny）⇒ 降级为仅生成 POC。"
            "**投递方不能自我提权。**"
        )
    return allowed


async def execute_deep_exploit_node(node: DAGNode, context: DAGContext) -> Dict:
    """Sprint 3: 深度利用节点。

    接收已确认漏洞列表，编排利用链（SQLi/LFI/RCE/XSS），
    生成 POC 或执行实际利用（仅当**本地**危险操作门卫放行时）。

    node.params 支持：
        - dangerous: bool       **申请**是否实际执行利用（还要过本地门卫，见
                                resolve_dangerous_flag；默认 False = 仅生成 POC）
        - max_chains: int       最大利用链数量（默认 10）
        - findings_key: str     从 context 读取漏洞列表的 key（默认 "verified_findings"）
    """
    import time as _time
    start = _time.time()
    params = node.params or {}
    dangerous_requested = bool(params.get("dangerous", False))
    dangerous = resolve_dangerous_flag(node, params)
    max_chains = params.get("max_chains", 10)
    findings_key = params.get("findings_key", "verified_findings")
    prefix = params.get("prefix", "")

    logger.info(
        f"⛓️ [EXPLOIT_DEEP] 深度利用开始: dangerous={dangerous} "
        f"(requested={dangerous_requested}) max={max_chains}"
    )

    # 1. Read confirmed vulnerabilities from context (DAGContext.get/update are asynchronous methods, must await)
    findings = await context.get(findings_key, [])
    if not findings:
        findings = await context.get(_ctx_key(prefix, "verify_results"), [])
    if not findings:
        findings = await context.get(_ctx_key(prefix, "findings"), [])

    if not findings:
        logger.warning("⚠️ [EXPLOIT_DEEP] 无已确认漏洞，跳过")
        return {"status": "skipped", "reason": "no findings", "results": []}

    from vulnclaw.deepsec.exploit_chain import ExploitChain

    chain = ExploitChain(
        target=node.target,
        session=await context.get(_ctx_key(prefix, "session")),
        dangerous=dangerous,
        max_chains=max_chains,
    )

    results = await chain.execute(findings)
    audit_log = chain.get_audit_log()

    elapsed = _time.time() - start

    result = {
        "status": "success",
        "results": results,
        "audit_log": audit_log,
        "stats": {
            "total_findings": len(findings),
            "exploited": len([r for r in results if r.get("success")]),
            "failed": len([r for r in results if not r.get("success")]),
            "elapsed": round(elapsed, 2),
            "dangerous_mode": dangerous,
            "dangerous_requested": dangerous_requested,
        },
    }

    await context.update(_ctx_key(prefix, "deep_exploit_results"), results)
    await context.update(_ctx_key(prefix, "deep_exploit_audit"), audit_log)
    await context.update(_ctx_key(prefix, "deep_exploit_stats"), result["stats"])

    logger.info(
        f"✅ [EXPLOIT_DEEP] 完成: {len(results)} 个利用链 "
        f"({result['stats']['exploited']} 成功), {elapsed:.1f}s"
    )
    return result


# Original executor table without scope gate (retained for testing and future explicit 'knowingly crossing boundaries' scenarios)
RAW_NODE_EXECUTORS = {
    NodeType.RECON: execute_recon_node,
    NodeType.RECON_SUB: execute_recon_sub_node,
    NodeType.RECON_ALIVE: execute_recon_alive_node,
    NodeType.RECON_NUCLEI: execute_recon_nuclei_node,
    NodeType.RECON_JS: execute_recon_js_node,
    NodeType.RECON_PORT: execute_recon_port_node,
    NodeType.RECON_FFUF: execute_recon_ffuf_node,
    NodeType.ATTACK: execute_attack_node,
    NodeType.VERIFY: execute_verify_node,
    NodeType.EXPLOIT: execute_exploit_node,
    NodeType.REPORT: execute_report_node,
    NodeType.SUBGRAPH: execute_subgraph_node,
    NodeType.CODE_SCAN: execute_code_scan_node,  # Sprint 2
    NodeType.EXPLOIT_DEEP: execute_deep_exploit_node,  # Sprint 3
}

NODE_EXECUTORS = {
    nt: scope_guarded(fn) for nt, fn in RAW_NODE_EXECUTORS.items()
}


async def execute_node(node: DAGNode, context: DAGContext) -> Any:
    """通用节点执行入口"""
    executor = NODE_EXECUTORS.get(node.node_type)
    if not executor:
        raise ValueError(f"Unknown node type: {node.node_type}")
    return await executor(node, context)


def dead_letter_dir() -> str:
    """死信队列目录：项目根/_runtime_cache/dag_dead_letter"""
    from vulnclaw.paths import PROJECT_ROOT
    d = os.path.join(str(PROJECT_ROOT), "_runtime_cache", "dag_dead_letter")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        audit_suppressed()
    return d


def write_dead_letter(scan_id: str, record: Dict[str, Any]) -> str:
    """P1-3: 把重试超限的失败节点写入死信队列 jsonl；返回文件路径。"""
    import json as _json
    path = os.path.join(dead_letter_dir(), f"{scan_id or 'default'}.jsonl")
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(_json.dumps(record, ensure_ascii=False, default=str) + "\n")
        logger.error(f"💀 [DLQ] 死信已入队: {path}")
        try:
            from vulnclaw.core_modules.metrics import get_metrics
            get_metrics().inc_dead_letter()
        except Exception:  # noqa: BLE001 - The metric is an enhancement, it never affects DLQ writing
            pass
    except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(f"💀 [DLQ] 写入死信失败: {e}")
    return path


def read_dead_letter(scan_id: str) -> List[Dict[str, Any]]:
    """P1-3: 读取死信队列（resume 重放用），按写入顺序返回。"""
    import json as _json
    path = os.path.join(dead_letter_dir(), f"{scan_id or 'default'}.jsonl")
    records: List[Dict[str, Any]] = []
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            records.append(_json.loads(line))
                        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                            continue
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.warning(f"💀 [DLQ] 读取死信失败: {e}")
    return records